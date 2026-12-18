"""OSV PyPI bulk ingestion with a bounded, non-extracting ZIP validator."""

import io
import json
import re
import stat
import zipfile
import zlib
from datetime import UTC, datetime
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator

from vulnlake.config import Settings
from vulnlake.ingestion.http import SourceHttpClient
from vulnlake.models.source_run import RunStatus, SourceRun
from vulnlake.storage.bronze import BronzeStore
from vulnlake.utils.hashing import sha256_bytes

# The official per-ecosystem export contains <ID>.json entries at its root.
# Restricting accepted names also avoids ambiguities such as traversal paths.
OSV_ID_PATTERN = r"^[a-zA-Z0-9:_.-]+$"
MEMBER_PATTERN = re.compile(r"[a-zA-Z0-9:_.-]+\.json")
UTC_TIMESTAMP_PATTERN = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z"
)


def _reject_non_json_constant(value: str) -> None:
    """Reject NaN and Infinity, which are not standard JSON constants."""

    raise ValueError("OSV record contains a non-standard JSON constant.")


class OsvRecord(BaseModel):
    """Minimum Bronze identity contract, not a full OSV schema validator.

    All optional source data (including withdrawn advisories and aliases)
    remains untouched in the original archive. Silver will model those fields.
    """

    id: str = Field(pattern=OSV_ID_PATTERN)
    modified: str

    @field_validator("modified")
    @classmethod
    def validate_modified(cls, value: str) -> str:
        """Require the source's UTC RFC3339 timestamp and a real date."""

        if not UTC_TIMESTAMP_PATTERN.fullmatch(value):
            raise ValueError("OSV modified must be a UTC RFC3339 timestamp.")

        # Reject impossible dates rather than checking the string shape alone.
        datetime.fromisoformat(value)
        return value


class OsvClient:
    """Retrieve and validate one explicitly scoped OSV PyPI archive."""

    def __init__(
        self,
        settings: Settings,
        http_client: SourceHttpClient,
    ) -> None:
        self.settings = settings
        self.http_client = http_client

    def fetch(self) -> bytes:
        """Download only within the configured compressed-byte budget."""

        return self.http_client.get_bytes(
            self.settings.osv_pypi_url,
            max_bytes=self.settings.osv_max_download_bytes,
        )

    def parse(self, payload: bytes) -> int:
        """Validate every archive entry and return the advisory record count.

        Never extract to disk. Check compressed size, entry count, declared
        expansion, and actual bytes read before accepting a source snapshot.
        """

        if len(payload) > self.settings.osv_max_download_bytes:
            raise ValueError("OSV archive exceeds compressed size limit.")

        seen_ids: set[str] = set()
        total_bytes = 0

        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                members = archive.infolist()

                # These are controlled resource budgets, not claims about
                # the total size or completeness of OSV's global database.
                if not members:
                    raise ValueError("OSV archive is empty.")
                if len(members) > self.settings.osv_max_members:
                    raise ValueError("OSV archive exceeds member count limit.")

                # Inspect all declared sizes before decompressing any member.
                if sum(m.file_size for m in members) > (
                    self.settings.osv_max_expanded_bytes
                ):
                    raise ValueError("OSV archive exceeds expanded size limit.")

                for member in members:
                    self._validate_member(member)

                    # Read one entry at a time and cap the bytes returned.
                    # zipfile also verifies the CRC when the member is read.
                    with archive.open(member) as stream:
                        raw = stream.read(self.settings.osv_max_member_bytes + 1)

                    if len(raw) > self.settings.osv_max_member_bytes:
                        raise ValueError("OSV archive member exceeds size limit.")
                    if len(raw) != member.file_size:
                        raise ValueError("OSV archive member size is inconsistent.")

                    total_bytes += len(raw)
                    if total_bytes > self.settings.osv_max_expanded_bytes:
                        raise ValueError("OSV archive exceeds expanded size limit.")

                    try:
                        document = json.loads(
                            raw.decode("utf-8"),
                            parse_constant=_reject_non_json_constant,
                        )
                        record = OsvRecord.model_validate(document, strict=True)
                    except ValueError as exc:
                        # Do not copy arbitrary source document contents into
                        # the operational error message.
                        raise ValueError(
                            "OSV record violates the Bronze identity contract."
                        ) from exc

                    # The exporter uses the advisory ID as the member name.
                    if member.filename != f"{record.id}.json":
                        raise ValueError("OSV filename does not match advisory ID.")
                    if record.id in seen_ids:
                        raise ValueError("OSV archive contains duplicate advisory IDs.")

                    seen_ids.add(record.id)

        except (
            zipfile.BadZipFile,
            zlib.error,
            NotImplementedError,
            RuntimeError,
            OSError,
            EOFError,
        ) as exc:
            raise ValueError("OSV payload is not a readable ZIP archive.") from exc

        return len(seen_ids)

    def _validate_member(self, member: zipfile.ZipInfo) -> None:
        """Reject unsafe names, unsupported file types and oversized members."""

        if member.is_dir() or not MEMBER_PATTERN.fullmatch(member.orig_filename):
            raise ValueError("OSV archive contains an unsafe or unexpected member.")

        # Unix ZIP metadata may identify symlinks or other special files.
        # Even though we never extract, the allowed source contract is regular
        # JSON files only. File type 0 covers archives without Unix type bits.
        file_type = stat.S_IFMT(member.external_attr >> 16)
        if member.create_system == 3 and file_type not in (0, stat.S_IFREG):
            raise ValueError("OSV archive contains a non-regular file.")

        if member.flag_bits & 0x1:
            raise ValueError("OSV archive contains an encrypted member.")

        # Accept only ordinary stored and DEFLATE-compressed JSON members.
        if member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ValueError("OSV archive uses an unsupported compression method.")

        if member.file_size > self.settings.osv_max_member_bytes:
            raise ValueError("OSV archive member exceeds size limit.")


def ingest_osv(settings: Settings) -> SourceRun:
    """Execute the OSV PyPI ingestion pipeline and retain execution evidence."""

    source = "osv_pypi"
    schema_version = "osv-pypi-bronze-v1"
    run_id = str(uuid4())
    fetched_at = datetime.now(UTC)
    store = BronzeStore(settings.bronze_dir)
    checksum: str | None = None

    try:
        # Reuse the same transport and storage boundaries as CISA and EPSS.
        http_client = SourceHttpClient(
            timeout_seconds=settings.request_timeout_seconds,
            max_attempts=settings.http_max_attempts,
            backoff_base_seconds=settings.http_backoff_base_seconds,
        )
        client = OsvClient(settings, http_client)

        payload = client.fetch()
        # Hash before validation so fully downloaded rejected bytes remain
        # identifiable in failure metadata without storing the raw payload.
        checksum = sha256_bytes(payload)
        record_count = client.parse(payload)

        snapshot_path, created = store.persist_snapshot(
            source=source,
            checksum=checksum,
            payload=payload,
            suffix=".zip",
        )
        run = SourceRun(
            run_id=run_id,
            source=source,
            fetched_at=fetched_at,
            record_count=record_count,
            checksum=checksum,
            schema_version=schema_version,
            status=RunStatus.SUCCESS if created else RunStatus.SKIPPED_DUPLICATE,
            # OSV's ZIP does not supply a single publisher version or release
            # timestamp. Do not invent one from the ingestion time.
            snapshot_path=str(snapshot_path),
            message=(
                "New immutable Bronze snapshot created."
                if created
                else "Identical source snapshot already exists."
            ),
        )
        store.persist_run_metadata(run)
        return run

    except Exception as exc:
        # Match the other adapters: rejected input never becomes an accepted
        # snapshot, but failed execution evidence remains available.
        failed_run = SourceRun(
            run_id=run_id,
            source=source,
            fetched_at=fetched_at,
            record_count=0,
            checksum=checksum,
            schema_version=schema_version,
            status=RunStatus.FAILED,
            message=f"{type(exc).__name__}: {exc}",
        )
        store.persist_run_metadata(failed_run)
        raise
