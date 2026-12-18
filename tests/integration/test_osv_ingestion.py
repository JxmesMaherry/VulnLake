"""End-to-end local OSV ingestion tests with an in-memory network boundary."""

import json
from pathlib import Path

import httpx
import pytest

from vulnlake.cli import build_parser
from vulnlake.config import Settings
from vulnlake.ingestion.osv import OsvClient, ingest_osv
from vulnlake.models.source_run import RunStatus
from vulnlake.utils.hashing import sha256_bytes


def test_osv_command_is_registered() -> None:
    """Expose the new source through the same CLI as CISA and EPSS."""

    assert build_parser().parse_args(["ingest-osv"]).command == "ingest-osv"


def test_osv_preserves_zip_and_distinct_run_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, osv_payload: bytes
) -> None:
    """Store one original ZIP and two runs for byte-identical ingestion."""

    monkeypatch.setattr(OsvClient, "fetch", lambda self: osv_payload)
    settings = Settings(data_dir=tmp_path / "data", _env_file=None)

    first = ingest_osv(settings)
    second = ingest_osv(settings)
    assert first.status == RunStatus.SUCCESS
    assert second.status == RunStatus.SKIPPED_DUPLICATE
    assert first.source == "osv_pypi"
    assert first.record_count == second.record_count == 2
    assert first.run_id != second.run_id
    assert first.source_version is None
    assert first.source_released_at is None

    snapshots = list((settings.bronze_dir / "osv_pypi" / "snapshots").glob("*.zip"))
    assert len(snapshots) == 1
    assert snapshots[0].read_bytes() == osv_payload
    assert snapshots[0].name == f"{sha256_bytes(osv_payload)}.zip"
    assert first.snapshot_path == second.snapshot_path == str(snapshots[0])
    runs = list((settings.bronze_dir / "_runs" / "osv_pypi").glob("*.json"))
    assert len(runs) == 2
    assert {json.loads(path.read_text())["status"] for path in runs} == {
        "success",
        "skipped_duplicate",
    }


def test_osv_invalid_payload_records_failed_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Retain failure metadata and the downloaded checksum, but no ZIP."""

    payload = b"not-a-zip"
    monkeypatch.setattr(OsvClient, "fetch", lambda self: payload)
    settings = Settings(data_dir=tmp_path / "data", _env_file=None)

    with pytest.raises(ValueError, match="ZIP"):
        ingest_osv(settings)

    runs = list((settings.bronze_dir / "_runs" / "osv_pypi").glob("*.json"))
    assert len(runs) == 1
    metadata = json.loads(runs[0].read_text())
    assert metadata["status"] == "failed"
    assert metadata["record_count"] == 0
    assert metadata["checksum"] == sha256_bytes(payload)
    assert metadata["snapshot_path"] is None
    assert not (settings.bronze_dir / "osv_pypi" / "snapshots").exists()


def test_osv_network_failure_records_failed_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failure before downloading bytes must not invent a checksum."""

    def unavailable(self) -> bytes:
        raise httpx.ConnectError("Synthetic upstream connection failure")

    monkeypatch.setattr(OsvClient, "fetch", unavailable)
    settings = Settings(data_dir=tmp_path / "data", _env_file=None)

    with pytest.raises(httpx.ConnectError):
        ingest_osv(settings)

    runs = list((settings.bronze_dir / "_runs" / "osv_pypi").glob("*.json"))
    assert len(runs) == 1
    metadata = json.loads(runs[0].read_text())
    assert metadata["status"] == "failed"
    assert metadata["checksum"] is None
    assert metadata["snapshot_path"] is None
    assert not (settings.bronze_dir / "osv_pypi" / "snapshots").exists()


def test_osv_uses_real_bounded_http_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, osv_payload: bytes
) -> None:
    """Replace only the HTTP transport; exercise the production adapter wiring."""

    from vulnlake.ingestion.http import SourceHttpClient

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == settings.osv_pypi_url
        assert request.headers["Accept-Encoding"] == "identity"
        return httpx.Response(200, content=osv_payload)

    settings = Settings(data_dir=tmp_path / "data", _env_file=None)
    monkeypatch.setattr(
        "vulnlake.ingestion.osv.SourceHttpClient",
        lambda **kwargs: SourceHttpClient(
            **kwargs, transport=httpx.MockTransport(handler)
        ),
    )

    run = ingest_osv(settings)
    assert run.status == RunStatus.SUCCESS
    assert run.record_count == 2
    assert run.checksum == sha256_bytes(osv_payload)


def test_osv_oversize_download_is_failed_and_does_not_persist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, osv_payload: bytes
) -> None:
    """An HTTP budget failure must not be treated as a downloaded object."""

    from vulnlake.ingestion.http import SourceHttpClient

    settings = Settings(
        data_dir=tmp_path / "data",
        osv_max_download_bytes=len(osv_payload) - 1,
        _env_file=None,
    )
    monkeypatch.setattr(
        "vulnlake.ingestion.osv.SourceHttpClient",
        lambda **kwargs: SourceHttpClient(
            **kwargs,
            transport=httpx.MockTransport(
                lambda request: httpx.Response(200, content=osv_payload)
            ),
        ),
    )
    with pytest.raises(ValueError, match="byte limit"):
        ingest_osv(settings)

    runs = list((settings.bronze_dir / "_runs" / "osv_pypi").glob("*.json"))
    assert len(runs) == 1
    assert json.loads(runs[0].read_text())["checksum"] is None
    assert json.loads(runs[0].read_text())["status"] == "failed"
    assert not (settings.bronze_dir / "osv_pypi" / "snapshots").exists()
