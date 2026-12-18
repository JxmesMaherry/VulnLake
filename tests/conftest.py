"""Shared deterministic test fixtures for OSV bulk ingestion."""

import io
import json
import zipfile

import pytest


@pytest.fixture
def osv_archive_factory():
    """Build synthetic ZIP archives without network access or timestamps."""

    def build(entries: list[tuple[str, bytes]]) -> bytes:
        """Use stable ZIP metadata so identical input produces identical bytes."""

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, mode="w") as archive:
            for name, content in entries:
                info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, content)
        return buffer.getvalue()

    return build


@pytest.fixture
def osv_payload(osv_archive_factory) -> bytes:
    """Provide two fictional records: one aliased and one withdrawn."""

    # These IDs and package names are invented; the fixture models only
    # document structure. No CVE alias is required for a valid OSV record.
    records = [
        {
            "id": "x_VULNLAKE-1",
            "modified": "2026-01-01T00:00:00Z",
            "aliases": ["CVE-2099-99999"],
            "affected": [
                {"package": {"name": "vulnlake-fixture", "ecosystem": "PyPI"}}
            ],
        },
        {
            "id": "x_VULNLAKE-2",
            "modified": "2026-01-02T00:00:00Z",
            "withdrawn": "2026-01-02T00:00:00Z",
        },
    ]
    return osv_archive_factory(
        [(f"{record['id']}.json", json.dumps(record).encode()) for record in records]
    )
