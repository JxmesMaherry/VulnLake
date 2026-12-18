"""Unit tests for OSV archive validation and resource boundaries."""

import io
import json
import stat
import zipfile

import pytest

from vulnlake.config import Settings
from vulnlake.ingestion.http import SourceHttpClient
from vulnlake.ingestion.osv import OsvClient

VALID_RECORD = b'{"id":"x_TEST-1","modified":"2026-01-01T00:00:00Z"}'


def parse(payload: bytes, **overrides) -> int:
    """Exercise real parsing without constructing an external HTTP client."""

    client = OsvClient(
        Settings(_env_file=None, **overrides), SourceHttpClient(1, 1, 0)
    )
    return client.parse(payload)


def test_valid_osv_archive_counts_all_advisories(osv_payload: bytes) -> None:
    """Non-CVE and withdrawn records remain part of the raw source."""

    assert parse(osv_payload) == 2


def test_rejects_invalid_zip() -> None:
    """Reject an HTML/error payload pretending to be a ZIP."""

    with pytest.raises(ValueError, match="ZIP"):
        parse(b"not-a-zip")


@pytest.mark.parametrize(
    ("entries", "message"),
    [
        ([], "empty"),
        ([("../x_TEST-1.json", VALID_RECORD)], "unsafe"),
        ([("nested/x_TEST-1.json", VALID_RECORD)], "unsafe"),
        ([("x_TEST-1.txt", VALID_RECORD)], "unsafe"),
        ([("x_TEST-1.json", b"{invalid")], "identity contract"),
        ([("x_TEST-1.json", b"\xff")], "identity contract"),
        (
            [("x_TEST-1.json", VALID_RECORD[:-1] + b',"score":NaN}')],
            "identity contract",
        ),
        ([("x_TEST-1.json", b'{"id":"x_TEST-1"}')], "identity contract"),
        (
            [("x_TEST-1.json", b'{"id":"x_TEST-1","modified":"yesterday"}')],
            "identity contract",
        ),
        (
            [("x_TEST-1.json", b'{"id":"x_TEST-1","modified":"2026-02-31T00:00:00Z"}')],
            "identity contract",
        ),
        ([("x_OTHER.json", VALID_RECORD)], "filename"),
    ],
)
def test_rejects_invalid_entries(osv_archive_factory, entries, message) -> None:
    """Fail the whole archive if any entry violates the source contract."""

    with pytest.raises(ValueError, match=message):
        parse(osv_archive_factory(entries))


def test_rejects_duplicate_advisories(osv_archive_factory) -> None:
    """One source archive must not contain two records with the same ID."""

    with pytest.warns(UserWarning, match="Duplicate name"):
        payload = osv_archive_factory(
            [("x_TEST-1.json", VALID_RECORD), ("x_TEST-1.json", VALID_RECORD)]
        )

    with pytest.raises(ValueError, match="duplicate advisory IDs"):
        parse(payload)


@pytest.mark.parametrize(
    ("limits", "message"),
    [
        ({"osv_max_download_bytes": 10}, "compressed size"),
        ({"osv_max_members": 1}, "member count"),
        ({"osv_max_member_bytes": 10}, "member exceeds"),
        ({"osv_max_expanded_bytes": 10}, "expanded size"),
    ],
)
def test_enforces_archive_resource_budgets(osv_payload, limits, message) -> None:
    """Reject excess resources rather than silently accepting partial data."""

    with pytest.raises(ValueError, match=message):
        parse(osv_payload, **limits)


def test_rejects_symlink_metadata() -> None:
    """Even a JSON-shaped symlink is not a regular archive member."""

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("x_TEST-1.json")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, VALID_RECORD)

    with pytest.raises(ValueError, match="non-regular"):
        parse(buffer.getvalue())


def test_rejects_crc_corruption() -> None:
    """The ZIP member checksum must be verified when data is read."""

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("x_TEST-1.json", VALID_RECORD)
    # Change member bytes without updating the declared CRC.
    payload = buffer.getvalue().replace(
        VALID_RECORD, VALID_RECORD.replace(b"01T", b"02T")
    )
    assert payload != buffer.getvalue()

    with pytest.raises(ValueError, match="ZIP"):
        parse(payload)


def test_optional_fields_do_not_require_cve_or_affected(osv_archive_factory) -> None:
    """Bronze validates identity, not downstream analytical eligibility."""

    record = json.dumps({"id": "x_TEST-1", "modified": "2026-01-01T00:00:00Z"})
    assert parse(osv_archive_factory([("x_TEST-1.json", record.encode())])) == 1
