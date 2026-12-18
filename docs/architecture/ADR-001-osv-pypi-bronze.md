# ADR-001 — Bounded OSV PyPI ingestion into Bronze

Accepted for the local MVP on 17 December 2026.
[Issue #8](https://github.com/JxmesMaherry/VulnLake/issues/8) tracks the implementation
on `feature/osv-bronze-ingestion`.

## Context

CISA KEV gives evidence of known exploitation. FIRST EPSS gives CVE-level
exploitation predictions. Neither describes the affected packages and versions
of open-source advisories in the way OSV does. We want to be able to replay
analysis against the same snapshot of public advisories.

OSV offers both individual queries and bulk exports. Its public storage bucket
has a ZIP for each ecosystem and a global ZIP. The global archive has a much
larger, evolving resource footprint, and an API query would require an
inventory or a series of requests rather than one reproducible source object.

## Decision

Download the [official PyPI bulk archive](https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip).

PyPI is a meaningful first ecosystem because VulnLake itself is Python-based.
The logical source is `osv_pypi`. Only override the URL to use a trusted
mirror of the same PyPI dataset. Coverage is restricted to this feed.

## Data flow

1. Download the source object with bounded attempts and a streaming byte budget.
2. Compute SHA-256 over the exact complete downloaded ZIP.
3. Validate the ZIP and each JSON advisory in memory. Never extract files.
4. Persist the original ZIP under
   `data/bronze/osv_pypi/snapshots/<sha256>.zip` only after validation.
5. Persist the independent execution record under
   `data/bronze/_runs/osv_pypi/<run-id>.json`.

The minimum source contract is a JSON object with a syntactically valid OSV
identifier and a valid UTC modification timestamp. An advisory ID must be
unique in the ZIP and its filename must be `<id>.json`. Alias relationships,
package/version ranges, unknown fields, withdrawn advisories and advisories
without a CVE remain in the original ZIP. This keeps Bronze validation narrow.
Silver can model each advisory and its relationships to zero or more CVEs.

The archive does not provide a single publisher release timestamp or version,
so those optional `SourceRun` fields remain null. `fetched_at` records when
retrieval started. `schema_version` identifies our local contract,
`osv-pypi-bronze-v1`.

If the download fails, the run has no checksum. If the full ZIP arrives and
fails validation, the failed run retains its SHA-256 for diagnosis. Both
paths raise an error and leave previously accepted snapshots untouched.

## Security controls and resource budgets

| Control | Default / behavior |
|---|---|
| Download size | 128 MiB checked against Content-Length and streamed bytes |
| Uncompressed ZIP total | 512 MiB across declared and actual sizes |
| Individual JSON member | 8 MiB maximum |
| ZIP members | 1 to 100,000 |
| Allowed member shape | Regular, unencrypted `.json` files at the archive root, stored or DEFLATE-compressed |
| HTTP | Direct public HTTPS URL, HTTP 200, no redirects or unexpected transport encoding |
| Retry delay | 30 seconds maximum, including numeric Retry-After |
| ZIP integrity | Standard library verifies member CRC when reading |
| Publication | Only a fully validated archive can enter the snapshot directory |

These limits can be adjusted through environment configuration after inspecting
legitimate upstream growth. They reflect the local machine's resource budget.

The full archive remains in memory before persistence. The ZIP reader parses
the central directory before the entry-count check. Peak memory may exceed
the download limit. CPU time is uncapped. HTTPX's timeout applies to individual
network operations, so total execution can take longer.
Production workers will require execution limits and stronger resource
isolation, and eventually streaming-to-staging storage.

SHA-256 identifies exact bytes. A publisher can repackage the same advisories
and produce a different checksum. HTTPS protects the transport, and the
publisher's accuracy remains a separate trust decision. Local storage assumes
an existing file with the expected name is intact. Snapshot and run metadata
are written atomically in separate steps. A disk failure between those writes
can leave a snapshot without its run record.

Only OSV uses the download size limit. CISA and EPSS retain their existing
redirect behaviour. EPSS relies on a redirect to resolve the current feed.

## Alternatives considered

- **Package queries** require an inventory and multiple requests to reconstruct
  a broader dataset.
- **The global OSV dump** broadens coverage at the cost of greater resource use
  and more complex modelling.
- **Extracting files to disk** adds writes and requires careful handling of
  archive paths. In-memory validation avoids both.
- **Reducing records to CVEs during ingestion** would lose advisories without
  CVE aliases. Silver will resolve those relationships.

## Verification

Offline tests use fictional records and fixed ZIP entry timestamps. They
cover accepted, duplicate, invalid and failed runs, malformed archive/member
cases, resource budgets and HTTP policy. Run the offline suite independently
of the live source.

```bash
make lint
make test
```

To verify a live download in a separate directory, reuse the same directory
for both runs. Compare the checksum in each run with the ZIP's SHA-256.

```bash
lake="$(mktemp -d)"
VULNLAKE_DATA_DIR="$lake" make ingest-osv
VULNLAKE_DATA_DIR="$lake" make ingest-osv
shasum -a 256 "$lake"/bronze/osv_pypi/snapshots/*.zip
ls "$lake"/bronze/_runs/osv_pypi/
```

On 17 December 2026, two live runs on macOS with Python 3.14.6 accepted
27,296 advisories each. The first returned `success` and the second returned
`skipped_duplicate`. Two distinct run IDs referenced one 38,736,300-byte ZIP.
Recomputing SHA-256 matched the filename and both run records. All member CRCs
passed. Counts and sizes can change as the feed evolves. A new checksum should
produce another snapshot even if the advisory count stays the same.

## Future work

- Add CI lint/test gates and a storage interface without binding the data plane
  to the filesystem. These precede the cloud emulation phase.
- Model advisory, aliases, affected packages and ranges in Silver. Do not
  incorrectly equate each OSV advisory with a single CVE.
- Add publication quality gates and source provenance, freshness, volume and
  schema-drift checks. Distinguish the latest successful source data from failures.
- Revisit memory budgets, concurrent publication, existing-object integrity,
  execution deadlines and credential/egress boundaries for cloud workers.

## References

- [OSV data and bulk downloads](https://google.github.io/osv.dev/data/)
- [OSV Scanner offline database download](https://google.github.io/osv-scanner/usage/offline-mode/)
- [OpenSSF OSV schema](https://ossf.github.io/osv-schema/)
