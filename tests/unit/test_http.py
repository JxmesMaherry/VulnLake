"""Unit tests for VulnLake's shared source HTTP transport."""

import httpx
import pytest

from vulnlake.ingestion.http import SourceHttpClient


def test_http_client_retries_transient_failure_then_succeeds() -> None:
    """A temporary 503 should be retried before returning successful bytes."""

    request_count = 0
    recorded_delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Return one transient failure followed by a successful response."""

        nonlocal request_count
        request_count += 1

        if request_count == 1:
            return httpx.Response(
                status_code=503,
                request=request,
            )

        return httpx.Response(
            status_code=200,
            content=b"source-payload",
            request=request,
        )

    client = SourceHttpClient(
        timeout_seconds=30.0,
        max_attempts=3,
        backoff_base_seconds=1.0,
        transport=httpx.MockTransport(handler),
        sleeper=recorded_delays.append,
    )

    payload = client.get_bytes("https://example.test/source")

    assert payload == b"source-payload"
    assert request_count == 2

    # First retry uses the configured base delay.
    assert recorded_delays == [1.0]


def test_http_client_stops_after_bounded_attempts() -> None:
    """Persistent transient failures must not retry forever."""

    request_count = 0
    recorded_delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Return a persistent transient failure."""

        nonlocal request_count
        request_count += 1

        return httpx.Response(
            status_code=503,
            request=request,
        )

    client = SourceHttpClient(
        timeout_seconds=30.0,
        max_attempts=3,
        backoff_base_seconds=1.0,
        transport=httpx.MockTransport(handler),
        sleeper=recorded_delays.append,
    )

    with pytest.raises(httpx.HTTPStatusError):
        client.get_bytes("https://example.test/source")

    assert request_count == 3

    # Retries occur only between attempts:
    #
    # attempt 1 -> wait 1 second
    # attempt 2 -> wait 2 seconds
    # attempt 3 -> fail
    assert recorded_delays == [1.0, 2.0]


class ChunkedBody(httpx.SyncByteStream):
    """Track which response chunks the client consumed, without real HTTP."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.consumed = 0
        self.closed = False

    def __iter__(self):
        for chunk in self.chunks:
            self.consumed += 1
            yield chunk

    def close(self) -> None:
        self.closed = True


def test_bounded_download_returns_exact_bytes() -> None:
    """Identity encoding keeps the original object representation unchanged."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Accept-Encoding"] == "identity"
        return httpx.Response(200, content=b"exact-zip-bytes")

    client = SourceHttpClient(1, 1, 0, transport=httpx.MockTransport(handler))
    assert client.get_bytes("https://example.test/feed", max_bytes=64) == b"exact-zip-bytes"


def test_bounded_download_rejects_oversized_content_length_before_reading() -> None:
    """Reject a declared oversize without consuming the response body."""

    body = ChunkedBody([b"small chunk"])
    client = SourceHttpClient(
        1,
        1,
        0,
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200, headers={"Content-Length": "100"}, stream=body
            )
        ),
    )
    with pytest.raises(ValueError, match="byte limit"):
        client.get_bytes("https://example.test/feed", max_bytes=32)

    assert body.consumed == 0
    assert body.closed


def test_bounded_download_stops_stream_without_content_length() -> None:
    """An absent Content-Length must not bypass the actual byte budget."""

    chunk = b"a" * (64 * 1024)
    body = ChunkedBody([chunk, chunk, chunk, chunk])
    client = SourceHttpClient(
        1,
        1,
        0,
        transport=httpx.MockTransport(lambda request: httpx.Response(200, stream=body)),
    )
    with pytest.raises(ValueError, match="byte limit"):
        client.get_bytes("https://example.test/feed", max_bytes=len(chunk))

    assert body.consumed == 2  # The remaining chunks were never downloaded.
    assert body.closed


def test_bounded_download_rejects_transport_compression_before_reading() -> None:
    """An unexpected HTTP encoding could hide a decompression bomb."""

    body = ChunkedBody([b"not-actually-gzip"])
    client = SourceHttpClient(
        1,
        1,
        0,
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200, headers={"Content-Encoding": "gzip"}, stream=body
            )
        ),
    )
    with pytest.raises(ValueError, match="content encoding"):
        client.get_bytes("https://example.test/feed", max_bytes=64)
    assert body.consumed == 0
    assert body.closed


def test_bounded_download_refuses_redirects() -> None:
    """The bounded path must use the configured direct URL."""

    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://other.test/feed"})

    client = SourceHttpClient(1, 1, 0, transport=httpx.MockTransport(handler))
    with pytest.raises(httpx.HTTPStatusError):
        client.get_bytes("https://example.test/feed", max_bytes=64)
    assert seen == ["https://example.test/feed"]


def test_retry_after_is_capped() -> None:
    """An upstream server cannot force the retry loop to sleep indefinitely."""

    delays: list[float] = []
    client = SourceHttpClient(
        1,
        2,
        1,
        transport=httpx.MockTransport(
            lambda request: httpx.Response(503, headers={"Retry-After": "86400"})
        ),
        sleeper=delays.append,
    )
    with pytest.raises(httpx.HTTPStatusError):
        client.get_bytes("https://example.test/feed", max_bytes=64)

    assert delays == [30.0]


def test_legacy_download_can_still_follow_redirects() -> None:
    """EPSS uses a stable current URL which redirects to a dated object."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/current":
            return httpx.Response(302, headers={"Location": "/dated"})
        return httpx.Response(200, content=b"dated-object")

    client = SourceHttpClient(1, 1, 0, transport=httpx.MockTransport(handler))
    assert client.get_bytes("https://example.test/current") == b"dated-object"


def test_bounded_download_rejects_partial_response() -> None:
    """Do not accept an upstream partial object as a full source export."""

    client = SourceHttpClient(
        1,
        1,
        0,
        transport=httpx.MockTransport(lambda request: httpx.Response(206, content=b"zip")),
    )
    with pytest.raises(ValueError, match="HTTP 200"):
        client.get_bytes("https://example.test/feed", max_bytes=64)


@pytest.mark.parametrize(
    "url",
    [
        "http://example.test/feed",
        "https://user:password@example.test/feed",
        "https://example.test/feed?token=test",
        "https://example.test/feed#fragment",
    ],
)
def test_bounded_download_requires_direct_public_https(url: str) -> None:
    """Do not send bounded public-feed requests to insecure or credentialed URLs."""

    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail("Invalid URL must be rejected before a network request")

    client = SourceHttpClient(1, 1, 0, transport=httpx.MockTransport(handler))
    with pytest.raises(ValueError, match="public HTTPS URL"):
        client.get_bytes(url, max_bytes=64)
