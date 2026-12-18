"""Reusable HTTP transport for VulnLake external data sources."""

import math
import time
from collections.abc import Callable

import httpx

# Retry only requests that might succeed without changing the request.
RETRYABLE_STATUS_CODES = frozenset({408, 429, 500, 502, 503, 504})
MAX_RETRY_DELAY_SECONDS = 30.0


class SourceHttpClient:
    """Retrieve external source payloads with bounded retry behaviour."""

    def __init__(
        self,
        timeout_seconds: float,
        max_attempts: int,
        backoff_base_seconds: float,
        transport: httpx.BaseTransport | None = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        """Configure the client with injectable transport and retry sleeper."""

        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("HTTP timeout must be finite and greater than zero.")
        if max_attempts < 1:
            raise ValueError("HTTP max_attempts must be at least one.")
        if not math.isfinite(backoff_base_seconds) or backoff_base_seconds < 0:
            raise ValueError("HTTP backoff must be finite and non-negative.")

        self.timeout_seconds = timeout_seconds
        self.max_attempts = max_attempts
        self.backoff_base_seconds = backoff_base_seconds
        self.transport = transport
        self.sleeper = sleeper

    def _backoff_delay(
        self,
        attempt: int,
        response: httpx.Response | None = None,
    ) -> float:
        """Calculate the retry delay, capping even server-supplied delays."""

        if response is not None:
            retry_after = response.headers.get("Retry-After")
            if retry_after is not None:
                try:
                    delay = float(retry_after)
                    if math.isfinite(delay) and delay >= 0:
                        return min(delay, MAX_RETRY_DELAY_SECONDS)
                except ValueError:
                    # HTTP-date values fall back to exponential backoff.
                    pass

        # Cap the exponent before calculation as well as the final delay.
        delay = self.backoff_base_seconds * (2 ** min(attempt - 1, 30))
        return min(delay, MAX_RETRY_DELAY_SECONDS)

    @staticmethod
    def _read_bounded(response: httpx.Response, max_bytes: int) -> bytes:
        """Read a complete source object without buffering an oversized body."""

        if response.status_code != 200:
            raise ValueError("Bounded source download requires HTTP 200.")

        # We request identity encoding and reject any other response encoding
        # BEFORE reading. This avoids a second, implicit decompression layer
        # and preserves the ZIP object as sent by the publisher.
        encoding = response.headers.get("Content-Encoding", "identity")
        if encoding.strip().lower() != "identity":
            raise ValueError("Unexpected HTTP content encoding for bounded source.")

        declared_length = response.headers.get("Content-Length")
        if declared_length is not None:
            try:
                length = int(declared_length)
            except ValueError as exc:
                raise ValueError("Invalid source Content-Length.") from exc
            if not 0 <= length <= max_bytes:
                raise ValueError("Source download exceeds byte limit.")

        # Content-Length is not always present or trustworthy. Enforce the
        # actual byte budget as each chunk arrives, before appending it.
        payload = bytearray()
        for chunk in response.iter_bytes(chunk_size=64 * 1024):
            if len(payload) + len(chunk) > max_bytes:
                raise ValueError("Source download exceeds byte limit.")
            payload.extend(chunk)

        if declared_length is not None and len(payload) != length:
            raise ValueError("Source download differs from declared Content-Length.")

        return bytes(payload)

    def get_bytes(self, url: str, *, max_bytes: int | None = None) -> bytes:
        """Retrieve a source, optionally using a bounded streaming download.

        Legacy CISA and EPSS fetch behaviour remains compatible. The bounded
        OSV path requires a direct URL: it refuses redirects rather than
        silently downloading an unexpected or oversized redirected object.
        """

        if max_bytes is not None:
            if max_bytes <= 0:
                raise ValueError("Source byte limit must be positive.")

            # Public bulk objects require HTTPS and a direct credential-free
            # URL. Configuration is trusted; do not accept user-supplied URLs.
            parsed_url = httpx.URL(url)
            if (
                parsed_url.scheme != "https"
                or not parsed_url.host
                or parsed_url.userinfo
                or parsed_url.query
                or parsed_url.fragment
            ):
                raise ValueError("Bounded source requires a direct public HTTPS URL.")

        headers = {"Accept-Encoding": "identity"} if max_bytes is not None else None
        with httpx.Client(
            timeout=self.timeout_seconds,
            follow_redirects=max_bytes is None,
            transport=self.transport,
            headers=headers,
        ) as client:
            for attempt in range(1, self.max_attempts + 1):
                try:
                    # Open the response as a stream; failed responses and
                    # oversized payloads are closed without reading the rest.
                    with client.stream("GET", url) as response:
                        if (
                            response.status_code in RETRYABLE_STATUS_CODES
                            and attempt < self.max_attempts
                        ):
                            delay = self._backoff_delay(attempt, response)
                        else:
                            response.raise_for_status()
                            if max_bytes is not None:
                                return self._read_bounded(response, max_bytes)
                            return response.read()

                except httpx.TransportError:
                    # Network failures may recover; invalid content will not
                    # be retried because it is a permanent validation error.
                    if attempt >= self.max_attempts:
                        raise
                    delay = self._backoff_delay(attempt)

                # Release the previous response before waiting to retry.
                self.sleeper(delay)

        raise RuntimeError("HTTP retrieval ended without a result.")
