"""
Bounded HTTP body reading shared by the path scanner and the subdomain prober.

A scanned target controls every byte it sends back, so reads are bounded in
three ways:
    * size: at most `limit` *decoded* bytes are kept; decompression is done
      here with an output cap, so a small gzip "bomb" cannot expand in memory
      whatever urllib3 version is installed;
    * time: a total deadline across all reads, so a server that trickles one
      byte just inside the per-read timeout cannot hold a worker for hours;
    * encoding: only a single gzip/deflate layer is decoded. Anything else
      (br, zstd, chained "gzip, gzip", ...) is kept as raw bytes.
"""

from __future__ import annotations

import time
import zlib
from typing import Optional, Tuple

# Ask for an uncompressed body; servers that honour this need no decoding.
REQUEST_HEADERS = {"Accept-Encoding": "identity"}
CHUNK = 8192
_DECODABLE = {"gzip", "x-gzip", "deflate"}


def parse_content_length(value: Optional[str]) -> Optional[int]:
    """Content-Length as an int, or None when missing or not a sane ASCII number."""
    if not value:
        return None
    value = value.strip()
    # str.isdigit() also accepts characters such as '²' that int() rejects, and
    # absurdly long numbers overflow later arithmetic: accept 1-15 ASCII digits.
    if value.isascii() and value.isdigit() and len(value) <= 15:
        return int(value)
    return None


def read_body(resp, limit: int, deadline: float) -> Tuple[bytes, bool]:
    """
    Read at most `limit` decoded bytes of a streamed `requests` response.

    `deadline` is the total time budget in seconds for the whole body.
    Returns (body, truncated); truncated is True when more data was available
    or the deadline cut the read short.
    """
    encoding = (resp.headers.get("Content-Encoding") or "").strip().lower()
    decoder = zlib.decompressobj(32 + zlib.MAX_WBITS) if encoding in _DECODABLE else None
    stop_at = time.monotonic() + deadline
    out = bytearray()

    while len(out) <= limit:
        if time.monotonic() >= stop_at:
            return bytes(out[:limit]), True
        chunk = resp.raw.read(CHUNK, decode_content=False)
        if not chunk:
            break
        if decoder is None:
            out += chunk
            continue
        try:
            data = chunk
            while data and len(out) <= limit:
                out += decoder.decompress(data, limit + 1 - len(out))
                data = decoder.unconsumed_tail
        except zlib.error:
            break  # corrupt or not really compressed: keep what was decoded
        if decoder.eof:
            break

    if len(out) > limit:
        return bytes(out[:limit]), True
    return bytes(out), False
