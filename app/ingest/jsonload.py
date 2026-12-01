"""Incremental JSON reading for scanner reports (ADR-007 upload limits).

The reader walks only the containers a parser asks for and hands each record to
the C decoder on its own, so memory follows the largest single record instead of
the whole report. Nesting depth is checked on every decoded value.
"""

import codecs
import json
import re
from collections.abc import Iterator
from typing import Any, BinaryIO

_WS = re.compile(r"[ \t\n\r]*")
_CHUNK = 64 * 1024


def _reject_constant(name: str) -> Any:
    raise ValueError(f"report contains the non-JSON constant {name}")


_DECODER = json.JSONDecoder(parse_constant=_reject_constant)


class JsonReader:
    """Pull reader over one JSON document.

    iter_object yields keys and iter_array yields indexes; the caller must consume
    each value (value, skip or a nested iter_*) before asking for the next one.
    """

    def __init__(self, stream: BinaryIO, max_depth: int) -> None:
        stream.seek(0)
        self._stream = stream
        # utf-8-sig drops a byte order mark that some Windows tools write.
        self._utf8 = codecs.getincrementaldecoder("utf-8-sig")()
        self._buf = ""
        self._pos = 0
        self._eof = False
        self.max_depth = max_depth

    def _more(self, size: int) -> None:
        data = self._stream.read(size)
        self._buf = self._buf[self._pos :]
        self._pos = 0
        try:
            self._buf += self._utf8.decode(data, final=not data)
        except UnicodeDecodeError as exc:
            raise ValueError("report is not valid UTF-8") from exc
        self._eof = not data

    def peek(self) -> str:
        """Next significant character, or an empty string at end of input."""
        while True:
            m = _WS.match(self._buf, self._pos)
            assert m is not None
            self._pos = m.end()
            if self._pos < len(self._buf):
                return self._buf[self._pos]
            if self._eof:
                return ""
            self._more(_CHUNK)

    def _take(self, ch: str) -> None:
        if self.peek() != ch:
            raise ValueError("report is not valid JSON")
        self._pos += 1

    def _decode(self) -> tuple[Any, int]:
        """The next value and an upper bound on its nesting (its count of opening brackets)."""
        self.peek()
        size = _CHUNK
        while True:
            try:
                value, end = _DECODER.raw_decode(self._buf, self._pos)
                # A number that ends exactly at the buffer edge may continue in the next chunk.
                done = end < len(self._buf) or self._eof
            except RecursionError as exc:
                raise ValueError("report nesting is too deep") from exc
            except ValueError:
                if self._eof:
                    raise ValueError("report is not valid JSON") from None
                done = False
            if done:
                opens = self._buf.count("{", self._pos, end) + self._buf.count("[", self._pos, end)
                self._pos = end
                return value, opens
            # Doubling the read keeps retries on one large value linear overall.
            self._more(size)
            size *= 2

    def value(self, depth: int) -> Any:
        """Decode the next value, which sits at the given nesting depth."""
        v, opens = self._decode()
        # Brackets inside strings only inflate the bound; the walk then decides exactly.
        walk = isinstance(v, dict | list) and depth + opens - 1 > self.max_depth
        stack = [(v, depth)] if walk else []
        while stack:
            node, d = stack.pop()
            if d > self.max_depth:
                raise ValueError("report nesting is too deep")
            children = node.values() if isinstance(node, dict) else node
            stack.extend((c, d + 1) for c in children if isinstance(c, dict | list))
        return v

    def skip(self, depth: int) -> None:
        """Consume a value without holding more than one array element of it."""
        c = self.peek()
        if c == "{":
            for _ in self.iter_object(depth):
                self.skip(depth + 1)
        elif c == "[":
            for _ in self.iter_array(depth):
                self.value(depth + 1)
        else:
            self.value(depth)

    def iter_object(self, depth: int) -> Iterator[str]:
        if depth > self.max_depth:
            raise ValueError("report nesting is too deep")
        self._take("{")
        if self.peek() == "}":
            self._pos += 1
            return
        while True:
            key, _ = self._decode()
            if not isinstance(key, str):
                raise ValueError("report is not valid JSON")
            self._take(":")
            yield key
            if self._closed_by("}"):
                return

    def iter_array(self, depth: int) -> Iterator[int]:
        """Elements of an array; null counts as an empty array."""
        if depth > self.max_depth:
            raise ValueError("report nesting is too deep")
        if self.peek() == "n":
            if self._decode()[0] is not None:
                raise ValueError("report is not valid JSON")
            return
        self._take("[")
        if self.peek() == "]":
            self._pos += 1
            return
        i = 0
        while True:
            yield i
            i += 1
            if self._closed_by("]"):
                return

    def _closed_by(self, close: str) -> bool:
        c = self.peek()
        if c not in (",", close):
            raise ValueError("report is not valid JSON")
        self._pos += 1
        return c == close

    def end(self) -> None:
        if self.peek() != "":
            raise ValueError("report has data after the JSON document")


def obj(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{what} must be an object")
    return value


def arr(value: Any, what: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{what} must be an array")
    return value


def text(value: Any, what: str, required: bool = True) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value or len(value) > 1024:
        raise ValueError(f"{what} must be a non-empty string")
    return value


def cvss_version(vector: object) -> str | None:
    if isinstance(vector, str) and vector.startswith("CVSS:"):
        return vector.split("/", 1)[0][5:]
    return None


_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def digest(value: Any) -> str:
    if not isinstance(value, str) or not _DIGEST.match(value):
        raise ValueError("artifact digest must look like sha256:<64 hex>")
    return value
