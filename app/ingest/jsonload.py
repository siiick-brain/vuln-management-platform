import json
from typing import Any, BinaryIO


def load_bounded(stream: BinaryIO, max_depth: int) -> Any:
    """Parse JSON from an already size-capped stream and reject deep nesting.

    shortcut: loads the whole document, which the upload cap bounds; switch to an
    incremental parser before raising the cap far beyond tens of megabytes.
    """
    try:
        doc = json.load(stream)
    except (ValueError, RecursionError) as exc:
        raise ValueError("report is not valid JSON") from exc
    stack: list[tuple[Any, int]] = [(doc, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("report nesting is too deep")
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)
    return doc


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
