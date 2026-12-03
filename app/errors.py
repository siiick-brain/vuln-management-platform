import uuid
from collections.abc import Sequence

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

_HTTP_CODES = {
    404: "not_found",
    405: "method_not_allowed",
    413: "payload_too_large",
    501: "not_implemented",
}


class AppError(Exception):
    """An error whose code and message are safe to show to the caller."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        retryable: bool = False,
        survivor_id: uuid.UUID | None = None,
        scan_ids: Sequence[uuid.UUID] = (),
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message
        self.retryable = retryable
        self.survivor_id = survivor_id
        self.scan_ids = list(scan_ids)
        self.headers = headers


def error_response(exc: AppError) -> JSONResponse:
    body: dict[str, object] = {
        "error": exc.code,
        "message": exc.message,
        "retryable": exc.retryable,
    }
    if exc.survivor_id:
        body["survivor_id"] = str(exc.survivor_id)
    if exc.scan_ids:
        body["scan_ids"] = [str(s) for s in exc.scan_ids]
    return JSONResponse(body, status_code=exc.status, headers=exc.headers)


async def app_error_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, AppError)
    return error_response(exc)


async def validation_error_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)
    # Location and message only: the offending input is never echoed back.
    parts = [
        ".".join(str(x) for x in e.get("loc", ())) + ": " + str(e.get("msg", "invalid"))
        for e in exc.errors()[:5]
    ]
    return error_response(AppError(422, "validation_error", "; ".join(parts)[:1000]))


async def http_error_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, HTTPException)
    code = _HTTP_CODES.get(exc.status_code, "http_error")
    message = exc.detail if isinstance(exc.detail, str) else code
    return error_response(AppError(exc.status_code, code, message, headers=dict(exc.headers or {})))


async def internal_error_handler(request: Request, exc: Exception) -> JSONResponse:
    return error_response(AppError(500, "internal_error", "internal error"))
