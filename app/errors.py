import uuid
from collections.abc import Sequence

from fastapi import Request
from fastapi.responses import JSONResponse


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


async def app_error_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, AppError)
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
