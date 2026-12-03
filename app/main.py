from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException

from app.api.ratelimit import AnonymousRateLimit, Limiters
from app.api.routes import router
from app.config import get_settings
from app.errors import (
    AppError,
    app_error_handler,
    http_error_handler,
    internal_error_handler,
    validation_error_handler,
)


def create_app() -> FastAPI:
    # Settings validation runs here so a misconfigured deployment (a missing pepper or a
    # fault-injection variable outside demo and test) fails at boot, not on first use.
    settings = get_settings()
    app = FastAPI(title="Vulnerability Management Platform", version="0.1.0")
    app.add_exception_handler(AppError, app_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(HTTPException, http_error_handler)
    app.add_exception_handler(Exception, internal_error_handler)
    app.state.limiters = Limiters.from_settings(settings)
    app.add_middleware(AnonymousRateLimit, limiters=app.state.limiters)

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(router)
    return app


app = create_app()
