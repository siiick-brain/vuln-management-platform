from fastapi import FastAPI

from app.api.routes import router
from app.errors import AppError, app_error_handler


def create_app() -> FastAPI:
    app = FastAPI(title="Vulnerability Management Platform", version="0.1.0")
    app.add_exception_handler(AppError, app_error_handler)

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(router)
    return app


app = create_app()
