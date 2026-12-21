import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

from app.api.openai_compat import openai_router
from app.api.routes import router as api_router
from app.core.config import get_settings
from app.core.metrics import metrics_registry
from app.db.session import Base, engine
from app.ml.classifier import ensure_loaded


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    settings.validate_runtime_settings()
    Base.metadata.create_all(bind=engine)
    ensure_loaded()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="LLM Security Firewall, OWASP LLM Top 10 Red-Team Gateway & DLP Engine.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_headers_and_metrics(request: Request, call_next):
        response = await call_next(request)
        metrics_registry.observe_http(request.method, request.url.path, response.status_code)
        response.headers["X-Request-ID"] = str(uuid.uuid4())[:12]
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    @app.get("/metrics", include_in_schema=False)
    def prometheus_metrics():
        return PlainTextResponse(metrics_registry.render_prometheus(), media_type="text/plain; version=0.0.4")

    app.include_router(api_router)
    app.include_router(openai_router)
    return app


app = create_app()
