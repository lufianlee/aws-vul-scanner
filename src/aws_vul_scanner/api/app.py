from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from aws_vul_scanner.api.routers import exports, findings, resources, scans
from aws_vul_scanner.utils.logging import setup_logging


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="AWS Vulnerability Scanner",
        description="AWS Organization vulnerability scanner powered by Amazon Bedrock LLM",
        version="0.1.0",
        lifespan=lifespan,
    )

    app.include_router(scans.router)
    app.include_router(resources.router)
    app.include_router(findings.router)
    app.include_router(exports.router)

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    return app
