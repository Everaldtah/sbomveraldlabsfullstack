"""FastAPI main application."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from prometheus_client import make_asgi_app

from app.core.config import settings
from app.api.v1.router import api_router
from app.graph.client import neo4j_client
from app.graph.sbom_graph import sbom_graph_service

# Configure logging
logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL),
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    # Startup
    logger.info(f"Starting {settings.APP_NAME} v{settings.APP_VERSION}")
    
    # Initialize Neo4j schema
    try:
        sbom_graph_service.initialize_schema()
        logger.info("Neo4j schema initialized")
    except Exception as e:
        logger.warning(f"Neo4j schema initialization: {e}")
    
    yield
    
    # Shutdown
    logger.info("Shutting down application")
    neo4j_client.close()


def create_application() -> FastAPI:
    """Create and configure FastAPI application."""
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="""
        SBOM Vulnerability Intelligence Platform API.
        
        ## Features
        
        * **SBOM Management**: Upload, parse, and manage CycloneDX & SPDX SBOMs
        * **Vulnerability Intelligence**: Integrate OSV, NVD, and KEV feeds
        * **Reachability Analysis**: Function-level vulnerability reachability
        * **Risk Scoring**: CVSS, EPSS, and exploitability-based scoring
        * **Dependency Graph**: Visualize and query dependency relationships
        * **VEX Support**: False-positive suppression and risk acceptance
        * **Alerting**: EPSS-prioritized alerts and notifications
        """,
        docs_url="/docs" if settings.DEBUG else None,
        redoc_url="/redoc" if settings.DEBUG else None,
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )
    
    # CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"] if settings.DEBUG else ["https://sbom-platform.local"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    
    # GZip compression
    app.add_middleware(GZipMiddleware, minimum_size=1000)
    
    # Include API routes
    app.include_router(api_router, prefix=settings.API_V1_PREFIX)
    
    # Metrics endpoint
    metrics_app = make_asgi_app()
    app.mount("/metrics", metrics_app)
    
    return app


app = create_application()


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Handle unhandled exceptions."""
    logger.exception("Unhandled exception")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "Internal server error",
            "message": str(exc) if settings.DEBUG else "An unexpected error occurred"
        }
    )


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    health_status = {
        "status": "healthy",
        "version": settings.APP_VERSION,
        "services": {}
    }
    
    # Check Neo4j
    try:
        if neo4j_client.verify_connectivity():
            health_status["services"]["neo4j"] = "healthy"
        else:
            health_status["services"]["neo4j"] = "unhealthy"
            health_status["status"] = "degraded"
    except Exception as e:
        health_status["services"]["neo4j"] = f"error: {str(e)}"
        health_status["status"] = "degraded"
    
    return health_status


@app.get("/")
async def root():
    """Root endpoint."""
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "documentation": "/docs",
        "health": "/health"
    }
