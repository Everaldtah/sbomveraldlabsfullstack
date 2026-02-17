"""API v1 router configuration."""

from fastapi import APIRouter

from app.api.v1.endpoints import (
    auth,
    organizations,
    projects,
    sboms,
    vulnerabilities,
    scans,
    vex,
    alerts,
    graph,
    dashboard,
    webhooks,
)

api_router = APIRouter()

# Include all endpoint routers
api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])
api_router.include_router(organizations.router, prefix="/organizations", tags=["Organizations"])
api_router.include_router(projects.router, prefix="/projects", tags=["Projects"])
api_router.include_router(sboms.router, prefix="/sboms", tags=["SBOMs"])
api_router.include_router(vulnerabilities.router, prefix="/vulnerabilities", tags=["Vulnerabilities"])
api_router.include_router(scans.router, prefix="/scans", tags=["Scans"])
api_router.include_router(vex.router, prefix="/vex", tags=["VEX"])
api_router.include_router(alerts.router, prefix="/alerts", tags=["Alerts"])
api_router.include_router(graph.router, prefix="/graph", tags=["Graph"])
api_router.include_router(dashboard.router, prefix="/dashboard", tags=["Dashboard"])
api_router.include_router(webhooks.router, prefix="/webhooks", tags=["Webhooks"])
