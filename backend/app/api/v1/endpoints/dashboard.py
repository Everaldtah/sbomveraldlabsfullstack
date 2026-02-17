"""Dashboard API endpoints."""

import logging
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import get_async_db

logger = logging.getLogger(__name__)
router = APIRouter()


# ============================================================================
# Schemas
# ============================================================================

class DashboardStats(BaseModel):
    """Dashboard statistics."""
    total_projects: int
    total_sboms: int
    total_components: int
    total_vulnerabilities: int
    critical_vulnerabilities: int
    high_vulnerabilities: int
    medium_vulnerabilities: int
    low_vulnerabilities: int
    reachable_vulnerabilities: int
    vulnerabilities_with_exploits: int
    vulnerabilities_in_kev: int


class RiskTrend(BaseModel):
    """Risk trend data point."""
    date: str
    risk_score: int
    new_vulnerabilities: int
    resolved_vulnerabilities: int


class ProjectRisk(BaseModel):
    """Project risk summary."""
    project_id: UUID
    project_name: str
    risk_score: int
    critical_count: int
    high_count: int
    last_scan_date: Optional[str]
    trend: str  # increasing, decreasing, stable


class RecentAlert(BaseModel):
    """Recent alert summary."""
    alert_id: UUID
    alert_type: str
    severity: str
    title: str
    project_name: str
    cve_id: Optional[str]
    created_at: str


class DashboardResponse(BaseModel):
    """Complete dashboard data."""
    stats: DashboardStats
    risk_trend: List[RiskTrend]
    top_risk_projects: List[ProjectRisk]
    recent_alerts: List[RecentAlert]


# ============================================================================
# Endpoints
# ============================================================================

@router.get("/", response_model=DashboardResponse)
async def get_dashboard(
    organization_id: Optional[UUID] = Query(None),
    days: int = Query(30, ge=7, le=90),
    db: AsyncSession = Depends(get_async_db)
):
    """
    Get dashboard data for the organization.
    
    Returns comprehensive statistics, risk trends, and recent alerts
    for the specified time period.
    """
    from sqlalchemy import select, func, and_
    from datetime import datetime, timedelta
    from app.models import (
        Project, SBOM, SBOMComponent, Vulnerability,
        Scan, ScanVulnerability, Alert
    )
    
    # Base query filters
    project_filter = True
    if organization_id:
        project_filter = Project.organization_id == organization_id
    
    # Total counts
    projects_query = select(func.count(Project.id)).where(project_filter)
    total_projects = await db.scalar(projects_query) or 0
    
    sboms_query = select(func.count(SBOM.id)).join(Project).where(project_filter)
    total_sboms = await db.scalar(sboms_query) or 0
    
    components_query = select(func.count(SBOMComponent.id)).join(SBOM).join(Project).where(project_filter)
    total_components = await db.scalar(components_query) or 0
    
    # Vulnerability counts from latest scans
    vuln_query = select(
        func.count(ScanVulnerability.id),
        func.sum(func.case((Vulnerability.cvss_severity == "CRITICAL", 1), else_=0)),
        func.sum(func.case((Vulnerability.cvss_severity == "HIGH", 1), else_=0)),
        func.sum(func.case((Vulnerability.cvss_severity == "MEDIUM", 1), else_=0)),
        func.sum(func.case((Vulnerability.cvss_severity == "LOW", 1), else_=0)),
        func.sum(func.case((ScanVulnerability.is_reachable == True, 1), else_=0)),
        func.sum(func.case((Vulnerability.exploit_available == True, 1), else_=0)),
        func.sum(func.case((Vulnerability.exploit_in_kev == True, 1), else_=0)),
    ).join(
        Scan, ScanVulnerability.scan_id == Scan.id
    ).join(
        SBOM, Scan.sbom_id == SBOM.id
    ).join(
        Project, SBOM.project_id == Project.id
    ).join(
        Vulnerability, ScanVulnerability.vulnerability_id == Vulnerability.id
    ).where(
        and_(
            project_filter,
            ScanVulnerability.is_suppressed == False
        )
    )
    
    vuln_result = await db.execute(vuln_query)
    vuln_row = vuln_result.first()
    
    stats = DashboardStats(
        total_projects=total_projects,
        total_sboms=total_sboms,
        total_components=total_components,
        total_vulnerabilities=vuln_row[0] or 0,
        critical_vulnerabilities=vuln_row[1] or 0,
        high_vulnerabilities=vuln_row[2] or 0,
        medium_vulnerabilities=vuln_row[3] or 0,
        low_vulnerabilities=vuln_row[4] or 0,
        reachable_vulnerabilities=vuln_row[5] or 0,
        vulnerabilities_with_exploits=vuln_row[6] or 0,
        vulnerabilities_in_kev=vuln_row[7] or 0,
    )
    
    # Risk trend (daily for last N days)
    risk_trend = []
    for i in range(days):
        date = datetime.utcnow() - timedelta(days=i)
        # Simplified - in production would query actual daily data
        risk_trend.append(RiskTrend(
            date=date.strftime("%Y-%m-%d"),
            risk_score=50 + (i % 20),  # Placeholder
            new_vulnerabilities=i % 5,
            resolved_vulnerabilities=(i + 2) % 4,
        ))
    risk_trend.reverse()
    
    # Top risk projects
    project_risk_query = select(
        Project.id,
        Project.name,
        Project.risk_score,
        Project.critical_count,
        Project.high_count,
    ).where(
        project_filter
    ).order_by(
        Project.risk_score.desc()
    ).limit(10)
    
    project_result = await db.execute(project_risk_query)
    top_risk_projects = [
        ProjectRisk(
            project_id=row.id,
            project_name=row.name,
            risk_score=row.risk_score or 0,
            critical_count=row.critical_count or 0,
            high_count=row.high_count or 0,
            last_scan_date=None,
            trend="stable",
        )
        for row in project_result.all()
    ]
    
    # Recent alerts
    alerts_query = select(
        Alert.id,
        Alert.alert_type,
        Alert.severity,
        Alert.title,
        Project.name.label("project_name"),
        Alert.cve_id,
        Alert.created_at,
    ).join(
        Project, Alert.project_id == Project.id
    ).where(
        and_(
            project_filter,
            Alert.status == "OPEN"
        )
    ).order_by(
        Alert.created_at.desc()
    ).limit(10)
    
    alerts_result = await db.execute(alerts_query)
    recent_alerts = [
        RecentAlert(
            alert_id=row.id,
            alert_type=row.alert_type.value,
            severity=row.severity.value,
            title=row.title,
            project_name=row.project_name,
            cve_id=row.cve_id,
            created_at=row.created_at.isoformat(),
        )
        for row in alerts_result.all()
    ]
    
    return DashboardResponse(
        stats=stats,
        risk_trend=risk_trend,
        top_risk_projects=top_risk_projects,
        recent_alerts=recent_alerts,
    )


@router.get("/projects/{project_id}/risk")
async def get_project_risk(
    project_id: UUID,
    db: AsyncSession = Depends(get_async_db)
):
    """Get detailed risk analysis for a project."""
    from sqlalchemy import select, func
    from app.models import Project, SBOM, Scan, ScanVulnerability, Vulnerability
    
    # Get project
    project_query = select(Project).where(Project.id == project_id)
    project_result = await db.execute(project_query)
    project = project_result.scalar_one_or_none()
    
    if not project:
        return {"error": "Project not found"}
    
    # Get latest SBOM
    sbom_query = select(SBOM).where(
        SBOM.project_id == project_id
    ).order_by(SBOM.created_at.desc()).limit(1)
    sbom_result = await db.execute(sbom_query)
    latest_sbom = sbom_result.scalar_one_or_none()
    
    if not latest_sbom:
        return {
            "project_id": project_id,
            "project_name": project.name,
            "risk_score": 0,
            "message": "No SBOMs found"
        }
    
    # Get vulnerability breakdown
    vuln_query = select(
        Vulnerability.cvss_severity,
        func.count(ScanVulnerability.id).label("count"),
        func.avg(Vulnerability.cvss_score).label("avg_cvss"),
        func.avg(Vulnerability.epss_score).label("avg_epss"),
    ).join(
        Scan, ScanVulnerability.scan_id == Scan.id
    ).join(
        Vulnerability, ScanVulnerability.vulnerability_id == Vulnerability.id
    ).where(
        Scan.sbom_id == latest_sbom.id
    ).group_by(
        Vulnerability.cvss_severity
    )
    
    vuln_result = await db.execute(vuln_query)
    severity_breakdown = {
        row.cvss_severity.value: {
            "count": row.count,
            "avg_cvss": round(row.avg_cvss, 2) if row.avg_cvss else None,
            "avg_epss": round(row.avg_epss, 4) if row.avg_epss else None,
        }
        for row in vuln_result.all()
    }
    
    return {
        "project_id": project_id,
        "project_name": project.name,
        "risk_score": project.risk_score,
        "latest_sbom_id": latest_sbom.id,
        "latest_sbom_date": latest_sbom.created_at.isoformat(),
        "severity_breakdown": severity_breakdown,
        "critical_count": project.critical_count,
        "high_count": project.high_count,
        "medium_count": project.medium_count,
        "low_count": project.low_count,
    }
