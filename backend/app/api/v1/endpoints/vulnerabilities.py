"""Vulnerability API endpoints."""

import logging
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import get_async_db
from app.models.vulnerability import (
    Vulnerability,
    VulnerabilitySeverity,
    VulnerabilityAffect,
)

logger = logging.getLogger(__name__)
router = APIRouter()


# ============================================================================
# Schemas
# ============================================================================

class VulnerabilityResponse(BaseModel):
    """Vulnerability response model."""
    id: UUID
    cve_id: str
    aliases: List[str]
    summary: Optional[str]
    description: Optional[str]
    cvss_score: Optional[float]
    cvss_vector: Optional[str]
    cvss_severity: Optional[str]
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    exploit_maturity: str
    exploit_available: bool
    exploit_in_kev: bool
    cwes: List[str]
    published_date: Optional[str]
    modified_date: Optional[str]
    created_at: str
    updated_at: str
    
    class Config:
        from_attributes = True


class VulnerabilityListResponse(BaseModel):
    """Vulnerability list response."""
    items: List[VulnerabilityResponse]
    total: int
    page: int
    page_size: int


class AffectedPackageResponse(BaseModel):
    """Affected package response."""
    purl: str
    purl_type: str
    version_constraint: Optional[str]
    affected_versions: List[str]
    fixed_versions: List[str]
    is_reachable: bool
    reachability_confidence: float


class VulnerabilityDetailResponse(VulnerabilityResponse):
    """Detailed vulnerability response with affected packages."""
    affected_packages: List[AffectedPackageResponse]
    references: List[dict]


class VulnerabilitySearchParams(BaseModel):
    """Vulnerability search parameters."""
    cve_id: Optional[str] = None
    min_cvss: Optional[float] = Field(None, ge=0, le=10)
    max_cvss: Optional[float] = Field(None, ge=0, le=10)
    min_epss: Optional[float] = Field(None, ge=0, le=1)
    severity: Optional[List[str]] = None
    has_exploit: Optional[bool] = None
    in_kev: Optional[bool] = None
    cwe: Optional[str] = None


# ============================================================================
# Endpoints
# ============================================================================

@router.get("/", response_model=VulnerabilityListResponse)
async def list_vulnerabilities(
    cve_id: Optional[str] = Query(None),
    min_cvss: Optional[float] = Query(None, ge=0, le=10),
    max_cvss: Optional[float] = Query(None, ge=0, le=10),
    min_epss: Optional[float] = Query(None, ge=0, le=1),
    severity: Optional[List[str]] = Query(None),
    has_exploit: Optional[bool] = Query(None),
    in_kev: Optional[bool] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_async_db)
):
    """
    List vulnerabilities with filtering.
    
    Supports filtering by CVSS score, EPSS score, severity, exploit availability,
    and CISA KEV catalog membership.
    """
    from sqlalchemy import select, func, and_
    
    query = select(Vulnerability)
    
    if cve_id:
        query = query.where(Vulnerability.cve_id.ilike(f"%{cve_id}%"))
    if min_cvss is not None:
        query = query.where(Vulnerability.cvss_score >= min_cvss)
    if max_cvss is not None:
        query = query.where(Vulnerability.cvss_score <= max_cvss)
    if min_epss is not None:
        query = query.where(Vulnerability.epss_score >= min_epss)
    if severity:
        query = query.where(Vulnerability.cvss_severity.in_(severity))
    if has_exploit is not None:
        query = query.where(Vulnerability.exploit_available == has_exploit)
    if in_kev is not None:
        query = query.where(Vulnerability.exploit_in_kev == in_kev)
    
    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total = await db.scalar(count_query)
    
    # Paginate and order by severity
    query = query.offset((page - 1) * page_size).limit(page_size)
    query = query.order_by(Vulnerability.cvss_score.desc().nullslast())
    
    result = await db.execute(query)
    vulnerabilities = result.scalars().all()
    
    return VulnerabilityListResponse(
        items=[VulnerabilityResponse(
            id=v.id,
            cve_id=v.cve_id,
            aliases=v.aliases or [],
            summary=v.summary,
            description=v.description,
            cvss_score=v.cvss_score,
            cvss_vector=v.cvss_vector,
            cvss_severity=v.cvss_severity.value if v.cvss_severity else None,
            epss_score=v.epss_score,
            epss_percentile=v.epss_percentile,
            exploit_maturity=v.exploit_maturity.value,
            exploit_available=v.exploit_available,
            exploit_in_kev=v.exploit_in_kev,
            cwes=v.cwes or [],
            published_date=v.published_date.isoformat() if v.published_date else None,
            modified_date=v.modified_date.isoformat() if v.modified_date else None,
            created_at=v.created_at.isoformat(),
            updated_at=v.updated_at.isoformat(),
        ) for v in vulnerabilities],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/search", response_model=VulnerabilityListResponse)
async def search_vulnerabilities(
    q: str = Query(..., min_length=2, description="Search query"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_async_db)
):
    """
    Search vulnerabilities by CVE ID, description, or keywords.
    
    This searches across all vulnerability data including CVE IDs,
    descriptions, summaries, and CWE classifications.
    """
    from sqlalchemy import select, func, or_
    
    search_pattern = f"%{q}%"
    
    query = select(Vulnerability).where(
        or_(
            Vulnerability.cve_id.ilike(search_pattern),
            Vulnerability.summary.ilike(search_pattern),
            Vulnerability.description.ilike(search_pattern),
            Vulnerability.aliases.contains([q]),
            Vulnerability.cwes.contains([q])
        )
    )
    
    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total = await db.scalar(count_query)
    
    # Paginate
    query = query.offset((page - 1) * page_size).limit(page_size)
    query = query.order_by(Vulnerability.cvss_score.desc().nullslast())
    
    result = await db.execute(query)
    vulnerabilities = result.scalars().all()
    
    return VulnerabilityListResponse(
        items=[VulnerabilityResponse(
            id=v.id,
            cve_id=v.cve_id,
            aliases=v.aliases or [],
            summary=v.summary,
            description=v.description,
            cvss_score=v.cvss_score,
            cvss_vector=v.cvss_vector,
            cvss_severity=v.cvss_severity.value if v.cvss_severity else None,
            epss_score=v.epss_score,
            epss_percentile=v.epss_percentile,
            exploit_maturity=v.exploit_maturity.value,
            exploit_available=v.exploit_available,
            exploit_in_kev=v.exploit_in_kev,
            cwes=v.cwes or [],
            published_date=v.published_date.isoformat() if v.published_date else None,
            modified_date=v.modified_date.isoformat() if v.modified_date else None,
            created_at=v.created_at.isoformat(),
            updated_at=v.updated_at.isoformat(),
        ) for v in vulnerabilities],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{vulnerability_id}", response_model=VulnerabilityDetailResponse)
async def get_vulnerability(
    vulnerability_id: UUID,
    db: AsyncSession = Depends(get_async_db)
):
    """Get detailed vulnerability information."""
    from sqlalchemy import select
    from sqlalchemy.orm import selectinload
    
    query = select(Vulnerability).where(Vulnerability.id == vulnerability_id)
    query = query.options(
        selectinload(Vulnerability.affects),
        selectinload(Vulnerability.references)
    )
    
    result = await db.execute(query)
    vuln = result.scalar_one_or_none()
    
    if not vuln:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found"
        )
    
    return VulnerabilityDetailResponse(
        id=vuln.id,
        cve_id=vuln.cve_id,
        aliases=vuln.aliases or [],
        summary=vuln.summary,
        description=vuln.description,
        cvss_score=vuln.cvss_score,
        cvss_vector=vuln.cvss_vector,
        cvss_severity=vuln.cvss_severity.value if vuln.cvss_severity else None,
        epss_score=vuln.epss_score,
        epss_percentile=vuln.epss_percentile,
        exploit_maturity=vuln.exploit_maturity.value,
        exploit_available=vuln.exploit_available,
        exploit_in_kev=vuln.exploit_in_kev,
        cwes=vuln.cwes or [],
        published_date=vuln.published_date.isoformat() if vuln.published_date else None,
        modified_date=vuln.modified_date.isoformat() if vuln.modified_date else None,
        created_at=vuln.created_at.isoformat(),
        updated_at=vuln.updated_at.isoformat(),
        affected_packages=[
            AffectedPackageResponse(
                purl=a.purl,
                purl_type=a.purl_type,
                version_constraint=a.version_constraint,
                affected_versions=a.affected_versions or [],
                fixed_versions=a.fixed_versions or [],
                is_reachable=a.is_reachable,
                reachability_confidence=a.reachability_confidence,
            ) for a in vuln.affects
        ],
        references=[
            {
                "type": r.reference_type,
                "url": r.url,
                "title": r.title,
                "source": r.source,
            } for r in vuln.references
        ],
    )


@router.get("/by-sbom/{sbom_id}", response_model=VulnerabilityListResponse)
async def get_sbom_vulnerabilities(
    sbom_id: UUID,
    min_severity: Optional[str] = Query(None),
    only_reachable: bool = Query(False),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_async_db)
):
    """
    Get all vulnerabilities affecting a specific SBOM.
    
    Optionally filter by minimum severity and reachability status.
    """
    from sqlalchemy import select, func, join
    from app.models.sbom import SBOMComponent
    from app.models.scan import ScanVulnerability
    
    # Get latest scan for SBOM
    from app.models.scan import Scan
    scan_query = select(Scan).where(Scan.sbom_id == sbom_id).order_by(Scan.created_at.desc()).limit(1)
    scan_result = await db.execute(scan_query)
    latest_scan = scan_result.scalar_one_or_none()
    
    if not latest_scan:
        return VulnerabilityListResponse(items=[], total=0, page=page, page_size=page_size)
    
    # Get vulnerabilities from scan
    query = select(Vulnerability).join(
        ScanVulnerability, ScanVulnerability.vulnerability_id == Vulnerability.id
    ).where(ScanVulnerability.scan_id == latest_scan.id)
    
    if only_reachable:
        query = query.where(ScanVulnerability.is_reachable == True)
    if min_severity:
        query = query.where(Vulnerability.cvss_severity >= min_severity)
    
    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total = await db.scalar(count_query)
    
    # Paginate
    query = query.offset((page - 1) * page_size).limit(page_size)
    query = query.order_by(Vulnerability.cvss_score.desc().nullslast())
    
    result = await db.execute(query)
    vulnerabilities = result.scalars().all()
    
    return VulnerabilityListResponse(
        items=[VulnerabilityResponse(
            id=v.id,
            cve_id=v.cve_id,
            aliases=v.aliases or [],
            summary=v.summary,
            description=v.description,
            cvss_score=v.cvss_score,
            cvss_vector=v.cvss_vector,
            cvss_severity=v.cvss_severity.value if v.cvss_severity else None,
            epss_score=v.epss_score,
            epss_percentile=v.epss_percentile,
            exploit_maturity=v.exploit_maturity.value,
            exploit_available=v.exploit_available,
            exploit_in_kev=v.exploit_in_kev,
            cwes=v.cwes or [],
            published_date=v.published_date.isoformat() if v.published_date else None,
            modified_date=v.modified_date.isoformat() if v.modified_date else None,
            created_at=v.created_at.isoformat(),
            updated_at=v.updated_at.isoformat(),
        ) for v in vulnerabilities],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/stats/summary")
async def get_vulnerability_stats(
    db: AsyncSession = Depends(get_async_db)
):
    """Get vulnerability statistics summary."""
    from sqlalchemy import select, func
    
    # Total counts by severity
    query = select(
        Vulnerability.cvss_severity,
        func.count(Vulnerability.id).label("count")
    ).group_by(Vulnerability.cvss_severity)
    
    result = await db.execute(query)
    severity_counts = {r.cvss_severity.value: r.count for r in result.all()}
    
    # Total with exploits
    exploit_query = select(func.count(Vulnerability.id)).where(
        Vulnerability.exploit_available == True
    )
    exploit_count = await db.scalar(exploit_query)
    
    # Total in KEV
    kev_query = select(func.count(Vulnerability.id)).where(
        Vulnerability.exploit_in_kev == True
    )
    kev_count = await db.scalar(kev_query)
    
    # Recent additions (last 7 days)
    from datetime import datetime, timedelta
    recent_query = select(func.count(Vulnerability.id)).where(
        Vulnerability.created_at >= datetime.utcnow() - timedelta(days=7)
    )
    recent_count = await db.scalar(recent_query)
    
    return {
        "total_by_severity": severity_counts,
        "total_with_exploits": exploit_count,
        "total_in_kev": kev_count,
        "recent_additions_7d": recent_count,
    }
