"""Scan API endpoints."""

from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import get_async_db
from app.tasks import process_sbom_task

router = APIRouter()


class ScanCreate(BaseModel):
    """Scan creation request."""
    sbom_id: UUID
    scan_type: str = "manual"
    reachability_analysis: bool = True


class ScanResponse(BaseModel):
    """Scan response."""
    id: UUID
    sbom_id: UUID
    scan_type: str
    status: str
    progress_percent: int
    started_at: Optional[str]
    completed_at: Optional[str]
    duration_seconds: Optional[int]
    total_components: int
    vulnerabilities_found: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    reachable_vulns: int
    overall_risk_score: int
    created_at: str


@router.post("/", response_model=ScanResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(
    scan: ScanCreate,
    db: AsyncSession = Depends(get_async_db)
):
    """Trigger a new vulnerability scan."""
    from app.models.scan import Scan, ScanStatus
    from sqlalchemy import select
    from datetime import datetime
    
    # Create scan record
    new_scan = Scan(
        sbom_id=scan.sbom_id,
        scan_type=scan.scan_type,
        status=ScanStatus.PENDING,
        configuration={"reachability_analysis": scan.reachability_analysis},
    )
    
    db.add(new_scan)
    await db.commit()
    await db.refresh(new_scan)
    
    # Queue scan task
    process_sbom_task.delay(
        str(scan.sbom_id),
        scan_id=str(new_scan.id),
        reachability_analysis=scan.reachability_analysis
    )
    
    return ScanResponse(
        id=new_scan.id,
        sbom_id=new_scan.sbom_id,
        scan_type=new_scan.scan_type.value,
        status=new_scan.status.value,
        progress_percent=0,
        started_at=None,
        completed_at=None,
        duration_seconds=None,
        total_components=0,
        vulnerabilities_found=0,
        critical_count=0,
        high_count=0,
        medium_count=0,
        low_count=0,
        reachable_vulns=0,
        overall_risk_score=0,
        created_at=new_scan.created_at.isoformat(),
    )


@router.get("/", response_model=List[ScanResponse])
async def list_scans(
    sbom_id: Optional[UUID] = Query(None),
    status: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_async_db)
):
    """List scans with optional filtering."""
    from app.models.scan import Scan
    from sqlalchemy import select, func
    
    query = select(Scan)
    
    if sbom_id:
        query = query.where(Scan.sbom_id == sbom_id)
    if status:
        query = query.where(Scan.status == status)
    
    query = query.offset((page - 1) * page_size).limit(page_size)
    query = query.order_by(Scan.created_at.desc())
    
    result = await db.execute(query)
    scans = result.scalars().all()
    
    return [
        ScanResponse(
            id=s.id,
            sbom_id=s.sbom_id,
            scan_type=s.scan_type.value,
            status=s.status.value,
            progress_percent=s.progress_percent,
            started_at=s.started_at.isoformat() if s.started_at else None,
            completed_at=s.completed_at.isoformat() if s.completed_at else None,
            duration_seconds=s.duration_seconds,
            total_components=s.total_components,
            vulnerabilities_found=s.vulnerabilities_found,
            critical_count=s.critical_count,
            high_count=s.high_count,
            medium_count=s.medium_count,
            low_count=s.low_count,
            reachable_vulns=s.reachable_vulns,
            overall_risk_score=s.overall_risk_score,
            created_at=s.created_at.isoformat(),
        )
        for s in scans
    ]


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: UUID,
    db: AsyncSession = Depends(get_async_db)
):
    """Get scan details."""
    from app.models.scan import Scan
    from sqlalchemy import select
    
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    return ScanResponse(
        id=scan.id,
        sbom_id=scan.sbom_id,
        scan_type=scan.scan_type.value,
        status=scan.status.value,
        progress_percent=scan.progress_percent,
        started_at=scan.started_at.isoformat() if scan.started_at else None,
        completed_at=scan.completed_at.isoformat() if scan.completed_at else None,
        duration_seconds=scan.duration_seconds,
        total_components=scan.total_components,
        vulnerabilities_found=scan.vulnerabilities_found,
        critical_count=scan.critical_count,
        high_count=scan.high_count,
        medium_count=scan.medium_count,
        low_count=scan.low_count,
        reachable_vulns=scan.reachable_vulns,
        overall_risk_score=scan.overall_risk_score,
        created_at=scan.created_at.isoformat(),
    )


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(
    scan_id: UUID,
    db: AsyncSession = Depends(get_async_db)
):
    """Delete a scan."""
    from app.models.scan import Scan
    from sqlalchemy import select
    
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    await db.delete(scan)
    await db.commit()
