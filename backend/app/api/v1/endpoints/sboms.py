"""SBOM API endpoints."""

import hashlib
import json
import logging
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.db.base import get_async_db
from app.models.sbom import SBOM, SBOMComponent, SBOMDependency, SBOMFormat, SBOMStatus
from app.services.sbom_parser import SBOMParserService
from app.services.storage import StorageService
from app.tasks import process_sbom_task

logger = logging.getLogger(__name__)
router = APIRouter()


# ============================================================================
# Schemas
# ============================================================================

class SBOMCreate(BaseModel):
    """SBOM creation request."""
    project_id: UUID
    name: Optional[str] = None
    description: Optional[str] = None
    source: str = "upload"


class SBOMResponse(BaseModel):
    """SBOM response model."""
    id: UUID
    project_id: UUID
    name: Optional[str]
    version: str
    format: str
    status: str
    component_count: int
    dependency_count: int
    risk_score: int
    critical_vulns: int
    high_vulns: int
    medium_vulns: int
    low_vulns: int
    created_at: str
    updated_at: str
    
    class Config:
        from_attributes = True


class SBOMListResponse(BaseModel):
    """SBOM list response."""
    items: List[SBOMResponse]
    total: int
    page: int
    page_size: int


class ComponentResponse(BaseModel):
    """Component response model."""
    id: UUID
    bom_ref: str
    name: str
    version: Optional[str]
    purl: Optional[str]
    purl_type: Optional[str]
    type: str
    is_entry_point: bool
    is_reachable: bool
    licenses: List[dict]
    
    class Config:
        from_attributes = True


class DependencyResponse(BaseModel):
    """Dependency response model."""
    source_ref: str
    target_ref: str
    dependency_type: str
    depth: int
    is_choke_point: bool


# ============================================================================
# Endpoints
# ============================================================================

@router.post("/upload", response_model=SBOMResponse, status_code=status.HTTP_202_ACCEPTED)
async def upload_sbom(
    project_id: UUID = Form(...),
    file: UploadFile = File(...),
    name: Optional[str] = Form(None),
    description: Optional[str] = Form(None),
    auto_scan: bool = Form(True),
    db: AsyncSession = Depends(get_async_db)
):
    """
    Upload and process an SBOM file.
    
    Supports CycloneDX (JSON/XML) and SPDX (JSON/Tag-Value/RDF) formats.
    The SBOM will be parsed, validated, and queued for vulnerability scanning.
    """
    # Validate file size
    content = await file.read()
    if len(content) > settings.MAX_UPLOAD_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File size exceeds maximum of {settings.MAX_UPLOAD_SIZE} bytes"
        )
    
    # Calculate file hash
    file_hash = hashlib.sha256(content).hexdigest()
    
    # Detect format
    parser = SBOMParserService()
    try:
        format_info = parser.detect_format(content, file.filename)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid SBOM format: {str(e)}"
        )
    
    # Store file
    storage = StorageService()
    storage_path = await storage.store_file(
        content=content,
        filename=file.filename,
        project_id=str(project_id),
        file_hash=file_hash
    )
    
    # Create SBOM record
    sbom = SBOM(
        project_id=project_id,
        name=name or file.filename,
        description=description,
        format=format_info["format"],
        format_version=format_info.get("version"),
        source="upload",
        filename=file.filename,
        file_size=len(content),
        file_hash=file_hash,
        storage_path=storage_path,
        status=SBOMStatus.PENDING,
    )
    
    db.add(sbom)
    await db.commit()
    await db.refresh(sbom)
    
    # Queue processing task
    process_sbom_task.delay(str(sbom.id))
    
    logger.info(f"SBOM uploaded: {sbom.id} for project {project_id}")
    
    return SBOMResponse(
        id=sbom.id,
        project_id=sbom.project_id,
        name=sbom.name,
        version=sbom.version,
        format=sbom.format.value,
        status=sbom.status.value,
        component_count=sbom.component_count,
        dependency_count=sbom.dependency_count,
        risk_score=sbom.risk_score,
        critical_vulns=sbom.critical_vulns,
        high_vulns=sbom.high_vulns,
        medium_vulns=sbom.medium_vulns,
        low_vulns=sbom.low_vulns,
        created_at=sbom.created_at.isoformat(),
        updated_at=sbom.updated_at.isoformat(),
    )


@router.get("/", response_model=SBOMListResponse)
async def list_sboms(
    project_id: Optional[UUID] = Query(None),
    status: Optional[str] = Query(None),
    format: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_async_db)
):
    """List SBOMs with optional filtering."""
    from sqlalchemy import select, func
    
    query = select(SBOM)
    
    if project_id:
        query = query.where(SBOM.project_id == project_id)
    if status:
        query = query.where(SBOM.status == status)
    if format:
        query = query.where(SBOM.format == format)
    
    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total = await db.scalar(count_query)
    
    # Paginate
    query = query.offset((page - 1) * page_size).limit(page_size)
    query = query.order_by(SBOM.created_at.desc())
    
    result = await db.execute(query)
    sboms = result.scalars().all()
    
    return SBOMListResponse(
        items=[SBOMResponse(
            id=s.id,
            project_id=s.project_id,
            name=s.name,
            version=s.version,
            format=s.format.value,
            status=s.status.value,
            component_count=s.component_count,
            dependency_count=s.dependency_count,
            risk_score=s.risk_score,
            critical_vulns=s.critical_vulns,
            high_vulns=s.high_vulns,
            medium_vulns=s.medium_vulns,
            low_vulns=s.low_vulns,
            created_at=s.created_at.isoformat(),
            updated_at=s.updated_at.isoformat(),
        ) for s in sboms],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{sbom_id}", response_model=SBOMResponse)
async def get_sbom(
    sbom_id: UUID,
    db: AsyncSession = Depends(get_async_db)
):
    """Get SBOM details by ID."""
    from sqlalchemy import select
    
    result = await db.execute(select(SBOM).where(SBOM.id == sbom_id))
    sbom = result.scalar_one_or_none()
    
    if not sbom:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="SBOM not found"
        )
    
    return SBOMResponse(
        id=sbom.id,
        project_id=sbom.project_id,
        name=sbom.name,
        version=sbom.version,
        format=sbom.format.value,
        status=sbom.status.value,
        component_count=sbom.component_count,
        dependency_count=sbom.dependency_count,
        risk_score=sbom.risk_score,
        critical_vulns=sbom.critical_vulns,
        high_vulns=sbom.high_vulns,
        medium_vulns=sbom.medium_vulns,
        low_vulns=sbom.low_vulns,
        created_at=sbom.created_at.isoformat(),
        updated_at=sbom.updated_at.isoformat(),
    )


@router.get("/{sbom_id}/components", response_model=List[ComponentResponse])
async def get_sbom_components(
    sbom_id: UUID,
    purl_type: Optional[str] = Query(None),
    is_entry_point: Optional[bool] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    db: AsyncSession = Depends(get_async_db)
):
    """Get components for an SBOM."""
    from sqlalchemy import select
    
    query = select(SBOMComponent).where(SBOMComponent.sbom_id == sbom_id)
    
    if purl_type:
        query = query.where(SBOMComponent.purl_type == purl_type)
    if is_entry_point is not None:
        query = query.where(SBOMComponent.is_entry_point == is_entry_point)
    
    query = query.offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    components = result.scalars().all()
    
    return [ComponentResponse(
        id=c.id,
        bom_ref=c.bom_ref,
        name=c.name,
        version=c.version,
        purl=c.purl,
        purl_type=c.purl_type,
        type=c.type,
        is_entry_point=c.is_entry_point,
        is_reachable=c.is_reachable,
        licenses=c.licenses or [],
    ) for c in components]


@router.get("/{sbom_id}/dependencies", response_model=List[DependencyResponse])
async def get_sbom_dependencies(
    sbom_id: UUID,
    depth: int = Query(1, ge=1, le=10),
    db: AsyncSession = Depends(get_async_db)
):
    """Get dependency relationships for an SBOM."""
    from sqlalchemy import select
    
    query = select(SBOMDependency).where(SBOMDependency.sbom_id == sbom_id)
    query = query.where(SBOMDependency.depth <= depth)
    
    result = await db.execute(query)
    dependencies = result.scalars().all()
    
    return [DependencyResponse(
        source_ref=d.source_ref,
        target_ref=d.target_ref,
        dependency_type=d.dependency_type,
        depth=d.depth,
        is_choke_point=d.is_choke_point,
    ) for d in dependencies]


@router.delete("/{sbom_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_sbom(
    sbom_id: UUID,
    db: AsyncSession = Depends(get_async_db)
):
    """Delete an SBOM and all associated data."""
    from sqlalchemy import select
    from app.graph.sbom_graph import sbom_graph_service
    
    result = await db.execute(select(SBOM).where(SBOM.id == sbom_id))
    sbom = result.scalar_one_or_none()
    
    if not sbom:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="SBOM not found"
        )
    
    # Delete from graph database
    sbom_graph_service.delete_sbom_graph(str(sbom_id))
    
    # Delete from relational database
    await db.delete(sbom)
    await db.commit()
    
    logger.info(f"SBOM deleted: {sbom_id}")


@router.post("/{sbom_id}/rescan", status_code=status.HTTP_202_ACCEPTED)
async def rescan_sbom(
    sbom_id: UUID,
    reachability_analysis: bool = True,
    db: AsyncSession = Depends(get_async_db)
):
    """Trigger a re-scan of an existing SBOM."""
    from sqlalchemy import select
    
    result = await db.execute(select(SBOM).where(SBOM.id == sbom_id))
    sbom = result.scalar_one_or_none()
    
    if not sbom:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="SBOM not found"
        )
    
    # Queue re-scan task
    process_sbom_task.delay(
        str(sbom_id),
        reachability_analysis=reachability_analysis
    )
    
    return {"message": "Re-scan queued", "sbom_id": str(sbom_id)}
