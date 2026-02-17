"""Project API endpoints."""

from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import get_async_db

router = APIRouter()


class ProjectCreate(BaseModel):
    """Project creation request."""
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    organization_id: UUID
    source_type: Optional[str] = None
    source_url: Optional[str] = None


class ProjectResponse(BaseModel):
    """Project response."""
    id: UUID
    organization_id: UUID
    name: str
    description: Optional[str]
    source_type: Optional[str]
    source_url: Optional[str]
    status: str
    risk_score: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    created_at: str
    updated_at: str


@router.post("/", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
async def create_project(
    project: ProjectCreate,
    db: AsyncSession = Depends(get_async_db)
):
    """Create a new project."""
    from app.models.project import Project, ProjectStatus
    from sqlalchemy import select
    
    # Generate slug
    import re
    slug = re.sub(r'[^a-z0-9]+', '-', project.name.lower()).strip('-')
    
    # Check for existing slug in org
    existing = await db.execute(
        select(Project).where(
            Project.organization_id == project.organization_id,
            Project.slug == slug
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Project with similar name already exists"
        )
    
    new_project = Project(
        organization_id=project.organization_id,
        name=project.name,
        slug=slug,
        description=project.description,
        source_type=project.source_type,
        source_url=project.source_url,
        status=ProjectStatus.ACTIVE,
    )
    
    db.add(new_project)
    await db.commit()
    await db.refresh(new_project)
    
    return ProjectResponse(
        id=new_project.id,
        organization_id=new_project.organization_id,
        name=new_project.name,
        description=new_project.description,
        source_type=new_project.source_type,
        source_url=new_project.source_url,
        status=new_project.status.value,
        risk_score=new_project.risk_score,
        critical_count=new_project.critical_count,
        high_count=new_project.high_count,
        medium_count=new_project.medium_count,
        low_count=new_project.low_count,
        created_at=new_project.created_at.isoformat(),
        updated_at=new_project.updated_at.isoformat(),
    )


@router.get("/", response_model=List[ProjectResponse])
async def list_projects(
    organization_id: Optional[UUID] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_async_db)
):
    """List projects with optional filtering."""
    from app.models.project import Project
    from sqlalchemy import select, func
    
    query = select(Project)
    if organization_id:
        query = query.where(Project.organization_id == organization_id)
    
    query = query.offset((page - 1) * page_size).limit(page_size)
    query = query.order_by(Project.created_at.desc())
    
    result = await db.execute(query)
    projects = result.scalars().all()
    
    return [
        ProjectResponse(
            id=p.id,
            organization_id=p.organization_id,
            name=p.name,
            description=p.description,
            source_type=p.source_type,
            source_url=p.source_url,
            status=p.status.value,
            risk_score=p.risk_score,
            critical_count=p.critical_count,
            high_count=p.high_count,
            medium_count=p.medium_count,
            low_count=p.low_count,
            created_at=p.created_at.isoformat(),
            updated_at=p.updated_at.isoformat(),
        )
        for p in projects
    ]


@router.get("/{project_id}", response_model=ProjectResponse)
async def get_project(
    project_id: UUID,
    db: AsyncSession = Depends(get_async_db)
):
    """Get project by ID."""
    from app.models.project import Project
    from sqlalchemy import select
    
    result = await db.execute(select(Project).where(Project.id == project_id))
    project = result.scalar_one_or_none()
    
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    return ProjectResponse(
        id=project.id,
        organization_id=project.organization_id,
        name=project.name,
        description=project.description,
        source_type=project.source_type,
        source_url=project.source_url,
        status=project.status.value,
        risk_score=project.risk_score,
        critical_count=project.critical_count,
        high_count=project.high_count,
        medium_count=project.medium_count,
        low_count=project.low_count,
        created_at=project.created_at.isoformat(),
        updated_at=project.updated_at.isoformat(),
    )


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(
    project_id: UUID,
    db: AsyncSession = Depends(get_async_db)
):
    """Delete a project and all associated data."""
    from app.models.project import Project
    from sqlalchemy import select
    
    result = await db.execute(select(Project).where(Project.id == project_id))
    project = result.scalar_one_or_none()
    
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    await db.delete(project)
    await db.commit()
