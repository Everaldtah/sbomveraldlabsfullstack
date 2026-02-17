"""Organization API endpoints."""

from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import get_async_db

router = APIRouter()


class OrganizationCreate(BaseModel):
    """Organization creation request."""
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None


class OrganizationResponse(BaseModel):
    """Organization response."""
    id: UUID
    name: str
    slug: str
    description: Optional[str]
    plan: str
    max_projects: int
    created_at: str
    updated_at: str


class OrganizationMemberResponse(BaseModel):
    """Organization member response."""
    id: UUID
    user_id: UUID
    email: str
    username: str
    role: str
    joined_at: str


@router.post("/", response_model=OrganizationResponse, status_code=status.HTTP_201_CREATED)
async def create_organization(
    org: OrganizationCreate,
    db: AsyncSession = Depends(get_async_db)
):
    """Create a new organization."""
    from app.models.user import Organization
    from sqlalchemy import select
    import re
    
    # Generate slug
    slug = re.sub(r'[^a-z0-9]+', '-', org.name.lower()).strip('-')
    
    # Check for existing
    existing = await db.execute(select(Organization).where(Organization.slug == slug))
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Organization with similar name already exists"
        )
    
    new_org = Organization(
        name=org.name,
        slug=slug,
        description=org.description,
    )
    
    db.add(new_org)
    await db.commit()
    await db.refresh(new_org)
    
    return OrganizationResponse(
        id=new_org.id,
        name=new_org.name,
        slug=new_org.slug,
        description=new_org.description,
        plan=new_org.plan,
        max_projects=new_org.max_projects,
        created_at=new_org.created_at.isoformat(),
        updated_at=new_org.updated_at.isoformat(),
    )


@router.get("/", response_model=List[OrganizationResponse])
async def list_organizations(
    db: AsyncSession = Depends(get_async_db)
):
    """List organizations."""
    from app.models.user import Organization
    from sqlalchemy import select
    
    result = await db.execute(select(Organization))
    orgs = result.scalars().all()
    
    return [
        OrganizationResponse(
            id=o.id,
            name=o.name,
            slug=o.slug,
            description=o.description,
            plan=o.plan,
            max_projects=o.max_projects,
            created_at=o.created_at.isoformat(),
            updated_at=o.updated_at.isoformat(),
        )
        for o in orgs
    ]


@router.get("/{organization_id}", response_model=OrganizationResponse)
async def get_organization(
    organization_id: UUID,
    db: AsyncSession = Depends(get_async_db)
):
    """Get organization by ID."""
    from app.models.user import Organization
    from sqlalchemy import select
    
    result = await db.execute(select(Organization).where(Organization.id == organization_id))
    org = result.scalar_one_or_none()
    
    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found"
        )
    
    return OrganizationResponse(
        id=org.id,
        name=org.name,
        slug=org.slug,
        description=org.description,
        plan=org.plan,
        max_projects=org.max_projects,
        created_at=org.created_at.isoformat(),
        updated_at=org.updated_at.isoformat(),
    )


@router.get("/{organization_id}/members", response_model=List[OrganizationMemberResponse])
async def list_organization_members(
    organization_id: UUID,
    db: AsyncSession = Depends(get_async_db)
):
    """List organization members."""
    from app.models.user import OrganizationMember, User
    from sqlalchemy import select
    
    query = select(OrganizationMember, User).join(
        User, OrganizationMember.user_id == User.id
    ).where(OrganizationMember.organization_id == organization_id)
    
    result = await db.execute(query)
    members = result.all()
    
    return [
        OrganizationMemberResponse(
            id=member.id,
            user_id=user.id,
            email=user.email,
            username=user.username,
            role=member.role.value,
            joined_at=member.joined_at.isoformat(),
        )
        for member, user in members
    ]
