"""VEX (Vulnerability Exploitability eXchange) API endpoints."""

from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import get_async_db

router = APIRouter()


class VEXStatementCreate(BaseModel):
    """VEX statement creation request."""
    project_id: UUID
    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d+$")
    status: str = Field(..., enum=["not_affected", "affected", "fixed", "under_investigation"])
    justification: Optional[str] = None
    impact_statement: Optional[str] = None
    component_id: Optional[UUID] = None
    purl: Optional[str] = None


class VEXStatementResponse(BaseModel):
    """VEX statement response."""
    id: UUID
    statement_id: str
    project_id: UUID
    cve_id: str
    status: str
    justification: Optional[str]
    impact_statement: Optional[str]
    component_id: Optional[UUID]
    purl: Optional[str]
    created_by: UUID
    valid_from: str
    is_revoked: bool
    created_at: str


@router.post("/statements", response_model=VEXStatementResponse, status_code=status.HTTP_201_CREATED)
async def create_vex_statement(
    statement: VEXStatementCreate,
    db: AsyncSession = Depends(get_async_db)
):
    """Create a new VEX statement to suppress a vulnerability."""
    from app.models.vex import VEXStatement, VEXStatus, VEXJustification
    from sqlalchemy import select
    import uuid
    from datetime import datetime
    
    # Generate statement ID
    statement_id = f"VEX-{datetime.utcnow().strftime('%Y%m%d')}-{uuid.uuid4().hex[:8]}"
    
    # Map string to enum
    status_enum = VEXStatus(statement.status)
    justification_enum = None
    if statement.justification:
        justification_enum = VEXJustification(statement.justification)
    
    new_statement = VEXStatement(
        statement_id=statement_id,
        project_id=statement.project_id,
        cve_id=statement.cve_id,
        status=status_enum,
        justification=justification_enum,
        impact_statement=statement.impact_statement,
        component_id=statement.component_id,
        purl=statement.purl,
        created_by=UUID("00000000-0000-0000-0000-000000000000"),  # TODO: Get from auth
        source="manual",
    )
    
    db.add(new_statement)
    await db.commit()
    await db.refresh(new_statement)
    
    return VEXStatementResponse(
        id=new_statement.id,
        statement_id=new_statement.statement_id,
        project_id=new_statement.project_id,
        cve_id=new_statement.cve_id,
        status=new_statement.status.value,
        justification=new_statement.justification.value if new_statement.justification else None,
        impact_statement=new_statement.impact_statement,
        component_id=new_statement.component_id,
        purl=new_statement.purl,
        created_by=new_statement.created_by,
        valid_from=new_statement.valid_from.isoformat(),
        is_revoked=new_statement.is_revoked,
        created_at=new_statement.created_at.isoformat(),
    )


@router.get("/statements", response_model=List[VEXStatementResponse])
async def list_vex_statements(
    project_id: Optional[UUID] = Query(None),
    cve_id: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_async_db)
):
    """List VEX statements with optional filtering."""
    from app.models.vex import VEXStatement
    from sqlalchemy import select, func
    
    query = select(VEXStatement)
    
    if project_id:
        query = query.where(VEXStatement.project_id == project_id)
    if cve_id:
        query = query.where(VEXStatement.cve_id.ilike(f"%{cve_id}%"))
    if status:
        query = query.where(VEXStatement.status == status)
    
    query = query.where(VEXStatement.is_revoked == False)
    query = query.offset((page - 1) * page_size).limit(page_size)
    query = query.order_by(VEXStatement.created_at.desc())
    
    result = await db.execute(query)
    statements = result.scalars().all()
    
    return [
        VEXStatementResponse(
            id=s.id,
            statement_id=s.statement_id,
            project_id=s.project_id,
            cve_id=s.cve_id,
            status=s.status.value,
            justification=s.justification.value if s.justification else None,
            impact_statement=s.impact_statement,
            component_id=s.component_id,
            purl=s.purl,
            created_by=s.created_by,
            valid_from=s.valid_from.isoformat(),
            is_revoked=s.is_revoked,
            created_at=s.created_at.isoformat(),
        )
        for s in statements
    ]


@router.post("/statements/{statement_id}/revoke", response_model=VEXStatementResponse)
async def revoke_vex_statement(
    statement_id: UUID,
    db: AsyncSession = Depends(get_async_db)
):
    """Revoke a VEX statement."""
    from app.models.vex import VEXStatement
    from sqlalchemy import select
    from datetime import datetime
    
    result = await db.execute(select(VEXStatement).where(VEXStatement.id == statement_id))
    statement = result.scalar_one_or_none()
    
    if not statement:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="VEX statement not found"
        )
    
    statement.is_revoked = True
    statement.updated_at = datetime.utcnow()
    
    await db.commit()
    await db.refresh(statement)
    
    return VEXStatementResponse(
        id=statement.id,
        statement_id=statement.statement_id,
        project_id=statement.project_id,
        cve_id=statement.cve_id,
        status=statement.status.value,
        justification=statement.justification.value if statement.justification else None,
        impact_statement=statement.impact_statement,
        component_id=statement.component_id,
        purl=statement.purl,
        created_by=statement.created_by,
        valid_from=statement.valid_from.isoformat(),
        is_revoked=statement.is_revoked,
        created_at=statement.created_at.isoformat(),
    )
