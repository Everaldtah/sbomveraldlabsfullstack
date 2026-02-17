"""Alert API endpoints."""

from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import get_async_db

router = APIRouter()


class AlertRuleCreate(BaseModel):
    """Alert rule creation request."""
    project_id: UUID
    name: str
    description: Optional[str] = None
    alert_types: List[str]
    min_severity: str = "MEDIUM"
    min_cvss: Optional[float] = Field(None, ge=0, le=10)
    only_reachable: bool = True
    notifications: List[dict]


class AlertRuleResponse(BaseModel):
    """Alert rule response."""
    id: UUID
    project_id: UUID
    name: str
    description: Optional[str]
    is_enabled: bool
    alert_types: List[str]
    min_severity: str
    min_cvss: Optional[float]
    only_reachable: bool
    notifications: List[dict]
    created_at: str


class AlertResponse(BaseModel):
    """Alert response."""
    id: UUID
    alert_type: str
    severity: str
    status: str
    title: str
    description: Optional[str]
    project_id: UUID
    sbom_id: Optional[UUID]
    cve_id: Optional[str]
    cvss_score: Optional[int]
    is_reachable: Optional[bool]
    created_at: str
    acknowledged_at: Optional[str]
    resolved_at: Optional[str]


@router.post("/rules", response_model=AlertRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_alert_rule(
    rule: AlertRuleCreate,
    db: AsyncSession = Depends(get_async_db)
):
    """Create a new alert rule."""
    from app.models.alert import AlertRule
    
    new_rule = AlertRule(
        project_id=rule.project_id,
        name=rule.name,
        description=rule.description,
        alert_types=rule.alert_types,
        min_severity=rule.min_severity,
        min_cvss=rule.min_cvss,
        only_reachable=rule.only_reachable,
        notifications=rule.notifications,
    )
    
    db.add(new_rule)
    await db.commit()
    await db.refresh(new_rule)
    
    return AlertRuleResponse(
        id=new_rule.id,
        project_id=new_rule.project_id,
        name=new_rule.name,
        description=new_rule.description,
        is_enabled=new_rule.is_enabled,
        alert_types=new_rule.alert_types,
        min_severity=new_rule.min_severity,
        min_cvss=new_rule.min_cvss,
        only_reachable=new_rule.only_reachable,
        notifications=new_rule.notifications,
        created_at=new_rule.created_at.isoformat(),
    )


@router.get("/rules", response_model=List[AlertRuleResponse])
async def list_alert_rules(
    project_id: Optional[UUID] = Query(None),
    db: AsyncSession = Depends(get_async_db)
):
    """List alert rules."""
    from app.models.alert import AlertRule
    from sqlalchemy import select
    
    query = select(AlertRule)
    if project_id:
        query = query.where(AlertRule.project_id == project_id)
    
    result = await db.execute(query)
    rules = result.scalars().all()
    
    return [
        AlertRuleResponse(
            id=r.id,
            project_id=r.project_id,
            name=r.name,
            description=r.description,
            is_enabled=r.is_enabled,
            alert_types=r.alert_types,
            min_severity=r.min_severity,
            min_cvss=r.min_cvss,
            only_reachable=r.only_reachable,
            notifications=r.notifications,
            created_at=r.created_at.isoformat(),
        )
        for r in rules
    ]


@router.get("/", response_model=List[AlertResponse])
async def list_alerts(
    organization_id: Optional[UUID] = Query(None),
    project_id: Optional[UUID] = Query(None),
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_async_db)
):
    """List alerts with optional filtering."""
    from app.models.alert import Alert
    from sqlalchemy import select, func
    
    query = select(Alert)
    
    if organization_id:
        query = query.where(Alert.organization_id == organization_id)
    if project_id:
        query = query.where(Alert.project_id == project_id)
    if status:
        query = query.where(Alert.status == status)
    if severity:
        query = query.where(Alert.severity == severity)
    
    query = query.offset((page - 1) * page_size).limit(page_size)
    query = query.order_by(Alert.created_at.desc())
    
    result = await db.execute(query)
    alerts = result.scalars().all()
    
    return [
        AlertResponse(
            id=a.id,
            alert_type=a.alert_type.value,
            severity=a.severity.value,
            status=a.status.value,
            title=a.title,
            description=a.description,
            project_id=a.project_id,
            sbom_id=a.sbom_id,
            cve_id=a.cve_id,
            cvss_score=a.cvss_score,
            is_reachable=a.is_reachable,
            created_at=a.created_at.isoformat(),
            acknowledged_at=a.acknowledged_at.isoformat() if a.acknowledged_at else None,
            resolved_at=a.resolved_at.isoformat() if a.resolved_at else None,
        )
        for a in alerts
    ]


@router.post("/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: UUID,
    note: Optional[str] = None,
    db: AsyncSession = Depends(get_async_db)
):
    """Acknowledge an alert."""
    from app.models.alert import Alert, AlertStatus
    from sqlalchemy import select
    from datetime import datetime
    
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )
    
    alert.status = AlertStatus.ACKNOWLEDGED
    alert.acknowledged_at = datetime.utcnow()
    alert.acknowledgment_note = note
    
    await db.commit()
    
    return {"message": "Alert acknowledged"}


@router.post("/{alert_id}/resolve")
async def resolve_alert(
    alert_id: UUID,
    note: Optional[str] = None,
    db: AsyncSession = Depends(get_async_db)
):
    """Resolve an alert."""
    from app.models.alert import Alert, AlertStatus
    from sqlalchemy import select
    from datetime import datetime
    
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )
    
    alert.status = AlertStatus.RESOLVED
    alert.resolved_at = datetime.utcnow()
    alert.resolution_note = note
    
    await db.commit()
    
    return {"message": "Alert resolved"}
