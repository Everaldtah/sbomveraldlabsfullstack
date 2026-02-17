"""Project model for organizing SBOMs."""

import uuid
from datetime import datetime
from enum import Enum as PyEnum

from sqlalchemy import Column, String, DateTime, ForeignKey, Enum, Text, Index, Integer
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship

from app.db.base import Base


class ProjectStatus(str, PyEnum):
    """Project status."""
    ACTIVE = "active"
    ARCHIVED = "archived"
    DELETED = "deleted"


class Project(Base):
    """Project model - groups related SBOMs."""
    __tablename__ = "projects"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    
    # Basic info
    name = Column(String(255), nullable=False)
    slug = Column(String(100), nullable=False)
    description = Column(Text)
    
    # Source integration
    source_type = Column(String(50))  # github, gitlab, azure_devops, manual
    source_url = Column(String(500))
    source_repository_id = Column(String(100))
    
    # CI/CD Integration
    ci_integration = Column(JSONB, default=dict)  # {provider, webhook_secret, last_sync}
    
    # Status
    status = Column(Enum(ProjectStatus), default=ProjectStatus.ACTIVE)
    
    # Risk metrics (cached)
    risk_score = Column(Integer, default=0)  # 0-100
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    
    # Settings
    auto_scan = Column(Integer, default=True)  # Auto-scan on SBOM upload
    alert_threshold = Column(String(20), default="medium")  # critical, high, medium, low
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    deleted_at = Column(DateTime)
    
    # Relationships
    organization = relationship("Organization", back_populates="projects")
    members = relationship("ProjectMember", back_populates="project", cascade="all, delete-orphan")
    sboms = relationship("SBOM", back_populates="project")
    alert_rules = relationship("AlertRule", back_populates="project")
    
    __table_args__ = (
        Index("ix_projects_org_slug", "organization_id", "slug", unique=True),
    )


class ProjectRole(str, PyEnum):
    """Project-level roles."""
    OWNER = "owner"
    MAINTAINER = "maintainer"
    DEVELOPER = "developer"
    REPORTER = "reporter"


class ProjectMember(Base):
    """Project membership."""
    __tablename__ = "project_members"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role = Column(Enum(ProjectRole), default=ProjectRole.DEVELOPER, nullable=False)
    
    joined_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    project = relationship("Project", back_populates="members")
    user = relationship("User", back_populates="project_memberships")
    
    __table_args__ = (
        Index("ix_project_members_proj_user", "project_id", "user_id", unique=True),
    )
