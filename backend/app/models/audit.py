"""Audit logging for compliance and security."""

import uuid
from datetime import datetime
from enum import Enum as PyEnum

from sqlalchemy import Column, String, DateTime, ForeignKey, Enum, Text, Index
from sqlalchemy.dialects.postgresql import UUID, JSONB, INET
from sqlalchemy.orm import relationship

from app.db.base import Base


class AuditAction(str, PyEnum):
    """Audit action types."""
    # Authentication
    LOGIN = "login"
    LOGOUT = "logout"
    LOGIN_FAILED = "login_failed"
    TOKEN_REFRESH = "token_refresh"
    PASSWORD_CHANGE = "password_change"
    MFA_ENABLED = "mfa_enabled"
    MFA_DISABLED = "mfa_disabled"
    
    # Organization
    ORG_CREATED = "org_created"
    ORG_UPDATED = "org_updated"
    ORG_DELETED = "org_deleted"
    MEMBER_INVITED = "member_invited"
    MEMBER_REMOVED = "member_removed"
    MEMBER_ROLE_CHANGED = "member_role_changed"
    
    # Project
    PROJECT_CREATED = "project_created"
    PROJECT_UPDATED = "project_updated"
    PROJECT_DELETED = "project_deleted"
    PROJECT_ARCHIVED = "project_archived"
    
    # SBOM
    SBOM_UPLOADED = "sbom_uploaded"
    SBOM_DELETED = "sbom_deleted"
    SBOM_DOWNLOADED = "sbom_downloaded"
    SBOM_GENERATED = "sbom_generated"
    
    # Scan
    SCAN_STARTED = "scan_started"
    SCAN_CANCELLED = "scan_cancelled"
    SCAN_COMPLETED = "scan_completed"
    
    # Vulnerability
    VULNERABILITY_SUPPRESSED = "vulnerability_suppressed"
    VULNERABILITY_UNSUPPRESSED = "vulnerability_unsuppressed"
    VEX_CREATED = "vex_created"
    VEX_REVOKED = "vex_revoked"
    
    # Alert
    ALERT_ACKNOWLEDGED = "alert_acknowledged"
    ALERT_RESOLVED = "alert_resolved"
    ALERT_SUPPRESSED = "alert_suppressed"
    ALERT_RULE_CREATED = "alert_rule_created"
    ALERT_RULE_UPDATED = "alert_rule_updated"
    ALERT_RULE_DELETED = "alert_rule_deleted"
    
    # Settings
    SETTINGS_UPDATED = "settings_updated"
    INTEGRATION_CONFIGURED = "integration_configured"
    API_KEY_CREATED = "api_key_created"
    API_KEY_REVOKED = "api_key_revoked"


class AuditLog(Base):
    """Audit log entry."""
    __tablename__ = "audit_logs"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    
    # Actor
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), index=True)
    user_email = Column(String(255))
    user_ip = Column(String(45))
    user_agent = Column(Text)
    session_id = Column(String(255))
    
    # Action
    action = Column(Enum(AuditAction), nullable=False, index=True)
    action_category = Column(String(50), index=True)  # auth, org, project, sbom, etc.
    
    # Scope
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), index=True)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id"), index=True)
    
    # Target
    target_type = Column(String(50))  # user, project, sbom, vulnerability
    target_id = Column(String(100))
    target_name = Column(String(255))
    
    # Details
    description = Column(Text)
    old_values = Column(JSONB)
    new_values = Column(JSONB)
    metadata = Column(JSONB)
    
    # Result
    success = Column(Boolean, default=True)
    error_message = Column(Text)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    # Relationships
    user = relationship("User", foreign_keys=[user_id], back_populates="audit_logs")
    organization = relationship("Organization", back_populates="audit_logs")
    
    __table_args__ = (
        Index("ix_audit_org_action_date", "organization_id", "action", "created_at"),
        Index("ix_audit_user_date", "user_id", "created_at"),
        Index("ix_audit_target", "target_type", "target_id"),
    )


class APIToken(Base):
    """API tokens for service accounts."""
    __tablename__ = "api_tokens"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    
    # Token info
    name = Column(String(255), nullable=False)
    token_hash = Column(String(128), unique=True, nullable=False, index=True)
    token_prefix = Column(String(20), index=True)  # First 8 chars for identification
    
    # Scope
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id"))
    
    # Permissions
    scopes = Column(JSONB, default=list)  # ["sbom:read", "sbom:write", "scan:trigger"]
    
    # Creator
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    
    # Usage tracking
    last_used_at = Column(DateTime)
    last_used_ip = Column(String(45))
    usage_count = Column(Integer, default=0)
    
    # Expiration
    expires_at = Column(DateTime)
    is_revoked = Column(Boolean, default=False)
    revoked_at = Column(DateTime)
    revoked_by = Column(UUID(as_uuid=True), ForeignKey("users.id"))
    revoked_reason = Column(Text)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
