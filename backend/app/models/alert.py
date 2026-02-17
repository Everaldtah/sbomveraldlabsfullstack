"""Alert and notification models."""

import uuid
from datetime import datetime
from enum import Enum as PyEnum

from sqlalchemy import Column, String, DateTime, ForeignKey, Enum, Text, Index, Integer, Boolean
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship

from app.db.base import Base


class AlertSeverity(str, PyEnum):
    """Alert severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertStatus(str, PyEnum):
    """Alert status."""
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    SUPPRESSED = "suppressed"
    RESOLVED = "resolved"


class AlertType(str, PyEnum):
    """Types of alerts."""
    NEW_VULNERABILITY = "new_vulnerability"
    SEVERITY_INCREASED = "severity_increased"
    EXPLOIT_AVAILABLE = "exploit_available"
    KEV_ADDED = "kev_added"
    EPSS_THRESHOLD = "epss_threshold"
    REACHABILITY_CHANGE = "reachability_change"
    DEPENDENCY_RISK = "dependency_risk"
    LICENSE_VIOLATION = "license_violation"


class AlertRule(Base):
    """Alert rules for automated notifications."""
    __tablename__ = "alert_rules"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    
    # Rule configuration
    name = Column(String(255), nullable=False)
    description = Column(Text)
    is_enabled = Column(Boolean, default=True)
    
    # Conditions
    alert_types = Column(JSONB, default=list)  # ["new_vulnerability", "exploit_available"]
    min_severity = Column(Enum(AlertSeverity), default=AlertSeverity.MEDIUM)
    min_cvss = Column(Integer)  # Only alert if CVSS >= this
    min_epss = Column(Integer)  # Only alert if EPSS >= this (as percentage)
    
    # Reachability
    only_reachable = Column(Boolean, default=True)
    only_kev = Column(Boolean, default=False)
    
    # Package filters
    package_patterns = Column(JSONB, default=list)  # ["log4j*", "spring-*"]
    cve_patterns = Column(JSONB, default=list)  # ["CVE-2021-*"]
    
    # Notification channels
    notifications = Column(JSONB, default=list)  # [{type: "email", recipients: [...]}]
    
    # Rate limiting
    cooldown_minutes = Column(Integer, default=60)
    max_alerts_per_hour = Column(Integer, default=10)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"))
    
    # Relationships
    project = relationship("Project", back_populates="alert_rules")
    alerts = relationship("Alert", back_populates="rule")


class Alert(Base):
    """Security alert instance."""
    __tablename__ = "alerts"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    rule_id = Column(UUID(as_uuid=True), ForeignKey("alert_rules.id"), index=True)
    
    # Alert context
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False, index=True)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id"), nullable=False, index=True)
    
    # Alert details
    alert_type = Column(Enum(AlertType), nullable=False, index=True)
    severity = Column(Enum(AlertSeverity), nullable=False, index=True)
    status = Column(Enum(AlertStatus), default=AlertStatus.OPEN, index=True)
    
    # Title and description
    title = Column(String(500), nullable=False)
    description = Column(Text)
    
    # Related entities
    sbom_id = Column(UUID(as_uuid=True), ForeignKey("sboms.id"))
    component_id = Column(UUID(as_uuid=True), ForeignKey("sbom_components.id"))
    vulnerability_id = Column(UUID(as_uuid=True), ForeignKey("vulnerabilities.id"))
    
    # CVE details
    cve_id = Column(String(50), index=True)
    cvss_score = Column(Integer)
    epss_score = Column(Integer)
    is_reachable = Column(Boolean)
    
    # Alert data
    alert_data = Column(JSONB)  # Full context
    
    # Acknowledgment
    acknowledged_by = Column(UUID(as_uuid=True), ForeignKey("users.id"))
    acknowledged_at = Column(DateTime)
    acknowledgment_note = Column(Text)
    
    # Resolution
    resolved_by = Column(UUID(as_uuid=True), ForeignKey("users.id"))
    resolved_at = Column(DateTime)
    resolution_note = Column(Text)
    
    # Suppression
    suppressed_by = Column(UUID(as_uuid=True), ForeignKey("users.id"))
    suppressed_at = Column(DateTime)
    suppression_reason = Column(Text)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    rule = relationship("AlertRule", back_populates="alerts")
    
    __table_args__ = (
        Index("ix_alerts_org_status", "organization_id", "status"),
        Index("ix_alerts_severity_created", "severity", "created_at"),
        Index("ix_alerts_project_type", "project_id", "alert_type"),
    )


class AlertNotification(Base):
    """Individual notification delivery attempts."""
    __tablename__ = "alert_notifications"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    alert_id = Column(UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    
    # Notification details
    channel_type = Column(String(50), nullable=False)  # email, slack, webhook, pagerduty
    recipient = Column(String(500), nullable=False)
    
    # Status
    status = Column(String(50), default="pending")  # pending, sent, failed, delivered
    error_message = Column(Text)
    
    # Content
    subject = Column(String(500))
    body = Column(Text)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    sent_at = Column(DateTime)
    delivered_at = Column(DateTime)
