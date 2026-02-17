"""Scan models for vulnerability scanning results."""

import uuid
from datetime import datetime
from enum import Enum as PyEnum

from sqlalchemy import Column, String, DateTime, ForeignKey, Enum, Text, Index, Integer, Float, Boolean
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship

from app.db.base import Base


class ScanType(str, PyEnum):
    """Types of security scans."""
    SBOM_UPLOAD = "sbom_upload"
    SCHEDULED = "scheduled"
    MANUAL = "manual"
    CI_INTEGRATION = "ci_integration"
    API_TRIGGERED = "api_triggered"


class ScanStatus(str, PyEnum):
    """Scan execution status."""
    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Scan(Base):
    """Vulnerability scan record."""
    __tablename__ = "scans"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    sbom_id = Column(UUID(as_uuid=True), ForeignKey("sboms.id", ondelete="CASCADE"), nullable=False, index=True)
    
    # Scan identification
    scan_type = Column(Enum(ScanType), default=ScanType.MANUAL)
    triggered_by = Column(UUID(as_uuid=True), ForeignKey("users.id"))
    
    # Status
    status = Column(Enum(ScanStatus), default=ScanStatus.PENDING, index=True)
    progress_percent = Column(Integer, default=0)
    
    # Timing
    started_at = Column(DateTime)
    completed_at = Column(DateTime)
    duration_seconds = Column(Integer)
    
    # Configuration
    configuration = Column(JSONB, default=dict)  # {reachability_analysis: true, ...}
    
    # Results summary
    total_components = Column(Integer, default=0)
    components_scanned = Column(Integer, default=0)
    
    vulnerabilities_found = Column(Integer, default=0)
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    
    # Reachability analysis
    reachability_analyzed = Column(Boolean, default=False)
    reachable_vulns = Column(Integer, default=0)
    unreachable_vulns = Column(Integer, default=0)
    
    # Risk score
    overall_risk_score = Column(Integer, default=0)  # 0-100
    risk_trend = Column(String(20))  # increased, decreased, stable
    
    # Error handling
    error_message = Column(Text)
    error_details = Column(JSONB)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    sbom = relationship("SBOM", back_populates="scans")
    results = relationship("ScanResult", back_populates="scan", cascade="all, delete-orphan")
    scan_vulnerabilities = relationship("ScanVulnerability", back_populates="scan")
    
    __table_args__ = (
        Index("ix_scans_sbom_created", "sbom_id", "created_at"),
        Index("ix_scans_status_date", "status", "created_at"),
    )


class ScanResult(Base):
    """Detailed scan result for a component."""
    __tablename__ = "scan_results"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id = Column(UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    component_id = Column(UUID(as_uuid=True), ForeignKey("sbom_components.id"), nullable=False, index=True)
    
    # Component info at scan time
    component_purl = Column(String(500))
    component_version = Column(String(100))
    
    # Vulnerability count for this component
    vulnerability_count = Column(Integer, default=0)
    highest_severity = Column(String(20))
    highest_cvss = Column(Float)
    
    # Reachability
    is_reachable = Column(Boolean, default=True)
    reachability_analysis = Column(JSONB)  # {entry_points: [], call_paths: []}
    
    # License issues
    license_issues = Column(JSONB, default=list)
    
    # Raw scan data
    raw_data = Column(JSONB)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    scan = relationship("Scan", back_populates="results")
    component = relationship("SBOMComponent")


class ScanVulnerability(Base):
    """Link between scan and found vulnerabilities."""
    __tablename__ = "scan_vulnerabilities"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id = Column(UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    vulnerability_id = Column(UUID(as_uuid=True), ForeignKey("vulnerabilities.id"), nullable=False, index=True)
    component_id = Column(UUID(as_uuid=True), ForeignKey("sbom_components.id"), nullable=False, index=True)
    
    # Vulnerability details at scan time
    cve_id = Column(String(50), nullable=False, index=True)
    cvss_score = Column(Float)
    cvss_severity = Column(String(20))
    epss_score = Column(Float)
    
    # Reachability
    is_reachable = Column(Boolean, default=True)
    reachability_confidence = Column(Float, default=1.0)
    reachability_path = Column(JSONB)  # Call path from entry point
    
    # Exploit info
    exploit_available = Column(Boolean, default=False)
    exploit_in_kev = Column(Boolean, default=False)
    
    # Status
    is_suppressed = Column(Boolean, default=False)
    suppression_reason = Column(String(50))  # false_positive, vex, risk_accepted
    suppression_data = Column(JSONB)  # VEX statement or manual suppression
    
    # Remediation
    fixed_version = Column(String(100))
    remediation_advice = Column(Text)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    scan = relationship("Scan", back_populates="scan_vulnerabilities")
    vulnerability = relationship("Vulnerability", back_populates="scan_vulnerabilities")
    component = relationship("SBOMComponent")
    
    __table_args__ = (
        Index("ix_scan_vulns_scan_severity", "scan_id", "cvss_severity"),
        Index("ix_scan_vulns_reachable", "scan_id", "is_reachable"),
        Index("ix_scan_vulns_suppressed", "scan_id", "is_suppressed"),
    )
