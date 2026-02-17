"""VEX (Vulnerability Exploitability eXchange) models."""

import uuid
from datetime import datetime
from enum import Enum as PyEnum

from sqlalchemy import Column, String, DateTime, ForeignKey, Enum, Text, Index, Boolean
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship

from app.db.base import Base


class VEXStatus(str, PyEnum):
    """VEX status values per CSAF/VEX standard."""
    NOT_AFFECTED = "not_affected"
    AFFECTED = "affected"
    FIXED = "fixed"
    UNDER_INVESTIGATION = "under_investigation"


class VEXJustification(str, PyEnum):
    """Justifications for NOT_AFFECTED status."""
    COMPONENT_NOT_PRESENT = "component_not_present"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY = "vulnerable_code_cannot_be_controlled_by_adversary"
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"


class VEXStatement(Base):
    """VEX statement for vulnerability suppression."""
    __tablename__ = "vex_statements"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    
    # Statement identification
    statement_id = Column(String(100), unique=True, nullable=False, index=True)
    
    # Scope
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    sbom_id = Column(UUID(as_uuid=True), ForeignKey("sboms.id", ondelete="CASCADE"), index=True)
    
    # Vulnerability
    cve_id = Column(String(50), nullable=False, index=True)
    vulnerability_id = Column(UUID(as_uuid=True), ForeignKey("vulnerabilities.id"))
    
    # Product/Component
    component_id = Column(UUID(as_uuid=True), ForeignKey("sbom_components.id"))
    purl = Column(String(500), index=True)
    
    # VEX Status
    status = Column(Enum(VEXStatus), nullable=False)
    justification = Column(Enum(VEXJustification))
    
    # Impact statement
    impact_statement = Column(Text)
    workaround = Column(Text)
    
    # Action required
    action_statement = Column(Text)
    action_timestamp = Column(DateTime)
    
    # Author
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    author_role = Column(String(100))
    
    # Validity
    valid_from = Column(DateTime, default=datetime.utcnow)
    valid_until = Column(DateTime)
    is_revoked = Column(Boolean, default=False)
    superseded_by = Column(UUID(as_uuid=True), ForeignKey("vex_statements.id"))
    
    # Source
    source = Column(String(50), default="manual")  # manual, csaf, openvex, cyclonedx
    source_url = Column(String(1000))
    raw_data = Column(JSONB)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    project = relationship("Project")
    sbom = relationship("SBOM")
    vulnerability = relationship("Vulnerability")
    component = relationship("SBOMComponent")
    creator = relationship("User")
    
    __table_args__ = (
        Index("ix_vex_proj_cve", "project_id", "cve_id"),
        Index("ix_vex_status_valid", "status", "valid_from", "valid_until"),
    )


class VEXDocument(Base):
    """VEX document (CSAF or OpenVEX format)."""
    __tablename__ = "vex_documents"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    
    # Document metadata
    document_id = Column(String(200), unique=True, nullable=False)
    format = Column(String(50), nullable=False)  # csaf, openvex, cyclonedx
    version = Column(String(20), nullable=False)
    
    # Authoring
    author = Column(String(255))
    author_role = Column(String(100))
    publisher = Column(String(255))
    
    # Scope
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    
    # Tracking
    tracking_id = Column(String(200))
    initial_release_date = Column(DateTime)
    current_release_date = Column(DateTime)
    status = Column(String(50), default="draft")  # draft, final, interim
    
    # Storage
    storage_path = Column(String(1000))
    
    # Raw document
    raw_data = Column(JSONB)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    project = relationship("Project")
