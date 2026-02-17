"""SBOM (Software Bill of Materials) models."""

import uuid
from datetime import datetime
from enum import Enum as PyEnum

from sqlalchemy import Column, String, DateTime, ForeignKey, Enum, Text, Index, Integer, Boolean
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship

from app.db.base import Base


class SBOMFormat(str, PyEnum):
    """SBOM format types."""
    CYCLONEDX_JSON = "cyclonedx-json"
    CYCLONEDX_XML = "cyclonedx-xml"
    SPDX_JSON = "spdx-json"
    SPDX_TAG_VALUE = "spdx-tag-value"
    SPDX_RDF = "spdx-rdf"
    SWID = "swid"


class SBOMStatus(str, PyEnum):
    """SBOM processing status."""
    PENDING = "pending"
    PARSING = "parsing"
    VALIDATING = "validating"
    PROCESSING = "processing"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    FAILED = "failed"


class SBOM(Base):
    """SBOM document model."""
    __tablename__ = "sboms"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    
    # Versioning
    version = Column(String(50), default="1.0.0")
    serial_number = Column(String(100), index=True)
    is_latest = Column(Boolean, default=True, index=True)
    
    # Format info
    format = Column(Enum(SBOMFormat), nullable=False)
    format_version = Column(String(20))
    
    # Source
    source = Column(String(50))  # upload, ci_integration, api
    filename = Column(String(500))
    file_size = Column(Integer)
    file_hash = Column(String(128), index=True)  # SHA-256
    storage_path = Column(String(1000))
    
    # Content summary
    name = Column(String(255))
    description = Column(Text)
    author = Column(String(255))
    timestamp = Column(DateTime)
    
    # Component counts
    component_count = Column(Integer, default=0)
    dependency_count = Column(Integer, default=0)
    
    # Processing status
    status = Column(Enum(SBOMStatus), default=SBOMStatus.PENDING, index=True)
    processing_errors = Column(JSONB, default=list)
    
    # Risk summary (cached)
    risk_score = Column(Integer, default=0)
    critical_vulns = Column(Integer, default=0)
    high_vulns = Column(Integer, default=0)
    medium_vulns = Column(Integer, default=0)
    low_vulns = Column(Integer, default=0)
    
    # Reachability analysis
    reachability_analyzed = Column(Boolean, default=False)
    reachable_vulns = Column(Integer, default=0)
    unreachable_vulns = Column(Integer, default=0)
    
    # Metadata
    metadata = Column(JSONB, default=dict)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    scanned_at = Column(DateTime)
    
    # Relationships
    project = relationship("Project", back_populates="sboms")
    components = relationship("SBOMComponent", back_populates="sbom", cascade="all, delete-orphan")
    dependencies = relationship("SBOMDependency", back_populates="sbom", cascade="all, delete-orphan")
    scans = relationship("Scan", back_populates="sbom")
    
    __table_args__ = (
        Index("ix_sboms_project_latest", "project_id", "is_latest"),
        Index("ix_sboms_status_created", "status", "created_at"),
    )


class SBOMComponent(Base):
    """Individual component within an SBOM."""
    __tablename__ = "sbom_components"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    sbom_id = Column(UUID(as_uuid=True), ForeignKey("sboms.id", ondelete="CASCADE"), nullable=False, index=True)
    
    # Component identity
    bom_ref = Column(String(500), nullable=False)  # Reference within SBOM
    
    # Package URL (PURL) - primary identifier
    purl = Column(String(500), index=True)
    purl_type = Column(String(50), index=True)  # maven, npm, pypi, etc.
    purl_namespace = Column(String(200))
    purl_name = Column(String(200), index=True)
    purl_version = Column(String(100), index=True)
    
    # CPE (Common Platform Enumeration)
    cpe = Column(String(500))
    
    # Component info
    name = Column(String(255), nullable=False)
    version = Column(String(100))
    group = Column(String(200))  # groupId, namespace, scope
    type = Column(String(50), default="library")  # library, application, framework, etc.
    
    # Hashes
    hashes = Column(JSONB, default=dict)  # {sha256: "...", sha1: "...", md5: "..."}
    
    # License
    licenses = Column(JSONB, default=list)  # [{id: "MIT", name: "MIT License"}]
    license_expressions = Column(JSONB, default=list)
    license_conflicts = Column(JSONB, default=list)
    
    # Supplier/Manufacturer
    supplier = Column(JSONB)
    author = Column(String(255))
    publisher = Column(String(255))
    
    # Description
    description = Column(Text)
    
    # Reachability analysis
    is_entry_point = Column(Boolean, default=False)  # Direct dependency
    is_reachable = Column(Boolean, default=True)  # Used in call graph
    reachability_data = Column(JSONB)  # {call_sites: [], entry_methods: []}
    
    # External refs
    external_references = Column(JSONB, default=list)
    
    # Raw data
    raw_data = Column(JSONB)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    sbom = relationship("SBOM", back_populates="components")
    affects = relationship("VulnerabilityAffect", back_populates="component")
    
    __table_args__ = (
        Index("ix_components_sbom_bomref", "sbom_id", "bom_ref", unique=True),
        Index("ix_components_purl", "purl"),
        Index("ix_components_purl_parts", "purl_type", "purl_namespace", "purl_name"),
    )


class SBOMDependency(Base):
    """Dependency relationships between components."""
    __tablename__ = "sbom_dependencies"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    sbom_id = Column(UUID(as_uuid=True), ForeignKey("sboms.id", ondelete="CASCADE"), nullable=False, index=True)
    
    # Source component (the one that depends on something)
    source_ref = Column(String(500), nullable=False, index=True)
    source_component_id = Column(UUID(as_uuid=True), ForeignKey("sbom_components.id"))
    
    # Target component (the dependency)
    target_ref = Column(String(500), nullable=False, index=True)
    target_component_id = Column(UUID(as_uuid=True), ForeignKey("sbom_components.id"))
    
    # Dependency type
    dependency_type = Column(String(50), default="direct")  # direct, transitive, dev, optional
    scope = Column(String(50))  # required, optional, excluded
    
    # For transitive dependencies - path from root
    dependency_path = Column(JSONB, default=list)  # [root_ref, ..., this_ref]
    depth = Column(Integer, default=1)
    
    # Is this a choke point? (many components depend on this)
    is_choke_point = Column(Boolean, default=False)
    dependent_count = Column(Integer, default=0)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    sbom = relationship("SBOM", back_populates="dependencies")
    source_component = relationship("SBOMComponent", foreign_keys=[source_component_id])
    target_component = relationship("SBOMComponent", foreign_keys=[target_component_id])
    
    __table_args__ = (
        Index("ix_deps_sbom_source_target", "sbom_id", "source_ref", "target_ref"),
        Index("ix_deps_choke_points", "sbom_id", "is_choke_point"),
    )
