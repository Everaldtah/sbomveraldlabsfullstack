"""Celery tasks for async processing."""

import logging
from typing import Optional

from celery import Celery
from celery.exceptions import MaxRetriesExceededError

from app.core.config import settings

# Configure Celery
app = Celery(
    "sbom_platform",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=["tasks"],
)

app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=3600,  # 1 hour
    worker_prefetch_multiplier=1,
    task_acks_late=True,
)

logger = logging.getLogger(__name__)


@app.task(bind=True, max_retries=3)
def process_sbom_task(
    self,
    sbom_id: str,
    scan_id: Optional[str] = None,
    reachability_analysis: bool = True
):
    """Process an uploaded SBOM - parse, analyze, and scan for vulnerabilities."""
    import asyncio
    
    logger.info(f"Processing SBOM: {sbom_id}")
    
    try:
        # Run async processing
        asyncio.run(_process_sbom_async(sbom_id, scan_id, reachability_analysis))
        logger.info(f"SBOM processing completed: {sbom_id}")
        return {"status": "completed", "sbom_id": sbom_id}
    
    except Exception as exc:
        logger.exception(f"SBOM processing failed: {sbom_id}")
        try:
            self.retry(countdown=60, exc=exc)
        except MaxRetriesExceededError:
            logger.error(f"Max retries exceeded for SBOM: {sbom_id}")
            # Update SBOM status to failed
            asyncio.run(_mark_sbom_failed(sbom_id, str(exc)))
            raise


async def _process_sbom_async(
    sbom_id: str,
    scan_id: Optional[str],
    reachability_analysis: bool
):
    """Async SBOM processing logic."""
    from sqlalchemy.ext.asyncio import AsyncSession
    from app.db.base import AsyncSessionLocal
    from app.models.sbom import SBOM, SBOMStatus, SBOMComponent, SBOMDependency
    from app.models.scan import Scan, ScanStatus
    from app.services.sbom_parser import SBOMParserService
    from app.services.vuln_intelligence import vuln_intel_service
    from app.services.storage import StorageService
    from app.graph.sbom_graph import sbom_graph_service
    from sqlalchemy import select
    from datetime import datetime
    
    async with AsyncSessionLocal() as db:
        # Get SBOM record
        result = await db.execute(select(SBOM).where(SBOM.id == sbom_id))
        sbom = result.scalar_one_or_none()
        
        if not sbom:
            raise ValueError(f"SBOM not found: {sbom_id}")
        
        # Update status to parsing
        sbom.status = SBOMStatus.PARSING
        await db.commit()
        
        try:
            # Retrieve file
            storage = StorageService()
            content = await storage.retrieve_file(sbom.storage_path)
            
            if not content:
                raise ValueError(f"SBOM file not found: {sbom.storage_path}")
            
            # Parse SBOM
            parser = SBOMParserService()
            parsed_data = parser.parse(content, sbom.format)
            
            # Update SBOM metadata
            sbom.name = parsed_data.get("name") or sbom.name
            sbom.version = parsed_data.get("version", "1")
            sbom.serial_number = parsed_data.get("serial_number")
            sbom.timestamp = parsed_data.get("metadata", {}).get("timestamp")
            sbom.component_count = len(parsed_data.get("components", []))
            sbom.dependency_count = len(parsed_data.get("dependencies", []))
            sbom.status = SBOMStatus.PROCESSING
            await db.commit()
            
            # Create graph node for SBOM
            sbom_graph_service.create_sbom_node({
                "id": str(sbom.id),
                "project_id": str(sbom.project_id),
                "name": sbom.name,
                "version": sbom.version,
                "format": sbom.format.value,
                "created_at": sbom.created_at.isoformat(),
                "risk_score": 0,
                "component_count": sbom.component_count,
            })
            
            # Process components
            component_refs = {}  # Map bom_ref to component_id
            for comp_data in parsed_data.get("components", []):
                # Extract PURL components
                purl = comp_data.get("purl", "")
                purl_parts = parser.extract_purl_components(purl)
                
                component = SBOMComponent(
                    sbom_id=sbom.id,
                    bom_ref=comp_data.get("bom_ref", ""),
                    name=comp_data.get("name", ""),
                    version=comp_data.get("version", ""),
                    group=comp_data.get("group"),
                    type=comp_data.get("type", "library"),
                    purl=purl,
                    purl_type=purl_parts.get("type"),
                    purl_namespace=purl_parts.get("namespace"),
                    purl_name=purl_parts.get("name"),
                    purl_version=purl_parts.get("version"),
                    cpe=comp_data.get("cpe"),
                    description=comp_data.get("description"),
                    hashes=comp_data.get("hashes", {}),
                    licenses=comp_data.get("licenses", []),
                    supplier=comp_data.get("supplier"),
                    author=comp_data.get("author"),
                    publisher=comp_data.get("publisher"),
                    external_references=comp_data.get("external_references", []),
                    raw_data=comp_data,
                    is_entry_point=False,  # Will be updated based on dependencies
                )
                
                db.add(component)
                await db.flush()  # Get component ID
                
                component_refs[component.bom_ref] = component.id
                
                # Create graph node
                sbom_graph_service.create_component_node({
                    "id": str(component.id),
                    "sbom_id": str(sbom.id),
                    "bom_ref": component.bom_ref,
                    "name": component.name,
                    "version": component.version,
                    "purl": component.purl,
                    "purl_type": component.purl_type,
                    "purl_namespace": component.purl_namespace,
                    "purl_name": component.purl_name,
                    "component_type": component.type,
                    "is_entry_point": component.is_entry_point,
                    "is_reachable": component.is_reachable,
                })
            
            # Process dependencies
            entry_points = set()
            for dep_data in parsed_data.get("dependencies", []):
                source_ref = dep_data.get("ref")
                depends_on = dep_data.get("depends_on", [])
                
                # Mark source as entry point (direct dependency)
                entry_points.add(source_ref)
                
                for target_ref in depends_on:
                    dependency = SBOMDependency(
                        sbom_id=sbom.id,
                        source_ref=source_ref,
                        target_ref=target_ref,
                        source_component_id=component_refs.get(source_ref),
                        target_component_id=component_refs.get(target_ref),
                        dependency_type="direct",
                        depth=1,
                    )
                    db.add(dependency)
                    
                    # Create graph relationship
                    sbom_graph_service.create_dependency_relationship(
                        str(sbom.id),
                        source_ref,
                        target_ref,
                        "direct",
                        1
                    )
            
            # Update entry points
            for ref in entry_points:
                if ref in component_refs:
                    comp_id = component_refs[ref]
                    await db.execute(
                        select(SBOMComponent).where(SBOMComponent.id == comp_id)
                    )
            
            await db.commit()
            
            # Update SBOM status
            sbom.status = SBOMStatus.ANALYZING
            await db.commit()
            
            # Trigger vulnerability scan
            await _scan_sbom_vulnerabilities(db, sbom, component_refs, scan_id, reachability_analysis)
            
            # Finalize
            sbom.status = SBOMStatus.COMPLETED
            sbom.scanned_at = datetime.utcnow()
            await db.commit()
            
            # Update risk score in graph
            risk_data = sbom_graph_service.get_risk_score(str(sbom.id))
            if risk_data:
                sbom.risk_score = risk_data.get("risk_score", 0)
                sbom.critical_vulns = risk_data.get("critical_count", 0)
                sbom.high_vulns = risk_data.get("high_count", 0)
                sbom.medium_vulns = risk_data.get("medium_count", 0)
                sbom.low_vulns = risk_data.get("low_count", 0)
                await db.commit()
            
        except Exception as e:
            logger.exception(f"Error processing SBOM: {sbom_id}")
            sbom.status = SBOMStatus.FAILED
            sbom.processing_errors = sbom.processing_errors or []
            sbom.processing_errors.append(str(e))
            await db.commit()
            raise


async def _scan_sbom_vulnerabilities(
    db: AsyncSession,
    sbom: "SBOM",
    component_refs: dict,
    scan_id: Optional[str],
    reachability_analysis: bool
):
    """Scan SBOM components for vulnerabilities."""
    from app.models.scan import Scan, ScanStatus, ScanVulnerability
    from app.models.vulnerability import Vulnerability, VulnerabilityAffect, VulnerabilitySeverity
    from app.services.vuln_intelligence import vuln_intel_service
    from sqlalchemy import select
    from datetime import datetime
    
    # Create or update scan record
    if scan_id:
        result = await db.execute(select(Scan).where(Scan.id == scan_id))
        scan = result.scalar_one_or_none()
    else:
        scan = Scan(
            sbom_id=sbom.id,
            scan_type="automatic",
            status=ScanStatus.RUNNING,
            started_at=datetime.utcnow(),
            configuration={"reachability_analysis": reachability_analysis},
        )
        db.add(scan)
        await db.flush()
    
    if not scan:
        scan = Scan(
            sbom_id=sbom.id,
            scan_type="automatic",
            status=ScanStatus.RUNNING,
            started_at=datetime.utcnow(),
            configuration={"reachability_analysis": reachability_analysis},
        )
        db.add(scan)
        await db.flush()
    
    scan.status = ScanStatus.RUNNING
    scan.started_at = datetime.utcnow()
    scan.total_components = len(component_refs)
    await db.commit()
    
    try:
        # Get components with PURLs
        result = await db.execute(
            select(SBOMComponent).where(SBOMComponent.sbom_id == sbom.id)
        )
        components = result.scalars().all()
        
        total_vulns = 0
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        
        for i, component in enumerate(components):
            if not component.purl:
                continue
            
            # Update progress
            scan.progress_percent = int((i / len(components)) * 100)
            scan.components_scanned = i + 1
            await db.commit()
            
            # Look up vulnerabilities
            vulns = await vuln_intel_service.lookup_vulnerabilities(
                component.purl,
                component.version
            )
            
            for vuln_data in vulns:
                cve_id = vuln_data.get("cve_id") or vuln_data.get("id")
                if not cve_id:
                    continue
                
                # Get or create vulnerability record
                result = await db.execute(
                    select(Vulnerability).where(Vulnerability.cve_id == cve_id)
                )
                vulnerability = result.scalar_one_or_none()
                
                if not vulnerability:
                    # Create new vulnerability
                    cvss_score = vuln_data.get("cvss_score")
                    severity = None
                    if cvss_score:
                        if cvss_score >= 9.0:
                            severity = VulnerabilitySeverity.CRITICAL
                        elif cvss_score >= 7.0:
                            severity = VulnerabilitySeverity.HIGH
                        elif cvss_score >= 4.0:
                            severity = VulnerabilitySeverity.MEDIUM
                        else:
                            severity = VulnerabilitySeverity.LOW
                    
                    vulnerability = Vulnerability(
                        cve_id=cve_id,
                        aliases=vuln_data.get("aliases", []),
                        summary=vuln_data.get("summary"),
                        description=vuln_data.get("details") or vuln_data.get("description"),
                        cvss_score=cvss_score,
                        cvss_vector=vuln_data.get("cvss_vector"),
                        cvss_severity=severity,
                        published_date=vuln_data.get("published"),
                        modified_date=vuln_data.get("modified"),
                        sources=[vuln_data.get("source", "unknown")],
                        raw_data=vuln_data,
                    )
                    db.add(vulnerability)
                    await db.flush()
                    
                    # Get EPSS score
                    epss_data = await vuln_intel_service.get_epss_score(cve_id)
                    if epss_data:
                        vulnerability.epss_score = epss_data.get("epss_score")
                        vulnerability.epss_percentile = epss_data.get("percentile")
                        vulnerability.epss_date = epss_data.get("date")
                
                # Create affect record
                affect = VulnerabilityAffect(
                    vulnerability_id=vulnerability.id,
                    component_id=component.id,
                    purl=component.purl,
                    purl_type=component.purl_type,
                    purl_namespace=component.purl_namespace,
                    purl_name=component.purl_name,
                    version_constraint=vuln_data.get("affected_versions", [0]) if vuln_data.get("affected_versions") else None,
                    affected_versions=vuln_data.get("affected_versions", []),
                    fixed_versions=vuln_data.get("fixed_versions", []),
                    is_reachable=component.is_reachable,
                )
                db.add(affect)
                
                # Create scan vulnerability record
                scan_vuln = ScanVulnerability(
                    scan_id=scan.id,
                    vulnerability_id=vulnerability.id,
                    component_id=component.id,
                    cve_id=cve_id,
                    cvss_score=vulnerability.cvss_score,
                    cvss_severity=vulnerability.cvss_severity.value if vulnerability.cvss_severity else None,
                    epss_score=vulnerability.epss_score,
                    is_reachable=component.is_reachable,
                    exploit_available=vulnerability.exploit_available,
                    exploit_in_kev=vulnerability.exploit_in_kev,
                    fixed_versions=vuln_data.get("fixed_versions", [0]) if vuln_data.get("fixed_versions") else None,
                )
                db.add(scan_vuln)
                
                # Link to graph
                sbom_graph_service.link_vulnerability_to_component(
                    str(component.id),
                    cve_id,
                    is_reachable=component.is_reachable,
                    reachability_confidence=1.0
                )
                
                total_vulns += 1
                if vulnerability.cvss_severity:
                    severity_counts[vulnerability.cvss_severity.value] += 1
        
        # Finalize scan
        scan.status = ScanStatus.COMPLETED
        scan.completed_at = datetime.utcnow()
        scan.progress_percent = 100
        scan.vulnerabilities_found = total_vulns
        scan.critical_count = severity_counts["CRITICAL"]
        scan.high_count = severity_counts["HIGH"]
        scan.medium_count = severity_counts["MEDIUM"]
        scan.low_count = severity_counts["LOW"]
        
        if scan.started_at and scan.completed_at:
            scan.duration_seconds = int((scan.completed_at - scan.started_at).total_seconds())
        
        await db.commit()
        
    except Exception as e:
        logger.exception(f"Error scanning vulnerabilities: {e}")
        scan.status = ScanStatus.FAILED
        scan.error_message = str(e)
        await db.commit()
        raise


async def _mark_sbom_failed(sbom_id: str, error_message: str):
    """Mark SBOM as failed."""
    from sqlalchemy.ext.asyncio import AsyncSession
    from app.db.base import AsyncSessionLocal
    from app.models.sbom import SBOM, SBOMStatus
    from sqlalchemy import select
    
    async with AsyncSessionLocal() as db:
        result = await db.execute(select(SBOM).where(SBOM.id == sbom_id))
        sbom = result.scalar_one_or_none()
        
        if sbom:
            sbom.status = SBOMStatus.FAILED
            sbom.processing_errors = sbom.processing_errors or []
            sbom.processing_errors.append(error_message)
            await db.commit()


@app.task
def sync_vulnerability_feeds():
    """Sync vulnerability feeds (NVD, OSV, KEV)."""
    import asyncio
    asyncio.run(_sync_vulnerability_feeds_async())


async def _sync_vulnerability_feeds_async():
    """Async vulnerability feed sync."""
    from app.services.vuln_intelligence import vuln_intel_service
    from app.models.vulnerability import Vulnerability
    from sqlalchemy.ext.asyncio import AsyncSession
    from app.db.base import AsyncSessionLocal
    
    logger.info("Starting vulnerability feed sync")
    
    # Fetch KEV catalog
    kev_entries = await vuln_intel_service.fetch_kev_catalog()
    logger.info(f"Fetched {len(kev_entries)} KEV entries")
    
    async with AsyncSessionLocal() as db:
        for entry in kev_entries:
            cve_id = entry.get("cve_id")
            if not cve_id:
                continue
            
            # Update vulnerability record
            from sqlalchemy import select
            result = await db.execute(
                select(Vulnerability).where(Vulnerability.cve_id == cve_id)
            )
            vuln = result.scalar_one_or_none()
            
            if vuln:
                vuln.exploit_in_kev = True
                vuln.exploit_available = True
                vuln.exploit_maturity = "active"
        
        await db.commit()
    
    logger.info("Vulnerability feed sync completed")


@app.task
def cleanup_old_scans(days: int = 30):
    """Clean up old scan records."""
    logger.info(f"Cleaning up scans older than {days} days")
    # TODO: Implement cleanup logic


@app.task
def generate_weekly_reports():
    """Generate weekly security reports."""
    logger.info("Generating weekly reports")
    # TODO: Implement report generation
