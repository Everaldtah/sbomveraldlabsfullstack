"""Graph API endpoints for dependency visualization."""

import logging
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.graph.sbom_graph import sbom_graph_service

logger = logging.getLogger(__name__)
router = APIRouter()


# ============================================================================
# Schemas
# ============================================================================

class GraphNode(BaseModel):
    """Graph node representation."""
    id: str
    label: str
    type: str  # sbom, component, vulnerability, package
    properties: dict = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """Graph edge representation."""
    source: str
    target: str
    type: str  # CONTAINS, DEPENDS_ON, AFFECTED_BY, INSTANCE_OF
    properties: dict = Field(default_factory=dict)


class GraphData(BaseModel):
    """Complete graph data."""
    nodes: List[GraphNode]
    edges: List[GraphEdge]


class DependencyPath(BaseModel):
    """Dependency path from entry point."""
    entry_point: str
    vulnerable_component: str
    cve_id: str
    severity: str
    path_length: int
    is_reachable: bool
    dependency_chain: List[str]


class ChokePoint(BaseModel):
    """High-risk choke point dependency."""
    component: str
    purl: str
    dependent_count: int
    vulnerability_count: int
    max_cvss: Optional[float]
    is_choke_point: bool


class RiskScore(BaseModel):
    """Risk score breakdown."""
    sbom_id: str
    total_components: int
    affected_components: int
    vulnerability_exposure_rate: float
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    avg_cvss: Optional[float]
    max_cvss: Optional[float]
    avg_epss: Optional[float]
    kev_count: int
    exploit_count: int
    risk_score: int


class TransitiveVulnerability(BaseModel):
    """Vulnerability in transitive dependency."""
    entry_point: str
    component: str
    component_purl: str
    cve_id: str
    severity: str
    cvss_score: Optional[float]
    epss_score: Optional[float]
    dependency_depth: int


# ============================================================================
# Endpoints
# ============================================================================

@router.get("/sbom/{sbom_id}", response_model=GraphData)
async def get_dependency_graph(
    sbom_id: UUID,
    max_depth: int = Query(10, ge=1, le=20),
    include_vulnerabilities: bool = True
):
    """
    Get the complete dependency graph for an SBOM.
    
    Returns nodes (components, vulnerabilities) and edges (dependencies,
    vulnerability affects) for visualization.
    """
    try:
        graph_data = sbom_graph_service.get_dependency_graph(
            str(sbom_id),
            max_depth=max_depth
        )
        
        # Transform to visualization format
        nodes = []
        edges = []
        
        for item in graph_data.get("nodes", []):
            component = item.get("component", {})
            vulns = item.get("vulnerabilities", [])
            
            # Add component node
            nodes.append(GraphNode(
                id=component.get("id", ""),
                label=component.get("name", "Unknown"),
                type="component",
                properties={
                    "version": component.get("version"),
                    "purl": component.get("purl"),
                    "is_entry_point": component.get("is_entry_point", False),
                    "is_reachable": component.get("is_reachable", True),
                }
            ))
            
            # Add vulnerability nodes if requested
            if include_vulnerabilities:
                for vuln in vulns:
                    vuln_id = vuln.get("cve_id", "")
                    nodes.append(GraphNode(
                        id=vuln_id,
                        label=vuln_id,
                        type="vulnerability",
                        properties={
                            "cvss_score": vuln.get("cvss_score"),
                            "severity": vuln.get("cvss_severity"),
                            "epss_score": vuln.get("epss_score"),
                        }
                    ))
                    edges.append(GraphEdge(
                        source=component.get("id", ""),
                        target=vuln_id,
                        type="AFFECTED_BY",
                        properties={}
                    ))
            
            # Add dependency edges
            for dep in item.get("dependencies", []):
                edges.append(GraphEdge(
                    source=component.get("id", ""),
                    target=dep.get("id", ""),
                    type="DEPENDS_ON",
                    properties={"depth": 1}
                ))
        
        return GraphData(nodes=nodes, edges=edges)
    
    except Exception as e:
        logger.exception("Error fetching dependency graph")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch graph: {str(e)}"
        )


@router.get("/sbom/{sbom_id}/transitive", response_model=List[TransitiveVulnerability])
async def get_transitive_vulnerabilities(
    sbom_id: UUID,
    min_severity: str = Query("HIGH", enum=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
):
    """
    Find vulnerabilities in transitive dependencies.
    
    Identifies vulnerabilities that are not direct dependencies but are
    reachable through the dependency tree.
    """
    try:
        results = sbom_graph_service.find_transitive_vulnerabilities(
            str(sbom_id),
            min_severity=min_severity
        )
        return [TransitiveVulnerability(**r) for r in results]
    except Exception as e:
        logger.exception("Error finding transitive vulnerabilities")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis failed: {str(e)}"
        )


@router.get("/sbom/{sbom_id}/choke-points", response_model=List[ChokePoint])
async def get_choke_points(
    sbom_id: UUID,
    min_dependents: int = Query(5, ge=2, le=100)
):
    """
    Identify high-risk choke point dependencies.
    
    Choke points are components that many other components depend on.
    Vulnerabilities in these components have amplified impact.
    """
    try:
        results = sbom_graph_service.identify_choke_points(
            str(sbom_id),
            min_dependents=min_dependents
        )
        return [ChokePoint(**r) for r in results]
    except Exception as e:
        logger.exception("Error identifying choke points")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis failed: {str(e)}"
        )


@router.get("/sbom/{sbom_id}/reachability", response_model=List[DependencyPath])
async def analyze_reachability(
    sbom_id: UUID,
    cve_id: Optional[str] = Query(None, description="Filter by specific CVE")
):
    """
    Analyze vulnerability reachability from entry points.
    
    Determines if vulnerable code is actually reachable from application
    entry points through the call graph.
    """
    try:
        results = sbom_graph_service.analyze_reachability(
            str(sbom_id),
            cve_id=cve_id
        )
        return [DependencyPath(**r) for r in results]
    except Exception as e:
        logger.exception("Error analyzing reachability")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis failed: {str(e)}"
        )


@router.get("/sbom/{sbom_id}/risk-score", response_model=RiskScore)
async def get_risk_score(
    sbom_id: UUID
):
    """
    Calculate comprehensive risk score for an SBOM.
    
    Combines vulnerability counts, severity, EPSS scores, and exploit
    availability into a single risk score (0-100).
    """
    try:
        result = sbom_graph_service.get_risk_score(str(sbom_id))
        if not result:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="SBOM not found in graph database"
            )
        return RiskScore(**result)
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Error calculating risk score")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Risk calculation failed: {str(e)}"
        )


@router.get("/sbom/{sbom_id}/similar", response_model=List[dict])
async def find_similar_sboms(
    sbom_id: UUID,
    threshold: float = Query(0.8, ge=0.0, le=1.0)
):
    """
    Find SBOMs with similar dependency profiles.
    
    Uses Jaccard similarity on package sets to find projects
    with similar dependencies.
    """
    try:
        results = sbom_graph_service.find_similar_sboms(
            str(sbom_id),
            threshold=threshold
        )
        return results
    except Exception as e:
        logger.exception("Error finding similar SBOMs")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Similarity search failed: {str(e)}"
        )


@router.post("/query")
async def execute_graph_query(
    query: str,
    parameters: Optional[dict] = None
):
    """
    Execute a custom Cypher query (admin only).
    
    WARNING: This is a powerful endpoint that allows arbitrary
    graph queries. Should be restricted to admin users.
    """
    # TODO: Add admin authentication
    # For now, restrict to read-only queries
    if any(keyword in query.upper() for keyword in ["CREATE", "DELETE", "SET", "REMOVE", "MERGE"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Write operations not allowed through this endpoint"
        )
    
    try:
        results = sbom_graph_service.client.run_query(query, parameters or {})
        return {"results": results}
    except Exception as e:
        logger.exception("Error executing graph query")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Query failed: {str(e)}"
        )
