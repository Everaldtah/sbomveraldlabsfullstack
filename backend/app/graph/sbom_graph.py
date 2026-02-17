"""Graph operations for SBOM dependency analysis."""

import logging
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID

from app.graph.client import neo4j_client

logger = logging.getLogger(__name__)


class SBOMGraphService:
    """Service for SBOM graph operations in Neo4j."""
    
    def __init__(self):
        self.client = neo4j_client
    
    # =========================================================================
    # Schema Creation
    # =========================================================================
    
    def initialize_schema(self) -> None:
        """Create constraints and indexes for SBOM graph."""
        constraints = [
            # Unique constraints
            "CREATE CONSTRAINT sbom_id IF NOT EXISTS FOR (s:SBOM) REQUIRE s.id IS UNIQUE",
            "CREATE CONSTRAINT component_id IF NOT EXISTS FOR (c:Component) REQUIRE c.id IS UNIQUE",
            "CREATE CONSTRAINT vulnerability_id IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.cve_id IS UNIQUE",
            "CREATE CONSTRAINT package_purl IF NOT EXISTS FOR (p:Package) REQUIRE p.purl IS UNIQUE",
            
            # Indexes
            "CREATE INDEX sbom_project IF NOT EXISTS FOR (s:SBOM) ON (s.project_id)",
            "CREATE INDEX component_purl IF NOT EXISTS FOR (c:Component) ON (c.purl)",
            "CREATE INDEX component_sbom IF NOT EXISTS FOR (c:Component) ON (c.sbom_id)",
            "CREATE INDEX vuln_severity IF NOT EXISTS FOR (v:Vulnerability) ON (v.severity)",
            "CREATE INDEX vuln_epss IF NOT EXISTS FOR (v:Vulnerability) ON (v.epss_score)",
        ]
        
        for constraint in constraints:
            try:
                self.client.run_write_query(constraint)
                logger.debug(f"Created constraint/index: {constraint}")
            except Exception as e:
                logger.warning(f"Constraint/index may already exist: {e}")
    
    # =========================================================================
    # SBOM Import
    # =========================================================================
    
    def create_sbom_node(self, sbom_data: Dict[str, Any]) -> None:
        """Create SBOM node in graph."""
        query = """
        MERGE (s:SBOM {id: $id})
        SET s.project_id = $project_id,
            s.name = $name,
            s.version = $version,
            s.format = $format,
            s.created_at = datetime($created_at),
            s.risk_score = $risk_score,
            s.component_count = $component_count
        """
        self.client.run_write_query(query, sbom_data)
    
    def create_component_node(self, component: Dict[str, Any]) -> None:
        """Create component node and link to SBOM."""
        query = """
        MATCH (s:SBOM {id: $sbom_id})
        MERGE (c:Component {id: $id})
        SET c.sbom_id = $sbom_id,
            c.bom_ref = $bom_ref,
            c.name = $name,
            c.version = $version,
            c.purl = $purl,
            c.purl_type = $purl_type,
            c.purl_namespace = $purl_namespace,
            c.purl_name = $purl_name,
            c.type = $component_type,
            c.is_entry_point = $is_entry_point,
            c.is_reachable = $is_reachable
        MERGE (s)-[:CONTAINS]->(c)
        """
        
        # Also create Package node for cross-SBOM linking
        if component.get("purl"):
            pkg_query = """
            MERGE (p:Package {purl: $purl})
            SET p.name = $purl_name,
                p.type = $purl_type,
                p.namespace = $purl_namespace
            WITH p
            MATCH (c:Component {id: $id})
            MERGE (c)-[:INSTANCE_OF]->(p)
            """
            self.client.run_write_query(pkg_query, component)
        
        self.client.run_write_query(query, component)
    
    def create_dependency_relationship(
        self,
        sbom_id: str,
        source_ref: str,
        target_ref: str,
        dependency_type: str = "direct",
        depth: int = 1
    ) -> None:
        """Create DEPENDS_ON relationship between components."""
        query = """
        MATCH (s:SBOM {id: $sbom_id})-[:CONTAINS]->(source:Component {bom_ref: $source_ref})
        MATCH (s)-[:CONTAINS]->(target:Component {bom_ref: $target_ref})
        MERGE (source)-[d:DEPENDS_ON]->(target)
        SET d.type = $dependency_type,
            d.depth = $depth,
            d.sbom_id = $sbom_id
        """
        params = {
            "sbom_id": sbom_id,
            "source_ref": source_ref,
            "target_ref": target_ref,
            "dependency_type": dependency_type,
            "depth": depth
        }
        self.client.run_write_query(query, params)
    
    # =========================================================================
    # Vulnerability Graph
    # =========================================================================
    
    def create_vulnerability_node(self, vuln_data: Dict[str, Any]) -> None:
        """Create vulnerability node."""
        query = """
        MERGE (v:Vulnerability {cve_id: $cve_id})
        SET v.cvss_score = $cvss_score,
            v.cvss_severity = $cvss_severity,
            v.epss_score = $epss_score,
            v.exploit_available = $exploit_available,
            v.in_kev = $in_kev,
            v.published_date = datetime($published_date),
            v.description = $description
        """
        self.client.run_write_query(query, vuln_data)
    
    def link_vulnerability_to_component(
        self,
        component_id: str,
        cve_id: str,
        is_reachable: bool = True,
        reachability_confidence: float = 1.0
    ) -> None:
        """Create AFFECTED_BY relationship."""
        query = """
        MATCH (c:Component {id: $component_id})
        MATCH (v:Vulnerability {cve_id: $cve_id})
        MERGE (c)-[a:AFFECTED_BY]->(v)
        SET a.is_reachable = $is_reachable,
            a.reachability_confidence = $reachability_confidence,
            a.discovered_at = datetime()
        """
        params = {
            "component_id": component_id,
            "cve_id": cve_id,
            "is_reachable": is_reachable,
            "reachability_confidence": reachability_confidence
        }
        self.client.run_write_query(query, params)
    
    # =========================================================================
    # Graph Queries
    # =========================================================================
    
    def get_dependency_graph(self, sbom_id: str, max_depth: int = 10) -> Dict[str, Any]:
        """Get full dependency graph for an SBOM."""
        query = """
        MATCH (s:SBOM {id: $sbom_id})-[:CONTAINS]->(c:Component)
        OPTIONAL MATCH (c)-[d:DEPENDS_ON*1..$max_depth]->(dep:Component)
        WHERE dep.sbom_id = $sbom_id
        WITH c, collect(DISTINCT dep) as dependencies
        OPTIONAL MATCH (c)-[:AFFECTED_BY]->(v:Vulnerability)
        WITH c, dependencies, collect(DISTINCT v) as vulnerabilities
        RETURN {
            component: c,
            dependencies: dependencies,
            vulnerabilities: vulnerabilities
        } as graph_data
        """
        params = {"sbom_id": sbom_id, "max_depth": max_depth}
        results = self.client.run_query(query, params)
        return {"nodes": results, "sbom_id": sbom_id}
    
    def find_transitive_vulnerabilities(
        self,
        sbom_id: str,
        min_severity: str = "HIGH"
    ) -> List[Dict[str, Any]]:
        """Find vulnerabilities in transitive dependencies."""
        query = """
        MATCH (s:SBOM {id: $sbom_id})-[:CONTAINS]->(entry:Component {is_entry_point: true})
        MATCH (entry)-[:DEPENDS_ON*1..10]->(transitive:Component)
        MATCH (transitive)-[:AFFECTED_BY]->(v:Vulnerability)
        WHERE v.cvss_severity >= $min_severity
        RETURN DISTINCT {
            entry_point: entry.name,
            component: transitive.name,
            component_purl: transitive.purl,
            cve_id: v.cve_id,
            severity: v.cvss_severity,
            cvss_score: v.cvss_score,
            epss_score: v.epss_score,
            dependency_depth: length(shortestPath(
                (entry)-[:DEPENDS_ON*]->(transitive)
            ))
        } as result
        ORDER BY v.cvss_score DESC, v.epss_score DESC
        """
        params = {"sbom_id": sbom_id, "min_severity": min_severity}
        results = self.client.run_query(query, params)
        return [r["result"] for r in results]
    
    def identify_choke_points(self, sbom_id: str, min_dependents: int = 5) -> List[Dict[str, Any]]:
        """Identify high-risk choke point dependencies."""
        query = """
        MATCH (s:SBOM {id: $sbom_id})-[:CONTAINS]->(c:Component)
        MATCH (c)<-[d:DEPENDS_ON]-(dependent:Component)
        WHERE dependent.sbom_id = $sbom_id
        WITH c, count(DISTINCT dependent) as dependent_count
        WHERE dependent_count >= $min_dependents
        OPTIONAL MATCH (c)-[:AFFECTED_BY]->(v:Vulnerability)
        RETURN {
            component: c.name,
            purl: c.purl,
            dependent_count: dependent_count,
            vulnerability_count: count(v),
            max_cvss: max(v.cvss_score),
            is_choke_point: dependent_count >= $min_dependents
        } as result
        ORDER BY dependent_count DESC, max_cvss DESC
        """
        params = {"sbom_id": sbom_id, "min_dependents": min_dependents}
        results = self.client.run_query(query, params)
        return [r["result"] for r in results]
    
    def analyze_reachability(
        self,
        sbom_id: str,
        cve_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Analyze vulnerability reachability from entry points."""
        query = """
        MATCH (s:SBOM {id: $sbom_id})-[:CONTAINS]->(entry:Component {is_entry_point: true})
        MATCH path = (entry)-[:DEPENDS_ON*0..20]->(vuln_comp:Component)
        WHERE vuln_comp.sbom_id = $sbom_id
        """
        
        if cve_id:
            query += " MATCH (vuln_comp)-[:AFFECTED_BY]->(v:Vulnerability {cve_id: $cve_id})"
        else:
            query += " MATCH (vuln_comp)-[:AFFECTED_BY]->(v:Vulnerability)"
        
        query += """
        WITH entry, vuln_comp, v, path,
             length(path) as path_length
        RETURN {
            entry_point: entry.name,
            vulnerable_component: vuln_comp.name,
            cve_id: v.cve_id,
            severity: v.cvss_severity,
            path_length: path_length,
            is_reachable: path_length > 0,
            dependency_chain: [n in nodes(path) | n.name]
        } as result
        ORDER BY v.cvss_score DESC, path_length ASC
        """
        
        params = {"sbom_id": sbom_id}
        if cve_id:
            params["cve_id"] = cve_id
            
        results = self.client.run_query(query, params)
        return [r["result"] for r in results]
    
    def get_risk_score(self, sbom_id: str) -> Dict[str, Any]:
        """Calculate comprehensive risk score for SBOM."""
        query = """
        MATCH (s:SBOM {id: $sbom_id})-[:CONTAINS]->(c:Component)
        OPTIONAL MATCH (c)-[:AFFECTED_BY]->(v:Vulnerability)
        WITH s, c, v
        WITH s,
             count(DISTINCT c) as total_components,
             count(DISTINCT CASE WHEN v IS NOT NULL THEN c END) as affected_components,
             count(DISTINCT v) as total_vulnerabilities,
             count(DISTINCT CASE WHEN v.cvss_severity = 'CRITICAL' THEN v END) as critical_count,
             count(DISTINCT CASE WHEN v.cvss_severity = 'HIGH' THEN v END) as high_count,
             count(DISTINCT CASE WHEN v.cvss_severity = 'MEDIUM' THEN v END) as medium_count,
             count(DISTINCT CASE WHEN v.cvss_severity = 'LOW' THEN v END) as low_count,
             avg(v.cvss_score) as avg_cvss,
             max(v.cvss_score) as max_cvss,
             avg(v.epss_score) as avg_epss,
             count(DISTINCT CASE WHEN v.in_kev = true THEN v END) as kev_count,
             count(DISTINCT CASE WHEN v.exploit_available = true THEN v END) as exploit_count
        RETURN {
            sbom_id: s.id,
            total_components: total_components,
            affected_components: affected_components,
            vulnerability_exposure_rate: CASE 
                WHEN total_components > 0 
                THEN round(100.0 * affected_components / total_components, 2)
                ELSE 0 
            END,
            total_vulnerabilities: total_vulnerabilities,
            critical_count: critical_count,
            high_count: high_count,
            medium_count: medium_count,
            low_count: low_count,
            avg_cvss: round(avg_cvss, 2),
            max_cvss: max_cvss,
            avg_epss: round(avg_epss, 4),
            kev_count: kev_count,
            exploit_count: exploit_count,
            risk_score: CASE
                WHEN critical_count > 0 THEN 90 + (critical_count * 2)
                WHEN high_count > 5 THEN 80 + high_count
                WHEN high_count > 0 THEN 70 + high_count
                WHEN medium_count > 10 THEN 60
                WHEN medium_count > 0 THEN 40 + medium_count
                WHEN low_count > 0 THEN 20 + low_count
                ELSE 0
            END
        } as risk_data
        """
        results = self.client.run_query(query, {"sbom_id": sbom_id})
        return results[0]["risk_data"] if results else {}
    
    def find_similar_sboms(self, sbom_id: str, threshold: float = 0.8) -> List[Dict[str, Any]]:
        """Find SBOMs with similar dependency profiles."""
        query = """
        MATCH (s1:SBOM {id: $sbom_id})-[:CONTAINS]->(c1:Component)-[:INSTANCE_OF]->(p:Package)
        WITH s1, collect(DISTINCT p.purl) as packages1
        MATCH (s2:SBOM)-[:CONTAINS]->(c2:Component)-[:INSTANCE_OF]->(p2:Package)
        WHERE s2.id <> $sbom_id
        WITH s1, packages1, s2, collect(DISTINCT p2.purl) as packages2
        WITH s2, packages1, packages2,
             size(apoc.coll.intersection(packages1, packages2)) as common,
             size(apoc.coll.union(packages1, packages2)) as total
        WITH s2, common, total, CASE WHEN total > 0 THEN 1.0 * common / total ELSE 0 END as similarity
        WHERE similarity >= $threshold
        RETURN {
            sbom_id: s2.id,
            sbom_name: s2.name,
            similarity_score: round(similarity, 3),
            common_packages: common,
            total_unique_packages: total
        } as result
        ORDER BY similarity DESC
        LIMIT 10
        """
        results = self.client.run_query(query, {"sbom_id": sbom_id, "threshold": threshold})
        return [r["result"] for r in results]
    
    # =========================================================================
    # Cleanup
    # =========================================================================
    
    def delete_sbom_graph(self, sbom_id: str) -> None:
        """Delete all graph data for an SBOM."""
        query = """
        MATCH (s:SBOM {id: $sbom_id})
        OPTIONAL MATCH (s)-[:CONTAINS]->(c:Component)
        OPTIONAL MATCH (c)-[r]-()
        DELETE r, c, s
        """
        self.client.run_write_query(query, {"sbom_id": sbom_id})


# Service instance
sbom_graph_service = SBOMGraphService()
