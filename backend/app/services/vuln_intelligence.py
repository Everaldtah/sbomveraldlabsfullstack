"""Vulnerability intelligence service for OSV, NVD, and KEV integration."""

import asyncio
import logging
from typing import Any, Dict, List, Optional
from datetime import datetime, timedelta

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)


class VulnerabilityIntelligenceService:
    """Service for fetching vulnerability intelligence from multiple sources."""
    
    def __init__(self):
        self.osv_client = httpx.AsyncClient(
            base_url=settings.OSV_API_URL,
            timeout=30.0,
        )
        self.nvd_client = httpx.AsyncClient(
            base_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            timeout=30.0,
            headers={"apiKey": settings.NVD_API_KEY} if settings.NVD_API_KEY else {},
        )
        self.epss_client = httpx.AsyncClient(
            base_url=settings.EPSS_API_URL,
            timeout=30.0,
        )
    
    async def lookup_vulnerabilities(
        self,
        purl: str,
        version: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Look up vulnerabilities for a package using OSV."""
        try:
            payload = {"package": {"purl": purl}}
            if version:
                payload["version"] = version
            
            response = await self.osv_client.post("/query", json=payload)
            response.raise_for_status()
            data = response.json()
            
            vulnerabilities = []
            for vuln in data.get("vulns", []):
                vulnerabilities.append(self._normalize_osv_vulnerability(vuln))
            
            return vulnerabilities
        except httpx.HTTPError as e:
            logger.warning(f"OSV lookup failed for {purl}: {e}")
            return []
    
    async def lookup_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Look up CVE details from NVD."""
        try:
            response = await self.nvd_client.get("", params={"cveId": cve_id})
            response.raise_for_status()
            data = response.json()
            
            vulnerabilities = data.get("vulnerabilities", [])
            if not vulnerabilities:
                return None
            
            return self._normalize_nvd_vulnerability(vulnerabilities[0])
        except httpx.HTTPError as e:
            logger.warning(f"NVD lookup failed for {cve_id}: {e}")
            return None
    
    async def get_epss_score(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Get EPSS score for a CVE."""
        try:
            response = await self.epss_client.get("", params={"cve": cve_id})
            response.raise_for_status()
            data = response.json()
            
            if data.get("data"):
                epss_data = data["data"][0]
                return {
                    "cve_id": cve_id,
                    "epss_score": float(epss_data.get("epss", 0)),
                    "percentile": float(epss_data.get("percentile", 0)),
                    "date": epss_data.get("date"),
                }
            return None
        except httpx.HTTPError as e:
            logger.warning(f"EPSS lookup failed for {cve_id}: {e}")
            return None
    
    async def batch_lookup_epss(self, cve_ids: List[str]) -> Dict[str, Dict[str, Any]]:
        """Get EPSS scores for multiple CVEs."""
        results = {}
        # EPSS API supports batch queries
        try:
            cve_param = ",".join(cve_ids)
            response = await self.epss_client.get("", params={"cve": cve_param})
            response.raise_for_status()
            data = response.json()
            
            for item in data.get("data", []):
                cve_id = item.get("cve")
                results[cve_id] = {
                    "epss_score": float(item.get("epss", 0)),
                    "percentile": float(item.get("percentile", 0)),
                    "date": item.get("date"),
                }
        except httpx.HTTPError as e:
            logger.warning(f"EPSS batch lookup failed: {e}")
        
        return results
    
    async def fetch_kev_catalog(self) -> List[Dict[str, Any]]:
        """Fetch CISA KEV (Known Exploited Vulnerabilities) catalog."""
        try:
            response = await httpx.get(
                "https://api.cisa.gov/known-exploited-vulnerabilities/catalog",
                timeout=60.0
            )
            response.raise_for_status()
            data = response.json()
            
            kev_entries = []
            for vuln in data.get("vulnerabilities", []):
                kev_entries.append({
                    "cve_id": vuln.get("cveID"),
                    "vendor": vuln.get("vendorProject"),
                    "product": vuln.get("product"),
                    "vulnerability_name": vuln.get("vulnerabilityName"),
                    "date_added": vuln.get("dateAdded"),
                    "due_date": vuln.get("dueDate"),
                    "required_action": vuln.get("requiredAction"),
                })
            
            return kev_entries
        except httpx.HTTPError as e:
            logger.warning(f"KEV catalog fetch failed: {e}")
            return []
    
    def _normalize_osv_vulnerability(self, vuln: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize OSV vulnerability to common format."""
        # Extract aliases (CVE IDs)
        aliases = vuln.get("aliases", [])
        cve_id = None
        for alias in aliases:
            if alias.startswith("CVE-"):
                cve_id = alias
                break
        
        # Extract severity
        severity = vuln.get("severity", [])
        cvss_score = None
        cvss_vector = None
        for sev in severity:
            if sev.get("type") == "CVSS_V3":
                score_data = sev.get("score", {})
                cvss_score = score_data.get("baseScore")
                cvss_vector = score_data.get("vectorString")
        
        # Extract affected versions
        affected = vuln.get("affected", [])
        affected_versions = []
        fixed_versions = []
        for aff in affected:
            for rng in aff.get("ranges", []):
                if rng.get("type") == "ECOSYSTEM":
                    for event in rng.get("events", []):
                        if "introduced" in event:
                            affected_versions.append(event["introduced"])
                        if "fixed" in event:
                            fixed_versions.append(event["fixed"])
        
        return {
            "id": vuln.get("id"),
            "cve_id": cve_id,
            "aliases": aliases,
            "summary": vuln.get("summary"),
            "details": vuln.get("details"),
            "published": vuln.get("published"),
            "modified": vuln.get("modified"),
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "affected_versions": affected_versions,
            "fixed_versions": fixed_versions,
            "references": vuln.get("references", []),
            "source": "osv",
        }
    
    def _normalize_nvd_vulnerability(self, vuln: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize NVD vulnerability to common format."""
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "")
        
        # Extract description
        descriptions = cve.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break
        
        # Extract metrics
        metrics = cve.get("metrics", {})
        cvss_data = None
        
        # Prefer CVSS v3.1, fallback to v3.0, then v2
        if "cvssMetricV31" in metrics:
            cvss_data = metrics["cvssMetricV31"][0].get("cvssData", {})
        elif "cvssMetricV30" in metrics:
            cvss_data = metrics["cvssMetricV30"][0].get("cvssData", {})
        elif "cvssMetricV2" in metrics:
            cvss_data = metrics["cvssMetricV2"][0].get("cvssData", {})
        
        # Extract CPE configurations
        configurations = vuln.get("configurations", [])
        affected_products = []
        for config in configurations:
            for node in config.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    if cpe_match.get("vulnerable"):
                        affected_products.append({
                            "criteria": cpe_match.get("criteria"),
                            "version_start": cpe_match.get("versionStartIncluding"),
                            "version_end": cpe_match.get("versionEndExcluding"),
                        })
        
        # Extract references
        references = cve.get("references", [])
        ref_list = [
            {
                "url": ref.get("url"),
                "source": ref.get("source"),
                "tags": ref.get("tags", []),
            }
            for ref in references
        ]
        
        return {
            "id": cve_id,
            "cve_id": cve_id,
            "description": description,
            "published": cve.get("published"),
            "modified": cve.get("lastModified"),
            "cvss_score": cvss_data.get("baseScore") if cvss_data else None,
            "cvss_vector": cvss_data.get("vectorString") if cvss_data else None,
            "cvss_version": cvss_data.get("version") if cvss_data else None,
            "severity": cvss_data.get("baseSeverity") if cvss_data else None,
            "affected_products": affected_products,
            "references": ref_list,
            "source": "nvd",
        }
    
    async def close(self):
        """Close HTTP clients."""
        await self.osv_client.aclose()
        await self.nvd_client.aclose()
        await self.epss_client.aclose()


# Service instance
vuln_intel_service = VulnerabilityIntelligenceService()
