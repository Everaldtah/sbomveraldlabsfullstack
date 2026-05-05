"""SBOM parsing service for CycloneDX and SPDX formats."""

import json
import logging
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

from app.models.sbom import SBOMFormat

logger = logging.getLogger(__name__)


class SBOMParserService:
    """Service for parsing SBOM files in various formats."""
    
    def detect_format(self, content: bytes, filename: str) -> Dict[str, Any]:
        """Detect SBOM format from content and filename."""
        # Check filename extension
        lower_name = filename.lower()
        
        is_json = lower_name.endswith('.json') or content.strip().startswith(b'{')
        is_xml = lower_name.endswith('.xml') or content.strip().startswith(b'<')
        
        if is_json:
            return self._detect_json_format(content)
        elif is_xml:
            return self._detect_xml_format(content)
        else:
            # Try to detect from content
            try:
                json.loads(content)
                return self._detect_json_format(content)
            except Exception as e:  # SECURITY: Specific exception handling
                pass
            
            raise ValueError("Unable to detect SBOM format")
    
    def _detect_json_format(self, content: bytes) -> Dict[str, Any]:
        """Detect format from JSON content."""
        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON: {e}")
        
        # Check for CycloneDX
        if "bomFormat" in data and data.get("bomFormat") == "CycloneDX":
            return {
                "format": SBOMFormat.CYCLONEDX_JSON,
                "version": data.get("specVersion", "unknown"),
            }
        
        # Check for SPDX
        if "spdxVersion" in data or "SPDXID" in data:
            return {
                "format": SBOMFormat.SPDX_JSON,
                "version": data.get("spdxVersion", "unknown"),
            }
        
        # Check for SWID
        if "softwareIdentity" in data:
            return {
                "format": SBOMFormat.SWID,
                "version": "unknown",
            }
        
        raise ValueError("Unknown JSON SBOM format")
    
    def _detect_xml_format(self, content: bytes) -> Dict[str, Any]:
        """Detect format from XML content."""
        try:
            root = ET.fromstring(content)
        except ET.ParseError as e:
            raise ValueError(f"Invalid XML: {e}")
        
        # Check for CycloneDX
        if "cyclonedx" in root.tag.lower():
            return {
                "format": SBOMFormat.CYCLONEDX_XML,
                "version": root.get("version", "unknown"),
            }
        
        # Check for SPDX
        if "spdx" in root.tag.lower():
            return {
                "format": SBOMFormat.SPDX_TAG_VALUE,
                "version": "unknown",
            }
        
        # Check for SWID
        if "SoftwareIdentity" in root.tag:
            return {
                "format": SBOMFormat.SWID,
                "version": "unknown",
            }
        
        raise ValueError("Unknown XML SBOM format")
    
    def parse(self, content: bytes, format: SBOMFormat) -> Dict[str, Any]:
        """Parse SBOM content based on format."""
        if format in (SBOMFormat.CYCLONEDX_JSON, SBOMFormat.CYCLONEDX_XML):
            return self._parse_cyclonedx(content, format)
        elif format in (SBOMFormat.SPDX_JSON, SBOMFormat.SPDX_TAG_VALUE, SBOMFormat.SPDX_RDF):
            return self._parse_spdx(content, format)
        else:
            raise ValueError(f"Unsupported format: {format}")
    
    def _parse_cyclonedx(self, content: bytes, format: SBOMFormat) -> Dict[str, Any]:
        """Parse CycloneDX SBOM."""
        if format == SBOMFormat.CYCLONEDX_XML:
            return self._parse_cyclonedx_xml(content)
        else:
            return self._parse_cyclonedx_json(content)
    
    def _parse_cyclonedx_json(self, content: bytes) -> Dict[str, Any]:
        """Parse CycloneDX JSON SBOM."""
        data = json.loads(content)
        
        sbom_info = {
            "serial_number": data.get("serialNumber"),
            "version": data.get("version", "1"),
            "metadata": {},
            "components": [],
            "dependencies": [],
        }
        
        # Parse metadata
        metadata = data.get("metadata", {})
        sbom_info["metadata"] = {
            "timestamp": metadata.get("timestamp"),
            "tools": metadata.get("tools", []),
            "authors": metadata.get("authors", []),
        }
        
        # Parse components
        for comp in data.get("components", []):
            component = self._parse_cyclonedx_component(comp)
            sbom_info["components"].append(component)
        
        # Parse dependencies
        for dep in data.get("dependencies", []):
            dependency = {
                "ref": dep.get("ref"),
                "depends_on": dep.get("dependsOn", []),
            }
            sbom_info["dependencies"].append(dependency)
        
        return sbom_info
    
    def _parse_cyclonedx_xml(self, content: bytes) -> Dict[str, Any]:
        """Parse CycloneDX XML SBOM."""
        root = ET.fromstring(content)
        
        sbom_info = {
            "serial_number": root.get("serialNumber"),
            "version": root.get("version", "1"),
            "metadata": {},
            "components": [],
            "dependencies": [],
        }
        
        # Parse components
        for comp_elem in root.findall(".//{https://cyclonedx.org/schema/bom/1.4}component"):
            component = {
                "type": comp_elem.get("type", "library"),
                "bom_ref": comp_elem.findtext("{https://cyclonedx.org/schema/bom/1.4}bom-ref", ""),
                "name": comp_elem.findtext("{https://cyclonedx.org/schema/bom/1.4}name", ""),
                "version": comp_elem.findtext("{https://cyclonedx.org/schema/bom/1.4}version", ""),
                "group": comp_elem.findtext("{https://cyclonedx.org/schema/bom/1.4}group"),
                "purl": comp_elem.findtext("{https://cyclonedx.org/schema/bom/1.4}purl"),
                "description": comp_elem.findtext("{https://cyclonedx.org/schema/bom/1.4}description"),
            }
            sbom_info["components"].append(component)
        
        return sbom_info
    
    def _parse_cyclonedx_component(self, comp: Dict[str, Any]) -> Dict[str, Any]:
        """Parse a CycloneDX component."""
        # Extract hashes
        hashes = {}
        for h in comp.get("hashes", []):
            alg = h.get("alg", "").lower()
            content = h.get("content", "")
            if alg and content:
                hashes[alg] = content
        
        # Extract licenses
        licenses = []
        for lic in comp.get("licenses", []):
            if "license" in lic:
                license_data = lic["license"]
                licenses.append({
                    "id": license_data.get("id"),
                    "name": license_data.get("name"),
                })
        
        # Extract supplier
        supplier = comp.get("supplier", {})
        
        return {
            "type": comp.get("type", "library"),
            "bom_ref": comp.get("bom-ref", ""),
            "name": comp.get("name", ""),
            "version": comp.get("version", ""),
            "group": comp.get("group"),
            "purl": comp.get("purl"),
            "cpe": comp.get("cpe"),
            "description": comp.get("description"),
            "hashes": hashes,
            "licenses": licenses,
            "supplier": supplier,
            "author": comp.get("author"),
            "publisher": comp.get("publisher"),
        }
    
    def _parse_spdx(self, content: bytes, format: SBOMFormat) -> Dict[str, Any]:
        """Parse SPDX SBOM."""
        if format == SBOMFormat.SPDX_JSON:
            return self._parse_spdx_json(content)
        else:
            # TODO: Implement tag-value and RDF parsing
            raise ValueError(f"SPDX format {format} not yet supported")
    
    def _parse_spdx_json(self, content: bytes) -> Dict[str, Any]:
        """Parse SPDX JSON SBOM."""
        data = json.loads(content)
        
        sbom_info = {
            "spdx_version": data.get("spdxVersion"),
            "spdx_id": data.get("SPDXID"),
            "name": data.get("name"),
            "document_namespace": data.get("documentNamespace"),
            "creation_info": data.get("creationInfo", {}),
            "components": [],
            "dependencies": [],
        }
        
        # Parse packages (components)
        packages = {p.get("SPDXID"): p for p in data.get("packages", [])}
        
        for pkg in data.get("packages", []):
            component = self._parse_spdx_package(pkg)
            sbom_info["components"].append(component)
        
        # Parse relationships (dependencies)
        for rel in data.get("relationships", []):
            if rel.get("relationshipType") == "DEPENDS_ON":
                dependency = {
                    "ref": rel.get("spdxElementId"),
                    "depends_on": [rel.get("relatedSpdxElement")],
                }
                sbom_info["dependencies"].append(dependency)
        
        return sbom_info
    
    def _parse_spdx_package(self, pkg: Dict[str, Any]) -> Dict[str, Any]:
        """Parse an SPDX package."""
        # Extract checksums
        hashes = {}
        for chk in pkg.get("checksums", []):
            alg = chk.get("algorithm", "").lower().replace("_", "")
            value = chk.get("checksumValue", "")
            if alg and value:
                hashes[alg] = value
        
        # Extract licenses
        licenses = []
        concluded = pkg.get("licenseConcluded")
        if concluded and concluded != "NOASSERTION":
            licenses.append({"id": concluded})
        
        declared = pkg.get("licenseDeclared")
        if declared and declared != "NOASSERTION":
            licenses.append({"id": declared})
        
        # Extract external refs (purl, cpe)
        purl = None
        cpe = None
        for ref in pkg.get("externalRefs", []):
            ref_type = ref.get("referenceType")
            if ref_type == "purl":
                purl = ref.get("referenceLocator")
            elif ref_type == "cpe23Type":
                cpe = ref.get("referenceLocator")
        
        return {
            "type": "library",
            "bom_ref": pkg.get("SPDXID", ""),
            "name": pkg.get("name", ""),
            "version": pkg.get("versionInfo", ""),
            "group": pkg.get("originator", "").replace("Organization: ", ""),
            "purl": purl,
            "cpe": cpe,
            "description": pkg.get("description", ""),
            "download_url": pkg.get("downloadLocation"),
            "hashes": hashes,
            "licenses": licenses,
            "supplier": {"name": pkg.get("supplier", "").replace("Organization: ", "")},
            "files_analyzed": pkg.get("filesAnalyzed", False),
        }
    
    def extract_purl_components(self, purl: str) -> Dict[str, Optional[str]]:
        """Extract components from a Package URL."""
        if not purl:
            return {"type": None, "namespace": None, "name": None, "version": None}
        
        # Basic PURL parsing: pkg:type/namespace/name@version?qualifiers#subpath
        try:
            # Remove 'pkg:' prefix
            purl = purl.replace("pkg:", "", 1)
            
            # Split type
            type_part, rest = purl.split("/", 1)
            
            # Extract version
            version = None
            if "@" in rest:
                rest, version = rest.rsplit("@", 1)
            
            # Split namespace and name
            parts = rest.rsplit("/", 1)
            if len(parts) == 2:
                namespace, name = parts
            else:
                namespace = None
                name = parts[0]
            
            return {
                "type": type_part,
                "namespace": namespace,
                "name": name,
                "version": version,
            }
        except ValueError:
            return {"type": None, "namespace": None, "name": purl, "version": None}
