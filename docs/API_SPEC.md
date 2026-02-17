# SBOM Platform API Specification

## OpenAPI 3.0 Specification

Base URL: `/api/v1`

## Authentication

All API endpoints require authentication via Bearer token:

```
Authorization: Bearer <access_token>
```

## Endpoints

### SBOMs

#### Upload SBOM
```
POST /sboms/upload
Content-Type: multipart/form-data

Parameters:
  - project_id: UUID (required)
  - file: File (required)
  - name: string (optional)
  - description: string (optional)
  - auto_scan: boolean (default: true)

Response: 202 Accepted
{
  "id": "uuid",
  "project_id": "uuid",
  "name": "string",
  "status": "pending",
  "created_at": "2024-01-01T00:00:00Z"
}
```

#### List SBOMs
```
GET /sboms/

Query Parameters:
  - project_id: UUID (optional)
  - status: string (optional)
  - format: string (optional)
  - page: integer (default: 1)
  - page_size: integer (default: 20, max: 100)

Response: 200 OK
{
  "items": [...],
  "total": 100,
  "page": 1,
  "page_size": 20
}
```

#### Get SBOM
```
GET /sboms/{sbom_id}

Response: 200 OK
{
  "id": "uuid",
  "project_id": "uuid",
  "name": "string",
  "version": "string",
  "format": "cyclonedx-json",
  "status": "completed",
  "component_count": 150,
  "dependency_count": 200,
  "risk_score": 75,
  "critical_vulns": 2,
  "high_vulns": 5,
  "medium_vulns": 10,
  "low_vulns": 3,
  "created_at": "2024-01-01T00:00:00Z",
  "updated_at": "2024-01-01T00:00:00Z"
}
```

#### Get SBOM Components
```
GET /sboms/{sbom_id}/components

Query Parameters:
  - purl_type: string (optional)
  - is_entry_point: boolean (optional)
  - page: integer
  - page_size: integer

Response: 200 OK
[
  {
    "id": "uuid",
    "bom_ref": "pkg:maven/org.example/lib@1.0.0",
    "name": "lib",
    "version": "1.0.0",
    "purl": "pkg:maven/org.example/lib@1.0.0",
    "purl_type": "maven",
    "type": "library",
    "is_entry_point": true,
    "is_reachable": true,
    "licenses": [{"id": "MIT", "name": "MIT License"}]
  }
]
```

#### Get SBOM Dependencies
```
GET /sboms/{sbom_id}/dependencies

Query Parameters:
  - depth: integer (default: 1, max: 10)

Response: 200 OK
[
  {
    "source_ref": "pkg:maven/org.example/app@1.0.0",
    "target_ref": "pkg:maven/org.example/lib@1.0.0",
    "dependency_type": "direct",
    "depth": 1,
    "is_choke_point": false
  }
]
```

#### Delete SBOM
```
DELETE /sboms/{sbom_id}

Response: 204 No Content
```

#### Rescan SBOM
```
POST /sboms/{sbom_id}/rescan

Query Parameters:
  - reachability_analysis: boolean (default: true)

Response: 202 Accepted
{
  "message": "Re-scan queued",
  "sbom_id": "uuid"
}
```

### Vulnerabilities

#### List Vulnerabilities
```
GET /vulnerabilities/

Query Parameters:
  - cve_id: string (optional)
  - min_cvss: float (0-10)
  - max_cvss: float (0-10)
  - min_epss: float (0-1)
  - severity: string[] (CRITICAL, HIGH, MEDIUM, LOW)
  - has_exploit: boolean
  - in_kev: boolean
  - page: integer
  - page_size: integer

Response: 200 OK
{
  "items": [
    {
      "id": "uuid",
      "cve_id": "CVE-2024-1234",
      "aliases": ["GHSA-xxx"],
      "summary": "Vulnerability summary",
      "description": "Detailed description",
      "cvss_score": 9.8,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "cvss_severity": "CRITICAL",
      "epss_score": 0.95,
      "epss_percentile": 0.99,
      "exploit_maturity": "active",
      "exploit_available": true,
      "exploit_in_kev": true,
      "cwes": ["CWE-79"],
      "published_date": "2024-01-01T00:00:00Z",
      "modified_date": "2024-01-02T00:00:00Z"
    }
  ],
  "total": 1000,
  "page": 1,
  "page_size": 20
}
```

#### Search Vulnerabilities
```
GET /vulnerabilities/search?q={query}

Query Parameters:
  - q: string (required, min 2 chars)
  - page: integer
  - page_size: integer

Response: 200 OK
(same as List Vulnerabilities)
```

#### Get Vulnerability
```
GET /vulnerabilities/{vulnerability_id}

Response: 200 OK
{
  "id": "uuid",
  "cve_id": "CVE-2024-1234",
  ...,
  "affected_packages": [
    {
      "purl": "pkg:maven/org.example/lib",
      "purl_type": "maven",
      "version_constraint": ">=1.0.0,<2.0.0",
      "affected_versions": ["1.0.0", "1.0.1"],
      "fixed_versions": ["1.0.2"],
      "is_reachable": true,
      "reachability_confidence": 0.95
    }
  ],
  "references": [
    {
      "type": "advisory",
      "url": "https://...",
      "title": "Advisory Title",
      "source": "NVD"
    }
  ]
}
```

#### Get SBOM Vulnerabilities
```
GET /vulnerabilities/by-sbom/{sbom_id}

Query Parameters:
  - min_severity: string
  - only_reachable: boolean
  - page: integer
  - page_size: integer

Response: 200 OK
(same as List Vulnerabilities)
```

### Graph

#### Get Dependency Graph
```
GET /graph/sbom/{sbom_id}

Query Parameters:
  - max_depth: integer (default: 10, max: 20)
  - include_vulnerabilities: boolean (default: true)

Response: 200 OK
{
  "nodes": [
    {
      "id": "uuid",
      "label": "component-name",
      "type": "component",
      "properties": {
        "version": "1.0.0",
        "purl": "pkg:maven/...",
        "is_entry_point": true,
        "is_reachable": true
      }
    }
  ],
  "edges": [
    {
      "source": "uuid",
      "target": "uuid",
      "type": "DEPENDS_ON",
      "properties": {}
    }
  ]
}
```

#### Get Transitive Vulnerabilities
```
GET /graph/sbom/{sbom_id}/transitive

Query Parameters:
  - min_severity: string (default: HIGH)

Response: 200 OK
[
  {
    "entry_point": "app-component",
    "component": "vulnerable-lib",
    "component_purl": "pkg:maven/...",
    "cve_id": "CVE-2024-1234",
    "severity": "CRITICAL",
    "cvss_score": 9.8,
    "epss_score": 0.95,
    "dependency_depth": 3
  }
]
```

#### Identify Choke Points
```
GET /graph/sbom/{sbom_id}/choke-points

Query Parameters:
  - min_dependents: integer (default: 5)

Response: 200 OK
[
  {
    "component": "critical-lib",
    "purl": "pkg:maven/...",
    "dependent_count": 15,
    "vulnerability_count": 3,
    "max_cvss": 9.8,
    "is_choke_point": true
  }
]
```

#### Analyze Reachability
```
GET /graph/sbom/{sbom_id}/reachability

Query Parameters:
  - cve_id: string (optional)

Response: 200 OK
[
  {
    "entry_point": "main-app",
    "vulnerable_component": "vulnerable-lib",
    "cve_id": "CVE-2024-1234",
    "severity": "CRITICAL",
    "path_length": 3,
    "is_reachable": true,
    "dependency_chain": ["main-app", "lib-a", "lib-b", "vulnerable-lib"]
  }
]
```

#### Get Risk Score
```
GET /graph/sbom/{sbom_id}/risk-score

Response: 200 OK
{
  "sbom_id": "uuid",
  "total_components": 150,
  "affected_components": 25,
  "vulnerability_exposure_rate": 16.67,
  "total_vulnerabilities": 45,
  "critical_count": 2,
  "high_count": 8,
  "medium_count": 20,
  "low_count": 15,
  "avg_cvss": 6.5,
  "max_cvss": 9.8,
  "avg_epss": 0.15,
  "kev_count": 1,
  "exploit_count": 3,
  "risk_score": 75
}
```

### VEX (Vulnerability Exploitability eXchange)

#### Create VEX Statement
```
POST /vex/statements

Request Body:
{
  "project_id": "uuid",
  "cve_id": "CVE-2024-1234",
  "status": "not_affected",
  "justification": "vulnerable_code_not_in_execute_path",
  "impact_statement": "The vulnerable code is not used in our application",
  "component_id": "uuid",
  "purl": "pkg:maven/..."
}

Response: 201 Created
{
  "id": "uuid",
  "statement_id": "VEX-20240101-abc123",
  "project_id": "uuid",
  "cve_id": "CVE-2024-1234",
  "status": "not_affected",
  "justification": "vulnerable_code_not_in_execute_path",
  "impact_statement": "...",
  "created_by": "uuid",
  "valid_from": "2024-01-01T00:00:00Z",
  "is_revoked": false,
  "created_at": "2024-01-01T00:00:00Z"
}
```

#### List VEX Statements
```
GET /vex/statements

Query Parameters:
  - project_id: UUID
  - cve_id: string
  - status: string
  - page: integer
  - page_size: integer

Response: 200 OK
{
  "items": [...],
  "total": 50,
  "page": 1,
  "page_size": 20
}
```

#### Revoke VEX Statement
```
POST /vex/statements/{statement_id}/revoke

Response: 200 OK
(revoked statement object)
```

### Dashboard

#### Get Dashboard Data
```
GET /dashboard/

Query Parameters:
  - organization_id: UUID (optional)
  - days: integer (default: 30, min: 7, max: 90)

Response: 200 OK
{
  "stats": {
    "total_projects": 10,
    "total_sboms": 50,
    "total_components": 5000,
    "total_vulnerabilities": 200,
    "critical_vulnerabilities": 5,
    "high_vulnerabilities": 20,
    "medium_vulnerabilities": 100,
    "low_vulnerabilities": 75,
    "reachable_vulnerabilities": 50,
    "vulnerabilities_with_exploits": 10,
    "vulnerabilities_in_kev": 2
  },
  "risk_trend": [
    {
      "date": "2024-01-01",
      "risk_score": 65,
      "new_vulnerabilities": 5,
      "resolved_vulnerabilities": 2
    }
  ],
  "top_risk_projects": [
    {
      "project_id": "uuid",
      "project_name": "Project A",
      "risk_score": 85,
      "critical_count": 3,
      "high_count": 10,
      "last_scan_date": "2024-01-01T00:00:00Z",
      "trend": "increasing"
    }
  ],
  "recent_alerts": [
    {
      "alert_id": "uuid",
      "alert_type": "new_vulnerability",
      "severity": "critical",
      "title": "New critical vulnerability detected",
      "project_name": "Project A",
      "cve_id": "CVE-2024-1234",
      "created_at": "2024-01-01T00:00:00Z"
    }
  ]
}
```

## Error Responses

All errors follow RFC 7807 (Problem Details):

```json
{
  "type": "https://api.sbom-platform.com/errors/validation-error",
  "title": "Validation Error",
  "status": 400,
  "detail": "The request body contains invalid data",
  "instance": "/api/v1/sboms/upload",
  "errors": [
    {
      "field": "project_id",
      "message": "Project not found"
    }
  ]
}
```

## Rate Limiting

- Authenticated requests: 1000 requests/hour
- Unauthenticated requests: 100 requests/hour
- Upload endpoints: 100 requests/hour

Rate limit headers:
```
X-RateLimit-Limit: 1000
X-RateLimit-Remaining: 999
X-RateLimit-Reset: 1640995200
```

## Pagination

All list endpoints support cursor-based pagination:

```
GET /vulnerabilities/?page=2&page_size=50
```

Response includes:
```json
{
  "items": [...],
  "total": 1000,
  "page": 2,
  "page_size": 50,
  "has_next": true,
  "has_prev": true
}
```
