# SBOM Vulnerability Intelligence Platform - Architecture

## System Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              CLIENT LAYER                                    │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │
│  │   Web UI    │  │   CLI Tool  │  │  CI/CD      │  │   API       │        │
│  │  (Next.js)  │  │  (Python)   │  │  Plugins    │  │  Clients    │        │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘        │
└─────────┼────────────────┼────────────────┼────────────────┼────────────────┘
          │                │                │                │
          └────────────────┴────────────────┴────────────────┘
                                   │
                         ┌─────────┴─────────┐
                         │   Load Balancer   │
                         │     (Ingress)     │
                         └─────────┬─────────┘
                                   │
┌──────────────────────────────────┼──────────────────────────────────────────┐
│                         API LAYER │                                          │
│  ┌────────────────────────────────┴─────────────────────────────────────┐    │
│  │                    FastAPI Application (Python)                      │    │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌────────────┐ │    │
│  │  │   SBOM      │  │Vulnerability│  │    Graph    │  │   Alert    │ │    │
│  │  │   Upload    │  │  Scanner    │  │   Queries   │  │  Manager   │ │    │
│  │  └─────────────┘  └─────────────┘  └─────────────┘  └────────────┘ │    │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌────────────┐ │    │
│  │  │   VEX       │  │   Risk      │  │  Dashboard  │  │   Auth     │ │    │
│  │  │  Manager    │  │   Engine    │  │    API      │  │ (Keycloak) │ │    │
│  │  └─────────────┘  └─────────────┘  └─────────────┘  └────────────┘ │    │
│  └─────────────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────────────┘
                                   │
         ┌─────────────────────────┼─────────────────────────┐
         │                         │                         │
┌────────┴────────┐    ┌──────────┴──────────┐   ┌─────────┴─────────┐
│   WORKER LAYER  │    │    DATA LAYER       │   │   MESSAGE QUEUE   │
│  ┌───────────┐  │    │  ┌───────────────┐  │   │  ┌─────────────┐  │
│  │  Celery   │  │    │  │  PostgreSQL   │  │   │  │    Redis    │  │
│  │  Workers  │◄─┼────┼──┤  (Metadata)   │  │   │  │   (Celery   │  │
│  │  (x3)     │  │    │  └───────────────┘  │   │  │   Broker)   │  │
│  └───────────┘  │    │                     │   │  └─────────────┘  │
│  ┌───────────┐  │    │  ┌───────────────┐  │   └───────────────────┘
│  │   Celery  │  │    │  │    Neo4j      │  │
│  │   Beat    │  │    │  │  (Graph DB)   │  │
│  └───────────┘  │    │  └───────────────┘  │
└─────────────────┘    └─────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│                      EXTERNAL INTEGRATIONS                                   │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │
│  │     OSV     │  │     NVD     │  │     KEV     │  │    EPSS     │        │
│  │    API      │  │    API      │  │   (CISA)    │  │    API      │        │
│  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘        │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                         │
│  │   GitHub    │  │   GitLab    │  │   Slack/    │                         │
│  │  Advisories │  │   Security  │  │   Email     │                         │
│  └─────────────┘  └─────────────┘  └─────────────┘                         │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Component Details

### Frontend (Next.js 14)
- **Framework**: React + TypeScript + Tailwind CSS
- **State Management**: Zustand + React Query
- **Visualization**: D3.js + react-force-graph
- **Charts**: Recharts
- **UI Components**: Radix UI + Headless UI

### Backend (FastAPI)
- **Framework**: FastAPI (Python 3.11)
- **Database**: SQLAlchemy 2.0 + asyncpg
- **Graph DB**: Neo4j Python Driver
- **Task Queue**: Celery + Redis
- **Authentication**: Keycloak integration

### Databases

#### PostgreSQL (Metadata)
- User and organization data
- Project configurations
- SBOM metadata and processing status
- Vulnerability records
- Scan results and audit logs

#### Neo4j (Graph)
- SBOM dependency graphs
- Component relationships
- Vulnerability reachability paths
- Risk analysis queries

### Workers (Celery)
- SBOM parsing and validation
- Vulnerability scanning (OSV, NVD)
- Reachability analysis
- Alert generation
- Report generation

## Data Flow

### SBOM Upload Flow
```
1. User uploads SBOM via Web UI or API
2. Backend validates format (CycloneDX/SPDX)
3. File stored, SBOM record created (PENDING)
4. Celery task queued for processing
5. Worker parses SBOM, extracts components
6. Graph nodes created in Neo4j
7. Vulnerability scan triggered
8. Risk score calculated
9. Alerts generated if thresholds exceeded
10. SBOM status updated to COMPLETED
```

### Vulnerability Scan Flow
```
1. Scan triggered (manual, scheduled, or on upload)
2. For each component with PURL:
   a. Query OSV API for vulnerabilities
   b. Query NVD for CVE details
   c. Query EPSS for exploit probability
3. Create/update vulnerability records
4. Link vulnerabilities to components in graph
5. Calculate reachability for each vulnerability
6. Generate risk score
7. Create alerts for new critical vulnerabilities
```

## Security Architecture

### Authentication & Authorization
- OAuth 2.0 / OpenID Connect via Keycloak
- JWT tokens with short expiry
- Role-based access control (RBAC)
- Organization-level isolation

### Data Protection
- TLS 1.3 for all communications
- Database encryption at rest
- Secrets managed via Kubernetes Secrets
- API keys for service accounts

### Network Security
- Kubernetes Network Policies
- Ingress with WAF rules
- Internal service mesh (optional Istio)

## Scalability

### Horizontal Scaling
- Backend: 3-10 replicas with HPA
- Workers: 3+ replicas, auto-scale based on queue depth
- Frontend: 2-5 replicas with HPA

### Performance Optimizations
- Database connection pooling
- Redis caching for vulnerability data
- Graph query optimization with indexes
- Async processing for all heavy operations

## Monitoring & Observability

### Metrics (Prometheus)
- API request latency and error rates
- Queue depth and processing times
- Database connection pool stats
- Graph query performance

### Logging (Structured JSON)
- All API requests with correlation IDs
- Audit logs for security events
- Worker task execution logs

### Tracing (OpenTelemetry)
- Distributed tracing across services
- Graph query performance tracing
- External API call tracing
