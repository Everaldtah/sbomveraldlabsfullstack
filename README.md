# SBOM Vulnerability Intelligence Platform

A production-ready, SBOM-driven vulnerability intelligence platform that continuously ingests SBOMs, correlates them with vulnerability intelligence, performs reachability-aware risk scoring, and alerts when exploitable vulnerabilities emerge.

## Features

### Core Capabilities
- **SBOM Lifecycle Management**: Accept CycloneDX & SPDX SBOMs, version and store history, map components to dependency graphs
- **Vulnerability Intelligence**: Integrate OSV, NVD, and CISA KEV feeds, continuously rescan when feeds update
- **Risk Scoring**: CVSS, EPSS, and exploitability-based scoring with graph-based knowledge model
- **Reachability Analysis**: Function-level reachability analysis, call-graph pruning, exploitability classification
- **False-Positive Reduction**: VEX support for suppressing false positives
- **Dependency Visualization**: Interactive graph visualization of dependency-risk relationships
- **Alerting**: EPSS-prioritized alerts with multi-channel notifications

### Architecture Highlights
- **Microservices**: Next.js frontend, FastAPI backend, Neo4j graph database, PostgreSQL metadata store
- **Async Processing**: Celery workers for SBOM parsing and vulnerability scanning
- **Horizontal Scalability**: Kubernetes-ready with HPA for all services
- **Security**: Zero-trust auth with Keycloak, audit logging, API-first design

## Quick Start

### Prerequisites
- Docker 24.0+
- Docker Compose 2.20+
- 8GB RAM minimum

### Local Development

```bash
# Clone the repository
git clone https://github.com/your-org/sbom-platform.git
cd sbom-platform

# Start all services
docker-compose up -d

# Wait for services to be healthy
docker-compose ps

# Access the application
open http://localhost:3000

# API documentation
open http://localhost:8000/docs
```

### Default Credentials
- **Web UI**: http://localhost:3000
- **API**: http://localhost:8000
- **Neo4j Browser**: http://localhost:7474 (neo4j/sbom-graph-pass)
- **Keycloak**: http://localhost:8080 (admin/admin)

## Project Structure

```
sbom-platform/
├── backend/              # FastAPI application
│   ├── app/
│   │   ├── api/         # API endpoints
│   │   ├── core/        # Configuration
│   │   ├── db/          # Database models
│   │   ├── graph/       # Neo4j integration
│   │   ├── models/      # SQLAlchemy models
│   │   └── services/    # Business logic
│   ├── alembic/         # Database migrations
│   └── Dockerfile
├── frontend/            # Next.js application
│   ├── src/
│   │   ├── app/        # Next.js app router
│   │   ├── components/ # React components
│   │   └── lib/        # Utilities
│   └── Dockerfile
├── k8s/                # Kubernetes manifests
│   ├── backend.yaml
│   ├── frontend.yaml
│   ├── neo4j.yaml
│   ├── postgres.yaml
│   └── redis.yaml
├── docs/               # Documentation
│   ├── ARCHITECTURE.md
│   ├── API_SPEC.md
│   ├── ROADMAP.md
│   └── THREAT_MODEL.md
└── docker-compose.yml
```

## API Usage

### Upload SBOM

```bash
curl -X POST http://localhost:8000/api/v1/sboms/upload \
  -F "file=@sbom.json" \
  -F "project_id=your-project-id"
```

### List Vulnerabilities

```bash
curl http://localhost:8000/api/v1/vulnerabilities/?severity=CRITICAL \
  -H "Authorization: Bearer $TOKEN"
```

### Get Dependency Graph

```bash
curl http://localhost:8000/api/v1/graph/sbom/{sbom_id} \
  -H "Authorization: Bearer $TOKEN"
```

## Deployment

### Docker Compose (Development)

```bash
docker-compose up -d
```

### Kubernetes (Production)

```bash
# Apply all manifests
kubectl apply -k k8s/

# Or apply individually
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/configmap.yaml
kubectl apply -f k8s/secrets.yaml
kubectl apply -f k8s/postgres.yaml
kubectl apply -f k8s/neo4j.yaml
kubectl apply -f k8s/redis.yaml
kubectl apply -f k8s/backend.yaml
kubectl apply -f k8s/worker.yaml
kubectl apply -f k8s/frontend.yaml
kubectl apply -f k8s/ingress.yaml
```

### Helm (Alternative)

```bash
# Coming soon
helm install sbom-platform ./helm-chart
```

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `DATABASE_URL` | PostgreSQL connection string | `postgresql://sbom_user:sbom_pass@postgres:5432/sbom_db` |
| `NEO4J_URI` | Neo4j Bolt URI | `bolt://neo4j:7687` |
| `NEO4J_PASSWORD` | Neo4j password | `sbom-graph-pass` |
| `REDIS_URL` | Redis connection string | `redis://redis:6379/0` |
| `NVD_API_KEY` | NVD API key | - |
| `SECRET_KEY` | Application secret key | - |

### Keycloak Configuration

1. Access Keycloak admin console at http://localhost:8080
2. Create realm: `sbom-platform`
3. Create client: `sbom-api`
4. Configure redirect URIs and scopes

## Development

### Backend Development

```bash
cd backend
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Run migrations
alembic upgrade head

# Start development server
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### Frontend Development

```bash
cd frontend
npm install
npm run dev
```

### Running Tests

```bash
# Backend tests
cd backend
pytest

# Frontend tests
cd frontend
npm test
```

## Monitoring

### Prometheus Metrics
- API metrics: http://localhost:8000/metrics
- Application metrics exposed on all services

### Health Checks
- Backend: http://localhost:8000/health
- All services include Kubernetes-ready health probes

## Security

See [THREAT_MODEL.md](docs/THREAT_MODEL.md) for detailed security analysis.

### Key Security Features
- OAuth 2.0 / OpenID Connect authentication
- Role-based access control (RBAC)
- TLS 1.3 for all communications
- Database encryption at rest
- Comprehensive audit logging
- Input validation and sanitization

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Code Standards
- Python: Black formatter, mypy type checking
- TypeScript: ESLint, Prettier
- All code must include tests

## License

This project is licensed under the Apache License 2.0 - see the LICENSE file for details.

## Support

- Documentation: https://docs.sbom-platform.com
- Issues: https://github.com/your-org/sbom-platform/issues
- Discussions: https://github.com/your-org/sbom-platform/discussions

## Acknowledgments

- [OSV](https://osv.dev/) - Open Source Vulnerabilities
- [NVD](https://nvd.nist.gov/) - National Vulnerability Database
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities) - Known Exploited Vulnerabilities
- [EPSS](https://www.first.org/epss/) - Exploit Prediction Scoring System
- [CycloneDX](https://cyclonedx.org/) - SBOM Standard
- [SPDX](https://spdx.dev/) - Software Package Data Exchange

## Roadmap

See [ROADMAP.md](docs/ROADMAP.md) for detailed development roadmap.

### Upcoming Features
- Container image scanning
- Kubernetes admission controller
- ML-based risk prediction
- IDE plugins
- Enhanced CI/CD integrations
