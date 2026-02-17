# SBOM Platform Security Threat Model

## Overview

This document outlines the security threat model for the SBOM Vulnerability Intelligence Platform, following the STRIDE methodology.

## STRIDE Analysis

### Spoofing (Authentication)

#### Threats
1. **Unauthorized API Access**
   - Attacker obtains valid credentials
   - Session hijacking
   - Token theft

#### Mitigations
- OAuth 2.0 / OpenID Connect via Keycloak
- Short-lived JWT tokens (15 min access, 7 day refresh)
- HTTPS-only cookie transmission
- MFA support for admin accounts
- Rate limiting on authentication endpoints

### Tampering (Integrity)

#### Threats
1. **SBOM Manipulation**
   - Attacker modifies uploaded SBOM to hide vulnerabilities
   - Man-in-the-middle attack on upload

2. **Database Tampering**
   - Direct database access to modify vulnerability records
   - Audit log manipulation

#### Mitigations
- File hash verification (SHA-256)
- HTTPS for all communications
- Database row-level security
- Immutable audit logs
- Digital signatures for VEX statements

### Repudiation (Non-repudiation)

#### Threats
1. **Action Denial**
   - User denies uploading malicious SBOM
   - Admin denies configuration change

#### Mitigations
- Comprehensive audit logging
- User attribution for all actions
- Timestamped records
- Digital signatures for critical operations
- Tamper-evident log storage

### Information Disclosure (Confidentiality)

#### Threats
1. **Data Breach**
   - Unauthorized access to SBOM data
   - Exposure of vulnerability information
   - Graph data leakage

2. **Side-channel Attacks**
   - Timing attacks on vulnerability queries
   - Error message information leakage

#### Mitigations
- Organization-level data isolation
- Field-level encryption for sensitive data
- API response filtering based on permissions
- Generic error messages
- Database encryption at rest (AES-256)
- Network segmentation

### Denial of Service (Availability)

#### Threats
1. **Resource Exhaustion**
   - Large SBOM upload causing OOM
   - Complex graph query consuming CPU
   - Queue flooding

2. **Infrastructure Attacks**
   - DDoS on API endpoints
   - Database connection pool exhaustion

#### Mitigations
- File size limits (100MB)
- Request timeout limits
- Rate limiting per user/IP
- Resource quotas in Kubernetes
- Horizontal pod autoscaling
- Circuit breakers for external APIs
- Queue depth monitoring

### Elevation of Privilege (Authorization)

#### Threats
1. **Privilege Escalation**
   - Regular user accessing admin functions
   - Cross-organization data access
   - API key abuse

#### Mitigations
- Role-based access control (RBAC)
- Principle of least privilege
- API key scoping
- Regular permission audits
- Automated access reviews

## Attack Scenarios

### Scenario 1: Malicious SBOM Upload

**Attack**: Attacker uploads crafted SBOM to exploit parser vulnerabilities

**Impact**: RCE, data exfiltration, DoS

**Mitigations**:
- Input validation and sanitization
- Parser sandboxing
- File size limits
- Virus scanning (optional)
- Parser fuzzing in CI

### Scenario 2: Graph Query Injection

**Attack**: Attacker injects malicious Cypher queries via API

**Impact**: Data exfiltration, data modification

**Mitigations**:
- Parameterized queries only
- Query allowlist for custom queries
- Read-only access for graph exploration
- Query timeout limits
- Query complexity analysis

### Scenario 3: Vulnerability Data Poisoning

**Attack**: Attacker feeds false vulnerability data

**Impact**: False positives/negatives, alert fatigue

**Mitigations**:
- Multiple vulnerability sources
- Source reputation scoring
- Data validation against known schemas
- Manual verification workflows for critical findings

### Scenario 4: Supply Chain Attack on Platform

**Attack**: Compromise of platform dependencies

**Impact**: Backdoor in platform, data breach

**Mitigations**:
- SBOM for platform itself
- Dependency scanning
- Pin dependency versions
- Automated dependency updates
- Vendor security assessments

## Security Controls Summary

### Authentication & Authorization
| Control | Implementation |
|---------|---------------|
| Identity Provider | Keycloak |
| Token Type | JWT (RS256) |
| Token Lifetime | 15 min access, 7 day refresh |
| MFA | TOTP for admin roles |
| RBAC | 4 roles: Admin, Analyst, Developer, Viewer |

### Data Protection
| Control | Implementation |
|---------|---------------|
| Encryption at Rest | AES-256 |
| Encryption in Transit | TLS 1.3 |
| Key Management | Kubernetes Secrets |
| Data Classification | Public, Internal, Confidential |

### Network Security
| Control | Implementation |
|---------|---------------|
| Ingress | NGINX with WAF |
| Network Policies | Kubernetes NetworkPolicy |
| Service Mesh | Istio (optional) |
| DDoS Protection | Cloud provider / CDN |

### Monitoring & Response
| Control | Implementation |
|---------|---------------|
| SIEM | Integration with enterprise SIEM |
| Alerting | PagerDuty/Opsgenie integration |
| Incident Response | Documented runbooks |
| Forensics | Audit log retention (1 year) |

## Compliance Mapping

| Framework | Requirements | Implementation |
|-----------|-------------|----------------|
| SOC 2 | Access Control, Monitoring | RBAC, Audit Logs |
| ISO 27001 | Risk Management | Threat Model, Controls |
| NIST CSF | Identify, Protect, Detect | Vuln Scanning, Monitoring |
| GDPR | Data Protection | Encryption, Access Control |

## Security Testing

### Static Analysis
- SAST tools (Bandit, Semgrep)
- Dependency scanning (Snyk, OWASP DC)
- Secret detection (GitLeaks)

### Dynamic Analysis
- DAST (OWASP ZAP)
- API security testing
- Fuzzing (SBOM parsers)

### Penetration Testing
- Quarterly external pen tests
- Annual red team exercises
- Bug bounty program (post-production)

## Incident Response

### Severity Levels
1. **Critical**: Data breach, RCE, complete outage
2. **High**: Unauthorized access, significant data exposure
3. **Medium**: Limited access, partial functionality loss
4. **Low**: Minor issues, no immediate impact

### Response Procedures
1. Detection (monitoring alerts, user reports)
2. Containment (isolate affected systems)
3. Eradication (remove threat)
4. Recovery (restore services)
5. Lessons Learned (post-incident review)

## Security Checklist

### Pre-Deployment
- [ ] All STRIDE threats mitigated
- [ ] Security tests passing
- [ ] Penetration test completed
- [ ] Security documentation reviewed
- [ ] Incident response plan tested

### Ongoing
- [ ] Weekly vulnerability scans
- [ ] Monthly access reviews
- [ ] Quarterly pen tests
- [ ] Annual threat model update
- [ ] Continuous security monitoring
