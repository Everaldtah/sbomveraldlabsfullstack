# Security Audit Report

**Repository:** sbomveraldlabsfullstack  
**Analysis Date:** 2026-04-11 00:01:43 UTC  
**Bot Version:** Hermes Security Bot v1.0

## Summary

- **Total Issues Found:** 8
- **Automatic Fixes Generated:** 8
- **Fixes Applied in this Run:** 8

## Analysis Details

### Scanned Files
The following security patterns were checked:
- Hardcoded secrets (passwords, API keys, tokens)
- Dangerous eval() usage
- HTTP instead of HTTPS
- DEBUG mode enabled in production
- Bare except clauses

### Issues Detected

| Severity | Issue Type | File | Line | Match |
|----------|-----------|------|------|-------|
| MEDIUM | http_instead_https | `backend/app/services/sbom_parser.py` | 162 | `http://cyclonedx.org` |
| MEDIUM | http_instead_https | `backend/app/services/sbom_parser.py` | 165 | `http://cyclonedx.org` |
| MEDIUM | http_instead_https | `backend/app/services/sbom_parser.py` | 166 | `http://cyclonedx.org` |
| MEDIUM | http_instead_https | `backend/app/services/sbom_parser.py` | 167 | `http://cyclonedx.org` |
| MEDIUM | http_instead_https | `backend/app/services/sbom_parser.py` | 168 | `http://cyclonedx.org` |
| MEDIUM | http_instead_https | `backend/app/services/sbom_parser.py` | 169 | `http://cyclonedx.org` |
| MEDIUM | http_instead_https | `backend/app/services/sbom_parser.py` | 170 | `http://cyclonedx.org` |
| MEDIUM | catch_all_except | `backend/app/services/sbom_parser.py` | 33 | `except:` |

### Fixes Generated

| File | Line | Severity | Original | Replacement |
|------|------|----------|----------|-------------|
| `backend/app/services/sbom_parser.py` | 162 | MEDIUM | `for comp_elem in root.findall(` | `for comp_elem in root.findall(` |
| `backend/app/services/sbom_parser.py` | 165 | MEDIUM | `"bom_ref": comp_elem.findtext(` | `"bom_ref": comp_elem.findtext(` |
| `backend/app/services/sbom_parser.py` | 166 | MEDIUM | `"name": comp_elem.findtext("{h` | `"name": comp_elem.findtext("{h` |
| `backend/app/services/sbom_parser.py` | 167 | MEDIUM | `"version": comp_elem.findtext(` | `"version": comp_elem.findtext(` |
| `backend/app/services/sbom_parser.py` | 168 | MEDIUM | `"group": comp_elem.findtext("{` | `"group": comp_elem.findtext("{` |
| `backend/app/services/sbom_parser.py` | 169 | MEDIUM | `"purl": comp_elem.findtext("{h` | `"purl": comp_elem.findtext("{h` |
| `backend/app/services/sbom_parser.py` | 170 | MEDIUM | `"description": comp_elem.findt` | `"description": comp_elem.findt` |
| `backend/app/services/sbom_parser.py` | 33 | MEDIUM | `except:` | `except Exception:` |

## Audit History

This file is automatically updated by the Hermes Security Bot.  
**Do not manually edit** - bot updates will overwrite changes.

---
*Last updated: 2026-04-11 00:01:43 UTC*
