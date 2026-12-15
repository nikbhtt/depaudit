# Dependency audit

7 dependencies checked. Open findings: critical 1, high 1, medium 3, low 0.

| Severity | Package | Version | Advisory | Fixed in | Summary |
|---|---|---|---|---|---|
| critical (9.8) | acme-templates | 2.3.0 | DEMO-2026-0001 | 2.4.1 | Template sandbox escape in acme-templates |
| high (8.2) | acme-merge | 4.1.0 | DEMO-2026-0004 | 4.2.0 | Prototype pollution in acme-merge |
| medium (6.1) | acme-templates | 2.3.0 | DEMO-2026-0002 | 2.5.0 | Reflected XSS in acme-templates error page |
| medium | acme-http | 1.8.2 | DEMO-2026-0003 | 1.9.0 | Request smuggling in acme-http |
| medium | acme-yaml | 6.0 | DEMO-2026-0005 | no fix yet | Denial of service in acme-yaml (no fix released yet) |

## Upgrade plan

- acme-http 1.8.2 -> 1.9.0
- acme-templates 2.3.0 -> 2.5.0
- acme-yaml 6.0 -> no fixed release (1 without a fix: DEMO-2026-0005)
- acme-merge 4.1.0 -> 4.2.0

## Not pinned (cannot be audited exactly)

- acme-utils `>=1.0,<2` in requirements.txt
