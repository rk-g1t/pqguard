# Security Policy

## Supported Versions

PQGuard follows Semantic Versioning. Security fixes are applied to the latest `1.0.x` release line.

| Version | Supported |
|:--- |:--- |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities in PQGuard.

Report vulnerabilities privately through GitHub Security Advisories:
- https://github.com/rk-g1t/pqguard/security/advisories

If you cannot use GitHub Security Advisories, email `ryankhatib.rk@gmail.com` with `[PQGuard Security]` in the subject line.

Include as much of the following as possible:
- PQGuard version (`pqguard --version`) and Python version.
- Steps to reproduce or a minimal sample input.
- Affected command or module (`scan`, `probe`, `migrate`, `dashboard`, `fleet`, or `audit`).
- Impact assessment (for example: path traversal, command execution, secret exposure, or parser denial of service).

You can expect an initial acknowledgment within 3 business days and a remediation plan or status update once the report is triaged.
