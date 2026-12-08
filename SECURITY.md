# Security Policy

## Supported Versions

The following versions of `adamblansett/laravel-auth-surface-check` currently receive security updates:

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability, parser bypass, or false-negative security check in `laravel-auth-surface-check`:

1. **Please do not open a public GitHub issue** for unpatched security vulnerabilities.
2. Report the issue privately via [GitHub Security Advisories](https://github.com/adamblansett/laravel-auth-surface-check/security/advisories/new).
3. Include:
   - Affected package version and PHP/Laravel versions
   - A minimal reproducible code snippet, route definition, or config fixture
   - Expected finding (`LAUTH-*`) vs. observed output

You can expect an acknowledgment within 72 hours and a coordinated fix/advisory timeline once the report is verified.

## Security Design Notes

- This package performs static file analysis and in-memory Laravel configuration inspection only.
- It makes zero outbound network requests and executes zero analyzed application code (`eval`/`include` is never called on scanned files).
- When using `--sarif` with GitHub Code Scanning, review uploaded SARIF artifacts before publishing to ensure file paths or code snippets do not expose sensitive internal filenames on public repositories.
