# Laravel Auth Surface Check

Static and runtime Laravel security posture auditor (`LAUTH-001`–`LAUTH-008`) for Sanctum token lifetimes, wildcard token abilities, unescaped Blade sinks, Eloquent mass-assignment guards, production debug flags, session cookie attributes, CORS credentials, and unprotected state-changing routes.

> **Important Security Audit Disclaimer (Not a Security or Compliance Certification):**
> `laravel-auth-surface-check` is an automated Laravel security-posture auditor provided **"as is"**, without warranty of any kind, under the MIT License. Findings **do not guarantee complete vulnerability detection, regulatory compliance, or production readiness**; validate authentication, authorization, and Blade outputs with qualified engineers before production deployment.
> **AI & Automated Output Notice:** AI models and automated tools can make mistakes—outputs may be inaccurate, incomplete, outdated, or hallucinated and do not constitute financial, investment, accounting, tax, legal, or other professional advice. Always verify results independently with a qualified professional before acting or relying on them.
> **No Liability (Use at Your Own Risk):** Neither the author nor any contributors shall be held liable for any direct, indirect, incidental, consequential, financial, or other damages, losses, penalties, or decisions arising from the use of or reliance on this software or its outputs.

## Installation

```bash
composer require adamblansett/laravel-auth-surface-check
```

Laravel auto-discovers `AdamBlansett\AuthSurfaceCheck\AuthSurfaceCheckServiceProvider`.

Optionally publish the configuration file:

```bash
php artisan vendor:publish --tag=auth-surface-check-config
```

## Quickstart

### Artisan CLI

```bash
# Audit the current Laravel application
php artisan auth:surface:check

# Audit a specific directory and fail CI on high or critical findings
php artisan auth:surface:check --path=/path/to/laravel-app --fail-on=high

# Emit structured JSON for CI pipelines
php artisan auth:surface:check --json --fail-on=high

# Emit SARIF 2.1.0 JSON for GitHub Code Scanning
php artisan auth:surface:check --sarif > auth-surface.sarif

# Apply a baseline suppression file for incremental adoption
php artisan auth:surface:check --baseline=auth-surface-baseline.json --fail-on=high
```

Exit codes:
- `0`: Audit completed with no unsuppressed findings meeting or exceeding `--fail-on` (or `--fail-on` omitted).
- `1`: One or more unsuppressed findings met or exceeded `--fail-on`, the target `--path` does not exist, or the `--baseline` file could not be loaded.
- `2`: Invalid `--fail-on` severity value (expected `low`, `medium`, `high`, or `critical`), or mutually exclusive `--json` and `--sarif` flags were passed together.

### Baseline Suppression (Incremental Adoption)

To adopt `laravel-auth-surface-check` incrementally in an existing codebase without immediately breaking CI on legacy findings, pass `--baseline=/path/to/baseline.json`.

A baseline JSON file declares an `ignore` array containing either rule ID strings (`"LAUTH-003"`) or `{ "ruleId", "file" }` objects (with optional `"line"`):

```json
{
  "ignore": [
    "LAUTH-003",
    {
      "ruleId": "LAUTH-001",
      "file": "config/sanctum.php"
    },
    {
      "ruleId": "LAUTH-008",
      "file": "routes/legacy-*.php"
    }
  ]
}
```

- String entries suppress all findings for that `ruleId` across the project.
- Object entries match `ruleId` plus the normalized relative `file` path (supports `*` wildcards) and optional `line`.
- Suppressed findings are excluded from table, `--json`, and `--sarif` output, and the security posture score and `--fail-on` exit code are recalculated from the remaining findings. When all findings are baselined, the command exits `0`.

### Programmatic API

```php
use AdamBlansett\AuthSurfaceCheck\Services\AuthSurfaceAuditor;
use AdamBlansett\AuthSurfaceCheck\Services\SarifFormatter;

$auditor = app(AuthSurfaceAuditor::class);

// Audit project files + runtime config arrays
$report = $auditor->audit(base_path(), [
    'app' => config('app'),
    'sanctum' => config('sanctum'),
    'session' => config('session'),
    'cors' => config('cors'),
]);

if ($report->hasFindingsAtOrAbove('high')) {
    // Score is 0..100
    logger()->warning('Auth surface findings detected', $report->toArray());
}

// Export SARIF 2.1.0 JSON programmatically
$sarifJson = app(SarifFormatter::class)->toSarif($report);
```

## Security Rules (`LAUTH-001`–`LAUTH-008`)

| Rule | Severity | Scope | What It Checks |
| :--- | :--- | :--- | :--- |
| `LAUTH-001` | `high` | `config/sanctum.php` / runtime | Sanctum `'expiration' => null` (non-expiring API tokens). |
| `LAUTH-002` | `high` | `app/`, `routes/` / runtime | Wildcard Sanctum token abilities (`createToken(..., ['*'])`). |
| `LAUTH-003` | `medium` | `resources/views/**/*.blade.php` | Unescaped Blade `{!! ... !!}` raw output sinks (ignoring `{{-- ... --}}` comments). |
| `LAUTH-004` | `critical` | `app/` / runtime | Unguarded Eloquent mass assignment (`$guarded = []` or `Model::unguard()`). |
| `LAUTH-005` | `critical` | `config/app.php`, `.env*` / runtime | `app.debug => true` in non-local config or `APP_DEBUG=true` in non-local `.env` files. |
| `LAUTH-006` | `high` | `config/session.php` / runtime | Insecure session cookie flags (`http_only => false`, `secure => false`, or `same_site => null`). |
| `LAUTH-007` | `high` | `config/cors.php` / runtime | Permissive CORS (`allowed_origins => ['*']` combined with `supports_credentials => true`). |
| `LAUTH-008` | `high` | `routes/*.php` / runtime | State-changing routes (`POST`, `PUT`, `PATCH`, `DELETE`, `match`, `any`) outside `auth`, `auth:*`, or `throttle` middleware (excluding explicit allowlist entries such as `login` and `webhooks/*`). |

## GitHub Actions CI & Code Scanning (SARIF 2.1.0)

### Standard CI Gate with Baseline

```yaml
name: Auth Surface Audit

on: [push, pull_request]

jobs:
  auth-surface:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.3'
      - run: composer install --no-interaction --prefer-dist
      - name: Check Laravel auth surface
        run: php artisan auth:surface:check --baseline=auth-surface-baseline.json --fail-on=high
```

### GitHub Code Scanning Upload (`--sarif`)

```yaml
name: Auth Surface Code Scanning

on: [push, pull_request]

permissions:
  security-events: write
  contents: read

jobs:
  sarif:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.3'
      - run: composer install --no-interaction --prefer-dist
      - name: Generate SARIF 2.1.0 report
        run: php artisan auth:surface:check --sarif --baseline=auth-surface-baseline.json > auth-surface.sarif
      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: auth-surface.sarif
          category: laravel-auth-surface-check
```

## Related Packages

- [`@adamblansett/auth-session-hardener-check`](https://github.com/adamblansett/auth-session-hardener-check) — Zero-dependency security posture auditor and CLI for JWT, session cookie, CORS, OAuth/OIDC, rate-limiting, and refresh token configurations.
- [`@adamblansett/auth-session-shield`](https://github.com/adamblansett/auth-session-shield) — Client-side authentication session shield with single-flight & cross-tab refresh deduplication, CSRF/Authorization attachment, and client auth surface auditing for React, Vue 3, and Angular.

## License

MIT License — see [LICENSE](LICENSE).
