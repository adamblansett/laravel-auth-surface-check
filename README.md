# Laravel Auth Surface Check

Static and runtime Laravel security posture auditor (`LAUTH-001`–`LAUTH-008`) for Sanctum token lifetimes, wildcard token abilities, unescaped Blade sinks, Eloquent mass-assignment guards, production debug flags, session cookie attributes, CORS credentials, and unprotected state-changing routes.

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
```

Exit codes:
- `0`: Audit completed with no findings meeting or exceeding `--fail-on` (or `--fail-on` omitted).
- `1`: One or more findings met or exceeded `--fail-on`, or the target `--path` does not exist.
- `2`: Invalid `--fail-on` severity value (expected `low`, `medium`, `high`, or `critical`).

### Programmatic API

```php
use AdamBlansett\AuthSurfaceCheck\Services\AuthSurfaceAuditor;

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

## GitHub Actions CI Example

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
        run: php artisan auth:surface:check --fail-on=high
```

## Related Packages

- [`@adamblansett/auth-session-hardener-check`](https://github.com/adamblansett/auth-session-hardener-check) — Zero-dependency security posture auditor and CLI for JWT, session cookie, CORS, OAuth/OIDC, rate-limiting, and refresh token configurations.
- [`@adamblansett/auth-session-shield`](https://github.com/adamblansett/auth-session-shield) — Client-side authentication session shield with single-flight & cross-tab refresh deduplication, CSRF/Authorization attachment, and client auth surface auditing for React, Vue 3, and Angular.

## License

MIT License — see [LICENSE](LICENSE).
