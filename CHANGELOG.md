# Changelog

All notable changes to `adamblansett/laravel-auth-surface-check` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-29

### Added

- Added `.github/workflows/release-verify.yml` to run strict `composer validate`, PHP syntax linting, and PHPUnit across PHP 8.2, 8.3, and 8.4 on published releases and manual dispatch.

### Changed

- Tagged `v0.2.0` release for Packagist version synchronization (no `version` key in `composer.json`).

## [0.1.0] - 2026-12-08

### Added
- Static and runtime Laravel security posture auditor (`AuthSurfaceAuditor`) covering `LAUTH-001` through `LAUTH-008`:
  - `LAUTH-001`: Sanctum non-expiring tokens (`expiration => null`)
  - `LAUTH-002`: Wildcard Sanctum token abilities (`createToken(..., ['*'])`)
  - `LAUTH-003`: Unescaped Blade raw output sinks (`{!! ... !!}`)
  - `LAUTH-004`: Unguarded Eloquent mass assignment (`$guarded = []` or `Model::unguard()`)
  - `LAUTH-005`: Non-local debug mode (`app.debug => true` or `APP_DEBUG=true`)
  - `LAUTH-006`: Insecure session cookie attributes (`http_only`, `secure`, `same_site`)
  - `LAUTH-007`: Permissive CORS wildcard (`*`) combined with `supports_credentials => true`
  - `LAUTH-008`: State-changing routes missing `auth` or `throttle` middleware
- Artisan command `php artisan auth:surface:check` with `--path`, `--json`, `--sarif`, `--baseline`, and `--fail-on` options.
- `SarifFormatter` service exporting SARIF 2.1.0 JSON for GitHub Code Scanning integration.
- `BaselineFilter` service supporting `--baseline=` JSON suppression by `ruleId` string or `{ "ruleId", "file" }` entry for incremental adoption.
- Publishable `config/auth-surface-check.php` configuration and Laravel auto-discovery via `AuthSurfaceCheckServiceProvider`.
- Orchestra Testbench unit and feature test suite.
