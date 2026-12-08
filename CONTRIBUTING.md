# Contributing

Thank you for your interest in contributing to `adamblansett/laravel-auth-surface-check`!

## Development Setup

1. Clone the repository and install dependencies:

   ```bash
   composer install
   ```

2. Requirements:
   - PHP 8.2, 8.3, or 8.4
   - Composer 2.x

## Running Verification Checks

Run all checks locally before opening a pull request:

```bash
# Validate composer.json metadata
composer validate --strict

# Lint PHP syntax across source, config, and tests
find src tests config -name '*.php' -print0 | xargs -0 -n1 php -l

# Run the Orchestra Testbench PHPUnit suite
vendor/bin/phpunit --testdox
```

On Windows PowerShell:

```powershell
composer validate --strict
Get-ChildItem -Path src, tests, config -Filter *.php -Recurse | ForEach-Object { php -l $_.FullName }
vendor\bin\phpunit --testdox
```

## Coding Standards

- Include `declare(strict_types=1);` at the top of every PHP file.
- Follow PSR-12 formatting and include accurate PHPDoc array shapes where helpful.
- Avoid introducing runtime network calls or external binary dependencies; the auditor is designed to run cleanly offline and in CI.

## Adding or Updating Rules

When adding or modifying an `LAUTH-*` rule:

1. Implement the static and/or runtime check in `src/Services/AuthSurfaceAuditor.php`.
2. Register any new rule IDs in `AuthSurfaceAuditor::ALL_RULES` and `config/auth-surface-check.php`.
3. Add the corresponding SARIF 2.1.0 rule descriptor to `src/Services/SarifFormatter.php`.
4. Add unit and feature tests (and fixtures under `tests/Fixtures/` if appropriate).
5. Document the rule and any new CLI options in `README.md` and `CHANGELOG.md`.

## Pull Requests

- Keep pull requests focused on a single bug fix, rule, or enhancement.
- Ensure all existing and new PHPUnit tests pass with zero warnings or risky tests.
