<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Console\Commands;

use AdamBlansett\AuthSurfaceCheck\Data\AuthFinding;
use AdamBlansett\AuthSurfaceCheck\Services\AuthSurfaceAuditor;
use Illuminate\Console\Command;
use InvalidArgumentException;

/**
 * Artisan command to audit a Laravel project's authentication and security surface.
 */
final class CheckAuthSurfaceCommand extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'auth:surface:check
        {--path= : Path to the Laravel application root (defaults to base_path())}
        {--json : Output the audit report as JSON}
        {--fail-on= : Fail with exit code 1 when findings meet or exceed severity (low, medium, high, critical)}';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'Audit Laravel auth, Sanctum, session, CORS, Blade, Eloquent, and route middleware surface';

    public function handle(AuthSurfaceAuditor $auditor): int
    {
        $explicitPath = $this->option('path');
        $useExplicitPath = is_string($explicitPath) && trim($explicitPath) !== '';
        $targetPath = $useExplicitPath ? trim($explicitPath) : base_path();

        $failOnRaw = $this->option('fail-on');
        if ($failOnRaw === null || $failOnRaw === '') {
            $configuredFailOn = config('auth-surface-check.fail_on');
            $failOn = is_string($configuredFailOn) && $configuredFailOn !== '' ? strtolower($configuredFailOn) : null;
        } else {
            $failOn = strtolower(trim((string) $failOnRaw));
        }

        if ($failOn !== null && ! array_key_exists($failOn, AuthFinding::SEVERITY_ORDER)) {
            $this->error("Invalid --fail-on severity '{$failOn}'. Expected one of: low, medium, high, critical.");

            return self::INVALID;
        }

        $runtimeConfig = $useExplicitPath ? [] : $this->collectRuntimeConfig();

        try {
            $report = $auditor->audit($targetPath, $runtimeConfig);
        } catch (InvalidArgumentException $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        }

        if ((bool) $this->option('json')) {
            $this->line($report->toJson());
        } else {
            $this->renderTableReport($report);
        }

        if ($failOn !== null && $report->hasFindingsAtOrAbove($failOn)) {
            return self::FAILURE;
        }

        return self::SUCCESS;
    }

    /**
     * @return array<string, mixed>
     */
    private function collectRuntimeConfig(): array
    {
        $runtime = [];

        foreach (['app', 'sanctum', 'session', 'cors'] as $key) {
            $value = config($key);
            if (is_array($value)) {
                $runtime[$key] = $value;
            }
        }

        return $runtime;
    }

    private function renderTableReport(\AdamBlansett\AuthSurfaceCheck\Data\AuthAuditReport $report): void
    {
        $this->line('');
        $this->info('Laravel Auth Surface Check');
        $this->line("Target: {$report->targetPath}");
        $this->line("Files Scanned: {$report->filesScanned}");
        $this->line("Security Posture Score: {$report->score}/100");
        $this->line(sprintf(
            'Findings: %d total (critical: %d, high: %d, medium: %d, low: %d)',
            count($report->findings),
            $report->severityCounts['critical'],
            $report->severityCounts['high'],
            $report->severityCounts['medium'],
            $report->severityCounts['low'],
        ));

        if ($report->isClean()) {
            $this->info('No auth surface issues detected.');

            return;
        }

        $rows = array_map(static function (AuthFinding $finding): array {
            $location = $finding->line !== null
                ? "{$finding->file}:{$finding->line}"
                : $finding->file;

            return [
                $finding->ruleId,
                strtoupper($finding->severity),
                $location,
                $finding->title,
                $finding->remediation,
            ];
        }, $report->findings);

        $this->table(
            ['Rule', 'Severity', 'Location', 'Title', 'Remediation'],
            $rows,
        );
    }
}
