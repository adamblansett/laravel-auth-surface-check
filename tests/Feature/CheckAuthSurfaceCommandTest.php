<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Tests\Feature;

use AdamBlansett\AuthSurfaceCheck\Services\AuthSurfaceAuditor;
use AdamBlansett\AuthSurfaceCheck\Tests\TestCase;
use Illuminate\Support\Facades\Artisan;

final class CheckAuthSurfaceCommandTest extends TestCase
{
    public function test_command_outputs_clean_table_report_for_hardened_fixture(): void
    {
        $this->artisan('auth:surface:check', [
            '--path' => $this->fixturePath('hardened'),
        ])
            ->expectsOutputToContain('Security Posture Score: 100/100')
            ->expectsOutputToContain('No auth surface issues detected.')
            ->assertExitCode(0);
    }

    public function test_command_outputs_valid_json_report_for_insecure_fixture(): void
    {
        $exitCode = Artisan::call('auth:surface:check', [
            '--path' => $this->fixturePath('insecure'),
            '--json' => true,
        ]);

        $this->assertSame(0, $exitCode);

        $decoded = json_decode(Artisan::output(), true, 512, JSON_THROW_ON_ERROR);

        $this->assertIsArray($decoded);
        $this->assertFalse($decoded['clean']);
        $this->assertGreaterThanOrEqual(8, $decoded['total_findings']);
        $this->assertSame(AuthSurfaceAuditor::ALL_RULES, $decoded['rules_checked']);
        $this->assertArrayHasKey('severity_counts', $decoded);
        $this->assertArrayHasKey('findings', $decoded);
    }

    public function test_command_fail_on_high_exits_one_for_insecure_and_zero_for_medium_only(): void
    {
        $this->artisan('auth:surface:check', [
            '--path' => $this->fixturePath('insecure'),
            '--fail-on' => 'high',
        ])
            ->expectsOutputToContain('LAUTH-001')
            ->assertExitCode(1);

        $this->artisan('auth:surface:check', [
            '--path' => $this->fixturePath('medium-only'),
            '--fail-on' => 'high',
        ])
            ->expectsOutputToContain('LAUTH-003')
            ->assertExitCode(0);

        $this->artisan('auth:surface:check', [
            '--path' => $this->fixturePath('medium-only'),
            '--fail-on' => 'medium',
        ])
            ->assertExitCode(1);
    }

    public function test_command_handles_invalid_fail_on_and_missing_path(): void
    {
        $this->artisan('auth:surface:check', [
            '--path' => $this->fixturePath('hardened'),
            '--fail-on' => 'bogus',
        ])
            ->expectsOutputToContain('Invalid --fail-on severity')
            ->assertExitCode(2);

        $this->artisan('auth:surface:check', [
            '--path' => $this->fixturePath('nonexistent-dir'),
        ])
            ->expectsOutputToContain('does not exist')
            ->assertExitCode(1);
    }

    public function test_service_provider_registers_auditor_and_publishable_config(): void
    {
        $auditor = $this->app->make(AuthSurfaceAuditor::class);
        $this->assertInstanceOf(AuthSurfaceAuditor::class, $auditor);
        $this->assertSame(AuthSurfaceAuditor::ALL_RULES, config('auth-surface-check.enabled_rules'));
    }
}
