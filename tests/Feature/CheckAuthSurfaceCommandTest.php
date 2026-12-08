<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Tests\Feature;

use AdamBlansett\AuthSurfaceCheck\Services\AuthSurfaceAuditor;
use AdamBlansett\AuthSurfaceCheck\Services\SarifFormatter;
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

    public function test_command_outputs_valid_sarif_2_1_0_report_for_insecure_fixture(): void
    {
        $exitCode = Artisan::call('auth:surface:check', [
            '--path' => $this->fixturePath('insecure'),
            '--sarif' => true,
        ]);

        $this->assertSame(0, $exitCode);

        $decoded = json_decode(Artisan::output(), true, 512, JSON_THROW_ON_ERROR);

        $this->assertSame(SarifFormatter::SARIF_SCHEMA, $decoded['$schema']);
        $this->assertSame('2.1.0', $decoded['version']);
        $this->assertCount(1, $decoded['runs']);
        $this->assertCount(8, $decoded['runs'][0]['tool']['driver']['rules']);
        $this->assertGreaterThanOrEqual(8, count($decoded['runs'][0]['results']));
    }

    public function test_command_sarif_with_fail_on_exits_one_when_findings_exceed_threshold(): void
    {
        $exitCode = Artisan::call('auth:surface:check', [
            '--path' => $this->fixturePath('insecure'),
            '--sarif' => true,
            '--fail-on' => 'high',
        ]);

        $this->assertSame(1, $exitCode);

        $decoded = json_decode(Artisan::output(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame('2.1.0', $decoded['version']);
        $this->assertNotEmpty($decoded['runs'][0]['results']);
    }

    public function test_command_rejects_mutually_exclusive_json_and_sarif_options(): void
    {
        $this->artisan('auth:surface:check', [
            '--path' => $this->fixturePath('hardened'),
            '--json' => true,
            '--sarif' => true,
        ])
            ->expectsOutputToContain('cannot be used together')
            ->assertExitCode(2);
    }

    public function test_command_baseline_filters_rule_strings_and_rule_file_entries(): void
    {
        $baselineFile = tempnam(sys_get_temp_dir(), 'lauth_cli_baseline_');
        $this->assertNotFalse($baselineFile);

        try {
            file_put_contents($baselineFile, json_encode([
                'ignore' => [
                    'LAUTH-003',
                    ['ruleId' => 'LAUTH-001', 'file' => 'config/sanctum.php'],
                ],
            ], JSON_THROW_ON_ERROR));

            $exitCode = Artisan::call('auth:surface:check', [
                '--path' => $this->fixturePath('insecure'),
                '--json' => true,
                '--baseline' => $baselineFile,
                '--fail-on' => 'high',
            ]);

            $this->assertSame(1, $exitCode);

            $decoded = json_decode(Artisan::output(), true, 512, JSON_THROW_ON_ERROR);
            $ruleIds = array_column($decoded['findings'], 'rule_id');

            $this->assertNotContains('LAUTH-001', $ruleIds);
            $this->assertNotContains('LAUTH-003', $ruleIds);
            $this->assertContains('LAUTH-004', $ruleIds);
        } finally {
            @unlink($baselineFile);
        }
    }

    public function test_command_exits_zero_when_all_findings_are_baselined_even_with_fail_on(): void
    {
        $baselineFile = tempnam(sys_get_temp_dir(), 'lauth_cli_all_baselined_');
        $this->assertNotFalse($baselineFile);

        try {
            file_put_contents($baselineFile, json_encode([
                'ignore' => AuthSurfaceAuditor::ALL_RULES,
            ], JSON_THROW_ON_ERROR));

            $this->artisan('auth:surface:check', [
                '--path' => $this->fixturePath('insecure'),
                '--baseline' => $baselineFile,
                '--fail-on' => 'low',
            ])
                ->expectsOutputToContain('Security Posture Score: 100/100')
                ->expectsOutputToContain('No auth surface issues detected.')
                ->assertExitCode(0);

            $sarifExitCode = Artisan::call('auth:surface:check', [
                '--path' => $this->fixturePath('insecure'),
                '--sarif' => true,
                '--baseline' => $baselineFile,
                '--fail-on' => 'low',
            ]);

            $this->assertSame(0, $sarifExitCode);
            $decoded = json_decode(Artisan::output(), true, 512, JSON_THROW_ON_ERROR);
            $this->assertSame([], $decoded['runs'][0]['results']);
        } finally {
            @unlink($baselineFile);
        }
    }

    public function test_command_handles_missing_baseline_file(): void
    {
        $this->artisan('auth:surface:check', [
            '--path' => $this->fixturePath('hardened'),
            '--baseline' => $this->fixturePath('does-not-exist-baseline.json'),
        ])
            ->expectsOutputToContain('Baseline file does not exist')
            ->assertExitCode(1);
    }
}
