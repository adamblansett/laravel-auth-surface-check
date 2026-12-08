<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Tests\Unit;

use AdamBlansett\AuthSurfaceCheck\Data\AuthAuditReport;
use AdamBlansett\AuthSurfaceCheck\Data\AuthFinding;
use AdamBlansett\AuthSurfaceCheck\Services\AuthSurfaceAuditor;
use AdamBlansett\AuthSurfaceCheck\Services\SarifFormatter;
use AdamBlansett\AuthSurfaceCheck\Tests\TestCase;

final class SarifFormatterTest extends TestCase
{
    private SarifFormatter $formatter;

    protected function setUp(): void
    {
        parent::setUp();
        $this->formatter = new SarifFormatter();
    }

    public function test_to_sarif_outputs_valid_sarif_2_1_0_schema_and_all_eight_rules(): void
    {
        $auditor = new AuthSurfaceAuditor();
        $report = $auditor->audit($this->fixturePath('insecure'));

        $sarifJson = $this->formatter->toSarif($report);
        $decoded = json_decode($sarifJson, true, 512, JSON_THROW_ON_ERROR);

        $this->assertSame(SarifFormatter::SARIF_SCHEMA, $decoded['$schema']);
        $this->assertSame('2.1.0', $decoded['version']);
        $this->assertCount(1, $decoded['runs']);

        $driver = $decoded['runs'][0]['tool']['driver'];
        $this->assertSame(SarifFormatter::TOOL_NAME, $driver['name']);
        $this->assertCount(8, $driver['rules']);

        $ruleIds = array_column($driver['rules'], 'id');
        $this->assertSame(AuthSurfaceAuditor::ALL_RULES, $ruleIds);

        foreach ($driver['rules'] as $rule) {
            $this->assertArrayHasKey('name', $rule);
            $this->assertArrayHasKey('shortDescription', $rule);
            $this->assertArrayHasKey('fullDescription', $rule);
            $this->assertArrayHasKey('help', $rule);
            $this->assertContains($rule['defaultConfiguration']['level'], ['error', 'warning', 'note']);
            $this->assertArrayHasKey('security-severity', $rule['properties']);
        }
    }

    public function test_to_sarif_maps_severities_rule_indices_and_normalized_locations(): void
    {
        $report = new AuthAuditReport(
            targetPath: '/srv/laravel-app',
            score: 48,
            findings: [
                new AuthFinding(
                    ruleId: 'LAUTH-004',
                    severity: 'critical',
                    title: 'Unguarded model',
                    description: 'Model has guarded = [].',
                    file: 'app\\Models\\User.php',
                    line: 14,
                    remediation: 'Define $fillable.',
                    snippet: '$guarded = []',
                ),
                new AuthFinding(
                    ruleId: 'LAUTH-003',
                    severity: 'medium',
                    title: 'Blade raw sink',
                    description: 'Raw output detected.',
                    file: './resources/views/profile.blade.php',
                    line: 9,
                    remediation: 'Use {{ }}.',
                    snippet: '{!! $bio !!}',
                ),
                new AuthFinding(
                    ruleId: 'LAUTH-001',
                    severity: 'low',
                    title: 'Low informational check',
                    description: 'Example low severity.',
                    file: 'config/sanctum.php',
                    line: 22,
                    remediation: 'Set expiration.',
                ),
            ],
            severityCounts: ['critical' => 1, 'high' => 0, 'medium' => 1, 'low' => 1],
            filesScanned: 3,
            rulesChecked: AuthSurfaceAuditor::ALL_RULES,
            auditedAt: '2026-12-08T19:00:00+00:00',
        );

        $decoded = json_decode($this->formatter->toSarif($report), true, 512, JSON_THROW_ON_ERROR);
        $results = $decoded['runs'][0]['results'];

        $this->assertCount(3, $results);

        $this->assertSame('LAUTH-004', $results[0]['ruleId']);
        $this->assertSame(3, $results[0]['ruleIndex']);
        $this->assertSame('error', $results[0]['level']);
        $this->assertSame('app/Models/User.php', $results[0]['locations'][0]['physicalLocation']['artifactLocation']['uri']);
        $this->assertSame(14, $results[0]['locations'][0]['physicalLocation']['region']['startLine']);
        $this->assertSame('$guarded = []', $results[0]['locations'][0]['physicalLocation']['region']['snippet']['text']);

        $this->assertSame('LAUTH-003', $results[1]['ruleId']);
        $this->assertSame(2, $results[1]['ruleIndex']);
        $this->assertSame('warning', $results[1]['level']);
        $this->assertSame('resources/views/profile.blade.php', $results[1]['locations'][0]['physicalLocation']['artifactLocation']['uri']);

        $this->assertSame('LAUTH-001', $results[2]['ruleId']);
        $this->assertSame(0, $results[2]['ruleIndex']);
        $this->assertSame('note', $results[2]['level']);
        $this->assertArrayNotHasKey('snippet', $results[2]['locations'][0]['physicalLocation']['region']);
    }

    public function test_to_sarif_omits_region_when_line_is_null(): void
    {
        $report = (new AuthSurfaceAuditor())->auditConfig([
            'sanctum' => ['expiration' => null],
        ]);

        $decoded = json_decode($this->formatter->toSarif($report), true, 512, JSON_THROW_ON_ERROR);
        $results = $decoded['runs'][0]['results'];

        $this->assertCount(1, $results);
        $this->assertSame('LAUTH-001', $results[0]['ruleId']);
        $this->assertSame('error', $results[0]['level']);
        $this->assertSame('runtime:config.sanctum', $results[0]['locations'][0]['physicalLocation']['artifactLocation']['uri']);
        $this->assertArrayNotHasKey('region', $results[0]['locations'][0]['physicalLocation']);
    }

    public function test_to_sarif_returns_empty_results_for_clean_report(): void
    {
        $report = (new AuthSurfaceAuditor())->audit($this->fixturePath('hardened'));

        $decoded = json_decode($this->formatter->toSarif($report), true, 512, JSON_THROW_ON_ERROR);

        $this->assertSame('2.1.0', $decoded['version']);
        $this->assertCount(8, $decoded['runs'][0]['tool']['driver']['rules']);
        $this->assertSame([], $decoded['runs'][0]['results']);
        $this->assertSame(100, $decoded['runs'][0]['properties']['score']);
    }
}
