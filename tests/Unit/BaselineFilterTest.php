<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Tests\Unit;

use AdamBlansett\AuthSurfaceCheck\Data\AuthAuditReport;
use AdamBlansett\AuthSurfaceCheck\Data\AuthFinding;
use AdamBlansett\AuthSurfaceCheck\Services\AuthSurfaceAuditor;
use AdamBlansett\AuthSurfaceCheck\Services\BaselineFilter;
use AdamBlansett\AuthSurfaceCheck\Tests\TestCase;
use InvalidArgumentException;

final class BaselineFilterTest extends TestCase
{
    private BaselineFilter $filter;

    protected function setUp(): void
    {
        parent::setUp();
        $this->filter = new BaselineFilter();
    }

    public function test_filter_suppresses_rule_id_strings_and_rule_file_objects(): void
    {
        $report = new AuthAuditReport(
            targetPath: '/tmp/app',
            score: 47,
            findings: [
                new AuthFinding('LAUTH-001', 'high', 'T1', 'D1', 'config/sanctum.php', 5, 'R1'),
                new AuthFinding('LAUTH-003', 'medium', 'T2', 'D2', 'resources/views/a.blade.php', 3, 'R2'),
                new AuthFinding('LAUTH-003', 'medium', 'T3', 'D3', 'resources/views/b.blade.php', 8, 'R3'),
                new AuthFinding('LAUTH-004', 'critical', 'T4', 'D4', 'app/Models/User.php', 12, 'R4'),
            ],
            severityCounts: ['critical' => 1, 'high' => 1, 'medium' => 2, 'low' => 0],
            filesScanned: 4,
            rulesChecked: AuthSurfaceAuditor::ALL_RULES,
            auditedAt: '2026-12-08T19:00:00+00:00',
        );

        $baselineFile = tempnam(sys_get_temp_dir(), 'lauth_baseline_');
        $this->assertNotFalse($baselineFile);

        try {
            file_put_contents($baselineFile, json_encode([
                'ignore' => [
                    'LAUTH-003',
                    ['ruleId' => 'LAUTH-001', 'file' => 'config\\sanctum.php'],
                ],
            ], JSON_THROW_ON_ERROR));

            $filtered = $this->filter->applyBaselineFile($report, $baselineFile);

            $this->assertCount(1, $filtered->findings);
            $this->assertSame('LAUTH-004', $filtered->findings[0]->ruleId);
            $this->assertSame(['critical' => 1, 'high' => 0, 'medium' => 0, 'low' => 0], $filtered->severityCounts);
            $this->assertSame(75, $filtered->score);
            $this->assertFalse($filtered->isClean());
        } finally {
            @unlink($baselineFile);
        }
    }

    public function test_filter_restores_clean_state_when_all_findings_are_suppressed(): void
    {
        $report = (new AuthSurfaceAuditor())->audit($this->fixturePath('medium-only'));
        $this->assertFalse($report->isClean());

        $filtered = $this->filter->filterReport($report, [
            ['ruleId' => 'LAUTH-003', 'file' => 'resources/views/notice.blade.php', 'line' => null],
        ]);

        $this->assertTrue($filtered->isClean());
        $this->assertSame(100, $filtered->score);
        $this->assertSame(['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0], $filtered->severityCounts);
        $this->assertFalse($filtered->hasFindingsAtOrAbove('low'));
    }

    public function test_load_rules_throws_for_missing_or_invalid_baseline_json(): void
    {
        $invalidFile = tempnam(sys_get_temp_dir(), 'lauth_bad_baseline_');
        $this->assertNotFalse($invalidFile);

        try {
            file_put_contents($invalidFile, '{not-valid-json');

            $this->expectException(InvalidArgumentException::class);
            $this->filter->loadRules($invalidFile);
        } finally {
            @unlink($invalidFile);
        }
    }
}
