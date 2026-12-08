<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Services;

use AdamBlansett\AuthSurfaceCheck\Data\AuthAuditReport;
use AdamBlansett\AuthSurfaceCheck\Data\AuthFinding;
use InvalidArgumentException;
use JsonException;

/**
 * Loads JSON baseline suppression rules and filters matching findings from an AuthAuditReport.
 */
final class BaselineFilter
{
    /**
     * @var array<string, int>
     */
    private const DEFAULT_SEVERITY_WEIGHTS = [
        'critical' => 25,
        'high' => 15,
        'medium' => 8,
        'low' => 4,
    ];

    /**
     * Load a baseline JSON file and apply its suppression rules to a report.
     *
     * @param  array<string, int|float>  $severityWeights
     */
    public function applyBaselineFile(
        AuthAuditReport $report,
        string $baselinePath,
        array $severityWeights = [],
    ): AuthAuditReport {
        $rules = $this->loadRules($baselinePath, $report->targetPath);

        return $this->filterReport($report, $rules, $severityWeights);
    }

    /**
     * Parse baseline ignore rules from a JSON file.
     *
     * Supports `{ "ignore": [ "LAUTH-003", { "ruleId": "LAUTH-001", "file": "config/sanctum.php" } ] }`
     * as well as a top-level JSON list of entries.
     *
     * @return list<array{ruleId: string, file: ?string, line: ?int}>
     */
    public function loadRules(string $baselinePath, ?string $basePath = null): array
    {
        $resolvedPath = $this->resolveBaselinePath($baselinePath, $basePath);
        $raw = @file_get_contents($resolvedPath);

        if ($raw === false) {
            throw new InvalidArgumentException("Unable to read baseline file: {$baselinePath}");
        }

        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new InvalidArgumentException("Invalid baseline JSON in {$baselinePath}: {$e->getMessage()}", 0, $e);
        }

        if (! is_array($decoded)) {
            throw new InvalidArgumentException("Baseline JSON must decode to an object or array: {$baselinePath}");
        }

        if (array_key_exists('ignore', $decoded)) {
            if (! is_array($decoded['ignore'])) {
                throw new InvalidArgumentException("Baseline 'ignore' field must be an array: {$baselinePath}");
            }
            $entries = $decoded['ignore'];
        } elseif (array_is_list($decoded)) {
            $entries = $decoded;
        } else {
            throw new InvalidArgumentException("Baseline JSON must contain an 'ignore' array: {$baselinePath}");
        }

        $rules = [];
        foreach ($entries as $entry) {
            $rules[] = $this->parseRuleEntry($entry, $baselinePath);
        }

        return $rules;
    }

    /**
     * Filter suppressed findings from a report and recalculate score and severity counts.
     *
     * @param  list<array{ruleId: string, file: ?string, line: ?int}>  $ignoreRules
     * @param  array<string, int|float>  $severityWeights
     */
    public function filterReport(
        AuthAuditReport $report,
        array $ignoreRules,
        array $severityWeights = [],
    ): AuthAuditReport {
        if ($ignoreRules === []) {
            return $report;
        }

        $remaining = [];
        foreach ($report->findings as $finding) {
            if (! $this->isFindingSuppressed($finding, $ignoreRules)) {
                $remaining[] = $finding;
            }
        }

        $weights = $severityWeights !== [] ? $severityWeights : self::DEFAULT_SEVERITY_WEIGHTS;
        $severityCounts = [
            'critical' => 0,
            'high' => 0,
            'medium' => 0,
            'low' => 0,
        ];
        $penalty = 0;

        foreach ($remaining as $finding) {
            $severity = strtolower($finding->severity);
            if (isset($severityCounts[$severity])) {
                $severityCounts[$severity]++;
            }
            $penalty += (int) ($weights[$severity] ?? 0);
        }

        $score = max(0, min(100, 100 - $penalty));

        return new AuthAuditReport(
            targetPath: $report->targetPath,
            score: $score,
            findings: $remaining,
            severityCounts: $severityCounts,
            filesScanned: $report->filesScanned,
            rulesChecked: $report->rulesChecked,
            auditedAt: $report->auditedAt,
        );
    }

    /**
     * @return array{ruleId: string, file: ?string, line: ?int}
     */
    private function parseRuleEntry(mixed $entry, string $baselinePath): array
    {
        if (is_string($entry)) {
            $ruleId = strtoupper(trim($entry));
            if ($ruleId === '') {
                throw new InvalidArgumentException("Baseline ignore ruleId string cannot be empty: {$baselinePath}");
            }

            return [
                'ruleId' => $ruleId,
                'file' => null,
                'line' => null,
            ];
        }

        if (! is_array($entry)) {
            throw new InvalidArgumentException("Each baseline ignore entry must be a ruleId string or object: {$baselinePath}");
        }

        $ruleIdRaw = $entry['ruleId'] ?? $entry['rule_id'] ?? null;
        if (! is_string($ruleIdRaw) || trim($ruleIdRaw) === '') {
            throw new InvalidArgumentException("Each baseline ignore object must include a non-empty 'ruleId': {$baselinePath}");
        }

        $fileRaw = $entry['file'] ?? null;
        if ($fileRaw !== null && ! is_string($fileRaw)) {
            throw new InvalidArgumentException("Baseline ignore 'file' must be a string or null: {$baselinePath}");
        }

        $lineRaw = $entry['line'] ?? null;
        if ($lineRaw !== null && ! is_int($lineRaw)) {
            throw new InvalidArgumentException("Baseline ignore 'line' must be an integer or null: {$baselinePath}");
        }

        $normalizedFile = null;
        if (is_string($fileRaw) && trim($fileRaw) !== '') {
            $normalizedFile = $this->normalizePath($fileRaw);
        }

        return [
            'ruleId' => strtoupper(trim($ruleIdRaw)),
            'file' => $normalizedFile,
            'line' => $lineRaw,
        ];
    }

    /**
     * @param  list<array{ruleId: string, file: ?string, line: ?int}>  $ignoreRules
     */
    private function isFindingSuppressed(AuthFinding $finding, array $ignoreRules): bool
    {
        $findingRuleId = strtoupper($finding->ruleId);
        $findingFile = $this->normalizePath($finding->file);

        foreach ($ignoreRules as $rule) {
            if ($findingRuleId !== $rule['ruleId']) {
                continue;
            }

            if ($rule['file'] !== null && $rule['file'] !== '*') {
                $pattern = $rule['file'];
                if ($findingFile !== $pattern && ! fnmatch($pattern, $findingFile)) {
                    continue;
                }
            }

            if ($rule['line'] !== null && $finding->line !== $rule['line']) {
                continue;
            }

            return true;
        }

        return false;
    }

    private function resolveBaselinePath(string $baselinePath, ?string $basePath): string
    {
        if (is_file($baselinePath)) {
            return $baselinePath;
        }

        if ($basePath !== null && ! $this->isAbsolutePath($baselinePath)) {
            $candidate = rtrim($basePath, '/\\').DIRECTORY_SEPARATOR.$baselinePath;
            if (is_file($candidate)) {
                return $candidate;
            }
        }

        throw new InvalidArgumentException("Baseline file does not exist: {$baselinePath}");
    }

    private function isAbsolutePath(string $path): bool
    {
        return str_starts_with($path, '/')
            || str_starts_with($path, '\\')
            || preg_match('/^[A-Za-z]:[\/\\\\]/', $path) === 1;
    }

    private function normalizePath(string $path): string
    {
        $normalized = str_replace('\\', '/', trim($path));
        while (str_starts_with($normalized, './')) {
            $normalized = substr($normalized, 2);
        }

        return ltrim($normalized, '/');
    }
}
