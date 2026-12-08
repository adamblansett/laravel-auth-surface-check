<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Data;

/**
 * Aggregated security posture report produced by AuthSurfaceAuditor.
 */
final readonly class AuthAuditReport
{
    /**
     * @param  list<AuthFinding>  $findings
     * @param  array{critical: int, high: int, medium: int, low: int}  $severityCounts
     * @param  list<string>  $rulesChecked
     */
    public function __construct(
        public string $targetPath,
        public int $score,
        public array $findings,
        public array $severityCounts,
        public int $filesScanned,
        public array $rulesChecked,
        public string $auditedAt,
    ) {
    }

    /**
     * Whether zero security findings were detected.
     */
    public function isClean(): bool
    {
        return $this->findings === [];
    }

    /**
     * Determine whether any finding meets or exceeds the given severity threshold.
     */
    public function hasFindingsAtOrAbove(string $threshold): bool
    {
        foreach ($this->findings as $finding) {
            if ($finding->meetsThreshold($threshold)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Return the highest severity present across all findings, or null if clean.
     */
    public function highestSeverity(): ?string
    {
        foreach (['critical', 'high', 'medium', 'low'] as $severity) {
            if (($this->severityCounts[$severity] ?? 0) > 0) {
                return $severity;
            }
        }

        return null;
    }

    /**
     * Convert this report to a JSON-serializable associative array.
     *
     * @return array{
     *     target_path: string,
     *     score: int,
     *     clean: bool,
     *     total_findings: int,
     *     severity_counts: array{critical: int, high: int, medium: int, low: int},
     *     files_scanned: int,
     *     rules_checked: list<string>,
     *     audited_at: string,
     *     findings: list<array<string, mixed>>
     * }
     */
    public function toArray(): array
    {
        return [
            'target_path' => $this->targetPath,
            'score' => $this->score,
            'clean' => $this->isClean(),
            'total_findings' => count($this->findings),
            'severity_counts' => $this->severityCounts,
            'files_scanned' => $this->filesScanned,
            'rules_checked' => $this->rulesChecked,
            'audited_at' => $this->auditedAt,
            'findings' => array_map(
                static fn (AuthFinding $finding): array => $finding->toArray(),
                $this->findings,
            ),
        ];
    }

    /**
     * Encode this report as a JSON string.
     */
    public function toJson(int $flags = JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES): string
    {
        return (string) json_encode($this->toArray(), $flags | JSON_THROW_ON_ERROR);
    }
}
