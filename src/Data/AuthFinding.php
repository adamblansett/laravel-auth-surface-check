<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Data;

/**
 * Immutable representation of a single security finding produced by AuthSurfaceAuditor.
 */
final readonly class AuthFinding
{
    public const SEVERITY_ORDER = [
        'low' => 1,
        'medium' => 2,
        'high' => 3,
        'critical' => 4,
    ];

    public function __construct(
        public string $ruleId,
        public string $severity,
        public string $title,
        public string $description,
        public string $file,
        public ?int $line,
        public string $remediation,
        public ?string $snippet = null,
    ) {
    }

    /**
     * Determine whether this finding's severity meets or exceeds the given threshold.
     */
    public function meetsThreshold(string $threshold): bool
    {
        $normalizedThreshold = strtolower($threshold);
        $normalizedSeverity = strtolower($this->severity);

        $findingRank = self::SEVERITY_ORDER[$normalizedSeverity] ?? 0;
        $thresholdRank = self::SEVERITY_ORDER[$normalizedThreshold] ?? PHP_INT_MAX;

        return $findingRank >= $thresholdRank;
    }

    /**
     * Convert this finding to a JSON-serializable associative array.
     *
     * @return array{
     *     rule_id: string,
     *     severity: string,
     *     title: string,
     *     description: string,
     *     file: string,
     *     line: ?int,
     *     remediation: string,
     *     snippet: ?string
     * }
     */
    public function toArray(): array
    {
        return [
            'rule_id' => $this->ruleId,
            'severity' => $this->severity,
            'title' => $this->title,
            'description' => $this->description,
            'file' => $this->file,
            'line' => $this->line,
            'remediation' => $this->remediation,
            'snippet' => $this->snippet,
        ];
    }
}
