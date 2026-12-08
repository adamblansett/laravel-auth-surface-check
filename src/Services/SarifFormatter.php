<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Services;

use AdamBlansett\AuthSurfaceCheck\Data\AuthAuditReport;
use AdamBlansett\AuthSurfaceCheck\Data\AuthFinding;

/**
 * Formats AuthAuditReport instances as SARIF 2.1.0 JSON for GitHub Code Scanning and CI tooling.
 */
final class SarifFormatter
{
    public const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';

    public const SARIF_VERSION = '2.1.0';

    public const TOOL_NAME = 'laravel-auth-surface-check';

    public const TOOL_INFORMATION_URI = 'https://github.com/adamblansett/laravel-auth-surface-check';

    public const TOOL_VERSION = '0.1.0';

    /**
     * Rule metadata catalog aligned with LAUTH-001..LAUTH-008.
     *
     * @var array<string, array{
     *     name: string,
     *     severity: string,
     *     securitySeverity: string,
     *     shortDescription: string,
     *     fullDescription: string,
     *     help: string,
     *     tags: list<string>
     * }>
     */
    private const RULE_CATALOG = [
        'LAUTH-001' => [
            'name' => 'SanctumTokenExpiration',
            'severity' => 'high',
            'securitySeverity' => '7.5',
            'shortDescription' => 'Sanctum API tokens never expire',
            'fullDescription' => 'Detects config/sanctum.php or runtime configuration where expiration is null or non-positive, allowing leaked personal access tokens to remain valid indefinitely.',
            'help' => "Set 'expiration' in config/sanctum.php to a positive integer number of minutes (e.g., 60 or env('SANCTUM_EXPIRATION', 60)).",
            'tags' => ['security', 'laravel', 'sanctum', 'authentication', 'token-lifetime'],
        ],
        'LAUTH-002' => [
            'name' => 'SanctumWildcardAbilities',
            'severity' => 'high',
            'securitySeverity' => '7.5',
            'shortDescription' => 'Wildcard Sanctum token abilities granted',
            'fullDescription' => "Detects createToken() calls or runtime token configuration granting the '*' wildcard ability instead of least-privilege scopes.",
            'help' => "Replace ['*'] with explicit least-privilege abilities such as ['orders:read', 'profile:update'].",
            'tags' => ['security', 'laravel', 'sanctum', 'authorization', 'least-privilege'],
        ],
        'LAUTH-003' => [
            'name' => 'BladeRawOutputSink',
            'severity' => 'medium',
            'securitySeverity' => '5.0',
            'shortDescription' => 'Unescaped Blade raw output sink',
            'fullDescription' => 'Detects unescaped {!! ... !!} Blade output expressions (excluding Blade comments) that bypass HTML entity escaping and can introduce cross-site scripting (XSS).',
            'help' => 'Use escaped Blade interpolation {{ ... }} or sanitize untrusted HTML with a strict HTML purifier before rendering.',
            'tags' => ['security', 'laravel', 'blade', 'xss'],
        ],
        'LAUTH-004' => [
            'name' => 'EloquentMassAssignment',
            'severity' => 'critical',
            'securitySeverity' => '9.0',
            'shortDescription' => 'Eloquent mass-assignment protection disabled',
            'fullDescription' => 'Detects Eloquent models setting $guarded = [] or calls to Model::unguard() that allow unrestricted mass assignment of protected attributes.',
            'help' => 'Define an explicit $fillable allowlist of safe user-editable attributes on each Eloquent model and remove Model::unguard().',
            'tags' => ['security', 'laravel', 'eloquent', 'mass-assignment'],
        ],
        'LAUTH-005' => [
            'name' => 'NonLocalDebugMode',
            'severity' => 'critical',
            'securitySeverity' => '9.0',
            'shortDescription' => 'Debug mode enabled in non-local environment',
            'fullDescription' => 'Detects app.debug => true in non-local config/app.php or APP_DEBUG=true in non-local environment files, risking exposure of exception stack traces and secrets.',
            'help' => "Set 'debug' => (bool) env('APP_DEBUG', false) in config/app.php and ensure APP_DEBUG=false in staging and production environments.",
            'tags' => ['security', 'laravel', 'configuration', 'information-exposure'],
        ],
        'LAUTH-006' => [
            'name' => 'InsecureSessionCookies',
            'severity' => 'high',
            'securitySeverity' => '7.5',
            'shortDescription' => 'Insecure session cookie attributes',
            'fullDescription' => 'Detects config/session.php or runtime session configuration where http_only is false, secure is false, or same_site is null.',
            'help' => "Configure session cookies with 'http_only' => true, 'secure' => env('SESSION_SECURE_COOKIE', true), and 'same_site' => 'lax' or 'strict'.",
            'tags' => ['security', 'laravel', 'session', 'cookies', 'csrf'],
        ],
        'LAUTH-007' => [
            'name' => 'PermissiveCorsCredentials',
            'severity' => 'high',
            'securitySeverity' => '7.5',
            'shortDescription' => 'Permissive CORS wildcard combined with credentials',
            'fullDescription' => "Detects config/cors.php or runtime CORS configuration combining allowed_origins => ['*'] with supports_credentials => true.",
            'help' => "Restrict 'allowed_origins' to explicit trusted domains or set 'supports_credentials' => false.",
            'tags' => ['security', 'laravel', 'cors', 'credentials'],
        ],
        'LAUTH-008' => [
            'name' => 'UnprotectedStateChangingRoute',
            'severity' => 'high',
            'securitySeverity' => '7.5',
            'shortDescription' => 'State-changing route lacks auth or throttle middleware',
            'fullDescription' => 'Detects POST, PUT, PATCH, DELETE, match, or any routes registered outside auth, auth:*, or throttle middleware protection (excluding explicit allowlist entries).',
            'help' => "Wrap state-changing routes in Route::middleware(['auth:sanctum', 'throttle:api'])->group(...) or add intentional public endpoints to route_allowlist.",
            'tags' => ['security', 'laravel', 'routing', 'middleware', 'authentication'],
        ],
    ];

    /**
     * Encode an AuthAuditReport as a SARIF 2.1.0 JSON string.
     */
    public function toSarif(
        AuthAuditReport $report,
        int $flags = JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES,
    ): string {
        return (string) json_encode($this->toSarifArray($report), $flags | JSON_THROW_ON_ERROR);
    }

    /**
     * Build the SARIF 2.1.0 associative structure for an AuthAuditReport.
     *
     * @return array<string, mixed>
     */
    public function toSarifArray(AuthAuditReport $report): array
    {
        $rules = [];
        $ruleIndices = [];

        foreach (self::RULE_CATALOG as $ruleId => $meta) {
            $ruleIndices[$ruleId] = count($rules);
            $rules[] = [
                'id' => $ruleId,
                'name' => $meta['name'],
                'shortDescription' => [
                    'text' => $meta['shortDescription'],
                ],
                'fullDescription' => [
                    'text' => $meta['fullDescription'],
                ],
                'help' => [
                    'text' => $meta['help'],
                    'markdown' => "**Remediation:** {$meta['help']}",
                ],
                'defaultConfiguration' => [
                    'level' => $this->mapSeverityToSarifLevel($meta['severity']),
                ],
                'properties' => [
                    'tags' => $meta['tags'],
                    'precision' => 'high',
                    'security-severity' => $meta['securitySeverity'],
                ],
            ];
        }

        $results = array_map(
            fn (AuthFinding $finding): array => $this->formatFindingResult($finding, $ruleIndices),
            $report->findings,
        );

        return [
            '$schema' => self::SARIF_SCHEMA,
            'version' => self::SARIF_VERSION,
            'runs' => [
                [
                    'tool' => [
                        'driver' => [
                            'name' => self::TOOL_NAME,
                            'version' => self::TOOL_VERSION,
                            'informationUri' => self::TOOL_INFORMATION_URI,
                            'rules' => $rules,
                        ],
                    ],
                    'invocations' => [
                        [
                            'executionSuccessful' => true,
                            'endTimeUtc' => $report->auditedAt,
                        ],
                    ],
                    'results' => $results,
                    'properties' => [
                        'targetPath' => $report->targetPath,
                        'score' => $report->score,
                        'filesScanned' => $report->filesScanned,
                        'rulesChecked' => $report->rulesChecked,
                    ],
                ],
            ],
        ];
    }

    /**
     * @param  array<string, int>  $ruleIndices
     * @return array<string, mixed>
     */
    private function formatFindingResult(AuthFinding $finding, array $ruleIndices): array
    {
        $physicalLocation = [
            'artifactLocation' => [
                'uri' => $this->normalizeUri($finding->file),
                'uriBaseId' => '%SRCROOT%',
            ],
        ];

        if ($finding->line !== null && $finding->line >= 1) {
            $region = [
                'startLine' => $finding->line,
            ];
            if ($finding->snippet !== null && $finding->snippet !== '') {
                $region['snippet'] = [
                    'text' => $finding->snippet,
                ];
            }
            $physicalLocation['region'] = $region;
        }

        $result = [
            'ruleId' => $finding->ruleId,
            'level' => $this->mapSeverityToSarifLevel($finding->severity),
            'message' => [
                'text' => "{$finding->title}: {$finding->description} Remediation: {$finding->remediation}",
            ],
            'locations' => [
                [
                    'physicalLocation' => $physicalLocation,
                ],
            ],
            'properties' => [
                'severity' => strtolower($finding->severity),
                'remediation' => $finding->remediation,
            ],
        ];

        if (isset($ruleIndices[$finding->ruleId])) {
            $result['ruleIndex'] = $ruleIndices[$finding->ruleId];
        }

        if ($finding->snippet !== null && $finding->snippet !== '') {
            $result['properties']['snippet'] = $finding->snippet;
        }

        return $result;
    }

    private function mapSeverityToSarifLevel(string $severity): string
    {
        return match (strtolower($severity)) {
            'critical', 'high' => 'error',
            'medium' => 'warning',
            default => 'note',
        };
    }

    private function normalizeUri(string $path): string
    {
        $normalized = str_replace('\\', '/', trim($path));
        while (str_starts_with($normalized, './')) {
            $normalized = substr($normalized, 2);
        }

        return ltrim($normalized, '/');
    }
}
