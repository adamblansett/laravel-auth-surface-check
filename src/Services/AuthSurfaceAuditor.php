<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Services;

use AdamBlansett\AuthSurfaceCheck\Data\AuthAuditReport;
use AdamBlansett\AuthSurfaceCheck\Data\AuthFinding;
use DateTimeImmutable;
use DateTimeInterface;
use InvalidArgumentException;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

/**
 * Audits Laravel application files and runtime configuration arrays against LAUTH-001..LAUTH-008.
 */
final class AuthSurfaceAuditor
{
    /**
     * @var list<string>
     */
    public const ALL_RULES = [
        'LAUTH-001',
        'LAUTH-002',
        'LAUTH-003',
        'LAUTH-004',
        'LAUTH-005',
        'LAUTH-006',
        'LAUTH-007',
        'LAUTH-008',
    ];

    /**
     * @var array<string, mixed>
     */
    private array $config;

    /**
     * @param  array<string, mixed>  $config
     */
    public function __construct(array $config = [])
    {
        $this->config = array_replace_recursive([
            'enabled_rules' => self::ALL_RULES,
            'protected_middleware' => [
                'auth',
                'auth:*',
                'throttle',
                'throttle:*',
            ],
            'route_allowlist' => [
                'login',
                '*/login',
                'logout',
                '*/logout',
                'register',
                '*/register',
                'forgot-password',
                '*/forgot-password',
                'reset-password',
                '*/reset-password',
                'password/*',
                '*/password/*',
                'sanctum/csrf-cookie',
                'webhook',
                'webhook/*',
                '*/webhook',
                '*/webhook/*',
                'webhooks',
                'webhooks/*',
                '*/webhooks',
                '*/webhooks/*',
            ],
            'severity_weights' => [
                'critical' => 25,
                'high' => 15,
                'medium' => 8,
                'low' => 4,
            ],
        ], $config);
    }

    /**
     * Audit a Laravel project directory and optional runtime configuration arrays.
     *
     * @param  array<string, mixed>  $runtimeConfig
     */
    public function audit(string $basePath, array $runtimeConfig = []): AuthAuditReport
    {
        $resolvedPath = realpath($basePath);

        if ($resolvedPath === false || ! is_dir($resolvedPath)) {
            throw new InvalidArgumentException("Target path does not exist or is not a directory: {$basePath}");
        }

        $findings = [];
        $filesScanned = 0;
        $enabledRules = $this->enabledRules();

        if ($this->isRuleEnabled('LAUTH-001', $enabledRules)) {
            $sanctumFile = $resolvedPath.DIRECTORY_SEPARATOR.'config'.DIRECTORY_SEPARATOR.'sanctum.php';
            if (is_file($sanctumFile)) {
                $filesScanned++;
                $findings = array_merge($findings, $this->checkSanctumFile($sanctumFile, $resolvedPath));
            }
            if (isset($runtimeConfig['sanctum']) && is_array($runtimeConfig['sanctum'])) {
                $findings = array_merge($findings, $this->checkSanctumRuntime($runtimeConfig['sanctum']));
            }
        }

        if ($this->isRuleEnabled('LAUTH-002', $enabledRules)) {
            $phpFiles = array_merge(
                $this->findFiles($resolvedPath.DIRECTORY_SEPARATOR.'app', 'php'),
                $this->findFiles($resolvedPath.DIRECTORY_SEPARATOR.'routes', 'php'),
            );
            foreach ($phpFiles as $file) {
                $filesScanned++;
                $findings = array_merge($findings, $this->checkWildcardTokenAbilitiesFile($file, $resolvedPath));
            }
            if (isset($runtimeConfig['tokens']) && is_array($runtimeConfig['tokens'])) {
                $findings = array_merge($findings, $this->checkWildcardTokenAbilitiesRuntime($runtimeConfig['tokens']));
            }
        }

        if ($this->isRuleEnabled('LAUTH-003', $enabledRules)) {
            $bladeFiles = $this->findFiles($resolvedPath.DIRECTORY_SEPARATOR.'resources'.DIRECTORY_SEPARATOR.'views', 'blade.php');
            foreach ($bladeFiles as $file) {
                $filesScanned++;
                $findings = array_merge($findings, $this->checkBladeRawOutputsFile($file, $resolvedPath));
            }
        }

        if ($this->isRuleEnabled('LAUTH-004', $enabledRules)) {
            $appFiles = $this->findFiles($resolvedPath.DIRECTORY_SEPARATOR.'app', 'php');
            foreach ($appFiles as $file) {
                $filesScanned++;
                $findings = array_merge($findings, $this->checkEloquentMassAssignmentFile($file, $resolvedPath));
            }
            if (isset($runtimeConfig['eloquent']) && is_array($runtimeConfig['eloquent'])) {
                $findings = array_merge($findings, $this->checkEloquentMassAssignmentRuntime($runtimeConfig['eloquent']));
            }
        }

        if ($this->isRuleEnabled('LAUTH-005', $enabledRules)) {
            $appConfigFile = $resolvedPath.DIRECTORY_SEPARATOR.'config'.DIRECTORY_SEPARATOR.'app.php';
            if (is_file($appConfigFile)) {
                $filesScanned++;
                $findings = array_merge($findings, $this->checkAppDebugFile($appConfigFile, $resolvedPath));
            }
            foreach (['.env', '.env.production', '.env.staging', '.env.prod'] as $envName) {
                $envFile = $resolvedPath.DIRECTORY_SEPARATOR.$envName;
                if (is_file($envFile)) {
                    $filesScanned++;
                    $findings = array_merge($findings, $this->checkEnvDebugFile($envFile, $resolvedPath));
                }
            }
            if (isset($runtimeConfig['app']) && is_array($runtimeConfig['app'])) {
                $findings = array_merge($findings, $this->checkAppDebugRuntime($runtimeConfig['app']));
            }
        }

        if ($this->isRuleEnabled('LAUTH-006', $enabledRules)) {
            $sessionFile = $resolvedPath.DIRECTORY_SEPARATOR.'config'.DIRECTORY_SEPARATOR.'session.php';
            if (is_file($sessionFile)) {
                $filesScanned++;
                $findings = array_merge($findings, $this->checkSessionCookiesFile($sessionFile, $resolvedPath));
            }
            if (isset($runtimeConfig['session']) && is_array($runtimeConfig['session'])) {
                $findings = array_merge($findings, $this->checkSessionCookiesRuntime($runtimeConfig['session']));
            }
        }

        if ($this->isRuleEnabled('LAUTH-007', $enabledRules)) {
            $corsFile = $resolvedPath.DIRECTORY_SEPARATOR.'config'.DIRECTORY_SEPARATOR.'cors.php';
            if (is_file($corsFile)) {
                $filesScanned++;
                $findings = array_merge($findings, $this->checkCorsFile($corsFile, $resolvedPath));
            }
            if (isset($runtimeConfig['cors']) && is_array($runtimeConfig['cors'])) {
                $findings = array_merge($findings, $this->checkCorsRuntime($runtimeConfig['cors']));
            }
        }

        if ($this->isRuleEnabled('LAUTH-008', $enabledRules)) {
            $routeFiles = $this->findFiles($resolvedPath.DIRECTORY_SEPARATOR.'routes', 'php');
            foreach ($routeFiles as $file) {
                $filesScanned++;
                $findings = array_merge($findings, $this->checkRouteMiddlewareFile($file, $resolvedPath));
            }
            if (isset($runtimeConfig['routes']) && is_array($runtimeConfig['routes'])) {
                $findings = array_merge($findings, $this->checkRouteMiddlewareRuntime($runtimeConfig['routes']));
            }
        }

        return $this->buildReport(
            $resolvedPath,
            $this->deduplicateFileAndRuntimeFindings($findings),
            $filesScanned,
            $enabledRules,
        );
    }

    /**
     * Avoid double-penalizing the same issue when both static file scan and runtime config detect it.
     *
     * @param  list<AuthFinding>  $findings
     * @return list<AuthFinding>
     */
    private function deduplicateFileAndRuntimeFindings(array $findings): array
    {
        $seen = [];
        $unique = [];

        foreach ($findings as $finding) {
            $isRuntime = str_starts_with($finding->file, 'runtime:');
            $key = $finding->ruleId.'|'.strtolower($finding->title);

            if ($isRuntime && isset($seen[$key])) {
                continue;
            }

            $seen[$key] = true;
            $unique[] = $finding;
        }

        return $unique;
    }

    /**
     * Audit runtime/config arrays directly without scanning project files.
     *
     * @param  array<string, mixed>  $runtimeConfig
     */
    public function auditConfig(array $runtimeConfig, string $targetLabel = 'runtime-config'): AuthAuditReport
    {
        $findings = [];
        $enabledRules = $this->enabledRules();

        if ($this->isRuleEnabled('LAUTH-001', $enabledRules) && isset($runtimeConfig['sanctum']) && is_array($runtimeConfig['sanctum'])) {
            $findings = array_merge($findings, $this->checkSanctumRuntime($runtimeConfig['sanctum']));
        }
        if ($this->isRuleEnabled('LAUTH-002', $enabledRules) && isset($runtimeConfig['tokens']) && is_array($runtimeConfig['tokens'])) {
            $findings = array_merge($findings, $this->checkWildcardTokenAbilitiesRuntime($runtimeConfig['tokens']));
        }
        if ($this->isRuleEnabled('LAUTH-004', $enabledRules) && isset($runtimeConfig['eloquent']) && is_array($runtimeConfig['eloquent'])) {
            $findings = array_merge($findings, $this->checkEloquentMassAssignmentRuntime($runtimeConfig['eloquent']));
        }
        if ($this->isRuleEnabled('LAUTH-005', $enabledRules) && isset($runtimeConfig['app']) && is_array($runtimeConfig['app'])) {
            $findings = array_merge($findings, $this->checkAppDebugRuntime($runtimeConfig['app']));
        }
        if ($this->isRuleEnabled('LAUTH-006', $enabledRules) && isset($runtimeConfig['session']) && is_array($runtimeConfig['session'])) {
            $findings = array_merge($findings, $this->checkSessionCookiesRuntime($runtimeConfig['session']));
        }
        if ($this->isRuleEnabled('LAUTH-007', $enabledRules) && isset($runtimeConfig['cors']) && is_array($runtimeConfig['cors'])) {
            $findings = array_merge($findings, $this->checkCorsRuntime($runtimeConfig['cors']));
        }
        if ($this->isRuleEnabled('LAUTH-008', $enabledRules) && isset($runtimeConfig['routes']) && is_array($runtimeConfig['routes'])) {
            $findings = array_merge($findings, $this->checkRouteMiddlewareRuntime($runtimeConfig['routes']));
        }

        return $this->buildReport($targetLabel, $findings, 0, $enabledRules);
    }

    /**
     * @param  list<AuthFinding>  $findings
     * @param  list<string>  $enabledRules
     */
    private function buildReport(string $targetPath, array $findings, int $filesScanned, array $enabledRules): AuthAuditReport
    {
        $severityCounts = [
            'critical' => 0,
            'high' => 0,
            'medium' => 0,
            'low' => 0,
        ];

        $weights = $this->config['severity_weights'];
        $penalty = 0;

        foreach ($findings as $finding) {
            $severity = strtolower($finding->severity);
            if (isset($severityCounts[$severity])) {
                $severityCounts[$severity]++;
            }
            $penalty += (int) ($weights[$severity] ?? 0);
        }

        $score = max(0, min(100, 100 - $penalty));

        return new AuthAuditReport(
            targetPath: str_replace('\\', '/', $targetPath),
            score: $score,
            findings: $findings,
            severityCounts: $severityCounts,
            filesScanned: $filesScanned,
            rulesChecked: $enabledRules,
            auditedAt: (new DateTimeImmutable('now'))->format(DateTimeInterface::ATOM),
        );
    }

    /**
     * @return list<AuthFinding>
     */
    private function checkSanctumFile(string $file, string $basePath): array
    {
        $contents = $this->readFileContents($file);
        if ($contents === null) {
            return [];
        }

        $pairs = $this->extractTopLevelConfigPairs($this->tokenizeNonTrivial($contents));
        if (! isset($pairs['expiration'])) {
            return [];
        }

        $valueTokens = $pairs['expiration']['valueTokens'];
        $resolvedDefault = $this->resolveScalarOrEnvDefault($valueTokens);

        if ($resolvedDefault === null && $this->isExplicitNullOrEnvNull($valueTokens)) {
            return [
                new AuthFinding(
                    ruleId: 'LAUTH-001',
                    severity: 'high',
                    title: 'Sanctum API tokens never expire',
                    description: "config/sanctum.php sets 'expiration' => null, allowing leaked personal access tokens to remain valid indefinitely.",
                    file: $this->relativePath($file, $basePath),
                    line: $pairs['expiration']['line'],
                    remediation: "Set 'expiration' in config/sanctum.php to a positive integer number of minutes (e.g., 60 or env('SANCTUM_EXPIRATION', 60)).",
                    snippet: "'expiration' => null",
                ),
            ];
        }

        return [];
    }

    /**
     * @param  array<string, mixed>  $sanctumConfig
     * @return list<AuthFinding>
     */
    private function checkSanctumRuntime(array $sanctumConfig): array
    {
        if (! array_key_exists('expiration', $sanctumConfig)) {
            return [];
        }

        $expiration = $sanctumConfig['expiration'];
        if ($expiration === null || (is_numeric($expiration) && (int) $expiration <= 0)) {
            return [
                new AuthFinding(
                    ruleId: 'LAUTH-001',
                    severity: 'high',
                    title: 'Sanctum API tokens never expire',
                    description: "Runtime config 'sanctum.expiration' is null or non-positive, allowing personal access tokens to remain valid indefinitely.",
                    file: 'runtime:config.sanctum',
                    line: null,
                    remediation: "Configure 'sanctum.expiration' to a positive minute lifetime (e.g., 60).",
                ),
            ];
        }

        return [];
    }

    /**
     * @return list<AuthFinding>
     */
    private function checkWildcardTokenAbilitiesFile(string $file, string $basePath): array
    {
        $contents = $this->readFileContents($file);
        if ($contents === null || ! str_contains($contents, 'createToken')) {
            return [];
        }

        $tokens = $this->tokenizeNonTrivial($contents);
        $findings = [];
        $count = count($tokens);

        for ($i = 0; $i < $count - 3; $i++) {
            $isObjOp = in_array($tokens[$i]['type'], [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR], true);
            $isMethod = $tokens[$i + 1]['type'] === T_STRING && strtolower($tokens[$i + 1]['text']) === 'createtoken';
            $isOpenParen = $tokens[$i + 2]['type'] === '(';

            if (! $isObjOp || ! $isMethod || ! $isOpenParen) {
                continue;
            }

            $args = $this->extractCallArguments($tokens, $i + 2);
            if (count($args) < 2) {
                continue;
            }

            $abilitiesArg = $args[1];
            $strings = $this->extractStringLiterals($abilitiesArg);
            if (in_array('*', $strings, true)) {
                $findings[] = new AuthFinding(
                    ruleId: 'LAUTH-002',
                    severity: 'high',
                    title: 'Wildcard Sanctum token abilities granted',
                    description: "createToken() is invoked with wildcard ability '*', granting full unrestricted access to the issued token.",
                    file: $this->relativePath($file, $basePath),
                    line: $tokens[$i + 1]['line'],
                    remediation: "Replace ['*'] with explicit least-privilege abilities such as ['orders:read', 'profile:update'].",
                    snippet: "createToken(..., ['*'])",
                );
            }
        }

        return $findings;
    }

    /**
     * @param  array<string, mixed>  $tokensConfig
     * @return list<AuthFinding>
     */
    private function checkWildcardTokenAbilitiesRuntime(array $tokensConfig): array
    {
        $abilities = $tokensConfig['abilities'] ?? $tokensConfig['default_abilities'] ?? null;
        if (! is_array($abilities)) {
            return [];
        }

        if (in_array('*', $abilities, true)) {
            return [
                new AuthFinding(
                    ruleId: 'LAUTH-002',
                    severity: 'high',
                    title: 'Wildcard token abilities configured',
                    description: "Runtime token configuration contains wildcard ability '*', granting unrestricted access.",
                    file: 'runtime:config.tokens',
                    line: null,
                    remediation: 'Restrict token abilities to explicit least-privilege scopes.',
                ),
            ];
        }

        return [];
    }

    /**
     * @return list<AuthFinding>
     */
    private function checkBladeRawOutputsFile(string $file, string $basePath): array
    {
        $contents = $this->readFileContents($file);
        if ($contents === null || ! str_contains($contents, '{!!')) {
            return [];
        }

        // Strip Blade comments while preserving line breaks so line numbers remain exact.
        $sanitized = (string) preg_replace_callback(
            '/\{\{--.*?--\}\}/s',
            static fn (array $match): string => str_repeat("\n", substr_count($match[0], "\n")),
            $contents,
        );

        if (! preg_match_all('/\{!!\s*(.+?)\s*!!\}/s', $sanitized, $matches, PREG_OFFSET_CAPTURE)) {
            return [];
        }

        $findings = [];
        $relative = $this->relativePath($file, $basePath);

        foreach ($matches[0] as $idx => $fullMatch) {
            $offset = (int) $fullMatch[1];
            $line = substr_count(substr($sanitized, 0, $offset), "\n") + 1;
            $expr = trim((string) $matches[1][$idx][0]);

            $findings[] = new AuthFinding(
                ruleId: 'LAUTH-003',
                severity: 'medium',
                title: 'Unescaped Blade raw output sink',
                description: 'Raw Blade output {!! ... !!} bypasses HTML entity escaping and can introduce cross-site scripting (XSS) if user-controlled data reaches this sink.',
                file: $relative,
                line: $line,
                remediation: 'Use escaped Blade interpolation {{ ... }} or sanitize untrusted HTML with a strict HTML purifier before rendering.',
                snippet: '{!! '.mb_substr($expr, 0, 80).' !!}',
            );
        }

        return $findings;
    }

    /**
     * @return list<AuthFinding>
     */
    private function checkEloquentMassAssignmentFile(string $file, string $basePath): array
    {
        $contents = $this->readFileContents($file);
        if ($contents === null) {
            return [];
        }

        $tokens = $this->tokenizeNonTrivial($contents);
        $findings = [];
        $relative = $this->relativePath($file, $basePath);
        $count = count($tokens);

        for ($i = 0; $i < $count; $i++) {
            // Pattern 1: $guarded = [] or $guarded = array()
            if (
                $tokens[$i]['type'] === T_VARIABLE
                && $tokens[$i]['text'] === '$guarded'
                && isset($tokens[$i + 1], $tokens[$i + 2])
                && $tokens[$i + 1]['type'] === '='
            ) {
                $isEmptyBracketArray = $tokens[$i + 2]['type'] === '['
                    && isset($tokens[$i + 3])
                    && $tokens[$i + 3]['type'] === ']';

                $isEmptyFuncArray = $tokens[$i + 2]['type'] === T_ARRAY
                    && isset($tokens[$i + 3], $tokens[$i + 4])
                    && $tokens[$i + 3]['type'] === '('
                    && $tokens[$i + 4]['type'] === ')';

                if ($isEmptyBracketArray || $isEmptyFuncArray) {
                    $findings[] = new AuthFinding(
                        ruleId: 'LAUTH-004',
                        severity: 'critical',
                        title: 'Eloquent model disables mass-assignment protection',
                        description: 'Setting $guarded = [] allows every column (including roles, admin flags, and foreign keys) to be mass-assigned.',
                        file: $relative,
                        line: $tokens[$i]['line'],
                        remediation: 'Define an explicit $fillable allowlist of safe user-editable attributes instead of $guarded = [].',
                        snippet: '$guarded = []',
                    );
                }
            }

            // Pattern 2: Model::unguard() or Model::unguard(true)
            if (
                $tokens[$i]['type'] === T_DOUBLE_COLON
                && isset($tokens[$i + 1], $tokens[$i + 2])
                && $tokens[$i + 1]['type'] === T_STRING
                && strtolower($tokens[$i + 1]['text']) === 'unguard'
                && $tokens[$i + 2]['type'] === '('
            ) {
                $args = $this->extractCallArguments($tokens, $i + 2);
                $firstScalar = isset($args[0]) ? $this->resolveScalarLiteral($args[0]) : true;
                if ($firstScalar !== false) {
                    $findings[] = new AuthFinding(
                        ruleId: 'LAUTH-004',
                        severity: 'critical',
                        title: 'Global Eloquent mass-assignment protection disabled',
                        description: 'Calling Model::unguard() disables mass-assignment protection across Eloquent models.',
                        file: $relative,
                        line: $tokens[$i + 1]['line'],
                        remediation: 'Remove Model::unguard() and specify explicit $fillable arrays on each Eloquent model.',
                        snippet: 'Model::unguard()',
                    );
                }
            }
        }

        return $findings;
    }

    /**
     * @param  array<string, mixed>  $eloquentConfig
     * @return list<AuthFinding>
     */
    private function checkEloquentMassAssignmentRuntime(array $eloquentConfig): array
    {
        if (($eloquentConfig['unguarded'] ?? false) === true) {
            return [
                new AuthFinding(
                    ruleId: 'LAUTH-004',
                    severity: 'critical',
                    title: 'Eloquent mass-assignment protection disabled at runtime',
                    description: 'Eloquent models are running unguarded at runtime, allowing unrestricted mass assignment.',
                    file: 'runtime:eloquent',
                    line: null,
                    remediation: 'Avoid Model::unguard() and enforce explicit $fillable allowlists on all models.',
                ),
            ];
        }

        return [];
    }

    /**
     * @return list<AuthFinding>
     */
    private function checkAppDebugFile(string $file, string $basePath): array
    {
        $contents = $this->readFileContents($file);
        if ($contents === null) {
            return [];
        }

        $pairs = $this->extractTopLevelConfigPairs($this->tokenizeNonTrivial($contents));
        if (! isset($pairs['debug'])) {
            return [];
        }

        $envValue = isset($pairs['env'])
            ? $this->resolveScalarOrEnvDefault($pairs['env']['valueTokens'])
            : 'production';

        $isLocalOrTesting = is_string($envValue) && in_array(strtolower($envValue), ['local', 'testing'], true);
        if ($isLocalOrTesting) {
            return [];
        }

        $debugTokens = $this->stripLeadingBoolCast($pairs['debug']['valueTokens']);
        $debugValue = $this->resolveScalarOrEnvDefault($debugTokens);

        if ($debugValue === true) {
            return [
                new AuthFinding(
                    ruleId: 'LAUTH-005',
                    severity: 'critical',
                    title: 'Debug mode enabled or defaulted to true in non-local app config',
                    description: "config/app.php enables 'debug' => true (or defaults APP_DEBUG to true) in a non-local configuration, risking stack-trace and secret exposure.",
                    file: $this->relativePath($file, $basePath),
                    line: $pairs['debug']['line'],
                    remediation: "Set 'debug' => (bool) env('APP_DEBUG', false) in config/app.php and ensure APP_DEBUG=false in production.",
                    snippet: "'debug' => true",
                ),
            ];
        }

        return [];
    }

    /**
     * @return list<AuthFinding>
     */
    private function checkEnvDebugFile(string $file, string $basePath): array
    {
        $contents = $this->readFileContents($file);
        if ($contents === null) {
            return [];
        }

        $lines = preg_split('/\R/', $contents) ?: [];
        $appEnv = null;
        $debugLine = null;
        $debugEnabled = false;

        foreach ($lines as $index => $rawLine) {
            $line = trim($rawLine);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }

            if (preg_match('/^APP_ENV\s*=\s*["\']?([^"\'\s#]+)["\']?/i', $line, $m)) {
                $appEnv = strtolower(trim($m[1]));
            }

            if (preg_match('/^APP_DEBUG\s*=\s*["\']?(true|1|on|yes)["\']?\s*(?:#.*)?$/i', $line)) {
                $debugEnabled = true;
                $debugLine = $index + 1;
            }
        }

        if (! $debugEnabled) {
            return [];
        }

        $filename = strtolower(basename($file));
        $isNonLocalFilename = $filename !== '.env';
        $isNonLocalEnv = $appEnv !== null && ! in_array($appEnv, ['local', 'testing'], true);

        if ($isNonLocalFilename || $isNonLocalEnv) {
            return [
                new AuthFinding(
                    ruleId: 'LAUTH-005',
                    severity: 'critical',
                    title: 'APP_DEBUG=true configured for non-local environment',
                    description: sprintf(
                        '%s sets APP_DEBUG=true%s, exposing sensitive exception stack traces and environment variables.',
                        basename($file),
                        $appEnv !== null ? " with APP_ENV={$appEnv}" : '',
                    ),
                    file: $this->relativePath($file, $basePath),
                    line: $debugLine,
                    remediation: 'Set APP_DEBUG=false in all non-local environment files.',
                    snippet: 'APP_DEBUG=true',
                ),
            ];
        }

        return [];
    }

    /**
     * @param  array<string, mixed>  $appConfig
     * @return list<AuthFinding>
     */
    private function checkAppDebugRuntime(array $appConfig): array
    {
        $env = strtolower((string) ($appConfig['env'] ?? 'production'));
        $debug = (bool) ($appConfig['debug'] ?? false);

        if ($debug && ! in_array($env, ['local', 'testing'], true)) {
            return [
                new AuthFinding(
                    ruleId: 'LAUTH-005',
                    severity: 'critical',
                    title: 'Application debug mode enabled in non-local environment',
                    description: "Runtime configuration has app.debug=true while app.env is '{$env}'.",
                    file: 'runtime:config.app',
                    line: null,
                    remediation: 'Set APP_DEBUG=false for production and staging deployments.',
                ),
            ];
        }

        return [];
    }

    /**
     * @return list<AuthFinding>
     */
    private function checkSessionCookiesFile(string $file, string $basePath): array
    {
        $contents = $this->readFileContents($file);
        if ($contents === null) {
            return [];
        }

        $pairs = $this->extractTopLevelConfigPairs($this->tokenizeNonTrivial($contents));
        $findings = [];
        $relative = $this->relativePath($file, $basePath);

        if (isset($pairs['http_only'])) {
            $val = $this->resolveScalarOrEnvDefault($pairs['http_only']['valueTokens']);
            if ($val === false) {
                $findings[] = new AuthFinding(
                    ruleId: 'LAUTH-006',
                    severity: 'high',
                    title: 'Session cookie http_only flag disabled',
                    description: "config/session.php sets 'http_only' => false, allowing client-side JavaScript to read session cookies.",
                    file: $relative,
                    line: $pairs['http_only']['line'],
                    remediation: "Set 'http_only' => true in config/session.php.",
                    snippet: "'http_only' => false",
                );
            }
        }

        if (isset($pairs['secure'])) {
            $val = $this->resolveScalarOrEnvDefault($pairs['secure']['valueTokens']);
            if ($val === false) {
                $findings[] = new AuthFinding(
                    ruleId: 'LAUTH-006',
                    severity: 'high',
                    title: 'Session cookie secure flag disabled',
                    description: "config/session.php sets 'secure' => false, allowing session cookies to be transmitted over unencrypted HTTP.",
                    file: $relative,
                    line: $pairs['secure']['line'],
                    remediation: "Set 'secure' => env('SESSION_SECURE_COOKIE', true) in config/session.php.",
                    snippet: "'secure' => false",
                );
            }
        }

        if (isset($pairs['same_site'])) {
            $tokens = $pairs['same_site']['valueTokens'];
            $val = $this->resolveScalarOrEnvDefault($tokens);
            if ($val === null && $this->isExplicitNullOrEnvNull($tokens)) {
                $findings[] = new AuthFinding(
                    ruleId: 'LAUTH-006',
                    severity: 'high',
                    title: 'Session cookie same_site attribute is null',
                    description: "config/session.php sets 'same_site' => null, weakening cross-site request forgery (CSRF) defenses.",
                    file: $relative,
                    line: $pairs['same_site']['line'],
                    remediation: "Set 'same_site' => 'lax' or 'strict' in config/session.php.",
                    snippet: "'same_site' => null",
                );
            }
        }

        return $findings;
    }

    /**
     * @param  array<string, mixed>  $sessionConfig
     * @return list<AuthFinding>
     */
    private function checkSessionCookiesRuntime(array $sessionConfig): array
    {
        $findings = [];

        if (array_key_exists('http_only', $sessionConfig) && $sessionConfig['http_only'] === false) {
            $findings[] = new AuthFinding(
                ruleId: 'LAUTH-006',
                severity: 'high',
                title: 'Session cookie http_only flag disabled',
                description: "Runtime config 'session.http_only' is false, exposing session cookies to JavaScript.",
                file: 'runtime:config.session',
                line: null,
                remediation: "Set 'session.http_only' to true.",
            );
        }

        if (array_key_exists('secure', $sessionConfig) && $sessionConfig['secure'] === false) {
            $findings[] = new AuthFinding(
                ruleId: 'LAUTH-006',
                severity: 'high',
                title: 'Session cookie secure flag disabled',
                description: "Runtime config 'session.secure' is false, permitting cookie transmission over plain HTTP.",
                file: 'runtime:config.session',
                line: null,
                remediation: "Set 'session.secure' to true.",
            );
        }

        if (array_key_exists('same_site', $sessionConfig) && $sessionConfig['same_site'] === null) {
            $findings[] = new AuthFinding(
                ruleId: 'LAUTH-006',
                severity: 'high',
                title: 'Session cookie same_site attribute is null',
                description: "Runtime config 'session.same_site' is null, weakening CSRF protection.",
                file: 'runtime:config.session',
                line: null,
                remediation: "Set 'session.same_site' to 'lax' or 'strict'.",
            );
        }

        return $findings;
    }

    /**
     * @return list<AuthFinding>
     */
    private function checkCorsFile(string $file, string $basePath): array
    {
        $contents = $this->readFileContents($file);
        if ($contents === null) {
            return [];
        }

        $pairs = $this->extractTopLevelConfigPairs($this->tokenizeNonTrivial($contents));
        if (! isset($pairs['allowed_origins'], $pairs['supports_credentials'])) {
            return [];
        }

        $origins = $this->extractStringLiterals($pairs['allowed_origins']['valueTokens']);
        $supportsCredentials = $this->resolveScalarOrEnvDefault($pairs['supports_credentials']['valueTokens']);

        if (in_array('*', $origins, true) && $supportsCredentials === true) {
            return [
                new AuthFinding(
                    ruleId: 'LAUTH-007',
                    severity: 'high',
                    title: 'Permissive CORS wildcard combined with credentials',
                    description: "config/cors.php sets 'allowed_origins' => ['*'] together with 'supports_credentials' => true, allowing any origin to make credentialed cross-origin requests.",
                    file: $this->relativePath($file, $basePath),
                    line: $pairs['supports_credentials']['line'],
                    remediation: "Restrict 'allowed_origins' to explicit trusted domains or disable 'supports_credentials'.",
                    snippet: "'allowed_origins' => ['*'], 'supports_credentials' => true",
                ),
            ];
        }

        return [];
    }

    /**
     * @param  array<string, mixed>  $corsConfig
     * @return list<AuthFinding>
     */
    private function checkCorsRuntime(array $corsConfig): array
    {
        $origins = array_map('strval', (array) ($corsConfig['allowed_origins'] ?? []));
        $supportsCredentials = ($corsConfig['supports_credentials'] ?? false) === true;

        if (in_array('*', $origins, true) && $supportsCredentials) {
            return [
                new AuthFinding(
                    ruleId: 'LAUTH-007',
                    severity: 'high',
                    title: 'Permissive CORS wildcard combined with credentials',
                    description: "Runtime config 'cors.allowed_origins' includes '*' while 'cors.supports_credentials' is true.",
                    file: 'runtime:config.cors',
                    line: null,
                    remediation: "Specify explicit trusted origins in 'cors.allowed_origins' or set 'cors.supports_credentials' to false.",
                ),
            ];
        }

        return [];
    }

    /**
     * @return list<AuthFinding>
     */
    private function checkRouteMiddlewareFile(string $file, string $basePath): array
    {
        $contents = $this->readFileContents($file);
        if ($contents === null) {
            return [];
        }

        $tokens = $this->tokenizeNonTrivial($contents);
        $count = count($tokens);
        $findings = [];
        $relative = $this->relativePath($file, $basePath);

        $braceDepth = 0;
        /** @var list<array{braceDepth: int, middleware: list<string>}> $scopeStack */
        $scopeStack = [];

        $i = 0;
        while ($i < $count) {
            $token = $tokens[$i];

            if ($token['type'] === '{') {
                $braceDepth++;
                $i++;
                continue;
            }

            if ($token['type'] === '}') {
                $scopeStack = array_values(array_filter(
                    $scopeStack,
                    static fn (array $scope): bool => $scope['braceDepth'] !== $braceDepth,
                ));
                $braceDepth = max(0, $braceDepth - 1);
                $i++;
                continue;
            }

            if (
                $token['type'] === T_STRING
                && strtolower($token['text']) === 'route'
                && isset($tokens[$i + 1], $tokens[$i + 2], $tokens[$i + 3])
                && $tokens[$i + 1]['type'] === T_DOUBLE_COLON
                && $this->isIdentifierToken($tokens[$i + 2]['type'])
                && $tokens[$i + 3]['type'] === '('
            ) {
                $chain = $this->parseRouteChain($tokens, $i + 2);
                $chainedMiddleware = $chain['middleware'];
                $activeGroupMiddleware = $this->flattenScopeMiddleware($scopeStack);

                if ($chain['opensGroupBraceAt'] !== null) {
                    $scopeStack[] = [
                        'braceDepth' => $braceDepth + 1,
                        'middleware' => $chainedMiddleware,
                    ];
                    // Position loop right at the '{' that opens the group closure.
                    $braceDepth++;
                    $i = $chain['opensGroupBraceAt'] + 1;
                    continue;
                }

                $allMiddleware = array_values(array_unique(array_merge($activeGroupMiddleware, $chainedMiddleware)));

                foreach ($chain['routes'] as $routeCall) {
                    $uri = $routeCall['uri'];
                    $methodLabel = strtoupper(implode('|', $routeCall['methods']));

                    if ($this->isRouteAllowlisted($uri) || $this->isMiddlewareProtected($allMiddleware)) {
                        continue;
                    }

                    $findings[] = new AuthFinding(
                        ruleId: 'LAUTH-008',
                        severity: 'high',
                        title: 'State-changing route lacks auth or throttle middleware',
                        description: sprintf(
                            'Route %s %s is registered outside auth/auth:sanctum/throttle middleware protection.',
                            $methodLabel,
                            $uri,
                        ),
                        file: $relative,
                        line: $routeCall['line'],
                        remediation: "Wrap this route in Route::middleware(['auth:sanctum', 'throttle:api'])->group(...) or add an explicit allowlist entry if intentionally public.",
                        snippet: "Route::{$routeCall['rawMethod']}('{$uri}', ...)",
                    );
                }

                $i = $chain['nextIndex'];
                continue;
            }

            $i++;
        }

        return $findings;
    }

    /**
     * @param  array<int, array<string, mixed>>  $routes
     * @return list<AuthFinding>
     */
    private function checkRouteMiddlewareRuntime(array $routes): array
    {
        $findings = [];
        $stateChangingMethods = ['POST', 'PUT', 'PATCH', 'DELETE'];

        foreach ($routes as $route) {
            if (! is_array($route)) {
                continue;
            }

            $methods = array_map('strtoupper', (array) ($route['methods'] ?? []));
            $matchedMethods = array_values(array_intersect($methods, $stateChangingMethods));
            if ($matchedMethods === []) {
                continue;
            }

            $uri = (string) ($route['uri'] ?? '/');
            $middleware = array_map('strval', (array) ($route['middleware'] ?? []));

            if ($this->isRouteAllowlisted($uri) || $this->isMiddlewareProtected($middleware)) {
                continue;
            }

            $findings[] = new AuthFinding(
                ruleId: 'LAUTH-008',
                severity: 'high',
                title: 'State-changing route lacks auth or throttle middleware',
                description: sprintf(
                    'Runtime route %s %s has no auth or throttle middleware.',
                    implode('|', $matchedMethods),
                    $uri,
                ),
                file: 'runtime:routes',
                line: null,
                remediation: "Attach 'auth', 'auth:sanctum', or 'throttle' middleware to this route.",
            );
        }

        return $findings;
    }

    /**
     * Parse a fluent `Route::...` statement starting at the static method token.
     *
     * @param  list<array{type: int|string, text: string, line: int}>  $tokens
     * @return array{
     *     middleware: list<string>,
     *     routes: list<array{rawMethod: string, methods: list<string>, uri: string, line: int}>,
     *     opensGroupBraceAt: ?int,
     *     nextIndex: int
     * }
     */
    private function parseRouteChain(array $tokens, int $startMethodIndex): array
    {
        $count = count($tokens);
        $i = $startMethodIndex;
        $middleware = [];
        $routes = [];
        $opensGroupBraceAt = null;

        while ($i < $count) {
            if (! $this->isIdentifierToken($tokens[$i]['type']) || ! isset($tokens[$i + 1]) || $tokens[$i + 1]['type'] !== '(') {
                break;
            }

            $methodName = strtolower($tokens[$i]['text']);
            $methodLine = $tokens[$i]['line'];
            $openParenIndex = $i + 1;
            $closeParenIndex = $this->findMatchingDelimiter($tokens, $openParenIndex, '(', ')');
            $args = $this->extractCallArguments($tokens, $openParenIndex);

            if ($methodName === 'middleware' || $methodName === 'withoutmiddleware') {
                if ($methodName === 'middleware') {
                    foreach ($args as $argTokens) {
                        $middleware = array_merge($middleware, $this->extractStringLiterals($argTokens));
                    }
                }
            } elseif ($methodName === 'group') {
                // Route::group(['middleware' => ...], function () { ... })
                if (count($args) >= 2) {
                    $middleware = array_merge($middleware, $this->extractMiddlewareFromGroupAttributes($args[0]));
                    $braceIndex = $this->findClosureOpenBrace($tokens, $openParenIndex, $closeParenIndex);
                    if ($braceIndex !== null) {
                        $opensGroupBraceAt = $braceIndex;
                        return [
                            'middleware' => array_values(array_unique($middleware)),
                            'routes' => $routes,
                            'opensGroupBraceAt' => $opensGroupBraceAt,
                            'nextIndex' => $braceIndex + 1,
                        ];
                    }
                } elseif (count($args) === 1) {
                    $braceIndex = $this->findClosureOpenBrace($tokens, $openParenIndex, $closeParenIndex);
                    if ($braceIndex !== null) {
                        $opensGroupBraceAt = $braceIndex;
                        return [
                            'middleware' => array_values(array_unique($middleware)),
                            'routes' => $routes,
                            'opensGroupBraceAt' => $opensGroupBraceAt,
                            'nextIndex' => $braceIndex + 1,
                        ];
                    }
                }
            } elseif (in_array($methodName, ['post', 'put', 'patch', 'delete'], true)) {
                $uri = isset($args[0]) ? ($this->extractStringLiterals($args[0])[0] ?? '/') : '/';
                $routes[] = [
                    'rawMethod' => $methodName,
                    'methods' => [strtoupper($methodName)],
                    'uri' => $uri,
                    'line' => $methodLine,
                ];
            } elseif ($methodName === 'match' && count($args) >= 2) {
                $methods = array_map('strtoupper', $this->extractStringLiterals($args[0]));
                $stateMethods = array_values(array_intersect($methods, ['POST', 'PUT', 'PATCH', 'DELETE']));
                if ($stateMethods !== []) {
                    $uri = $this->extractStringLiterals($args[1])[0] ?? '/';
                    $routes[] = [
                        'rawMethod' => 'match',
                        'methods' => $stateMethods,
                        'uri' => $uri,
                        'line' => $methodLine,
                    ];
                }
            } elseif ($methodName === 'any') {
                $uri = isset($args[0]) ? ($this->extractStringLiterals($args[0])[0] ?? '/') : '/';
                $routes[] = [
                    'rawMethod' => 'any',
                    'methods' => ['POST', 'PUT', 'PATCH', 'DELETE'],
                    'uri' => $uri,
                    'line' => $methodLine,
                ];
            }

            $i = $closeParenIndex + 1;

            if (isset($tokens[$i]) && in_array($tokens[$i]['type'], [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR], true)) {
                $i++;
                continue;
            }

            break;
        }

        // Advance to terminating semicolon if present.
        while ($i < $count && $tokens[$i]['type'] !== ';' && $tokens[$i]['type'] !== '}') {
            $i++;
        }
        if (isset($tokens[$i]) && $tokens[$i]['type'] === ';') {
            $i++;
        }

        return [
            'middleware' => array_values(array_unique($middleware)),
            'routes' => $routes,
            'opensGroupBraceAt' => $opensGroupBraceAt,
            'nextIndex' => $i,
        ];
    }

    private function isIdentifierToken(int|string $type): bool
    {
        return $type === T_STRING || $type === T_MATCH;
    }

    /**
     * @param  list<array{type: int|string, text: string, line: int}>  $tokens
     * @return list<string>
     */
    private function extractMiddlewareFromGroupAttributes(array $tokens): array
    {
        $count = count($tokens);
        for ($i = 0; $i < $count - 2; $i++) {
            if (
                $tokens[$i]['type'] === T_CONSTANT_ENCAPSED_STRING
                && $this->unquoteString($tokens[$i]['text']) === 'middleware'
                && $tokens[$i + 1]['type'] === T_DOUBLE_ARROW
            ) {
                $valTokens = [];
                $depth = 0;
                for ($j = $i + 2; $j < $count; $j++) {
                    $t = $tokens[$j]['type'];
                    if (in_array($t, ['[', '('], true)) {
                        $depth++;
                    } elseif (in_array($t, [']', ')'], true)) {
                        if ($depth === 0) {
                            break;
                        }
                        $depth--;
                    } elseif ($t === ',' && $depth === 0) {
                        break;
                    }
                    $valTokens[] = $tokens[$j];
                }

                return $this->extractStringLiterals($valTokens);
            }
        }

        return [];
    }

    /**
     * @param  list<array{type: int|string, text: string, line: int}>  $tokens
     */
    private function findClosureOpenBrace(array $tokens, int $openParenIndex, int $closeParenIndex): ?int
    {
        for ($i = $openParenIndex + 1; $i < $closeParenIndex; $i++) {
            if ($tokens[$i]['type'] === '{') {
                return $i;
            }
        }

        return null;
    }

    /**
     * @param  list<array{braceDepth: int, middleware: list<string>}>  $scopeStack
     * @return list<string>
     */
    private function flattenScopeMiddleware(array $scopeStack): array
    {
        $all = [];
        foreach ($scopeStack as $scope) {
            $all = array_merge($all, $scope['middleware']);
        }

        return array_values(array_unique($all));
    }

    /**
     * @param  list<string>  $middleware
     */
    private function isMiddlewareProtected(array $middleware): bool
    {
        $patterns = array_map('strtolower', (array) ($this->config['protected_middleware'] ?? []));

        foreach ($middleware as $entry) {
            $normalized = strtolower(trim($entry));
            foreach ($patterns as $pattern) {
                if ($normalized === $pattern || fnmatch($pattern, $normalized)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function isRouteAllowlisted(string $uri): bool
    {
        $normalizedUri = strtolower(ltrim(trim($uri), '/'));
        $allowlist = (array) ($this->config['route_allowlist'] ?? []);

        foreach ($allowlist as $pattern) {
            $normalizedPattern = strtolower(ltrim(trim((string) $pattern), '/'));
            if ($normalizedPattern === '') {
                continue;
            }
            if ($normalizedUri === $normalizedPattern || fnmatch($normalizedPattern, $normalizedUri)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Extract top-level `'key' => <valueTokens>` pairs from a PHP `return [ ... ];` config file.
     *
     * @param  list<array{type: int|string, text: string, line: int}>  $tokens
     * @return array<string, array{line: int, valueTokens: list<array{type: int|string, text: string, line: int}>}>
     */
    private function extractTopLevelConfigPairs(array $tokens): array
    {
        $count = count($tokens);
        $arrayStart = null;
        $openChar = '[';
        $closeChar = ']';

        for ($i = 0; $i < $count - 1; $i++) {
            if ($tokens[$i]['type'] === T_RETURN) {
                if ($tokens[$i + 1]['type'] === '[') {
                    $arrayStart = $i + 1;
                    $openChar = '[';
                    $closeChar = ']';
                    break;
                }
                if (
                    $tokens[$i + 1]['type'] === T_ARRAY
                    && isset($tokens[$i + 2])
                    && $tokens[$i + 2]['type'] === '('
                ) {
                    $arrayStart = $i + 2;
                    $openChar = '(';
                    $closeChar = ')';
                    break;
                }
            }
        }

        if ($arrayStart === null) {
            return [];
        }

        $arrayEnd = $this->findMatchingDelimiter($tokens, $arrayStart, $openChar, $closeChar);
        $pairs = [];
        $i = $arrayStart + 1;

        while ($i < $arrayEnd) {
            if (
                $tokens[$i]['type'] === T_CONSTANT_ENCAPSED_STRING
                && isset($tokens[$i + 1])
                && $tokens[$i + 1]['type'] === T_DOUBLE_ARROW
            ) {
                $key = $this->unquoteString($tokens[$i]['text']);
                $keyLine = $tokens[$i]['line'];
                $valueTokens = [];
                $depth = 0;
                $j = $i + 2;

                while ($j < $arrayEnd) {
                    $type = $tokens[$j]['type'];
                    if (in_array($type, ['[', '(', '{'], true)) {
                        $depth++;
                    } elseif (in_array($type, [']', ')', '}'], true)) {
                        if ($depth === 0) {
                            break;
                        }
                        $depth--;
                    } elseif ($type === ',' && $depth === 0) {
                        break;
                    }
                    $valueTokens[] = $tokens[$j];
                    $j++;
                }

                $pairs[$key] = [
                    'line' => $keyLine,
                    'valueTokens' => $valueTokens,
                ];
                $i = $j + 1;
                continue;
            }

            $i++;
        }

        return $pairs;
    }

    /**
     * Resolve a simple scalar literal or `env('KEY', default)` fallback value.
     *
     * @param  list<array{type: int|string, text: string, line: int}>  $valueTokens
     */
    private function resolveScalarOrEnvDefault(array $valueTokens): mixed
    {
        $tokens = $this->stripLeadingBoolCast($valueTokens);
        if ($tokens === []) {
            return null;
        }

        if (
            $tokens[0]['type'] === T_STRING
            && strtolower($tokens[0]['text']) === 'env'
            && isset($tokens[1])
            && $tokens[1]['type'] === '('
        ) {
            $args = $this->extractCallArguments($tokens, 1);
            if (! isset($args[1])) {
                return null;
            }

            return $this->resolveScalarLiteral($args[1]);
        }

        return $this->resolveScalarLiteral($tokens);
    }

    /**
     * Distinguish an explicit `null` or `env(..., null)` / `env(...)` from an unrecognized expression.
     *
     * @param  list<array{type: int|string, text: string, line: int}>  $valueTokens
     */
    private function isExplicitNullOrEnvNull(array $valueTokens): bool
    {
        $tokens = $this->stripLeadingBoolCast($valueTokens);
        if ($tokens === []) {
            return false;
        }

        if (count($tokens) === 1 && $tokens[0]['type'] === T_STRING && strtolower($tokens[0]['text']) === 'null') {
            return true;
        }

        if (
            $tokens[0]['type'] === T_STRING
            && strtolower($tokens[0]['text']) === 'env'
            && isset($tokens[1])
            && $tokens[1]['type'] === '('
        ) {
            $args = $this->extractCallArguments($tokens, 1);
            if (! isset($args[1])) {
                return true;
            }

            return count($args[1]) === 1
                && $args[1][0]['type'] === T_STRING
                && strtolower($args[1][0]['text']) === 'null';
        }

        return false;
    }

    /**
     * @param  list<array{type: int|string, text: string, line: int}>  $tokens
     */
    private function resolveScalarLiteral(array $tokens): mixed
    {
        if (count($tokens) !== 1) {
            return null;
        }

        $token = $tokens[0];
        if ($token['type'] === T_STRING) {
            return match (strtolower($token['text'])) {
                'true' => true,
                'false' => false,
                'null' => null,
                default => null,
            };
        }

        if ($token['type'] === T_LNUMBER) {
            return (int) $token['text'];
        }

        if ($token['type'] === T_DNUMBER) {
            return (float) $token['text'];
        }

        if ($token['type'] === T_CONSTANT_ENCAPSED_STRING) {
            return $this->unquoteString($token['text']);
        }

        return null;
    }

    /**
     * @param  list<array{type: int|string, text: string, line: int}>  $tokens
     * @return list<array{type: int|string, text: string, line: int}>
     */
    private function stripLeadingBoolCast(array $tokens): array
    {
        if (isset($tokens[0]) && $tokens[0]['type'] === T_BOOL_CAST) {
            return array_slice($tokens, 1);
        }

        return $tokens;
    }

    /**
     * Tokenize PHP source, stripping whitespace and comments while preserving accurate line numbers.
     *
     * @return list<array{type: int|string, text: string, line: int}>
     */
    private function tokenizeNonTrivial(string $contents): array
    {
        $rawTokens = token_get_all($contents);
        $result = [];
        $lastLine = 1;

        foreach ($rawTokens as $token) {
            if (is_array($token)) {
                [$id, $text, $line] = $token;
                $lastLine = $line + substr_count($text, "\n");
                if (in_array($id, [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                    continue;
                }
                $result[] = [
                    'type' => $id,
                    'text' => $text,
                    'line' => $line,
                ];
            } else {
                $result[] = [
                    'type' => $token,
                    'text' => $token,
                    'line' => $lastLine,
                ];
            }
        }

        return $result;
    }

    /**
     * Split argument token lists inside a function/method call starting at `(`.
     *
     * @param  list<array{type: int|string, text: string, line: int}>  $tokens
     * @return list<list<array{type: int|string, text: string, line: int}>>
     */
    private function extractCallArguments(array $tokens, int $openParenIndex): array
    {
        $closeParenIndex = $this->findMatchingDelimiter($tokens, $openParenIndex, '(', ')');
        $args = [];
        $current = [];
        $depth = 0;

        for ($i = $openParenIndex + 1; $i < $closeParenIndex; $i++) {
            $type = $tokens[$i]['type'];
            if (in_array($type, ['(', '[', '{'], true)) {
                $depth++;
            } elseif (in_array($type, [')', ']', '}'], true)) {
                $depth--;
            } elseif ($type === ',' && $depth === 0) {
                $args[] = $current;
                $current = [];
                continue;
            }
            $current[] = $tokens[$i];
        }

        if ($current !== []) {
            $args[] = $current;
        }

        return $args;
    }

    /**
     * @param  list<array{type: int|string, text: string, line: int}>  $tokens
     */
    private function findMatchingDelimiter(array $tokens, int $startIndex, string $open, string $close): int
    {
        $count = count($tokens);
        $depth = 0;

        for ($i = $startIndex; $i < $count; $i++) {
            if ($tokens[$i]['type'] === $open) {
                $depth++;
            } elseif ($tokens[$i]['type'] === $close) {
                $depth--;
                if ($depth === 0) {
                    return $i;
                }
            }
        }

        return $count - 1;
    }

    /**
     * @param  list<array{type: int|string, text: string, line: int}>  $tokens
     * @return list<string>
     */
    private function extractStringLiterals(array $tokens): array
    {
        $strings = [];
        foreach ($tokens as $token) {
            if ($token['type'] === T_CONSTANT_ENCAPSED_STRING) {
                $strings[] = $this->unquoteString($token['text']);
            }
        }

        return $strings;
    }

    private function unquoteString(string $quoted): string
    {
        if (strlen($quoted) >= 2 && (($quoted[0] === "'" && $quoted[-1] === "'") || ($quoted[0] === '"' && $quoted[-1] === '"'))) {
            return stripslashes(substr($quoted, 1, -1));
        }

        return $quoted;
    }

    /**
     * @return list<string>
     */
    private function findFiles(string $directory, string $extension): array
    {
        if (! is_dir($directory)) {
            return [];
        }

        $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory));
        $files = [];
        $suffix = '.'.ltrim($extension, '.');

        /** @var SplFileInfo $fileInfo */
        foreach ($iterator as $fileInfo) {
            if (! $fileInfo->isFile()) {
                continue;
            }
            $pathname = $fileInfo->getPathname();
            if (str_ends_with(strtolower($pathname), strtolower($suffix))) {
                $files[] = $pathname;
            }
        }

        sort($files);

        return $files;
    }

    private function readFileContents(string $path): ?string
    {
        $contents = @file_get_contents($path);

        return $contents === false ? null : $contents;
    }

    private function relativePath(string $file, string $basePath): string
    {
        $normFile = str_replace('\\', '/', $file);
        $normBase = rtrim(str_replace('\\', '/', $basePath), '/').'/';

        if (str_starts_with($normFile, $normBase)) {
            return substr($normFile, strlen($normBase));
        }

        return $normFile;
    }

    /**
     * @return list<string>
     */
    private function enabledRules(): array
    {
        $rules = $this->config['enabled_rules'] ?? self::ALL_RULES;
        if (! is_array($rules) || $rules === []) {
            return self::ALL_RULES;
        }

        return array_values(array_map('strval', $rules));
    }

    /**
     * @param  list<string>  $enabledRules
     */
    private function isRuleEnabled(string $ruleId, array $enabledRules): bool
    {
        return in_array($ruleId, $enabledRules, true);
    }
}
