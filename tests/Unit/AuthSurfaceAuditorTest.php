<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Tests\Unit;

use AdamBlansett\AuthSurfaceCheck\Data\AuthFinding;
use AdamBlansett\AuthSurfaceCheck\Services\AuthSurfaceAuditor;
use AdamBlansett\AuthSurfaceCheck\Tests\TestCase;
use InvalidArgumentException;

final class AuthSurfaceAuditorTest extends TestCase
{
    private AuthSurfaceAuditor $auditor;

    protected function setUp(): void
    {
        parent::setUp();
        $this->auditor = new AuthSurfaceAuditor();
    }

    public function test_hardened_fixture_scores_100_with_zero_findings(): void
    {
        $report = $this->auditor->audit($this->fixturePath('hardened'));

        $this->assertTrue($report->isClean());
        $this->assertSame(100, $report->score);
        $this->assertCount(0, $report->findings);
        $this->assertNull($report->highestSeverity());
        $this->assertSame(['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0], $report->severityCounts);
        $this->assertGreaterThanOrEqual(8, $report->filesScanned);
    }

    public function test_insecure_fixture_triggers_all_eight_rules(): void
    {
        $report = $this->auditor->audit($this->fixturePath('insecure'));

        $ruleIds = array_values(array_unique(array_map(
            static fn (AuthFinding $finding): string => $finding->ruleId,
            $report->findings,
        )));
        sort($ruleIds);

        $this->assertSame(AuthSurfaceAuditor::ALL_RULES, $ruleIds);
        $this->assertFalse($report->isClean());
        $this->assertSame('critical', $report->highestSeverity());
        $this->assertLessThan(50, $report->score);
        $this->assertGreaterThan(0, $report->severityCounts['critical']);
        $this->assertGreaterThan(0, $report->severityCounts['high']);
        $this->assertGreaterThan(0, $report->severityCounts['medium']);
    }

    public function test_lauth_001_detects_sanctum_null_expiration_in_file_and_runtime(): void
    {
        $tempDir = $this->makeTempProject([
            'config/sanctum.php' => "<?php\nreturn ['expiration' => env('SANCTUM_EXPIRATION', null)];\n",
        ]);

        try {
            $fileReport = $this->auditor->audit($tempDir);
            $this->assertCount(1, $fileReport->findings);
            $this->assertSame('LAUTH-001', $fileReport->findings[0]->ruleId);
            $this->assertSame('high', $fileReport->findings[0]->severity);
            $this->assertSame(2, $fileReport->findings[0]->line);

            $runtimeReport = $this->auditor->auditConfig(['sanctum' => ['expiration' => null]]);
            $this->assertCount(1, $runtimeReport->findings);
            $this->assertSame('LAUTH-001', $runtimeReport->findings[0]->ruleId);
        } finally {
            $this->removeTempDirectory($tempDir);
        }
    }

    public function test_lauth_002_detects_wildcard_token_abilities_and_allows_scoped_tokens(): void
    {
        $tempDir = $this->makeTempProject([
            'app/Http/Controllers/AuthController.php' => <<<'PHP'
<?php
class AuthController {
    public function login($user) {
        $safe = $user->createToken('web', ['profile:read']);
        $unsafe = $user->createToken('admin', ['read', '*']);
        return [$safe, $unsafe];
    }
}
PHP,
        ]);

        try {
            $report = $this->auditor->audit($tempDir);
            $this->assertCount(1, $report->findings);
            $this->assertSame('LAUTH-002', $report->findings[0]->ruleId);
            $this->assertSame(5, $report->findings[0]->line);

            $runtimeReport = $this->auditor->auditConfig(['tokens' => ['abilities' => ['*']]]);
            $this->assertCount(1, $runtimeReport->findings);
            $this->assertSame('LAUTH-002', $runtimeReport->findings[0]->ruleId);
        } finally {
            $this->removeTempDirectory($tempDir);
        }
    }

    public function test_lauth_003_detects_blade_raw_output_sinks_and_ignores_comments(): void
    {
        $tempDir = $this->makeTempProject([
            'resources/views/page.blade.php' => <<<'BLADE'
{{-- Safe comment {!! $ignored !!} --}}
<div>{{ $escaped }}</div>
<main>{!! $rawHtml !!}</main>
BLADE,
        ]);

        try {
            $report = $this->auditor->audit($tempDir);
            $this->assertCount(1, $report->findings);
            $this->assertSame('LAUTH-003', $report->findings[0]->ruleId);
            $this->assertSame('medium', $report->findings[0]->severity);
            $this->assertSame(3, $report->findings[0]->line);
        } finally {
            $this->removeTempDirectory($tempDir);
        }
    }

    public function test_lauth_004_detects_unguarded_models_and_model_unguard_calls(): void
    {
        $tempDir = $this->makeTempProject([
            'app/Models/Order.php' => "<?php\nclass Order { protected \$guarded = []; }\n",
            'app/Providers/BootServiceProvider.php' => "<?php\nuse Illuminate\\Database\\Eloquent\\Model;\nModel::unguard();\nModel::unguard(false);\n",
        ]);

        try {
            $report = $this->auditor->audit($tempDir);
            $this->assertCount(2, $report->findings);
            $this->assertSame('LAUTH-004', $report->findings[0]->ruleId);
            $this->assertSame('LAUTH-004', $report->findings[1]->ruleId);
            $this->assertSame('critical', $report->findings[0]->severity);

            $runtimeReport = $this->auditor->auditConfig(['eloquent' => ['unguarded' => true]]);
            $this->assertCount(1, $runtimeReport->findings);
            $this->assertSame('LAUTH-004', $runtimeReport->findings[0]->ruleId);
        } finally {
            $this->removeTempDirectory($tempDir);
        }
    }

    public function test_lauth_005_flags_production_debug_but_allows_local_env_debug(): void
    {
        $localDir = $this->makeTempProject([
            'config/app.php' => "<?php\nreturn ['env' => 'local', 'debug' => true];\n",
            '.env' => "APP_ENV=local\nAPP_DEBUG=true\n",
        ]);

        $prodDir = $this->makeTempProject([
            'config/app.php' => "<?php\nreturn ['env' => env('APP_ENV', 'production'), 'debug' => env('APP_DEBUG', true)];\n",
            '.env.staging' => "APP_ENV=staging\nAPP_DEBUG=true\n",
        ]);

        try {
            $localReport = $this->auditor->audit($localDir);
            $this->assertTrue($localReport->isClean());

            $prodReport = $this->auditor->audit($prodDir);
            $this->assertCount(2, $prodReport->findings);
            $this->assertSame('LAUTH-005', $prodReport->findings[0]->ruleId);
            $this->assertSame('LAUTH-005', $prodReport->findings[1]->ruleId);

            $runtimeReport = $this->auditor->auditConfig(['app' => ['env' => 'production', 'debug' => true]]);
            $this->assertCount(1, $runtimeReport->findings);
            $this->assertSame('LAUTH-005', $runtimeReport->findings[0]->ruleId);
        } finally {
            $this->removeTempDirectory($localDir);
            $this->removeTempDirectory($prodDir);
        }
    }

    public function test_lauth_006_detects_insecure_session_cookie_flags(): void
    {
        $report = $this->auditor->auditConfig([
            'session' => [
                'http_only' => false,
                'secure' => false,
                'same_site' => null,
            ],
        ]);

        $this->assertCount(3, $report->findings);
        foreach ($report->findings as $finding) {
            $this->assertSame('LAUTH-006', $finding->ruleId);
            $this->assertSame('high', $finding->severity);
        }
    }

    public function test_lauth_007_requires_both_wildcard_origin_and_credentials_true(): void
    {
        $safeCorsReport = $this->auditor->auditConfig([
            'cors' => [
                'allowed_origins' => ['*'],
                'supports_credentials' => false,
            ],
        ]);
        $this->assertTrue($safeCorsReport->isClean());

        $unsafeCorsReport = $this->auditor->auditConfig([
            'cors' => [
                'allowed_origins' => ['*'],
                'supports_credentials' => true,
            ],
        ]);
        $this->assertCount(1, $unsafeCorsReport->findings);
        $this->assertSame('LAUTH-007', $unsafeCorsReport->findings[0]->ruleId);
    }

    public function test_lauth_008_tracks_nested_middleware_groups_chains_and_allowlists(): void
    {
        $tempDir = $this->makeTempProject([
            'routes/web.php' => <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;

Route::post('/login', fn () => 'ok');
Route::post('/webhooks/github', fn () => 'ok');

Route::group(['middleware' => 'auth'], function () {
    Route::patch('/account', fn () => 'ok');
});

Route::post('/inline-protected', function () {
    return ['status' => 'ok'];
})->middleware('throttle:10,1');

Route::put('/unprotected-update', fn () => 'oops');
Route::match(['GET', 'DELETE'], '/unprotected-match', fn () => 'oops');
PHP,
        ]);

        try {
            $report = $this->auditor->audit($tempDir);
            $this->assertCount(2, $report->findings);
            $this->assertSame('LAUTH-008', $report->findings[0]->ruleId);
            $this->assertStringContainsString('/unprotected-update', $report->findings[0]->description);
            $this->assertSame('LAUTH-008', $report->findings[1]->ruleId);
            $this->assertStringContainsString('/unprotected-match', $report->findings[1]->description);
        } finally {
            $this->removeTempDirectory($tempDir);
        }
    }

    public function test_audit_throws_for_nonexistent_path_and_deduplicates_runtime_overlap(): void
    {
        $report = $this->auditor->audit($this->fixturePath('insecure'), [
            'sanctum' => ['expiration' => null],
            'cors' => ['allowed_origins' => ['*'], 'supports_credentials' => true],
        ]);

        $sanctumCount = count(array_filter(
            $report->findings,
            static fn (AuthFinding $f): bool => $f->ruleId === 'LAUTH-001',
        ));
        $corsCount = count(array_filter(
            $report->findings,
            static fn (AuthFinding $f): bool => $f->ruleId === 'LAUTH-007',
        ));

        $this->assertSame(1, $sanctumCount);
        $this->assertSame(1, $corsCount);

        $this->expectException(InvalidArgumentException::class);
        $this->auditor->audit($this->fixturePath('does-not-exist'));
    }

    /**
     * @param  array<string, string>  $files
     */
    private function makeTempProject(array $files): string
    {
        $base = sys_get_temp_dir().DIRECTORY_SEPARATOR.'lauth_test_'.bin2hex(random_bytes(6));
        mkdir($base, 0777, true);

        foreach ($files as $relativePath => $content) {
            $fullPath = $base.DIRECTORY_SEPARATOR.str_replace('/', DIRECTORY_SEPARATOR, $relativePath);
            $dir = dirname($fullPath);
            if (! is_dir($dir)) {
                mkdir($dir, 0777, true);
            }
            file_put_contents($fullPath, $content);
        }

        return $base;
    }

    private function removeTempDirectory(string $dir): void
    {
        if (! is_dir($dir)) {
            return;
        }

        $items = scandir($dir);
        if ($items === false) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir.DIRECTORY_SEPARATOR.$item;
            if (is_dir($path)) {
                $this->removeTempDirectory($path);
            } else {
                unlink($path);
            }
        }

        rmdir($dir);
    }
}
