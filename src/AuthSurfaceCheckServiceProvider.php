<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck;

use AdamBlansett\AuthSurfaceCheck\Console\Commands\CheckAuthSurfaceCommand;
use AdamBlansett\AuthSurfaceCheck\Services\AuthSurfaceAuditor;
use AdamBlansett\AuthSurfaceCheck\Services\BaselineFilter;
use AdamBlansett\AuthSurfaceCheck\Services\SarifFormatter;
use Illuminate\Support\ServiceProvider;

/**
 * Laravel service provider for registering AuthSurfaceAuditor, config publishing, and Artisan commands.
 */
final class AuthSurfaceCheckServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(
            __DIR__.'/../config/auth-surface-check.php',
            'auth-surface-check',
        );

        $this->app->singleton(AuthSurfaceAuditor::class, function ($app): AuthSurfaceAuditor {
            /** @var array<string, mixed> $config */
            $config = (array) $app['config']->get('auth-surface-check', []);

            return new AuthSurfaceAuditor($config);
        });

        $this->app->singleton(SarifFormatter::class, static fn (): SarifFormatter => new SarifFormatter());
        $this->app->singleton(BaselineFilter::class, static fn (): BaselineFilter => new BaselineFilter());
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__.'/../config/auth-surface-check.php' => config_path('auth-surface-check.php'),
            ], 'auth-surface-check-config');

            $this->commands([
                CheckAuthSurfaceCommand::class,
            ]);
        }
    }
}
