<?php

declare(strict_types=1);

namespace AdamBlansett\AuthSurfaceCheck\Tests;

use AdamBlansett\AuthSurfaceCheck\AuthSurfaceCheckServiceProvider;
use Orchestra\Testbench\TestCase as OrchestraTestCase;

abstract class TestCase extends OrchestraTestCase
{
    /**
     * @return list<class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [
            AuthSurfaceCheckServiceProvider::class,
        ];
    }

    protected function fixturePath(string $name): string
    {
        return __DIR__.DIRECTORY_SEPARATOR.'Fixtures'.DIRECTORY_SEPARATOR.$name;
    }
}
