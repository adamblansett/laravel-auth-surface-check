<?php

namespace App\Providers;

use Illuminate\Database\Eloquent\Model;

class AppServiceProvider
{
    public function boot(): void
    {
        Model::unguard();
    }
}
