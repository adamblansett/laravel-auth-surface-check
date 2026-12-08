<?php

namespace App\Http\Controllers;

class TokenController
{
    public function issue(object $user): string
    {
        return $user->createToken('admin-token', ['*'])->plainTextToken;
    }
}
