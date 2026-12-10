<?php

declare(strict_types=1);

namespace Wispr\AuthKit;

use Wispr\Auth\User;

/**
 * A user the auth screens can talk about: the kernel's User, plus the two fields
 * an email or a form needs.
 */
interface Account extends User
{
    public function email(): string;

    public function name(): string;
}
