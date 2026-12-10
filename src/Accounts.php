<?php

declare(strict_types=1);

namespace Wispr\AuthKit;

use Wispr\Auth\User;
use Wispr\Auth\UserRepository;

/**
 * The kernel asks where users come from; the screens also need to create one and
 * to change a password. Two extra methods, no ORM, no schema knowledge.
 */
interface Accounts extends UserRepository
{
    public function findOneBy(string $column, string $value): ?Account;

    public function findById(int|string $id): ?Account;

    public function create(string $email, string $name, string $passwordHash): Account;

    public function updatePassword(User $user, string $passwordHash): void;
}
