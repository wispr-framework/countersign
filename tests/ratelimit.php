<?php

declare(strict_types=1);

/**
 * The counter behind "too many attempts".
 *
 * Run: php packages/countersign/tests/ratelimit.php
 */

use Wispr\Countersign\RateLimiter;
use Wispr\Database\Connection;

require __DIR__ . '/Harness.php';
require __DIR__ . '/bootstrap.php';

$failures = 0;
$check = static function (string $label, bool $ok) use (&$failures): void {
    echo $ok ? "  ok    {$label}\n" : "  FAIL  {$label}\n";
    $failures += $ok ? 0 : 1;
};

$db = Connection::sqlite(':memory:');
$db->schema()->create('auth_attempts', static function (Wispr\Database\Table $t): void {
    $t->id();
    $t->string('key_hash', 64);
    $t->string('window_start', 19);
    $t->integer('attempts');
    $t->unique('key_hash');
});

$limiter = new RateLimiter($db, max: 3, windowSeconds: 900);

echo "a key is allowed up to the limit\n";
$check('nothing is blocked before the first attempt', !$limiter->tooMany('login:alice'));

for ($i = 0; $i < 3; $i++) {
    $limiter->hit('login:alice');
}

$check('three attempts reach the limit', $limiter->tooMany('login:alice'));
$check('another key is untouched', !$limiter->tooMany('login:bob'));
$check('the key is stored hashed, not in clear', $db->table('auth_attempts')->first()['key_hash'] !== 'login:alice');
$check('the retry delay is positive', $limiter->retryAfter('login:alice') > 0);

echo "\na successful login clears the counter\n";
$limiter->clear('login:alice');
$check('cleared, it is allowed again', !$limiter->tooMany('login:alice'));

echo "\nan expired window forgives\n";
$db->table('auth_attempts')->where('key_hash', hash('sha256', 'login:carol'))->insert([
    'key_hash' => hash('sha256', 'login:carol'),
    'window_start' => gmdate('Y-m-d H:i:s', time() - 3600),
    'attempts' => 99,
]);
$check('an old window is not held against the caller', !$limiter->tooMany('login:carol'));

echo "\n" . ($failures === 0 ? "ratelimit: all clear\n" : "ratelimit: {$failures} failure(s)\n");

exit($failures === 0 ? 0 : 1);
