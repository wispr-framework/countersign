<?php

declare(strict_types=1);

/**
 * The auth screens, checked where they break.
 *
 * No browser, no mail server: the accounts live in SQLite in memory, the mailer
 * is a closure that remembers what it was given, and the controller is called
 * the way the kernel calls it. What is asserted is behaviour — the same sentence
 * for an unknown address, a link that works once, a form without a token.
 *
 * Run: php packages/countersign/tests/auth.php
 */

use Wispr\Auth\Authenticator;
use Wispr\Auth\PasswordHasher;
use Wispr\Auth\User;
use Wispr\Auth\Account;
use Wispr\Auth\Accounts;
use Wispr\Countersign\AuthConfig;
use Wispr\Countersign\AuthController;
use Wispr\Countersign\Tokens;
use Wispr\Csrf\Csrf;
use Wispr\Database\Connection;
use Wispr\HttpError;
use Wispr\Request;
use Wispr\Response;
use Wispr\Session\FileStore;
use Wispr\Session\Session;

require __DIR__ . '/Harness.php';
require __DIR__ . '/bootstrap.php';

final class Row implements Account
{
    public function __construct(
        private int $id,
        private string $email,
        private string $name,
        private string $hash,
        private ?string $verifiedAt = null,
    ) {
    }

    public function id(): int
    {
        return $this->id;
    }

    public function passwordHash(): string
    {
        return $this->hash;
    }

    public function twoFactorSecret(): ?string
    {
        return null;
    }

    public function email(): string
    {
        return $this->email;
    }

    public function name(): string
    {
        return $this->name;
    }

    public function emailVerifiedAt(): ?string
    {
        return $this->verifiedAt;
    }
}

final class AccountsInSqlite implements Accounts
{
    public function __construct(private readonly Connection $db)
    {
    }

    public function findOneBy(string $column, string $value): ?Account
    {
        $row = $this->db->table('users')->where($column, $value)->first();

        return $row === null ? null : self::map($row);
    }

    public function findById(int|string $id): ?Account
    {
        $row = $this->db->table('users')->where('id', (int) $id)->first();

        return $row === null ? null : self::map($row);
    }

    public function create(string $email, string $name, string $passwordHash, ?string $publicName = null): Account
    {
        $id = $this->db->table('users')->insert([
            'email' => $email,
            'name' => $name,
            'username' => $publicName,
            'password_hash' => $passwordHash,
        ]);

        return new Row($id, $email, $name, $passwordHash, null);
    }

    public function markEmailVerified(int|string $id): void
    {
        $this->db->table('users')
            ->where('id', (int) $id)
            ->where('email_verified_at', null)
            ->update(['email_verified_at' => gmdate('Y-m-d H:i:s')]);
    }

    public function updatePassword(User $user, string $passwordHash): void
    {
        $this->db->table('users')->where('id', (int) $user->id())->update(['password_hash' => $passwordHash]);
    }

    /** @param array<string, mixed> $row */
    private static function map(array $row): Account
    {
        return new Row(
            (int) $row['id'],
            (string) $row['email'],
            (string) $row['name'],
            (string) $row['password_hash'],
            $row['email_verified_at'] === null ? null : (string) $row['email_verified_at'],
        );
    }
}

$failures = 0;
$check = static function (string $label, bool $ok) use (&$failures): void {
    echo $ok ? "  ok    {$label}\n" : "  FAIL  {$label}\n";

    if (!$ok) {
        $failures++;
    }
};

$refused = static function (callable $fn, string $code): bool {
    try {
        $fn();
    } catch (HttpError $e) {
        return $e->errorCode === $code;
    }

    return false;
};

$build = static function (bool $signup = true, bool $magic = true, bool $reset = true, bool $verify = false, array $reserved = []): array {
    $dir = sys_get_temp_dir() . '/wispr-auth-' . bin2hex(random_bytes(5));
    mkdir($dir, 0o775, true);

    $db = Connection::sqlite(':memory:');
    $db->schema()->create('users', static function (\Wispr\Database\Table $t): void {
        $t->id();
        $t->string('email');
        $t->string('name');
        $t->string('username', 40)->nullable();
        $t->string('password_hash', 255);
        $t->string('email_verified_at', 19)->nullable();
        $t->unique('email');
    });
    $db->schema()->create('auth_tokens', static function (\Wispr\Database\Table $t): void {
        $t->id();
        $t->integer('user_id');
        $t->string('purpose', 20);
        $t->string('token_hash', 64);
        $t->string('expires_at', 19);
        $t->string('used_at', 19)->nullable();
        $t->string('created_at', 19);
        $t->unique('token_hash');
    });

    $accounts = new AccountsInSqlite($db);
    $session = Session::load(null, new FileStore($dir));
    $csrf = new Csrf($session);
    $authenticator = new Authenticator($session, $accounts);
    $tokens = new Tokens($db);
    $sent = new ArrayObject();

    $config = new AuthConfig(
        signup: $signup,
        verify: $verify,
        magicLink: $magic,
        reset: $reset,
        url: 'http://localhost:8000',
        reservedNames: $reserved,
        sendMail: static function (string $to, string $subject, string $body) use ($sent): void {
            $sent[] = ['to' => $to, 'subject' => $subject, 'body' => $body];
        },
    );

    $controller = new AuthController($config, $accounts, $authenticator, $tokens, $csrf);

    return [$controller, $accounts, $session, $csrf, $tokens, $sent, $config, $db];
};

$form = static fn (array $post): Request => Request::create('POST', '/login', $post);

echo "the login form does not reveal who has an account\n";
[$c, $accounts, $session, $csrf, $tokens] = $build();
$hasher = new PasswordHasher();
$accounts->create('alice@example.com', 'Alice', $hasher->hash('correct horse battery'));

$wrongPassword = $c->login($form(['_token' => $csrf->token(), 'email' => 'alice@example.com', 'password' => 'nope']));
$unknownUser = $c->login($form(['_token' => $csrf->token(), 'email' => 'nobody@example.com', 'password' => 'nope']));

$check('a wrong password answers 422', $wrongPassword->status() === 422);
$check('an unknown address answers 422 too', $unknownUser->status() === 422);
$check('and the two bodies are identical', $wrongPassword->body === $unknownUser->body);
$check('the sentence never says which address exists', !str_contains($wrongPassword->body, 'not found'));

echo "\nexpected\n";

[$c, $accounts, $session, $csrf] = $build();
$accounts->create('bob@example.com', 'Bob', $hasher->hash('another long passphrase'));

$check('a form without a token is refused', $refused(static fn () => $c->login($form(['email' => 'bob@example.com', 'password' => 'another long passphrase'])), 'E_AUTH_CSRF'));

$ok = $c->login($form(['_token' => $csrf->token(), 'email' => 'bob@example.com', 'password' => 'another long passphrase']));
$check('a valid login redirects 303', $ok->status() === 303);
$check('the session now holds the user', $session->get('_auth_id') !== null);

$check('logout clears the session', $c->logout($form(['_token' => $csrf->token()]))->status() === 303 && $session->get('_auth_id') === null);

echo "\nsign-up is a switch, not a default\n";

[$c] = $build(signup: false);
$check('closed sign-up answers 404', $refused(static fn () => $c->registerForm(), 'E_AUTH_SIGNUP_CLOSED'));

[$c, $accounts, $session, $csrf] = $build();
$created = $c->register($form(['_token' => $csrf->token(), 'name' => 'Carol', 'public_name' => 'carol', 'email' => 'carol@example.com', 'password' => 'a very long password']));
$check('open sign-up creates the account', $created->status() === 303 && $accounts->findOneBy('email', 'carol@example.com') !== null);
$check('and signs the person in', $session->get('_auth_id') !== null);
$check('a short password is refused with 422', $c->register($form(['_token' => $csrf->token(), 'name' => 'Dan', 'public_name' => 'dan', 'email' => 'dan@example.com', 'password' => 'short']))->status() === 422);

// The public name is the one in the link: it is folded to a slug, then checked like a
// route — shape, reserved words, uniqueness.
$check('a name with a space is folded, not refused', Wispr\Countersign\AuthController::slug('Frédéric Blanc') === 'frederic-blanc', Wispr\Countersign\AuthController::slug('Frédéric Blanc'));
$check('a name that folds to nothing is refused', $c->register($form(['_token' => $csrf->token(), 'name' => 'Eve', 'public_name' => '   ', 'email' => 'eve2@example.com', 'password' => 'a very long password']))->status() === 422);

[$rc, $raccounts, $rsession, $rcsrf] = $build(reserved: ['admin']);
$check('a name the application reserved is refused', $rc->register($form(['_token' => $rcsrf->token(), 'name' => 'Eve', 'public_name' => 'admin', 'email' => 'eve3@example.com', 'password' => 'a very long password']))->status() === 422);

[$tc, $taccounts, $tsession, $tcsrf] = $build();
$taccounts->create('taken@example.com', 'Taken', $hasher->hash('a very long password'), 'taken-name');
$check('a name somebody already uses is refused', $tc->register($form(['_token' => $tcsrf->token(), 'name' => 'Eve', 'public_name' => 'taken-name', 'email' => 'eve5@example.com', 'password' => 'a very long password']))->status() === 422);

[$fc, $faccounts, $fsession, $fcsrf] = $build();
$fc->register($form(['_token' => $fcsrf->token(), 'name' => 'Folded', 'public_name' => 'Le Petit Renard', 'email' => 'folded@example.com', 'password' => 'a very long password']));
$check('and the account keeps the folded name', ($faccounts->findOneBy('email', 'folded@example.com')?->id() ?? 0) > 0
    && $faccounts->findOneBy('username', 'le-petit-renard') !== null);

echo "\nthe magic link works once\n";

[$c, $accounts, $session, $csrf, $tokens] = $build();
$carol = $accounts->create('carol@example.com', 'Carol', $hasher->hash('a very long password'));
$token = $tokens->issue((int) $carol->id(), Tokens::MAGIC_LINK);

$first = $c->magic($token);
$check('the first use signs in', $first->status() === 303 && (int) $session->get('_auth_id') === (int) $carol->id());

$session->remove('_auth_id');
$second = $c->magic($token);
$check('the second use is refused with 400', $second->status() === 400);
$check('and does not sign in', $session->get('_auth_id') === null);

$check('a forged token is refused', $c->magic(str_repeat('a', 64))->status() === 400);

echo "\npassword reset\n";

[$c, $accounts, $session, $csrf, $tokens, $sent] = $build();
$accounts->create('dave@example.com', 'Dave', $hasher->hash('a very long password'));

$c->forgot($form(['_token' => $csrf->token(), 'email' => 'dave@example.com']));
$check('a known address receives one message', count($sent) === 1 && $sent[0]['to'] === 'dave@example.com');

$c->forgot($form(['_token' => $csrf->token(), 'email' => 'ghost@example.com']));
$check('an unknown address receives nothing', count($sent) === 1);

preg_match('#/reset/([a-f0-9]{64})#', (string) $sent[0]['body'], $m);
$linkToken = $m[1] ?? '';

$reset = $c->reset(Request::create('POST', '/reset/' . $linkToken, [
    '_token' => $csrf->token(),
    'password' => 'a brand new passphrase',
]), $linkToken);

$check('a valid link changes the password', $reset->status() === 303);
$check('the new password works', (new Authenticator($session, $accounts))->attempt('dave@example.com', 'a brand new passphrase'));

$c->reset(Request::create('POST', '/reset/' . $linkToken, [
    '_token' => $csrf->token(),
    'password' => 'another passphrase here',
]), $linkToken);
$check('the same link cannot be replayed', $c->reset(Request::create('POST', '/reset/' . $linkToken, [
    '_token' => $csrf->token(),
    'password' => 'another passphrase here',
]), $linkToken)->status() === 400);

echo "\nthe session opens at sign-up, and the link proves the address\n";

[$c, $accounts, $session, $csrf, $tokens, $sent, $config, $db] = $build(verify: true);

$location = static function (\Wispr\Response $response): string {
    foreach ($response->headers() as $name => $value) {
        if (strtolower((string) $name) === 'location') {
            return (string) $value;
        }
    }

    return '';
};

$landed = $c->register($form(['_token' => $csrf->token(), 'name' => 'Eve', 'public_name' => 'eve', 'email' => 'eve@example.com', 'password' => 'a very long password']));
$eve = $accounts->findOneBy('email', 'eve@example.com');

$check('sign-up lands on afterLogin, not on the login page', $location($landed) === '/');
$check('the session opens at sign-up', $session->get('_auth_id') !== null);
$check('one confirmation message is sent', count($sent) === 1 && $sent[0]['to'] === 'eve@example.com');
$check('the account is not proved yet', $eve !== null && $eve->emailVerifiedAt() === null);

// a resend button is a mail amplifier: the first press must hit the throttle
$throttled = $c->resendVerification($form(['_token' => $csrf->token()]));
$check('a resend within five minutes sends nothing', count($sent) === 1);
$check('and says to wait', $location($throttled) === '/?verify=wait');

// five minutes later the same press is legitimate: backdate what was issued
$db->table('auth_tokens')->where('purpose', Tokens::VERIFY)->update(['created_at' => gmdate('Y-m-d H:i:s', time() - 600)]);
$again = $c->resendVerification($form(['_token' => $csrf->token()]));
$check('after five minutes it sends a new link', count($sent) === 2);
$check('and confirms it was sent', $location($again) === '/?verify=sent');

preg_match('#/verify/([a-f0-9]{64})#', (string) $sent[1]['body'], $m);
$confirmed = $c->verify($m[1] ?? '');

$check('the link answers 303', $confirmed->status() === 303);
$check('the address is now proved', ($proved = $accounts->findById($eve->id())) !== null && $proved->emailVerifiedAt() !== null);
$check('a used link cannot be replayed', $location($c->verify($m[1] ?? '')) === '/login?expired=1');

$before = count($sent);
$c->resendVerification($form(['_token' => $csrf->token()]));
$check('a proved account is never mailed again', count($sent) === $before);

echo "\nan expired link says so\n";

[$c, $accounts, $session, $csrf] = $build();
$plain = $c->loginForm(Request::create('GET', '/login'))->body;
$expired = $c->loginForm(Request::create('GET', '/login', [], [], ['expired' => '1']))->body;

$check('the sign-in page says nothing by default', !str_contains($plain, 'expired'));
$check('and explains an expired confirmation link', str_contains($expired, 'has expired or was already used'));
$check('with its own notice style, not an error', str_contains($expired, 'class="notice"'));

echo "\n" . ($failures === 0 ? "auth: all clear\n" : "auth: {$failures} failure(s)\n");

exit($failures === 0 ? 0 : 1);
