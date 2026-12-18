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
use Wispr\Auth\Totp;
use Wispr\Auth\User;
use Wispr\Auth\Account;
use Wispr\Auth\Accounts;
use Wispr\Countersign\AuthConfig;
use Wispr\Countersign\AuthController;
use Wispr\Countersign\BreachLookup;
use Wispr\Countersign\PasswordPolicy;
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
        private ?string $totp = null,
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
        return $this->totp;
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
            !isset($row['two_factor_secret']) || $row['two_factor_secret'] === null ? null : (string) $row['two_factor_secret'],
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

$build = static function (
    bool $signup = true,
    bool $magic = true,
    bool $reset = true,
    bool $verify = false,
    array $reserved = [],
    ?PasswordPolicy $policy = null,
    ?callable $onLogin = null,
    ?callable $onPasswordChange = null,
    ?callable $recovery = null,
    mixed $layout = null,
): array {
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
        $t->string('two_factor_secret', 64)->nullable();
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
    $store = new FileStore($dir);
    $session = Session::load(null, $store);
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
        passwordPolicy: $policy ?? new PasswordPolicy(),
        onLogin: $onLogin,
        onPasswordChange: $onPasswordChange,
        recovery: $recovery,
        layout: $layout,
    );

    $controller = new AuthController($config, $accounts, $authenticator, $tokens, $csrf, null, $session);

    return [$controller, $accounts, $session, $csrf, $tokens, $sent, $config, $db, $store];
};

$form = static fn (array $post): Request => Request::create('POST', '/login', $post);

echo "the login form does not reveal who has an account\n";
[$c, $accounts, $session, $csrf, $tokens] = $build();
$hasher = new PasswordHasher();
$accounts->create('alice@example.com', 'Alice', $hasher->hash('correct horse battery'));

$wrongPassword = $c->login($form(['_csrf_token' => $csrf->token(), 'email' => 'alice@example.com', 'password' => 'nope']));
$unknownUser = $c->login($form(['_csrf_token' => $csrf->token(), 'email' => 'nobody@example.com', 'password' => 'nope']));

$check('a wrong password answers 422', $wrongPassword->status() === 422);
$check('an unknown address answers 422 too', $unknownUser->status() === 422);
$check('and the two bodies are identical', $wrongPassword->body === $unknownUser->body);
$check('the sentence never says which address exists', !str_contains($wrongPassword->body, 'not found'));

echo "\nexpected\n";

[$c, $accounts, $session, $csrf] = $build();
$accounts->create('bob@example.com', 'Bob', $hasher->hash('another long passphrase'));

$check('a form without a token is refused', $refused(static fn () => $c->login($form(['email' => 'bob@example.com', 'password' => 'another long passphrase'])), 'E_AUTH_CSRF'));

$ok = $c->login($form(['_csrf_token' => $csrf->token(), 'email' => 'bob@example.com', 'password' => 'another long passphrase']));
$check('a valid login redirects 303', $ok->status() === 303);
$check('the session now holds the user', $session->get('_auth_id') !== null);

$check('logout clears the session', $c->logout($form(['_csrf_token' => $csrf->token()]))->status() === 303 && $session->get('_auth_id') === null);

echo "\nthe sign-in form remembers where the reader was going\n";

[$c, $accounts, $session, $csrf] = $build();
$loc = static function (\Wispr\Response $response): string {
    foreach ($response->headers() as $name => $value) {
        if (strtolower((string) $name) === 'location') {
            return (string) $value;
        }
    }

    return '';
};
$accounts->create('gina@example.com', 'Gina', $hasher->hash('another long passphrase'));

$asked = $c->loginForm(Request::create('GET', '/login', [], [], ['next' => '/add?url=https%3A%2F%2Fshop.example%2Fx&name=Casque']));
$check('the login page carries the destination in a hidden field', str_contains($asked->body, 'name="next" value="/add?url=https%3A%2F%2Fshop.example%2Fx&amp;name=Casque"'));

$moved = $c->login($form(['_csrf_token' => $csrf->token(), 'email' => 'gina@example.com', 'password' => 'another long passphrase', 'next' => '/add?url=https%3A%2F%2Fshop.example%2Fx&name=Casque']));
$check('a local destination is honoured after the password', $moved->status() === 303 && $loc($moved) === '/add?url=https%3A%2F%2Fshop.example%2Fx&name=Casque', $loc($moved));

$session->remove('_auth_id');
$offSite = $c->login($form(['_csrf_token' => $csrf->token(), 'email' => 'gina@example.com', 'password' => 'another long passphrase', 'next' => 'https://evil.example/x']));
$check('an outside destination is ignored', $loc($offSite) === '/');

$session->remove('_auth_id');
$protocol = $c->login($form(['_csrf_token' => $csrf->token(), 'email' => 'gina@example.com', 'password' => 'another long passphrase', 'next' => '//evil.example/x']));
$check('a protocol-relative destination is ignored', $loc($protocol) === '/');

$session->remove('_auth_id');
$bad = $c->login($form(['_csrf_token' => $csrf->token(), 'email' => 'gina@example.com', 'password' => 'wrong passphrase', 'next' => '/add?x=1']));
$check('a failed login keeps the destination in the form', $bad->status() === 422 && str_contains($bad->body, 'name="next" value="/add?x=1"'));

$longTarget = '/add?' . http_build_query([
    'url' => 'https://www.shop.example/produit?ref=noel',
    'name' => 'Sony WH-1000XM5 – Casque Bluetooth à réduction de bruit sans fil',
    'price' => '329,00 €',
    'image' => 'https://img.shop.example/casque.jpg',
    'description' => str_repeat('Casque confortable, autonomie 30 heures. ', 12),
], '', '&', PHP_QUERY_RFC3986);
$check('a realistic bookmarklet target is longer than 500 bytes', strlen($longTarget) > 500 && strlen($longTarget) < 4096, (string) strlen($longTarget));
$longAsked = $c->loginForm(Request::create('GET', '/login', [], [], ['next' => $longTarget]));
$check('a long local destination is kept in the login form', str_contains($longAsked->body, 'name="next" value="' . htmlspecialchars($longTarget, ENT_QUOTES, 'UTF-8') . '"'));
$session->remove('_auth_id');
$longMoved = $c->login($form(['_csrf_token' => $csrf->token(), 'email' => 'gina@example.com', 'password' => 'another long passphrase']));
$check('a destination over 500 bytes is honoured after the password', $loc($longMoved) === $longTarget, strlen($loc($longMoved)) . ' bytes');
$session->remove('_auth_id');
$session->remove('_auth_next');
$tooLong = '/add?x=' . str_repeat('a', 4096);
$overAsked = $c->loginForm(Request::create('GET', '/login', [], [], ['next' => $tooLong]));
$check('a destination beyond 4096 bytes is still ignored', !str_contains($overAsked->body, 'name="next"') && $session->get('_auth_next') === null);
$session->remove('_auth_id');
$session->remove('_auth_next');

echo "\nthe destination survives a second step (magic link, 2FA, verification)\n";

[$c, $accounts, $session, $csrf, $tokens, $sent] = $build();
$accounts->create('nia@example.com', 'Nia', $hasher->hash('another long passphrase'));
$target = '/add?url=https%3A%2F%2Fshop.example%2Fx&name=Casque';

$asking = $c->loginForm(Request::create('GET', '/login', [], [], ['next' => $target]));
$check('the login page stores the destination in the session too', str_contains($asking->body, 'name="next" value="/add?url=https%3A%2F%2Fshop.example%2Fx&amp;name=Casque"'));

$after = $c->login($form(['_csrf_token' => $csrf->token(), 'email' => 'nia@example.com', 'password' => 'another long passphrase']));
$check('a password POST without the hidden field still follows the stored destination', $loc($after) === $target, $loc($after));
$check('and the stored destination is consumed once', $session->get('_auth_next') === null);

$session->remove('_auth_id');
$c->loginForm(Request::create('GET', '/login', [], [], ['next' => $target]));
$c->magicRequest(Request::create('POST', '/magic', ['_csrf_token' => $csrf->token(), 'email' => 'nia@example.com']));
$items = $sent->getArrayCopy();
$mail = (string) (($items[count($items) - 1]['body'] ?? ''));
$check('the magic link mail carries the destination in its URL', preg_match('~http://localhost:8000/magic/[a-f0-9]{64}\?next=%2Fadd%3Furl%3Dhttps%253A%252F%252Fshop.example%252Fx%26name%3DCasque~', $mail) === 1, $mail);

if (preg_match('~/magic/([a-f0-9]{64})~', $mail, $m) === 1) {
    $confirm = $c->magicConfirm($m[1]);
    $check('the magic confirmation form carries the destination', str_contains($confirm->body, 'name="next" value="/add?url=https%3A%2F%2Fshop.example%2Fx&amp;name=Casque"'));
    $signed = $c->magic(Request::create('POST', '/magic/' . $m[1], ['_csrf_token' => $csrf->token()]), $m[1]);
    $check('opening the magic link lands on the destination, not the default page', $loc($signed) === $target, $loc($signed));
    $session->remove('_auth_id');
} else {
    $check('the magic confirmation form carries the destination', false, 'no token in mail');
    $check('opening the magic link lands on the destination, not the default page', false, 'no token in mail');
}

check_layout:
$shell = new AuthConfig(layout: static fn (string $title, string $content): string => '<html data-shell><body>' . $content . '</body></html>');
$wrapped = Wispr\Countersign\Views::login('tok', $shell);
$check('a layout wraps the screen and replaces the package page', str_contains($wrapped, 'data-shell') && str_contains($wrapped, 'name="_csrf_token"') && !str_contains($wrapped, '/auth.css'));

echo "\nsign-up is a switch, not a default\n";

[$c] = $build(signup: false);
$check('closed sign-up answers 404', $refused(static fn () => $c->registerForm(), 'E_AUTH_SIGNUP_CLOSED'));

[$c, $accounts, $session, $csrf] = $build();
$created = $c->register($form(['_csrf_token' => $csrf->token(), 'name' => 'Carol', 'public_name' => 'carol', 'email' => 'carol@example.com', 'password' => 'a very long password']));
$check('open sign-up creates the account', $created->status() === 303 && $accounts->findOneBy('email', 'carol@example.com') !== null);
$check('and signs the person in', $session->get('_auth_id') !== null);
$check('a short password is refused with 422', $c->register($form(['_csrf_token' => $csrf->token(), 'name' => 'Dan', 'public_name' => 'dan', 'email' => 'dan@example.com', 'password' => 'short']))->status() === 422);

// The public name is the one in the link: it is folded to a slug, then checked like a
// route — shape, reserved words, uniqueness.
$check('a name with a space is folded, not refused', Wispr\Countersign\AuthController::slug('Frédéric Blanc') === 'frederic-blanc', Wispr\Countersign\AuthController::slug('Frédéric Blanc'));
$check('a name that folds to nothing is refused', $c->register($form(['_csrf_token' => $csrf->token(), 'name' => 'Eve', 'public_name' => '   ', 'email' => 'eve2@example.com', 'password' => 'a very long password']))->status() === 422);

[$rc, $raccounts, $rsession, $rcsrf] = $build(reserved: ['admin']);
$check('a name the application reserved is refused', $rc->register($form(['_csrf_token' => $rcsrf->token(), 'name' => 'Eve', 'public_name' => 'admin', 'email' => 'eve3@example.com', 'password' => 'a very long password']))->status() === 422);

[$tc, $taccounts, $tsession, $tcsrf] = $build();
$taccounts->create('taken@example.com', 'Taken', $hasher->hash('a very long password'), 'taken-name');
$check('a name somebody already uses is refused', $tc->register($form(['_csrf_token' => $tcsrf->token(), 'name' => 'Eve', 'public_name' => 'taken-name', 'email' => 'eve5@example.com', 'password' => 'a very long password']))->status() === 422);

[$fc, $faccounts, $fsession, $fcsrf] = $build();
$fc->register($form(['_csrf_token' => $fcsrf->token(), 'name' => 'Folded', 'public_name' => 'Le Petit Renard', 'email' => 'folded@example.com', 'password' => 'a very long password']));
$check('and the account keeps the folded name', ($faccounts->findOneBy('email', 'folded@example.com')?->id() ?? 0) > 0
    && $faccounts->findOneBy('username', 'le-petit-renard') !== null);

echo "\nthe magic link works once\n";

[$c, $accounts, $session, $csrf, $tokens] = $build();
$carol = $accounts->create('carol@example.com', 'Carol', $hasher->hash('a very long password'));
$token = $tokens->issue((int) $carol->id(), Tokens::MAGIC_LINK);

$landing = $c->magicConfirm($token);
$check('opening the link shows a confirmation page without signing in', $landing->status() === 200
    && str_contains($landing->body, 'action="/magic/' . $token . '"') && $session->get('_auth_id') === null);

$first = $c->magic(Request::create('POST', '/magic/' . $token, ['_csrf_token' => $csrf->token()]), $token);
$check('the button POST signs in', $first->status() === 303 && (int) $session->get('_auth_id') === (int) $carol->id());

$session->remove('_auth_id');
$second = $c->magic(Request::create('POST', '/magic/' . $token, ['_csrf_token' => $csrf->token()]), $token);
$check('the second use is refused with 400', $second->status() === 400);
$check('and does not sign in', $session->get('_auth_id') === null);

$check('a forged token is refused', $c->magicConfirm(str_repeat('a', 64))->status() === 400);
$check('a magic POST without a CSRF token is refused', (static function () use ($c, $tokens, $carol, $csrf): bool {
    $fresh = $tokens->issue((int) $carol->id(), Tokens::MAGIC_LINK);
    $refused = false;

    try {
        $c->magic(Request::create('POST', '/magic/' . $fresh, []), $fresh);
    } catch (HttpError $e) {
        $refused = $e->status === 403;
    }

    return $refused && $tokens->peek($fresh, Tokens::MAGIC_LINK) !== null;
})());

echo "\npassword reset\n";

[$c, $accounts, $session, $csrf, $tokens, $sent] = $build();
$accounts->create('dave@example.com', 'Dave', $hasher->hash('a very long password'));

$c->forgot($form(['_csrf_token' => $csrf->token(), 'email' => 'dave@example.com']));
$check('a known address receives one message', count($sent) === 1 && $sent[0]['to'] === 'dave@example.com');

$c->forgot($form(['_csrf_token' => $csrf->token(), 'email' => 'ghost@example.com']));
$check('an unknown address receives nothing', count($sent) === 1);

preg_match('#/reset/([a-f0-9]{64})#', (string) $sent[0]['body'], $m);
$linkToken = $m[1] ?? '';

$reset = $c->reset(Request::create('POST', '/reset/' . $linkToken, [
    '_csrf_token' => $csrf->token(),
    'password' => 'a brand new passphrase',
]), $linkToken);

$check('a valid link changes the password', $reset->status() === 303);
$check('the new password works', (new Authenticator($session, $accounts))->attempt('dave@example.com', 'a brand new passphrase'));

$c->reset(Request::create('POST', '/reset/' . $linkToken, [
    '_csrf_token' => $csrf->token(),
    'password' => 'another passphrase here',
]), $linkToken);
$check('the same link cannot be replayed', $c->reset(Request::create('POST', '/reset/' . $linkToken, [
    '_csrf_token' => $csrf->token(),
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

$landed = $c->register($form(['_csrf_token' => $csrf->token(), 'name' => 'Eve', 'public_name' => 'eve', 'email' => 'eve@example.com', 'password' => 'a very long password']));
$eve = $accounts->findOneBy('email', 'eve@example.com');

$check('sign-up lands on afterLogin, not on the login page', $location($landed) === '/');
$check('the session opens at sign-up', $session->get('_auth_id') !== null);
$check('one confirmation message is sent', count($sent) === 1 && $sent[0]['to'] === 'eve@example.com');
$check('the account is not proved yet', $eve !== null && $eve->emailVerifiedAt() === null);

// a resend button is a mail amplifier: the first press must hit the throttle
$throttled = $c->resendVerification($form(['_csrf_token' => $csrf->token()]));
$check('a resend within five minutes sends nothing', count($sent) === 1);
$check('and says to wait', $location($throttled) === '/?verify=wait');

// five minutes later the same press is legitimate: backdate what was issued
$db->table('auth_tokens')->where('purpose', Tokens::VERIFY)->update(['created_at' => gmdate('Y-m-d H:i:s', time() - 600)]);
$again = $c->resendVerification($form(['_csrf_token' => $csrf->token()]));
$check('after five minutes it sends a new link', count($sent) === 2);
$check('and confirms it was sent', $location($again) === '/?verify=sent');

preg_match('#/verify/([a-f0-9]{64})#', (string) $sent[1]['body'], $m);
$confirmed = $c->verify($m[1] ?? '');

$check('the link answers 303', $confirmed->status() === 303);
$check('the address is now proved', ($proved = $accounts->findById($eve->id())) !== null && $proved->emailVerifiedAt() !== null);
$check('a used link cannot be replayed', $location($c->verify($m[1] ?? '')) === '/login?expired=1');

$before = count($sent);
$c->resendVerification($form(['_csrf_token' => $csrf->token()]));
$check('a proved account is never mailed again', count($sent) === $before);

echo "\nan expired link says so\n";

[$c, $accounts, $session, $csrf] = $build();
$plain = $c->loginForm(Request::create('GET', '/login'))->body;
$expired = $c->loginForm(Request::create('GET', '/login', [], [], ['expired' => '1']))->body;

$check('the sign-in page says nothing by default', !str_contains($plain, 'expired'));
$check('and explains an expired confirmation link', str_contains($expired, 'has expired or was already used'));
$check('with its own notice style, not an error', str_contains($expired, 'class="notice"'));


echo "\npassword policy: length, nothing trimmed, breaches refused\n";

$policy = new PasswordPolicy(
    breached: static fn (string $password): ?bool => $password === 'leaked-passphrase' ? true : false,
);

$check('a short password is named short', $policy->check('too short') === 'short');
$check('twelve characters pass', $policy->check('twelve chars') === null);
$check('128 pass', $policy->check(str_repeat('a', 128)) === null);
$check('129 are named long', $policy->check(str_repeat('a', 129)) === 'long');
$check('a breached password is named compromised', $policy->check('leaked-passphrase') === 'compromised');
$check('accents and emoji count as one character each', $policy->check(str_repeat('é', 12)) === null);

// The local list travels with the package: a common password is caught with no network.
$local = new BreachLookup(online: false);
$check('a common password is in the shipped list', $local('password') === true);
$check('a passphrase is not', $local('correct horse battery staple') === false);

[$pc, $paccounts, $psession, $pcsrf] = $build(policy: $policy);
$refusedBreach = $pc->register($form(['_csrf_token' => $pcsrf->token(), 'name' => 'Pol', 'public_name' => 'pol', 'email' => 'pol@example.com', 'password' => 'leaked-passphrase']));
$check('sign-up refuses a breached password with 422', $refusedBreach->status() === 422 && $paccounts->findOneBy('email', 'pol@example.com') === null);
$refusedLong = $pc->register($form(['_csrf_token' => $pcsrf->token(), 'name' => 'Pol', 'public_name' => 'pol', 'email' => 'pol@example.com', 'password' => str_repeat('x', 129)]));
$check('and one past 128', $refusedLong->status() === 422);

// A password is taken exactly as typed: the spaces at either end are part of it.
$spaced = '  twelve chars  ';
$spacedOk = $pc->register($form(['_csrf_token' => $pcsrf->token(), 'name' => 'Pol', 'public_name' => 'pol', 'email' => 'pol@example.com', 'password' => $spaced]));
$check('spaces are part of the password, not trimmed away', $spacedOk->status() === 303
    && (new Authenticator($psession, $paccounts))->attempt('pol@example.com', $spaced));

echo "\nreset: policy first, then every other session closes\n";

[$rc, $raccounts, $rsession, $rcsrf, $rtokens, $rsent, $rconfig, $rdb, $rstore] = $build();
$dave = $raccounts->create('dave@example.com', 'Dave', $hasher->hash('old passphrase here'));
$rc->forgot($form(['_csrf_token' => $rcsrf->token(), 'email' => 'dave@example.com']));
preg_match('#/reset/([a-f0-9]{64})#', (string) ($rsent[0]['body'] ?? ''), $rm);

// a refused password leaves the link usable
$tooShort = $rc->reset(Request::create('POST', '/reset/' . ($rm[1] ?? ''), [
    '_csrf_token' => $rcsrf->token(),
    'password' => 'short',
]), $rm[1] ?? '');
$check('a password under 12 is refused with the policy sentence', $tooShort->status() === 422 && str_contains($tooShort->body, 'At least 12 characters.'));

// another browser was signed in before the reset
$rc->login($form(['_csrf_token' => $rcsrf->token(), 'email' => 'dave@example.com', 'password' => 'old passphrase here']));
$rsession->save();
$stolen = $rsession->id();
$thiefSession = Session::load($stolen, $rstore);
$check('the other browser is signed in before the reset', (new Authenticator($thiefSession, $raccounts))->id() !== null);

$reset = $rc->reset(Request::create('POST', '/reset/' . ($rm[1] ?? ''), [
    '_csrf_token' => $rcsrf->token(),
    'password' => 'a brand new passphrase',
]), $rm[1] ?? '');
$rsession->save();

$check('the refused attempt did not spend the link', $reset->status() === 303);
$check('the password is the new one', $hasher->verify('a brand new passphrase', (string) ($raccounts->findOneBy('email', 'dave@example.com')?->passwordHash() ?? '')));
$check('the session opened before the reset is gone', (new Authenticator(Session::load($stolen, $rstore), $raccounts))->id() === null);
$check('the request that reset it is signed in', (int) $rsession->get('_auth_id') === (int) $dave->id());

echo "\ntwo-factor: the password opens a pending session, a code opens the account\n";

$recoveryUsed = new ArrayObject();
$hooks = new ArrayObject();
$hook = static function (string $kind) use ($hooks): callable {
    return static function (Account $account, string $context) use ($hooks, $kind): void {
        $hooks[] = $kind . ':' . $context;
    };
};
$recovery = static function (Account $account, string $code) use ($recoveryUsed): bool {
    if ($code !== 'ABCD-EFGH') {
        return false;
    }

    $recoveryUsed[] = (int) $account->id();

    return true;
};

[$tc, $taccounts, $tsession, $tcsrf, $ttokens, $tsent, $tconfig, $tdb] = $build(
    onLogin: $hook('login'),
    onPasswordChange: $hook('changed'),
    recovery: $recovery,
);
$erin = $taccounts->create('erin@example.com', 'Erin', $hasher->hash('a very long password'));
$totp = new Totp();
$secret = $totp->generateSecret();
$tdb->table('users')->where('id', (int) $erin->id())->update(['two_factor_secret' => $secret]);

$pending = $tc->login($form(['_csrf_token' => $tcsrf->token(), 'email' => 'erin@example.com', 'password' => 'a very long password']));
$check('the right password is asked for a code, not signed in', $pending->status() === 200 && str_contains($pending->body, 'action="/login/2fa"'));
$check('and the session holds no user', $tsession->get('_auth_id') === null);

$wrong = $tc->twoFactor(Request::create('POST', '/login/2fa', ['_csrf_token' => $tcsrf->token(), 'code' => '000000']));
$check('a wrong code answers 422 and signs nobody in', $wrong->status() === 422 && $tsession->get('_auth_id') === null);

$code = $totp->at($secret, intdiv(time(), 30));
$right = $tc->twoFactor(Request::create('POST', '/login/2fa', ['_csrf_token' => $tcsrf->token(), 'code' => $code]));
$check('the code from the app signs in', $right->status() === 303 && (int) $tsession->get('_auth_id') === (int) $erin->id());
$check('a two-factor form without a pending sign-in redirects', $tc->twoFactorForm()->status() === 303);

$tsession->remove('_auth_id');
$tc->login($form(['_csrf_token' => $tcsrf->token(), 'email' => 'erin@example.com', 'password' => 'a very long password']));
$back = $tc->twoFactor(Request::create('POST', '/login/2fa', ['_csrf_token' => $tcsrf->token(), 'code' => 'ABCD-EFGH']));
$check('a recovery code signs in', $back->status() === 303 && (int) $tsession->get('_auth_id') === (int) $erin->id());
$check('and was handed to the application to consume', $recoveryUsed->getArrayCopy() === [(int) $erin->id()]);

// a plain account signs up and in again: the hook names each way a session opens
$tc->register($form(['_csrf_token' => $tcsrf->token(), 'name' => 'Finn', 'public_name' => 'finn', 'email' => 'finn@example.com', 'password' => 'another long passphrase']));
$tsession->remove('_auth_id');
$tc->login($form(['_csrf_token' => $tcsrf->token(), 'email' => 'finn@example.com', 'password' => 'another long passphrase']));

foreach (['login:register', 'login:password', 'login:twofactor'] as $event) {
    $check('the login hook heard ' . $event, in_array($event, $hooks->getArrayCopy(), true));
}

echo "\n";
echo "\n" . ($failures === 0 ? "auth: all clear\n" : "auth: {$failures} failure(s)\n");

exit($failures === 0 ? 0 : 1);
