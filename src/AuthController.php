<?php

declare(strict_types=1);

namespace Wispr\Countersign;

use Wispr\Auth\Account;
use Wispr\Auth\Accounts;
use Wispr\Auth\Authenticator;
use Wispr\Auth\PasswordHasher;
use Wispr\Csrf\Csrf;
use Wispr\HttpError;
use Wispr\Map\Get;
use Wispr\Map\Post;
use Wispr\Request;
use Wispr\Response;
use Wispr\Session\Session;

/**
 * The six screens, and the rules that make them safe.
 *
 * Every POST verifies a token; every failure answers the same sentence whether
 * the account exists or not; a link is consumed once. None of that is decoration
 * — each line below is a known way an auth screen leaks who is registered.
 */
final class AuthController
{
    /** One confirmation message per five minutes, per account. */
    private const RESEND_SECONDS = 300;

    /** Where a second sign-in step (2FA, magic link, verification) finds the page
     *  the reader was going to before the password, when that request has no `next`. */
    private const NEXT_KEY = '_auth_next';

    private readonly PasswordHasher $hasher;

    public function __construct(
        private readonly AuthConfig $config,
        private readonly Accounts $accounts,
        private readonly Authenticator $auth,
        private readonly Tokens $tokens,
        private readonly Csrf $csrf,
        private readonly ?RateLimiter $limiter = null,
        private readonly ?Session $session = null,
    ) {
        $this->hasher = new PasswordHasher();
    }

    /**
     * Where a form must send the reader once the account is proved: the local path it
     * was asked for (`next`), or the configured landing page. Only a path on this site
     * qualifies — `//host`, a scheme, a backslash or a line break are not a destination.
     *
     * 4096 bytes: a bookmarklet's prefill (url, name, price, image, description) is a
     * real form query and easily exceeds 500 bytes. A 500-byte bound silently dropped
     * the destination and landed the reader on afterLogin, losing the product page.
     */
    private static function validNext(string $raw): string
    {
        if ($raw === '' || strlen($raw) > 4096 || !str_starts_with($raw, '/') || str_starts_with($raw, '//')
            || str_contains($raw, '\\') || preg_match('/[\r\n]/', $raw) === 1) {
            return '';
        }

        return $raw;
    }

    /**
     * The destination asked for, or the one remembered in the session.
     *
     * A magic link, an email confirmation or a second-factor screen is a new request
     * with no query string: without the session copy the reader would sign in and
     * land on the default page, losing the /add?url=… page the bookmarklet opened.
     */
    private function nextFrom(?Request $request): string
    {
        if ($request !== null) {
            $raw = trim((string) ($request->post['next'] ?? $request->query['next'] ?? ''));
            $next = self::validNext($raw);

            if ($next !== '') {
                $this->session?->set(self::NEXT_KEY, $next);

                return $next;
            }
        }

        $stored = $this->session?->get(self::NEXT_KEY);

        return is_string($stored) ? self::validNext(trim($stored)) : '';
    }

    private function clearNext(): void
    {
        $this->session?->remove(self::NEXT_KEY);
    }

    private function destination(string $next): string
    {
        return $next === '' ? $this->config->afterLogin : $next;
    }

    #[Get('/login')]
    public function loginForm(Request $request): Response
    {
        // /login?expired=1 is where a confirmation link lands when it can no longer be
        // consumed. Without a sentence, the visitor sees a plain sign-in form and
        // concludes the site lost their click.
        $notice = isset($request->query['expired']) ? $this->config->t('signin.expired') : null;

        return Response::html(Views::login(
            $this->csrf->token(),
            $this->config,
            isset($request->query['sent']),
            null,
            [],
            $notice,
            self::nextFrom($request),
        ));
    }

    #[Post('/login')]
    public function login(Request $request): Response
    {
        $this->assertToken($request);
        $next = self::nextFrom($request);
        $email = self::field($request, 'email');
        $password = self::secret($request, 'password');
        $ip = self::ip();
        $byAccount = 'login:' . $email;
        $byAddress = 'login:ip:' . $ip;

        if ($this->limiter !== null
            && ($this->limiter->tooMany($byAccount) || $this->limiter->tooMany($byAddress))) {
            return Response::html(
                Views::login($this->csrf->token(), $this->config, false, $this->config->t('signin.toomany'), [], null, $next),
                429,
            );
        }

        // One sentence for "no such account" and "wrong password": the form must
        // not tell an attacker which addresses are registered.
        if ($email === '' || $password === '' || !$this->auth->attempt($email, $password)) {
            $this->limiter?->hit($byAccount);
            $this->limiter?->hit($byAddress);

            return Response::html(
                Views::login($this->csrf->token(), $this->config, false, $this->config->t('signin.bad'), [], null, $next),
                422,
            );
        }

        $this->limiter?->clear($byAccount);

        // A right password is not a session yet when the account has a second factor:
        // the browser is held pending until a code from the app (or a recovery code) arrives.
        if ($this->auth->requiresTwoFactorConfirmation()) {
            return Response::html(Views::twoFactor($this->csrf->token(), $this->config, null, $next));
        }

        $this->afterLogin('password');
        $this->clearNext();

        return Response::redirect($this->destination($next));
    }

    #[Get('/login/2fa')]
    public function twoFactorForm(?Request $request = null): Response
    {
        if (!$this->auth->requiresTwoFactorConfirmation()) {
            return Response::redirect('/login');
        }

        return Response::html(Views::twoFactor($this->csrf->token(), $this->config, null, self::nextFrom($request)));
    }

    /**
     * The second step: a six-digit TOTP code, or one of the account's recovery codes.
     *
     * The password is already proved when this is reached, so the only thing to
     * guard is the guessing: the attempts are counted per account, like a login.
     */
    #[Post('/login/2fa')]
    public function twoFactor(Request $request): Response
    {
        $this->assertToken($request);
        $next = self::nextFrom($request);

        $pending = $this->auth->pendingUser();

        if (!$pending instanceof Account) {
            return Response::redirect('/login');
        }

        $key = '2fa:' . (string) $pending->id();

        if ($this->limiter !== null && $this->limiter->tooMany($key)) {
            return Response::html(
                Views::twoFactor($this->csrf->token(), $this->config, $this->config->t('signin.toomany'), $next),
                429,
            );
        }

        $code = self::secret($request, 'code');
        $ok = $this->auth->confirmTwoFactor($code);

        // A recovery code is the way back in when the phone is gone: single-use,
        // consumed by the application, tried only after the password was proved.
        if (!$ok && is_callable($this->config->recovery) && ($this->config->recovery)($pending, $code) === true) {
            $this->auth->login($pending);
            $ok = true;
        }

        if (!$ok) {
            $this->limiter?->hit($key);

            return Response::html(
                Views::twoFactor($this->csrf->token(), $this->config, $this->config->t('twofactor.bad'), $next),
                422,
            );
        }

        $this->limiter?->clear($key);
        $this->afterLogin('twofactor', $pending);
        $this->clearNext();

        return Response::redirect($this->destination($next));
    }

    #[Post('/logout')]
    public function logout(Request $request): Response
    {
        $this->assertToken($request);
        $this->auth->logout();

        return Response::redirect('/login');
    }

    /**
     * The link in the confirmation mail. Consuming the token is what proves the
     * address: it is single-use and short-lived, like every other token here.
     */
    #[Get('/verify/{token}')]
    public function verify(string $token): Response
    {
        $userId = $this->tokens->consume($token, Tokens::VERIFY);

        if ($userId === null) {
            return Response::redirect('/login?expired=1');
        }

        $account = $this->accounts->findById($userId);

        if ($account === null) {
            return Response::redirect('/login');
        }

        // Consuming the token was the proof; this records it. The date is what
        // the application reads to unlock an action, so it is written before the
        // redirect — a confirmation that lands after the page would unlock
        // nothing until the next request.
        $this->accounts->markEmailVerified($account->id());
        $next = $this->nextFrom(null);
        $this->auth->login($account);
        $this->afterLogin('verify', $account);
        $this->clearNext();

        return Response::redirect($this->destination($next));
    }

    /**
     * Sends the confirmation link again — at most once every five minutes.
     *
     * A resend button is a way to mail a stranger's address from our domain, so
     * the throttle is not a courtesy: it is the difference between a forgotten
     * link and a way to fill an inbox. The same rule protects the address that
     * was typed by mistake.
     */
    #[Post('/verify/resend')]
    public function resendVerification(Request $request): Response
    {
        $this->assertToken($request);

        $id = $this->auth->id();

        if ($id === null) {
            throw new HttpError(
                401,
                'E_UNAUTHENTICATED',
                'Sign in to confirm your address.',
                'Sign in, then ask for a new link.',
            );
        }

        $account = $this->accounts->findById($id);

        // Already proved, or gone: nothing to resend, and no error either — the
        // page the form lives on is the right place to land.
        if ($account === null || $account->emailVerifiedAt() !== null) {
            return Response::redirect($this->config->afterLogin);
        }

        if ($this->tokens->recentlyIssued((int) $account->id(), Tokens::VERIFY, self::RESEND_SECONDS)) {
            return Response::redirect(self::withQuery($this->config->afterLogin, 'verify=wait'));
        }

        if (!$this->config->canMail()) {
            throw new HttpError(
                503,
                'E_MAIL_UNAVAILABLE',
                'No mailer is configured, so no link can be sent.',
                'Set sendMail in AuthConfig: the package builds the message, a mailer sends it.',
            );
        }

        $this->sendVerification($account);

        return Response::redirect(self::withQuery($this->config->afterLogin, 'verify=sent'));
    }

    /** Issues a confirmation link and mails it. The caller decides whether it may be sent. */
    private function sendVerification(Account $account): void
    {
        $token = $this->tokens->issue((int) $account->id(), Tokens::VERIFY);
        $link = rtrim((string) ($this->config->url ?? ''), '/') . '/verify/' . $token;

        $this->config->mail(
            $account->email(),
            'Confirm your address',
            "Hello {$account->name()},\n\n"
            . "One click confirms this address and unlocks your list:\n\n{$link}\n\n"
            . "The link expires in 15 minutes. If you did not ask for it, ignore this message.\n",
        );
    }

    /** `/my/collect` plus a query flag, without assuming the path has none. */
    private static function withQuery(string $path, string $query): string
    {
        return $path . (str_contains($path, '?') ? '&' : '?') . $query;
    }

    #[Get('/register')]
    public function registerForm(?Request $request = null): Response
    {
        $this->requireSignup();

        return Response::html(Views::register($this->csrf->token(), $this->config, [], self::nextFrom($request)));
    }

    #[Post('/register')]
    public function register(Request $request): Response
    {
        $this->requireSignup();
        $this->assertToken($request);
        $next = self::nextFrom($request);

        $email = mb_strtolower(self::field($request, 'email'));
        $name = self::field($request, 'name');
        $password = self::secret($request, 'password');
        $publicName = self::slug(self::field($request, 'public_name'));
        $errors = [];

        if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            $errors['email'] = 'That is not an email address.';
        } elseif ($this->accounts->findOneBy('email', $email) !== null) {
            // Registration is the one place where revealing an address is
            // unavoidable: the account must be unique. The login form stays
            // silent, which is where it matters.
            $errors['email'] = 'An account already uses this address.';
        }

        if ($name === '') {
            $errors['name'] = 'Your name is required.';
        }

        $problem = $this->config->passwordPolicy->check($password);

        if ($problem !== null) {
            $errors['password'] = $this->config->t('password.' . $problem);
        }

        // The public name is the one in the link, so it is checked like a route: format,
        // reserved words of the application, and uniqueness.
        if ($publicName === '' || preg_match('/^[a-z0-9](?:[a-z0-9-]{1,28})[a-z0-9]$/', $publicName) !== 1) {
            $errors['public_name'] = 'Three to thirty characters: lower-case letters, digits and hyphens.';
        } elseif (in_array($publicName, $this->config->reservedNames, true)) {
            $errors['public_name'] = 'That name is taken by the site itself.';
        } elseif ($this->accounts->findOneBy('username', $publicName) !== null) {
            $errors['public_name'] = 'Somebody already uses that name — add a hyphen or a digit.';
        }

        if ($errors !== []) {
            return Response::html(Views::register($this->csrf->token(), $this->config, $errors, $next), 422);
        }

        $account = $this->accounts->create($email, $name, $this->hasher->hash($password), $publicName);

        // The session opens now, before the address is proved. Making somebody
        // sign in again to read a banner they cannot act on is an extra step
        // that teaches nothing; what the session cannot do until the link is
        // followed is refused at the actions themselves, where the reason can be
        // spelled out (403 E_EMAIL_UNVERIFIED).
        $this->auth->login($account);
        $this->afterLogin('register', $account);

        if ($this->config->verify) {
            $this->sendVerification($account);
        }

        $this->clearNext();

        return Response::redirect($this->destination($next));
    }

    #[Get('/forgot')]
    public function forgotForm(): Response
    {
        $this->requireReset();

        return Response::html(Views::forgot($this->csrf->token(), $this->config));
    }

    /**
     * Sends a reset link, and answers the same page either way: the server must
     * not confirm which addresses exist.
     */
    #[Post('/forgot')]
    public function forgot(Request $request): Response
    {
        $this->requireReset();
        $this->assertToken($request);

        $email = mb_strtolower(self::field($request, 'email'));

        // Reset requests are a mail amplifier: one key per address and one per
        // caller, or the form sends a hundred messages for free.
        if ($this->limiter !== null && $this->limiter->tooMany('forgot:' . $email)) {
            return Response::redirect('/login?sent=1');
        }

        $this->limiter?->hit('forgot:' . $email);

        if ($this->config->canMail()) {
            $account = $this->accounts->findOneBy('email', $email);

            if ($account !== null) {
                $token = $this->tokens->issue((int) $account->id(), Tokens::RESET);
                $this->config->mail(
                    $account->email(),
                    'Reset your password',
                    "Open this link within 15 minutes:\n\n"
                    . $this->baseUrl() . '/reset/' . $token . "\n\n"
                    . "If you did not ask for it, ignore this message.",
                );
            }
        }

        return Response::redirect('/login?sent=1');
    }

    #[Get('/reset/{token}')]
    public function resetForm(string $token): Response
    {
        $this->requireReset();

        return Response::html(Views::reset($this->csrf->token(), $token, $this->config));
    }

    #[Post('/reset/{token}')]
    public function reset(Request $request, string $token): Response
    {
        $this->requireReset();
        $this->assertToken($request);

        $password = self::secret($request, 'password');
        $problem = $this->config->passwordPolicy->check($password);

        // The policy is checked before the token is spent: a password refused for its
        // length must leave the link usable, or the visitor has to ask for another one.
        if ($problem !== null) {
            return Response::html(
                Views::reset($this->csrf->token(), $token, $this->config, $this->config->t('password.' . $problem)),
                422,
            );
        }

        $userId = $this->tokens->consume($token, Tokens::RESET);

        if ($userId === null) {
            return Response::html(Views::message($this->config, $this->config->t('link.expired')), 400);
        }

        $account = $this->accounts->findById($userId);

        if ($account === null) {
            return Response::html(Views::message($this->config, $this->config->t('link.expired')), 400);
        }

        $this->accounts->updatePassword($account, $this->hasher->hash($password));

        // Every session opened before the reset closes — the browser an attacker held
        // is exactly the one a new password is meant to end. Then this request opens a
        // fresh session for the visitor who typed the new password.
        $this->auth->logoutEverywhere($account->id());
        $next = $this->nextFrom(null);
        $this->auth->login($account);
        $this->config->passwordChanged($account, 'reset');
        $this->afterLogin('reset', $account);
        $this->clearNext();

        return Response::redirect($this->destination($next));
    }

    /**
     * Issues a magic link. Same silence as the reset form: the answer never says
     * whether the address exists.
     */
    #[Post('/magic')]
    public function magicRequest(Request $request): Response
    {
        $next = $this->nextFrom($request);

        if (!$this->config->magicLink) {
            throw new HttpError(
                404,
                'E_AUTH_FLOW_OFF',
                'This sign-in method is not enabled.',
                'Switch AuthConfig::magicLink on to accept magic links.',
            );
        }

        $this->assertToken($request);
        $email = mb_strtolower(self::field($request, 'email'));

        if ($this->limiter !== null && $this->limiter->tooMany('magic:' . $email)) {
            return Response::redirect('/login?sent=1');
        }

        $this->limiter?->hit('magic:' . $email);

        if ($this->config->canMail()) {
            $account = $this->accounts->findOneBy('email', $email);

            if ($account !== null) {
                $token = $this->tokens->issue((int) $account->id(), Tokens::MAGIC_LINK);
                $this->config->mail(
                    $account->email(),
                    'Your sign-in link',
                    "Open this link within 15 minutes:\n\n"
                    . $this->baseUrl() . '/magic/' . $token . ($next === '' ? '' : '?next=' . rawurlencode($next)) . "\n\n"
                    . "If you did not ask for it, ignore this message.",
                );
            }
        }

        return Response::redirect('/login?sent=1');
    }

    /**
     * The magic link, step one: a GET only shows a confirmation button. Mail scanners
     * and link previews fetch URLs automatically — a GET that logs in spends the
     * single-use token before the person ever clicks it.
     */
    #[Get('/magic/{token}')]
    public function magicConfirm(string $token, ?Request $request = null): Response
    {
        if (!$this->config->magicLink) {
            throw new HttpError(
                404,
                'E_AUTH_FLOW_OFF',
                'This sign-in method is not enabled.',
                'Switch AuthConfig::magicLink on to accept magic links.',
            );
        }

        $userId = $this->tokens->peek($token, Tokens::MAGIC_LINK);
        $account = $userId === null ? null : $this->accounts->findById($userId);

        if ($account === null) {
            return Response::html(Views::message($this->config, $this->config->t('link.expired')), 400);
        }

        return Response::html(Views::magicConfirm($token, $this->csrf->token(), $this->config, $this->nextFrom($request)));
    }

    /** The magic link, step two: the button's POST consumes the token and signs in. */
    #[Post('/magic/{token}')]
    public function magic(Request $request, string $token): Response
    {
        if (!$this->config->magicLink) {
            throw new HttpError(
                404,
                'E_AUTH_FLOW_OFF',
                'This sign-in method is not enabled.',
                'Switch AuthConfig::magicLink on to accept magic links.',
            );
        }

        $this->assertToken($request);
        $userId = $this->tokens->consume($token, Tokens::MAGIC_LINK);
        $account = $userId === null ? null : $this->accounts->findById($userId);

        if ($account === null) {
            return Response::html(Views::message($this->config, $this->config->t('link.expired')), 400);
        }

        $next = $this->nextFrom($request);
        $this->auth->login($account);
        $this->afterLogin('magic', $account);
        $this->clearNext();

        return Response::redirect($this->destination($next));
    }

    private function requireSignup(): void
    {
        if (!$this->config->signup) {
            throw new HttpError(
                404,
                'E_AUTH_SIGNUP_CLOSED',
                'Sign-up is closed on this application.',
                'Ask an administrator to create the account, or switch AuthConfig::signup on.',
            );
        }
    }

    private function requireReset(): void
    {
        if (!$this->config->reset) {
            throw new HttpError(
                404,
                'E_AUTH_RESET_CLOSED',
                'Password reset is not enabled.',
                'Switch AuthConfig::reset on if this application sends its own links.',
            );
        }
    }

    private function assertToken(Request $request): void
    {
        if (!$this->csrf->verify($this->csrf->posted($request))) {
            throw new HttpError(
                403,
                'E_AUTH_CSRF',
                'This form expired or did not come from the application.',
                'Reload the form and submit it again.',
            );
        }
    }

    /**
     * The scheme and host the email should point at.
     *
     * Derived from the request when no base URL is configured: a page served over
     * HTTPS must not mail an http:// link, which is the difference between a link
     * that works and a link the browser refuses or downgrades.
     */
    private function baseUrl(): string
    {
        $configured = $this->config->url;

        if (is_string($configured) && $configured !== '') {
            return rtrim($configured, '/');
        }

        $https = ($_SERVER['HTTPS'] ?? 'off') !== 'off';
        $host = $_SERVER['HTTP_HOST'] ?? 'localhost';

        return ($https ? 'https://' : 'http://') . $host;
    }

    /** The caller's address, when the SAPI provides one. Proxies are the operator's problem. */
    private static function ip(): string
    {
        $ip = $_SERVER['REMOTE_ADDR'] ?? '';

        return is_string($ip) && $ip !== '' ? $ip : 'unknown';
    }

    /**
     * A name a person typed, made into the shape a link can carry: lower case, accents
     * folded, runs of anything else collapsed into one hyphen, no hyphen at the ends.
     */
    public static function slug(string $raw): string
    {
        $ascii = iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $raw);
        $ascii = $ascii === false ? $raw : $ascii;
        $slug = strtolower(trim((string) preg_replace('/[^a-zA-Z0-9]+/', '-', $ascii), '-'));

        return mb_substr($slug, 0, 30);
    }

    private static function field(Request $request, string $name): string
    {
        $value = $request->post[$name] ?? '';

        return is_string($value) ? trim($value) : '';
    }

    /** A password is taken exactly as typed: trimming would change what the person chose. */
    private static function secret(Request $request, string $name): string
    {
        $value = $request->post[$name] ?? '';

        return is_string($value) ? $value : '';
    }

    /**
     * Tells the application a session opened. A password login has no account at
     * hand yet — the session now holds the id, so the account is read back.
     */
    private function afterLogin(string $context, ?Account $account = null): void
    {
        if ($account === null) {
            $id = $this->auth->id();
            $account = $id === null ? null : $this->accounts->findById($id);
        }

        if ($account !== null) {
            $this->config->loggedIn($account, $context);
        }
    }
}
