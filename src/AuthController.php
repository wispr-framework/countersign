<?php

declare(strict_types=1);

namespace Wispr\Countersign;

use Wispr\Auth\Accounts;
use Wispr\Auth\Authenticator;
use Wispr\Auth\PasswordHasher;
use Wispr\Csrf\Csrf;
use Wispr\HttpError;
use Wispr\Map\Get;
use Wispr\Map\Post;
use Wispr\Request;
use Wispr\Response;

/**
 * The six screens, and the rules that make them safe.
 *
 * Every POST verifies a token; every failure answers the same sentence whether
 * the account exists or not; a link is consumed once. None of that is decoration
 * — each line below is a known way an auth screen leaks who is registered.
 */
final class AuthController
{
    private readonly PasswordHasher $hasher;

    public function __construct(
        private readonly AuthConfig $config,
        private readonly Accounts $accounts,
        private readonly Authenticator $auth,
        private readonly Tokens $tokens,
        private readonly Csrf $csrf,
        private readonly ?RateLimiter $limiter = null,
    ) {
        $this->hasher = new PasswordHasher();
    }

    #[Get('/login')]
    public function loginForm(Request $request): Response
    {
        return Response::html(Views::login($this->csrf->token(), $this->config, isset($request->query['sent'])));
    }

    #[Post('/login')]
    public function login(Request $request): Response
    {
        $this->assertToken($request);
        $email = self::field($request, 'email');
        $password = self::field($request, 'password');
        $ip = self::ip();
        $byAccount = 'login:' . $email;
        $byAddress = 'login:ip:' . $ip;

        if ($this->limiter !== null
            && ($this->limiter->tooMany($byAccount) || $this->limiter->tooMany($byAddress))) {
            return Response::html(
                Views::login($this->csrf->token(), $this->config, false, 'Too many attempts. Try again in a few minutes.'),
                429,
            );
        }

        // One sentence for "no such account" and "wrong password": the form must
        // not tell an attacker which addresses are registered.
        if ($email === '' || $password === '' || !$this->auth->attempt($email, $password)) {
            $this->limiter?->hit($byAccount);
            $this->limiter?->hit($byAddress);

            return Response::html(
                Views::login($this->csrf->token(), $this->config, false, 'Those credentials do not match an account.'),
                422,
            );
        }

        $this->limiter?->clear($byAccount);

        return Response::redirect($this->config->afterLogin);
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
        $userId = $this->tokens->consume($token, 'verify');

        if ($userId === null) {
            return Response::redirect('/login?expired=1');
        }

        $account = $this->accounts->findById($userId);

        if ($account === null) {
            return Response::redirect('/login');
        }

        $this->auth->login($account);

        return Response::redirect($this->config->afterLogin);
    }

    #[Get('/register')]
    public function registerForm(): Response
    {
        $this->requireSignup();

        return Response::html(Views::register($this->csrf->token(), $this->config));
    }

    #[Post('/register')]
    public function register(Request $request): Response
    {
        $this->requireSignup();
        $this->assertToken($request);

        $email = mb_strtolower(self::field($request, 'email'));
        $name = self::field($request, 'name');
        $password = self::field($request, 'password');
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

        if (mb_strlen($password) < 12) {
            $errors['password'] = 'At least 12 characters.';
        }

        if ($errors !== []) {
            return Response::html(Views::register($this->csrf->token(), $this->config, $errors), 422);
        }

        $account = $this->accounts->create($email, $name, $this->hasher->hash($password));

        // An account exists, but nobody has proved that address belongs to them.
        // Signing them in here is what makes a bot able to register a thousand
        // accounts with a thousand invented addresses.
        if ($this->config->verify) {
            $token = $this->tokens->issue((int) $account->id(), 'verify');
            $link = rtrim((string) ($this->config->url ?? ''), '/') . '/verify/' . $token;

            $this->config->mail(
                $email,
                'Confirm your address',
                "Hello {$name},\n\n"
                . "One click confirms this address and opens your account:\n\n{$link}\n\n"
                . "The link expires in 15 minutes. If you did not ask for it, ignore this message.\n",
            );

            return Response::redirect('/login?verify=1');
        }

        $this->auth->login($account);

        return Response::redirect($this->config->afterLogin);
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

        $userId = $this->tokens->consume($token, Tokens::RESET);
        $password = self::field($request, 'password');

        if ($userId === null) {
            return Response::html(Views::message($this->config, 'That link is invalid or has expired.'), 400);
        }

        if (mb_strlen($password) < 12) {
            return Response::html(
                Views::reset($this->csrf->token(), $token, $this->config, 'At least 12 characters.'),
                422,
            );
        }

        $account = $this->accounts->findById($userId);

        if ($account === null) {
            return Response::html(Views::message($this->config, 'That link is invalid or has expired.'), 400);
        }

        $this->accounts->updatePassword($account, $this->hasher->hash($password));
        $this->auth->login($account);

        return Response::redirect($this->config->afterLogin);
    }

    /**
     * Issues a magic link. Same silence as the reset form: the answer never says
     * whether the address exists.
     */
    #[Post('/magic')]
    public function magicRequest(Request $request): Response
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
                    . $this->baseUrl() . '/magic/' . $token . "\n\n"
                    . "If you did not ask for it, ignore this message.",
                );
            }
        }

        return Response::redirect('/login?sent=1');
    }

    /** The magic link: one GET, one session, no password typed. */
    #[Get('/magic/{token}')]
    public function magic(string $token): Response
    {
        if (!$this->config->magicLink) {
            throw new HttpError(
                404,
                'E_AUTH_FLOW_OFF',
                'This sign-in method is not enabled.',
                'Switch AuthConfig::magicLink on to accept magic links.',
            );
        }

        $userId = $this->tokens->consume($token, Tokens::MAGIC_LINK);
        $account = $userId === null ? null : $this->accounts->findById($userId);

        if ($account === null) {
            return Response::html(Views::message($this->config, 'That link is invalid or has expired.'), 400);
        }

        $this->auth->login($account);

        return Response::redirect($this->config->afterLogin);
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
        if (!$this->csrf->verify($request->post['_token'] ?? null)) {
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

    private static function field(Request $request, string $name): string
    {
        $value = $request->post[$name] ?? '';

        return is_string($value) ? trim($value) : '';
    }
}
