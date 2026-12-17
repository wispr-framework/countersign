<?php

declare(strict_types=1);

namespace Wispr\Countersign;

use Wispr\Auth\Account;

/**
 * What an application switches on, and where a successful login lands.
 *
 * Two of the three flows are off by default for a reason: an open sign-up on a
 * public site is a spam funnel, and a magic link is an extra way in that nobody
 * has to want. Turning a feature on is a decision, so it is written down here
 * rather than discovered in the markup.
 */
final class AuthConfig
{
    /**
     * @param string|null $url The base URL used in emailed links. Null derives it
     *        from the current request, so a link is always the same scheme and
     *        host as the page that asked for it. Set it in production: a Host
     *        header is client input, and a reset link is not the place to trust it.
     * @param callable(string $to, string $subject, string $body): void|null $sendMail
     *        Required for magic links and password reset. The package builds the
     *        message; a mailer sends it. A closure, so the package has no
     *        dependency on wispr/mail.
     */
    public function __construct(
        public readonly bool $signup = false,
        /**
         * Prove the address before the account is used. Off by default: a
         * project that already vets its users does not need another mail.
         */
        public readonly bool $verify = false,
        public readonly bool $magicLink = true,
        public readonly bool $reset = true,
        public readonly string $afterLogin = '/',
        public readonly ?string $url = null,
        public readonly mixed $sendMail = null,
        /**
         * The language of the screens, for the `lang` attribute at least. It does not
         * translate anything by itself: that is what $translate is for.
         */
        public readonly string $locale = 'en',
        /**
         * `callable(string $key, array $replace): string` — how the application says
         * the screens in its own language. A closure, so the package depends on no
         * i18n library; without it, the English defaults below are used.
         */
        public readonly mixed $translate = null,
        /**
         * Names a public link may not take: the routes of the application itself. A
         * slug is chosen by a person, so the list is the application's — the package
         * only knows it must not become /admin.
         *
         * @var list<string>
         */
        public readonly array $reservedNames = [],
        /**
         * What a password must pass before it is hashed. The default checks length
         * only; give it a BreachLookup to refuse the passwords that leaked.
         */
        public readonly PasswordPolicy $passwordPolicy = new PasswordPolicy(),
        /**
         * `callable(Account $account, string $context): void` — a session just
         * opened for this account. Context: 'password', 'twofactor', 'magic',
         * 'verify', 'register' or 'reset': a new sign-in is worth telling somebody
         * about, a sign-up is the person doing it themselves.
         */
        public readonly mixed $onLogin = null,
        /**
         * `callable(Account $account, string $context): void` — the password just
         * changed ('reset' by mail, or 'change' from the account page). The mail
         * that says so is the one an attacker cannot stop.
         */
        public readonly mixed $onPasswordChange = null,
        /**
         * `callable(Account $account, string $code): bool` — a recovery code
         * typed instead of a TOTP code, consumed on success. The password has
         * already been proved when it is asked.
         */
        public readonly mixed $recovery = null,
        /**
         * `callable(string $title, string $content): string` — how a screen is wrapped:
         * the application's own shell (header, footer, stylesheet) around the form. Null
         * keeps the package's bare page with its own ``/auth.css``, so the screens still
         * work standalone. Content is an HTML fragment (`<h1>…<form>…`); quote nothing
         * twice — it is already escaped.
         */
        public readonly mixed $layout = null,
    ) {
    }

    /** Tells the application a session opened; a hook that throws is its own decision. */
    public function loggedIn(Account $account, string $context): void
    {
        if (is_callable($this->onLogin)) {
            ($this->onLogin)($account, $context);
        }
    }

    /** Tells the application the password changed — by reset or from the account page. */
    public function passwordChanged(Account $account, string $context): void
    {
        if (is_callable($this->onPasswordChange)) {
            ($this->onPasswordChange)($account, $context);
        }
    }

    /**
     * The English the package ships. An application that translates supplies every
     * key through $translate; a missing key here renders as the key itself, which is
     * how a half-translated screen gets noticed.
     */
    private const STRINGS = [
        'signin.title' => 'Sign in',
        'signin.sent' => 'If that address has an account, a link is on its way.',
        'signin.expired' => 'That confirmation link has expired or was already used. Sign in, then ask for a new one.',
        'signin.toomany' => 'Too many attempts. Try again in a few minutes.',
        'signin.bad' => 'Those credentials do not match an account.',
        'field.name' => 'Name',
        'field.email' => 'Email',
        'field.password' => 'Password',
        'field.newpassword' => 'New password',
        'button.signin' => 'Sign in',
        'button.register' => 'Create the account',
        'button.send' => 'Send the link',
        'button.save' => 'Save',
        'link.forgot' => 'Forgot your password?',
        'link.create' => 'Create an account',
        'link.have' => 'I already have an account',
        'link.back' => 'Back to sign in',
        'magic.label' => 'Or receive a link by email',
        'register.title' => 'Create an account',
        'register.hint' => 'At least 12 characters, up to 128 — a phrase with spaces is fine.',
        'forgot.title' => 'Forgot your password',
        'forgot.lede' => 'Give the address of your account and we will send a link to choose a new one.',
        'reset.title' => 'Choose a new password',
        'link.expired' => 'That link is invalid or has expired.',
        'link.confirmed' => 'Your address is confirmed. Sign in.',
        'password.short' => 'At least 12 characters.',
        'password.long' => 'At most 128 characters — a phrase is fine.',
        'password.compromised' => 'That password has appeared in a public data breach. Choose another one.',
        'twofactor.title' => 'Two-factor code',
        'twofactor.lede' => 'Enter the six-digit code from your authenticator app, or one of your recovery codes.',
        'twofactor.field' => 'Code',
        'twofactor.button' => 'Confirm',
        'twofactor.bad' => 'That code is not right. Try the next one.',
        'twofactor.back' => 'Sign in with another account',
    ];

    /** @param array<string, string|int> $replace */
    public function t(string $key, array $replace = []): string
    {
        $text = is_callable($this->translate)
            ? (string) ($this->translate)($key, $replace)
            : (self::STRINGS[$key] ?? $key);

        foreach ($replace as $name => $value) {
            $text = str_replace(':' . $name, (string) $value, $text);
        }

        return $text;
    }

    public function canMail(): bool
    {
        return is_callable($this->sendMail);
    }

    /** @return void */
    public function mail(string $to, string $subject, string $body): void
    {
        if (!is_callable($this->sendMail)) {
            return;
        }

        ($this->sendMail)($to, $subject, $body);
    }
}
