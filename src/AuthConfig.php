<?php

declare(strict_types=1);

namespace Wispr\Countersign;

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
    ) {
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
