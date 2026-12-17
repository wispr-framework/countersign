<?php

declare(strict_types=1);

namespace Wispr\Countersign;

/**
 * What a password must pass before it is hashed.
 *
 * Two rules and one question. Length is counted in characters, not bytes, so
 * accents and emoji count as one; the ceiling is high enough that a passphrase
 * never meets it, and spaces are part of the password — the screens take the
 * field exactly as typed, trimming nothing.
 *
 * The question is "has this password been seen in a breach?" — asked through a
 * callable so this class needs no network, and so a test can answer it. The
 * shipped answer is BreachLookup: a local list, then Have I Been Pwned by
 * k-anonymity. Out of the box nothing leaves the machine: without a callable,
 * only length is checked.
 *
 * No composition rules on purpose: "one upper, one digit, one symbol" produces
 * Password1! and is in NIST SP 800-63B's list of things not to do.
 */
final class PasswordPolicy
{
    public const MIN = 12;

    /** Long enough for any passphrase; short enough that hashing stays cheap. */
    public const MAX = 128;

    /**
     * @param callable(string): ?bool|null $breached true = seen in a breach,
     *        false = not, null = could not tell (a lookup that cannot answer must
     *        not lock the door — the local list already said no).
     */
    public function __construct(
        private readonly mixed $breached = null,
        private readonly int $min = self::MIN,
        private readonly int $max = self::MAX,
    ) {
    }

    /**
     * The first rule the password breaks, as a short name: 'short', 'long', or
     * 'compromised'. Null when it passes. The caller turns the name into a
     * sentence in the visitor's language.
     */
    public function check(string $password): ?string
    {
        $length = mb_strlen($password, 'UTF-8');

        if ($length < $this->min) {
            return 'short';
        }

        if ($length > $this->max) {
            return 'long';
        }

        if (is_callable($this->breached) && ($this->breached)($password) === true) {
            return 'compromised';
        }

        return null;
    }
}
