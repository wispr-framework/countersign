<?php

declare(strict_types=1);

namespace Wispr\Countersign;

/**
 * "Has this password appeared in a public breach?" — two answers in order.
 *
 * 1. A local list of the 10 000 most common passwords (the SecLists list,
 *    shipped in data/common-passwords.txt). No network, no latency, and it
 *    catches what people actually type.
 * 2. Have I Been Pwned's range API, by k-anonymity: only the first five hex
 *    characters of the SHA-1 are sent, never the password nor its full hash.
 *    The response is the suffixes of every hash with that prefix and how many
 *    times each was seen; "Add-Padding" makes its length uninformative.
 *
 * A lookup that cannot reach the API answers null — unknown, not "safe". The
 * caller decides; PasswordPolicy refuses only on a clear true, so a network
 * outage at sign-up falls back to the local list instead of refusing everybody.
 * Results are not cached on disk: nothing about a password should outlive the
 * request that asked.
 */
final class BreachLookup
{
    private const ONLINE = 'https://api.pwnedpasswords.com/range/';

    private const LOCAL = __DIR__ . '/../data/common-passwords.txt';

    /** @var array<string, true>|null loaded on first question, never written back */
    private ?array $common = null;

    public function __construct(
        private readonly int $timeoutSeconds = 2,
        private readonly bool $online = true,
        private readonly ?string $listFile = null,
    ) {
    }

    /** @return bool|null true seen in a breach, false not, null could not tell */
    public function __invoke(string $password): ?bool
    {
        if ($password === '') {
            return false;
        }

        if (isset($this->common()[$password])) {
            return true;
        }

        if (!$this->online) {
            return false;
        }

        return $this->hibp($password);
    }

    /** @return array<string, true> */
    private function common(): array
    {
        if ($this->common !== null) {
            return $this->common;
        }

        $file = $this->listFile ?? self::LOCAL;
        $lines = is_file($file) ? file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];
        $words = [];

        foreach ($lines === false ? [] : $lines as $line) {
            $word = trim($line);

            if ($word === '' || str_starts_with($word, '#')) {
                continue;
            }

            $words[mb_strtolower($word, 'UTF-8')] = true;
        }

        return $this->common = $words;
    }

    private function hibp(string $password): ?bool
    {
        $sha1 = strtoupper(sha1($password));
        $prefix = substr($sha1, 0, 5);
        $suffix = substr($sha1, 5);

        $context = stream_context_create([
            'http' => [
                'method' => 'GET',
                'timeout' => $this->timeoutSeconds,
                'ignore_errors' => true,
                'header' => "User-Agent: wispr-password-policy\r\nAdd-Padding: true\r\n",
            ],
        ]);

        $raw = @file_get_contents(self::ONLINE . $prefix, false, $context);

        if (!is_string($raw) || $raw === '') {
            return null;
        }

        foreach (explode("\n", $raw) as $line) {
            $parts = explode(':', $line, 2);

            if (count($parts) !== 2) {
                continue;
            }

            if (strtoupper(trim($parts[0])) === $suffix) {
                return (int) trim($parts[1]) > 0;
            }
        }

        return false;
    }
}
