<?php

declare(strict_types=1);

namespace Wispr\Countersign;

use Wispr\Database\Connection;

/**
 * A fixed-window counter, per key.
 *
 * Deliberately simple: a table, one row per key, a window start and a count. It
 * stops password guessing and magic-link flooding, which are bursts, not a
 * long-term traffic-shaping problem. Anything more elaborate belongs in a
 * reverse proxy, where the attacker is already visible.
 *
 * Keys are built by the caller, e.g. `login:ip:203.0.113.9` or
 * `login:alice@example.com` — never by the client.
 */
final class RateLimiter
{
    public function __construct(
        private readonly Connection $db,
        private readonly int $max = 5,
        private readonly int $windowSeconds = 900,
        private readonly string $table = 'auth_attempts',
    ) {
    }

    public function tooMany(string $key): bool
    {
        $row = $this->db->table($this->table)->where('key_hash', self::hash($key))->first();

        if ($row === null) {
            return false;
        }

        if ($this->expired((string) $row['window_start'])) {
            return false;
        }

        return (int) $row['attempts'] >= $this->max;
    }

    /** Records one attempt, starting a new window when the old one is over. */
    public function hit(string $key): void
    {
        $hash = self::hash($key);
        $row = $this->db->table($this->table)->where('key_hash', $hash)->first();
        $now = gmdate('Y-m-d H:i:s');

        if ($row === null) {
            $this->db->table($this->table)->insert([
                'key_hash' => $hash,
                'window_start' => $now,
                'attempts' => 1,
            ]);

            return;
        }

        if ($this->expired((string) $row['window_start'])) {
            $this->db->table($this->table)
                ->where('key_hash', $hash)
                ->update(['window_start' => $now, 'attempts' => 1]);

            return;
        }

        $this->db->table($this->table)
            ->where('key_hash', $hash)
            ->update(['attempts' => (int) $row['attempts'] + 1]);
    }

    /** After a successful login: the counter has done its job. */
    public function clear(string $key): void
    {
        $this->db->table($this->table)->where('key_hash', self::hash($key))->delete();
    }

    public function retryAfter(string $key): int
    {
        $row = $this->db->table($this->table)->where('key_hash', self::hash($key))->first();

        if ($row === null) {
            return 0;
        }

        $start = new \DateTimeImmutable((string) $row['window_start'], new \DateTimeZone('UTC'));
        $end = $start->modify('+' . $this->windowSeconds . ' seconds');

        return max(0, $end->getTimestamp() - (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->getTimestamp());
    }

    /** The key holds an address: hashing it keeps a dump of the table from being a list of users. */
    private static function hash(string $key): string
    {
        return hash('sha256', $key);
    }

    private function expired(string $windowStart): bool
    {
        // Written with gmdate(): read it as UTC, or the window is off by the
        // server's offset and the limit either fires early or never.
        $start = new \DateTimeImmutable($windowStart, new \DateTimeZone('UTC'));

        return $start->modify('+' . $this->windowSeconds . ' seconds')
            <= new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    }
}
