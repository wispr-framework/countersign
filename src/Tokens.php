<?php

declare(strict_types=1);

namespace Wispr\Countersign;

use Wispr\Database\Connection;

/**
 * Single-use, expiring tokens — the mechanism behind magic links and password
 * reset, in one place because they are the same mechanism.
 *
 * Three rules, each one a breach when broken:
 *
 *   - only a SHA-256 of the token is stored, so a dump of the table is not a set
 *     of working links;
 *   - a token is consumed on use, inside a transaction that checks it was still
 *     unused, so two parallel requests cannot both win;
 *   - every token has an expiry, checked on the way out.
 */
final class Tokens
{
    public const MAGIC_LINK = 'magic';
    public const RESET = 'reset';
    public const VERIFY = 'verify';

    public function __construct(
        private readonly Connection $db,
        private readonly string $table = 'auth_tokens',
        private readonly int $ttlSeconds = 900,
    ) {
    }

    /**
     * Whether a token of this purpose was issued for that account within the
     * last $withinSeconds — the throttle behind a resend button.
     *
     * Read row by row rather than with a predicate: the builder has no
     * comparison operator in this version, and a throttle that guesses is worse
     * than a throttle that reads five rows.
     */
    public function recentlyIssued(int $userId, string $purpose, int $withinSeconds): bool
    {
        $cutoff = time() - $withinSeconds;

        foreach ($this->db->table($this->table)->where('user_id', $userId)->where('purpose', $purpose)->get() as $row) {
            $stamp = new \DateTimeImmutable((string) $row['created_at'], new \DateTimeZone('UTC'));

            if ($stamp->getTimestamp() > $cutoff) {
                return true;
            }
        }

        return false;
    }

    /** The token to put in the URL, and the row hash. */
    public function issue(int $userId, string $purpose): string
    {
        $token = bin2hex(random_bytes(32));

        $this->db->table($this->table)->insert([
            'user_id' => $userId,
            'purpose' => $purpose,
            'token_hash' => hash('sha256', $token),
            'expires_at' => gmdate('Y-m-d H:i:s', time() + $this->ttlSeconds),
            'used_at' => null,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);

        return $token;
    }

    /**
     * Reads a token without consuming it: the confirmation page of a magic link needs
     * to know whether the link is still good before the person clicks its button.
     * Email scanners fetch a link (GET) the second it arrives; only a POST spends it.
     */
    public function peek(string $token, string $purpose): ?int
    {
        $hash = hash('sha256', $token);
        $row = $this->db->table($this->table)->where('token_hash', $hash)->first();

        if ($row === null || (string) ($row['purpose'] ?? '') !== $purpose || ($row['used_at'] ?? null) !== null
            || (string) ($row['expires_at'] ?? '') < gmdate('Y-m-d H:i:s')) {
            return null;
        }

        return (int) $row['user_id'];
    }

    /**
     * Consumes a token and returns the user id, or null when it is unknown,
     * expired, of another purpose, or already used.
     */
    public function consume(string $token, string $purpose): ?int
    {
        $hash = hash('sha256', $token);
        $row = $this->db->table($this->table)->where('token_hash', $hash)->first();

        if ($row === null || $row['purpose'] !== $purpose || $row['used_at'] !== null) {
            return null;
        }

        // Timestamps are written with gmdate(); they must be read back as UTC or
        // the expiry is off by the server's offset. In Paris, a 15-minute token
        // read as local time expires 45 minutes before it is issued.
        $expiresAt = new \DateTimeImmutable((string) $row['expires_at'], new \DateTimeZone('UTC'));

        if ($expiresAt <= new \DateTimeImmutable('now', new \DateTimeZone('UTC'))) {
            return null;
        }

        // The conditional update is the lock: only one request can flip used_at
        // from null, and the loser sees zero affected rows.
        $claimed = $this->db->table($this->table)
            ->where('id', (int) $row['id'])
            ->where('used_at', null)
            ->update(['used_at' => gmdate('Y-m-d H:i:s')]);

        if ($claimed !== 1) {
            return null;
        }

        return (int) $row['user_id'];
    }

    /**
     * Used tokens older than a day are noise. Selected then deleted by id: the
     * query builder has no comparison predicate in this version, and a prune that
     * guesses is worse than none.
     */
    public function prune(): int
    {
        $cutoff = gmdate('Y-m-d H:i:s', time() - 86400);
        $stale = [];

        foreach ($this->db->table($this->table)->get() as $row) {
            if (is_string($row['used_at']) && $row['used_at'] < $cutoff) {
                $stale[] = (int) $row['id'];
            }
        }

        if ($stale === []) {
            return 0;
        }

        return $this->db->table($this->table)->whereIn('id', $stale)->delete();
    }
}
