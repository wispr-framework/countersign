<?php

declare(strict_types=1);

/**
 * The three lines every check needs. Kept in one place so a test file stays a
 * list of claims rather than a list of print statements.
 */
final class Harness
{
    private int $checks = 0;

    /** @var list<string> */
    private array $failures = [];

    public function ok(string $label, bool $passed): void
    {
        $this->checks++;

        if ($passed) {
            echo "  ok    {$label}\n";

            return;
        }

        $this->failures[] = $label;
        echo "  FAIL  {$label}\n";
    }

    /** @param callable(): mixed $fn */
    public function throwsHttp(string $label, callable $fn, string $expectedCode): void
    {
        $this->expects($label, $fn, \Wispr\HttpError::class, $expectedCode);
    }

    /** @param callable(): mixed $fn */
    public function throws(string $label, callable $fn, string $expectedClass): void
    {
        $this->expects($label, $fn, $expectedClass, null);
    }

    /** @param callable(): mixed $fn */
    private function expects(string $label, callable $fn, string $class, ?string $code): void
    {
        $this->checks++;

        try {
            $fn();
        } catch (\Throwable $e) {
            $matchesClass = $e instanceof $class;
            $matchesCode = $code === null || ($e instanceof \Wispr\HttpError && $e->errorCode === $code);

            if ($matchesClass && $matchesCode) {
                echo "  ok    {$label}\n";

                return;
            }

            $this->failures[] = $label . ' (' . $e::class . ' ' . $e->getMessage() . ')';
            echo "  FAIL  {$label} (" . $e::class . ")\n";

            return;
        }

        $this->failures[] = $label . ' (nothing thrown)';
        echo "  FAIL  {$label} (nothing thrown)\n";
    }

    public function report(): int
    {
        echo "\n{$this->checks} checks, " . count($this->failures) . " failure(s)\n";

        foreach ($this->failures as $failure) {
            echo "  - {$failure}\n";
        }

        return $this->failures === [] ? 0 : 1;
    }
}
