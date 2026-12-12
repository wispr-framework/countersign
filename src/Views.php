<?php

declare(strict_types=1);

namespace Wispr\Countersign;

/**
 * The auth screens. Inline HTML, escaped with e(): three forms do not justify a
 * template engine, and an auth page that renders user data is exactly where an
 * unescaped echo costs the most.
 */
final class Views
{
    /** @param array<string, string> $errors */
    public static function login(string $token, AuthConfig $config, bool $sent = false, ?string $error = null, array $errors = []): string
    {
        $body = '<h1>Sign in</h1>';

        if ($sent) {
            $body .= '<p class="ok">If that address has an account, a link is on its way.</p>';
        }

        if ($error !== null) {
            $body .= '<p class="error">' . e($error) . '</p>';
        }

        $body .= '<form method="post" action="/login">'
            . self::token($token)
            . self::text('email', 'Email', 'email', $errors['email'] ?? null)
            . self::text('password', 'Password', 'password', $errors['password'] ?? null)
            . '<button type="submit">Sign in</button></form>'
            . '<p class="links"><a href="/forgot">Forgot your password?</a>';

        if ($config->signup) {
            $body .= ' · <a href="/register">Create an account</a>';
        }

        if ($config->magicLink && $config->canMail()) {
            $body .= '</p><form method="post" action="/magic">'
                . self::token($token)
                . '<label for="f-magic">Or receive a link by email</label>'
                . '<input id="f-magic" name="email" type="email" required>'
                . '<button type="submit">Send the link</button></form><p class="links">';
        }

        return self::page('Sign in', $body . '</p>');
    }

    /** @param array<string, string> $errors */
    public static function register(string $token, AuthConfig $config, array $errors = []): string
    {
        return self::page('Create an account', '<h1>Create an account</h1>'
            . '<form method="post" action="/register">'
            . self::token($token)
            . self::text('name', 'Name', 'text', $errors['name'] ?? null)
            . self::text('email', 'Email', 'email', $errors['email'] ?? null)
            . self::text('password', 'Password', 'password', $errors['password'] ?? null)
            . '<p class="hint">At least 12 characters.</p>'
            . '<button type="submit">Create the account</button></form>'
            . '<p class="links"><a href="/login">I already have an account</a></p>');
    }

    public static function forgot(string $token, AuthConfig $config): string
    {
        return self::page('Forgot your password', '<h1>Forgot your password</h1>'
            . '<p class="lede">Give the address of your account and we will send a link to choose a new one.</p>'
            . '<form method="post" action="/forgot">'
            . self::token($token)
            . self::text('email', 'Email', 'email', null)
            . '<button type="submit">Send the link</button></form>'
            . '<p class="links"><a href="/login">Back to sign in</a></p>');
    }

    public static function reset(string $token, string $linkToken, AuthConfig $config, ?string $error = null): string
    {
        $body = '<h1>Choose a new password</h1>';

        if ($error !== null) {
            $body .= '<p class="error">' . e($error) . '</p>';
        }

        return self::page('New password', $body
            . '<form method="post" action="/reset/' . e($linkToken) . '">'
            . self::token($token)
            . self::text('password', 'New password', 'password', null)
            . '<p class="hint">At least 12 characters.</p>'
            . '<button type="submit">Save</button></form>');
    }

    public static function message(AuthConfig $config, string $text): string
    {
        return self::page('Sign in', '<h1>' . e($text) . '</h1>'
            . '<p class="links"><a href="/login">Back to sign in</a></p>');
    }

    private static function token(string $token): string
    {
        return '<input type="hidden" name="_token" value="' . e($token) . '">';
    }

    private static function text(string $name, string $label, string $type, ?string $error): string
    {
        $id = 'f-' . $name;
        $html = '<label for="' . e($id) . '">' . e($label) . '</label>'
            . '<input id="' . e($id) . '" name="' . e($name) . '" type="' . e($type) . '"';

        if ($type === 'password') {
            $html .= ' autocomplete="current-password"';
        }

        $html .= ' required>';

        if ($error !== null) {
            $html .= '<p class="error">' . e($error) . '</p>';
        }

        return $html;
    }

    private static function page(string $title, string $content): string
    {
        return '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<title>' . e($title) . '</title>'
            . '<link rel="stylesheet" href="/auth.css"></head>'
            . '<body><main>' . $content . '</main></body></html>';
    }
}
