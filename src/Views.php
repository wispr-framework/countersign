<?php

declare(strict_types=1);

namespace Wispr\Countersign;

use Wispr\Csrf\Csrf;

/**
 * The auth screens. Inline HTML, escaped with e(): three forms do not justify a
 * template engine, and an auth page that renders user data is exactly where an
 * unescaped echo costs the most.
 *
 * Every sentence goes through AuthConfig::t(): the package carries English defaults,
 * so it works alone, and an application that speaks another language passes a
 * translator and gets its own words without forking the screens.
 */
final class Views
{
    /** @param array<string, string> $errors */
    /**
     * @param string|null $notice what just happened to a link the visitor followed:
     *        an expired confirmation has to be said, or the page looks merely broken
     */
    public static function login(string $token, AuthConfig $config, bool $sent = false, ?string $error = null, array $errors = [], ?string $notice = null, string $next = ''): string
    {
        $t = static fn (string $key, array $replace = []): string => $config->t($key, $replace);
        $body = '<h1>' . e($t('signin.title')) . '</h1>';

        if ($sent) {
            $body .= '<p class="ok">' . e($t('signin.sent')) . '</p>';
        }

        if ($notice !== null) {
            $body .= '<p class="notice">' . e($notice) . '</p>';
        }

        if ($error !== null) {
            $body .= '<p class="error">' . e($error) . '</p>';
        }

        $body .= '<form method="post" action="/login">'
            . self::token($token)
            . self::nextField($next)
            . self::text('email', $t('field.email'), 'email', $errors['email'] ?? null)
            . self::text('password', $t('field.password'), 'password', $errors['password'] ?? null)
            . '<button type="submit">' . e($t('button.signin')) . '</button></form>'
            . '<p class="links"><a href="/forgot">' . e($t('link.forgot')) . '</a>';

        if ($config->signup) {
            $body .= ' · <a href="/register">' . e($t('link.create')) . '</a>';
        }

        if ($config->magicLink && $config->canMail()) {
            $body .= '</p><form method="post" action="/magic">'
                . self::token($token)
                . self::nextField($next)
                . '<label for="f-magic">' . e($t('magic.label')) . '</label>'
                . '<input id="f-magic" name="email" type="email" required>'
                . '<button type="submit">' . e($t('button.send')) . '</button></form><p class="links">';
        }

        return self::page($config, $t('signin.title'), $body . '</p>');
    }

    /** @param array<string, string> $errors */
    public static function register(string $token, AuthConfig $config, array $errors = [], string $next = ''): string
    {
        $t = static fn (string $key): string => $config->t($key);

        return self::page($config, $t('register.title'), '<h1>' . e($t('register.title')) . '</h1>'
            . '<form method="post" action="/register">'
            . self::token($token)
            . self::nextField($next)
            . self::text('name', $t('field.name'), 'text', $errors['name'] ?? null)
            // The public name is asked here, not derived: an address carries a person's
            // real name more often than not, and a link is public.
            . self::text('public_name', $t('field.public_name'), 'text', $errors['public_name'] ?? null)
            . '<p class="hint">' . e($t('field.public_name_hint')) . '</p>'
            . self::text('email', $t('field.email'), 'email', $errors['email'] ?? null)
            . self::text('password', $t('field.password'), 'password', $errors['password'] ?? null, 'new-password')
            . '<p class="hint">' . e($t('register.hint')) . '</p>'
            . '<button type="submit">' . e($t('button.register')) . '</button></form>'
            . '<p class="links"><a href="/login">' . e($t('link.have')) . '</a></p>');
    }

    public static function forgot(string $token, AuthConfig $config): string
    {
        $t = static fn (string $key): string => $config->t($key);

        return self::page($config, $t('forgot.title'), '<h1>' . e($t('forgot.title')) . '</h1>'
            . '<p class="lede">' . e($t('forgot.lede')) . '</p>'
            . '<form method="post" action="/forgot">'
            . self::token($token)
            . self::text('email', $t('field.email'), 'email', null)
            . '<button type="submit">' . e($t('button.send')) . '</button></form>'
            . '<p class="links"><a href="/login">' . e($t('link.back')) . '</a></p>');
    }

    public static function reset(string $token, string $linkToken, AuthConfig $config, ?string $error = null): string
    {
        $t = static fn (string $key): string => $config->t($key);
        $body = '<h1>' . e($t('reset.title')) . '</h1>';

        if ($error !== null) {
            $body .= '<p class="error">' . e($error) . '</p>';
        }

        return self::page($config, $t('reset.title'), $body
            . '<form method="post" action="/reset/' . e($linkToken) . '">'
            . self::token($token)
            . self::text('password', $t('field.newpassword'), 'password', null, 'new-password')
            . '<p class="hint">' . e($t('register.hint')) . '</p>'
            . '<button type="submit">' . e($t('button.save')) . '</button></form>');
    }

    /**
     * The magic link's landing page: a real button, so a link preview that only fetches
     * the URL cannot spend the token before its recipient clicks.
     */
    public static function magicConfirm(string $token, string $csrfToken, AuthConfig $config, string $next = ''): string
    {
        $t = static fn (string $key): string => $config->t($key);

        return self::page($config, $t('magic.confirm_title'), '<h1>' . e($t('magic.confirm_title')) . '</h1>'
            . '<p class="lede">' . e($t('magic.confirm_text')) . '</p>'
            . '<form method="post" action="/magic/' . e($token) . '">'
            . self::token($csrfToken)
            . self::nextField($next)
            . '<button type="submit">' . e($t('magic.confirm_button')) . '</button>'
            . '</form>'
            . '<p class="links"><a href="/login">' . e($t('link.back')) . '</a></p>');
    }

    public static function message(AuthConfig $config, string $text): string
    {
        return self::page($config, $text, '<h1>' . e($text) . '</h1>'
            . '<p class="links"><a href="/login">' . e($config->t('link.back')) . '</a></p>');
    }

    /**
     * The second step: the password was right, the account has a TOTP secret, and
     * nothing is signed in yet. A recovery code is typed in the same field — one
     * box and one button is easier to trust than two forms.
     */
    public static function twoFactor(string $token, AuthConfig $config, ?string $error = null, string $next = ''): string
    {
        $t = static fn (string $key): string => $config->t($key);
        $body = '<h1>' . e($t('twofactor.title')) . '</h1>'
            . '<p class="lede">' . e($t('twofactor.lede')) . '</p>';

        if ($error !== null) {
            $body .= '<p class="error">' . e($error) . '</p>';
        }

        return self::page($config, $t('twofactor.title'), $body
            . '<form method="post" action="/login/2fa">'
            . self::token($token)
            . self::nextField($next)
            . '<label for="f-code">' . e($t('twofactor.field')) . '</label>'
            . '<input id="f-code" name="code" type="text" inputmode="text" autocomplete="one-time-code" required>'
            . '<button type="submit">' . e($t('twofactor.button')) . '</button></form>'
            . '<p class="links"><a href="/login">' . e($t('twofactor.back')) . '</a></p>');
    }

    /** The page a signed-in reader was trying to reach, kept across the form. */
    private static function nextField(string $next): string
    {
        return $next === '' ? '' : '<input type="hidden" name="next" value="' . e($next) . '">';
    }

    private static function token(string $token): string
    {
        return '<input type="hidden" name="' . Csrf::FIELD . '" value="' . e($token) . '">';
    }

    private static function text(string $name, string $label, string $type, ?string $error, string $autocomplete = 'current-password'): string
    {
        $id = 'f-' . $name;
        $html = '<label for="' . e($id) . '">' . e($label) . '</label>'
            . '<input id="' . e($id) . '" name="' . e($name) . '" type="' . e($type) . '"';

        if ($type === 'password') {
            // 128 is the policy's ceiling: the box stops where the server would refuse.
            $html .= ' autocomplete="' . e($autocomplete) . '" maxlength="' . PasswordPolicy::MAX . '"';
        }

        $html .= ' required>';

        if ($error !== null) {
            $html .= '<p class="error">' . e($error) . '</p>';
        }

        return $html;
    }

    private static function page(AuthConfig $config, string $title, string $content): string
    {
        if (is_callable($config->layout)) {
            return (string) ($config->layout)($title, $content);
        }

        return '<!doctype html><html lang="' . e($config->locale) . '"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<title>' . e($title) . '</title>'
            // the version moves when the sheet changes: without it a browser keeps the
            // old stylesheet and a new rule looks broken
            . '<link rel="stylesheet" href="/auth.css?v=2"></head>'
            . '<body><main>' . $content . '</main></body></html>';
    }
}
