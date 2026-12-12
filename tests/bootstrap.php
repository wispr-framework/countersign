<?php

declare(strict_types=1);

/**
 * Where the package finds its classes — published, or inside the workshop.
 *
 * In a published package, `composer install` has written vendor/autoload.php and
 * everything is there. In the workshop, the kernel and the sibling packages are
 * three directories up and there is no vendor/, so the same prefixes are
 * registered by hand. One bootstrap, both situations, so the suite that gates the
 * package also runs in its own repository.
 */

$packageRoot = dirname(__DIR__);
$autoload = $packageRoot . '/vendor/autoload.php';

if (is_file($autoload)) {
    require $autoload;
} else {
    $workshop = dirname($packageRoot, 2);

    require $workshop . '/src/helpers.php';

    $prefixes = [
        'Wispr\\Countersign\\' => $packageRoot . '/src/',
        'Wispr\\Database\\' => $workshop . '/packages/database/src/',
        'Wispr\\' => $workshop . '/src/',
    ];

    spl_autoload_register(static function (string $class) use ($prefixes): void {
        foreach ($prefixes as $prefix => $directory) {
            if (!str_starts_with($class, $prefix)) {
                continue;
            }

            $file = $directory . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';

            if (is_file($file)) {
                require_once $file;
            }

            return;
        }
    });
}
