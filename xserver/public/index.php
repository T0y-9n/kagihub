<?php
declare(strict_types=1);

use KeyVault\XServer\Application;
use KeyVault\XServer\Config;
use KeyVault\XServer\Database;

require dirname(__DIR__) . '/src/autoload.php';

ini_set('display_errors', '0');
error_reporting(E_ALL);

try {
    $config = Config::load();
    $application = new Application($config, new Database($config));
    $application->run();
} catch (Throwable $error) {
    $requestId = bin2hex(random_bytes(16));
    error_log('Key Vault bootstrap request failed: ' . $requestId . ' ' . Database::failureOrigin($error));
    http_response_code(500);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header("Content-Security-Policy: default-src 'none'");
    header('X-Robots-Tag: noindex, nofollow, noarchive');
    header('Strict-Transport-Security: max-age=31536000');
    echo json_encode(['error' => [
        'code' => 'INVALID_REQUEST',
        'message' => 'The request could not be processed',
        'requestId' => $requestId,
    ]], JSON_UNESCAPED_SLASHES);
}
