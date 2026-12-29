<?php
declare(strict_types=1);

// Copy this file to config.local.php. Keep that file outside the public web root.
return [
    'dsn' => 'mysql:host=localhost;dbname=example_keyvault;charset=utf8mb4',
    'database_user' => 'example_vaultuser',
    'database_password' => 'replace-with-the-database-user-password',
    'allowed_origins' => ['https://vault.example.jp'],
    'revision_retention' => 50,
    'max_envelope_bytes' => 10 * 1024 * 1024,
    'trusted_proxy_addresses' => [],
    // Requests outside this path are refused. The API must stay at /api, directly under the domain.
    'base_path' => '/api',
];
