<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    file_put_contents('php://stderr', "This release verifier can only run from the command line.\n");
    exit(1);
}

try {
    if ($argc !== 4) throw new RuntimeException('Usage: verify-release.php MANIFEST COMPONENT ROOT');
    $manifestPath = realpath($argv[1]);
    $component = $argv[2];
    $root = realpath($argv[3]);
    if ($manifestPath === false || $root === false || !is_dir($root) ||
        !in_array($component, ['api-runtime', 'pwa-static'], true)) {
        throw new RuntimeException('Release verification input is invalid.');
    }
    $decoded = json_decode((string)file_get_contents($manifestPath), true, 512, JSON_THROW_ON_ERROR);
    if (!is_array($decoded) || ($decoded['format'] ?? null) !== 'key-vault-xserver-release' ||
        ($decoded['version'] ?? null) !== 1 || ($decoded['containsSecrets'] ?? null) !== false ||
        !is_array($decoded['files'] ?? null)) {
        throw new RuntimeException('Release manifest is invalid.');
    }

    $expected = [];
    foreach ($decoded['files'] as $item) {
        if (!is_array($item) || ($item['component'] ?? null) !== $component) continue;
        $path = $item['path'] ?? null; $bytes = $item['bytes'] ?? null; $hash = $item['sha256'] ?? null;
        if (!is_string($path) || preg_match('#^(?!/)(?!.*(?:^|/)\.\.?/)[A-Za-z0-9._/-]+$#D', $path) !== 1 ||
            !is_int($bytes) || $bytes < 0 || !is_string($hash) || preg_match('/^[0-9a-f]{64}$/D', $hash) !== 1) {
            throw new RuntimeException('Release manifest contains an invalid file entry.');
        }
        if (isset($expected[$path])) throw new RuntimeException('Release manifest contains a duplicate path.');
        $expected[$path] = ['bytes' => $bytes, 'sha256' => $hash];
    }
    if ($expected === []) throw new RuntimeException('Release manifest has no files for this component.');

    $actual = [];
    $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,
        FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO));
    foreach ($iterator as $file) {
        if (!$file instanceof SplFileInfo || $file->isLink() || !$file->isFile()) {
            throw new RuntimeException('Release root contains a non-regular file.');
        }
        $path = str_replace(DIRECTORY_SEPARATOR, '/', substr($file->getPathname(), strlen($root) + 1));
        $actual[$path] = true;
        $entry = $expected[$path] ?? null;
        if ($entry === null || $file->getSize() !== $entry['bytes'] ||
            !hash_equals($entry['sha256'], hash_file('sha256', $file->getPathname()))) {
            throw new RuntimeException('Release file verification failed.');
        }
    }
    if (count($actual) !== count($expected) || array_diff_key($expected, $actual) !== []) {
        throw new RuntimeException('Release file set verification failed.');
    }
    file_put_contents('php://stdout', "Key Vault release component verified: {$component} (" . count($actual) . " files)\n");
} catch (Throwable $error) {
    file_put_contents('php://stderr', "Key Vault release verification failed.\n" .
        ($error instanceof RuntimeException ? $error->getMessage() : $error::class) . "\n");
    exit(1);
}
