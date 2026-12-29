<?php
declare(strict_types=1);

/**
 * Creates a credential-safe mysqldump backup for the XServer deployment.
 *
 * The database password is read from the private PHP configuration, written
 * only to a mode-0600 temporary MySQL option file, and never printed or placed
 * in a process argument. The temporary file is removed in every exit path.
 */

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "CLI only.\n");
    exit(1);
}

$configPath = $argv[1] ?? '';
$backupDirectory = $argv[2] ?? '';
if ($configPath === '' || $backupDirectory === '' || !is_file($configPath)) {
    fwrite(STDERR, "Usage: php xserver-db-backup.php CONFIG_FILE BACKUP_DIRECTORY\n");
    exit(1);
}

/** @return array{host:string,port:?int,database:string} */
function parseDsn(string $dsn): array
{
    if (!str_starts_with($dsn, 'mysql:')) {
        throw new RuntimeException('Only a MySQL DSN is supported.');
    }
    $values = [];
    foreach (explode(';', substr($dsn, 6)) as $part) {
        if ($part === '') continue;
        [$key, $value] = array_pad(explode('=', $part, 2), 2, '');
        $values[strtolower(trim($key))] = trim($value);
    }
    $host = $values['host'] ?? '';
    $database = $values['dbname'] ?? '';
    $port = isset($values['port']) && ctype_digit($values['port']) ? (int)$values['port'] : null;
    if ($host === '' || $database === '' || ($port !== null && ($port < 1 || $port > 65535))) {
        throw new RuntimeException('The MySQL DSN is incomplete.');
    }
    return ['host' => $host, 'port' => $port, 'database' => $database];
}

function optionValue(string $value): string
{
    if (str_contains($value, "\0") || preg_match('/[\r\n]/', $value) === 1) {
        throw new RuntimeException('A database option contains an invalid character.');
    }
    return '"' . addcslashes($value, "\\\"") . '"';
}

/** @param list<string> $command */
function run(array $command, array $descriptors, array &$pipes)
{
    $process = proc_open($command, $descriptors, $pipes, null, []);
    if (!is_resource($process)) throw new RuntimeException('A backup process could not be started.');
    return $process;
}

$optionFile = null;
$backupFile = null;
$dumpError = null;
$gzipError = null;
$exitCode = 0;
try {
    $loaded = require $configPath;
    if (!is_array($loaded)) throw new RuntimeException('The private configuration is invalid.');
    $dsn = $loaded['dsn'] ?? null;
    $user = $loaded['database_user'] ?? null;
    $password = $loaded['database_password'] ?? null;
    if (!is_string($dsn) || !is_string($user) || !is_string($password) || $user === '' || $password === '') {
        throw new RuntimeException('The database configuration is incomplete.');
    }
    $database = parseDsn($dsn);

    if (!is_dir($backupDirectory) && !mkdir($backupDirectory, 0700, true) && !is_dir($backupDirectory)) {
        throw new RuntimeException('The backup directory could not be created.');
    }
    chmod($backupDirectory, 0700);
    $resolvedDirectory = realpath($backupDirectory);
    if ($resolvedDirectory === false) throw new RuntimeException('The backup directory could not be resolved.');

    $optionFile = tempnam($resolvedDirectory, '.mysql-options-');
    if ($optionFile === false) throw new RuntimeException('The temporary option file could not be created.');
    chmod($optionFile, 0600);
    $options = "[client]\nuser=" . optionValue($user) . "\npassword=" . optionValue($password) .
        "\nhost=" . optionValue($database['host']) . "\n";
    if ($database['port'] !== null) $options .= 'port=' . $database['port'] . "\n";
    $options .= "default-character-set=utf8mb4\n";
    if (file_put_contents($optionFile, $options, LOCK_EX) === false) {
        throw new RuntimeException('The temporary option file could not be written.');
    }
    $options = str_repeat("\0", strlen($options));
    $password = str_repeat("\0", strlen($password));
    unset($loaded['database_password'], $loaded, $password);

    $stamp = gmdate('Ymd\\THis\\Z');
    $backupFile = $resolvedDirectory . '/key-vault-' . $stamp . '.sql.gz';
    $dumpError = $resolvedDirectory . '/.dump-error-' . bin2hex(random_bytes(8));
    $gzipError = $resolvedDirectory . '/.gzip-error-' . bin2hex(random_bytes(8));
    $dumpCommand = ['/usr/bin/mysqldump', '--defaults-extra-file=' . $optionFile, '--single-transaction',
        '--quick', '--skip-lock-tables', '--hex-blob', '--default-character-set=utf8mb4', $database['database']];

    $dumpPipes = [];
    $dump = run($dumpCommand, [['file', '/dev/null', 'r'], ['pipe', 'w'], ['file', $dumpError, 'w']], $dumpPipes);
    $gzipPipes = [];
    $gzip = run(['/usr/bin/gzip', '-9'], [['pipe', 'r'], ['file', $backupFile, 'w'], ['file', $gzipError, 'w']], $gzipPipes);
    try {
        while (!feof($dumpPipes[1])) {
            $chunk = fread($dumpPipes[1], 1024 * 1024);
            if ($chunk === false) throw new RuntimeException('The database dump could not be read.');
            if ($chunk !== '' && fwrite($gzipPipes[0], $chunk) !== strlen($chunk)) {
                throw new RuntimeException('The compressed backup could not be written.');
            }
        }
    } finally {
        fclose($dumpPipes[1]);
        fclose($gzipPipes[0]);
    }
    $dumpStatus = proc_close($dump);
    $gzipStatus = proc_close($gzip);
    if ($dumpStatus !== 0 || $gzipStatus !== 0 || !is_file($backupFile) || filesize($backupFile) === 0) {
        throw new RuntimeException('The database backup process failed.');
    }
    chmod($backupFile, 0600);

    $testPipes = [];
    $test = run(['/usr/bin/gzip', '-t', $backupFile], [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $testPipes);
    if (proc_close($test) !== 0) throw new RuntimeException('The compressed backup failed validation.');
    $hash = hash_file('sha256', $backupFile);
    if (!is_string($hash) || file_put_contents($backupFile . '.sha256', $hash . '  ' . basename($backupFile) . "\n", LOCK_EX) === false) {
        throw new RuntimeException('The backup checksum could not be written.');
    }
    chmod($backupFile . '.sha256', 0600);
    fwrite(STDOUT, "backup=completed\nfile=" . basename($backupFile) . "\nsha256=" . $hash . "\n");
} catch (Throwable $error) {
    if ($backupFile !== null && is_file($backupFile)) unlink($backupFile);
    fwrite(STDERR, "Key Vault database backup failed. No database credentials were printed.\n");
    // exit() here would skip the finally block and leave the option file, with the password, on disk.
    $exitCode = 1;
} finally {
    if ($optionFile !== null && is_file($optionFile)) unlink($optionFile);
    if ($dumpError !== null && is_file($dumpError)) unlink($dumpError);
    if ($gzipError !== null && is_file($gzipError)) unlink($gzipError);
}
exit($exitCode);
