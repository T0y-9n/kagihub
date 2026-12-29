<?php
declare(strict_types=1);

namespace KeyVault\XServer;

use RuntimeException;

final class ApiException extends RuntimeException
{
    public function __construct(
        public int $status,
        public string $errorCode,
        string $message,
        public ?int $currentRevision = null,
    ) {
        parent::__construct($message);
    }
}
