<?php

declare(strict_types=1);

namespace SentinelAudit\Reporters;

use SentinelAudit\Core\ScanResult;

interface ReporterInterface
{
    public function render(ScanResult $result): string;
}
