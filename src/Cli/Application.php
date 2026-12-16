<?php

declare(strict_types=1);

namespace SentinelAudit\Cli;

use Symfony\Component\Console\Application as SymfonyApplication;

final class Application extends SymfonyApplication
{
    public const VERSION = '1.2.0';

    public function __construct()
    {
        parent::__construct('Sentinel Audit', self::VERSION);

        foreach ([new ScanCommand(), new RulesCommand(), new InitCommand()] as $command) {
            if (method_exists($this, 'addCommand')) {
                $this->addCommand($command);
            } else {
                /** @phpstan-ignore-next-line */
                $this->add($command);
            }
        }
    }
}
