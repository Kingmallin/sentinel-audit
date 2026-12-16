<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

interface RuleInterface
{
    public function id(): string;

    public function title(): string;

    public function description(): string;

    public function category(): Category;

    public function defaultSeverity(): Severity;

    public function cwe(): ?string;

    public function owasp(): ?string;

    public function supports(ScanTarget $target): bool;

    /**
     * @return list<Finding>
     */
    public function analyze(ScanTarget $target, ScanContext $context): array;
}
