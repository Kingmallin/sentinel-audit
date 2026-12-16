<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node\Expr\ConstFetch;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class PhpXxeRule extends AbstractRule
{
    public function id(): string
    {
        return 'PHP_XXE_ENABLED';
    }

    public function title(): string
    {
        return 'XML External Entity (XXE) processing enabled via LIBXML flags';
    }

    public function description(): string
    {
        return 'Detects LIBXML_NOENT or LIBXML_DTDLOAD flags passed to XML parsers (SimpleXML, DOMDocument, XMLReader), allowing external entity expansion and local file disclosure.';
    }

    public function category(): Category
    {
        return Category::PhpLaravel;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-611';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->language === 'php'
            && (str_contains($target->content, 'LIBXML_NOENT') || str_contains($target->content, 'LIBXML_DTDLOAD'));
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];
        $flaggedLines = [];

        foreach ($finder->findInstanceOf($ast, ConstFetch::class) as $const) {
            $name = strtoupper($const->name->toString());
            if (!in_array($name, ['LIBXML_NOENT', 'LIBXML_DTDLOAD'], true)) {
                continue;
            }
            $line = $const->getStartLine();
            if (isset($flaggedLines[$line])) {
                continue;
            }
            $flaggedLines[$line] = true;

            $findings[] = $this->finding(
                target: $target,
                description: sprintf('XML parser enables %s, permitting XML External Entity (XXE) expansion and local file read / SSRF.', $name),
                remediation: 'Remove LIBXML_NOENT and LIBXML_DTDLOAD flags and pass LIBXML_NONET (or reject DOCTYPE declarations before parsing).',
                line: $line,
                snippet: $target->lineAt($line),
            );
        }

        return $findings;
    }
}
