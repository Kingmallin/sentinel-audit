<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class PhpUnsafeDeserializationRule extends AbstractRule
{
    public function id(): string
    {
        return 'PHP_UNSAFE_DESERIALIZATION';
    }

    public function title(): string
    {
        return 'Unsafe PHP unserialize() without allowed_classes restriction';
    }

    public function description(): string
    {
        return 'Detects unserialize() calls that omit ["allowed_classes" => false], exposing the application to PHP object injection / gadget chains.';
    }

    public function category(): Category
    {
        return Category::PhpLaravel;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Critical;
    }

    public function cwe(): ?string
    {
        return 'CWE-502';
    }

    public function owasp(): ?string
    {
        return 'A08:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->language === 'php';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];

        foreach ($finder->findInstanceOf($ast, FuncCall::class) as $call) {
            if (!$call->name instanceof Name || strtolower($call->name->toString()) !== 'unserialize') {
                continue;
            }

            $args = $call->getArgs();
            if ($args === []) {
                continue;
            }

            if (isset($args[1]) && $this->disablesAllowedClasses($args[1]->value)) {
                continue;
            }

            $line = $call->getStartLine();
            $findings[] = $this->finding(
                target: $target,
                description: 'unserialize() is called without ["allowed_classes" => false]. Untrusted serialized input can trigger arbitrary gadget chains and RCE.',
                remediation: 'Prefer json_decode() for data exchange, or pass ["allowed_classes" => false] as the second argument to unserialize().',
                line: $line,
                snippet: $target->lineAt($line),
            );
        }

        return $findings;
    }

    private function disablesAllowedClasses(\PhpParser\Node\Expr $expr): bool
    {
        if (!$expr instanceof Array_) {
            return false;
        }

        foreach ($expr->items as $item) {
            if (
                $item->key instanceof String_
                && $item->key->value === 'allowed_classes'
                && $item->value instanceof ConstFetch
                && strtolower($item->value->name->toString()) === 'false'
            ) {
                return true;
            }
        }

        return false;
    }
}
