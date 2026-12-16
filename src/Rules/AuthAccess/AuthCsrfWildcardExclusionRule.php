<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Property;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class AuthCsrfWildcardExclusionRule extends AbstractRule
{
    public function id(): string
    {
        return 'AUTH_CSRF_WILDCARD_EXCLUSION';
    }

    public function title(): string
    {
        return 'Overly broad CSRF protection exclusion';
    }

    public function description(): string
    {
        return 'Detects wildcard CSRF exclusions (such as "*" or "/*") in VerifyCsrfToken or Laravel 11+ bootstrap/app.php validateCsrfTokens().';
    }

    public function category(): Category
    {
        return Category::AuthAccess;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Critical;
    }

    public function cwe(): ?string
    {
        return 'CWE-352';
    }

    public function owasp(): ?string
    {
        return 'A01:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->language !== 'php') {
            return false;
        }

        return str_contains($target->content, 'VerifyCsrfToken')
            || str_contains($target->content, 'validateCsrfTokens')
            || str_contains($target->content, '$except');
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];

        // 1. protected $except = ['*', '/*'];
        foreach ($finder->findInstanceOf($ast, Property::class) as $prop) {
            foreach ($prop->props as $propItem) {
                if ($propItem->name->toString() === 'except' && $propItem->default instanceof Array_) {
                    if ($this->arrayContainsWildcard($propItem->default)) {
                        $line = $prop->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'CSRF middleware disables verification globally via a wildcard entry ("*" or "/*") in $except.',
                            remediation: 'Restrict CSRF exclusions strictly to signed webhook endpoints that authenticate requests via HMAC signatures.',
                            line: $line,
                            snippet: $target->lineAt($line),
                        );
                    }
                }
            }
        }

        // 2. Laravel 11+ $middleware->validateCsrfTokens(except: ['*'])
        foreach ($finder->findInstanceOf($ast, MethodCall::class) as $call) {
            if (!$call->name instanceof Identifier || strtolower($call->name->toString()) !== 'validatecsrftokens') {
                continue;
            }
            foreach ($call->getArgs() as $arg) {
                if ($arg->value instanceof Array_ && $this->arrayContainsWildcard($arg->value)) {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'validateCsrfTokens() excludes wildcard routes ("*" or "/*"), effectively disabling CSRF protection.',
                        remediation: 'Only exclude explicitly verified stateless endpoints (e.g. signed third-party webhooks).',
                        line: $line,
                        snippet: $target->lineAt($line),
                    );
                }
            }
        }

        return $findings;
    }

    private function arrayContainsWildcard(Array_ $array): bool
    {
        foreach ($array->items as $item) {
            if ($item->value instanceof String_) {
                $v = trim($item->value->value);
                if ($v === '*' || $v === '/*') {
                    return true;
                }
            }
        }

        return false;
    }
}
