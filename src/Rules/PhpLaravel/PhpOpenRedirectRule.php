<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Function_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\TaintState;

final class PhpOpenRedirectRule extends AbstractRule
{
    public function id(): string
    {
        return 'PHP_OPEN_REDIRECT';
    }

    public function title(): string
    {
        return 'Unvalidated or bypassable open redirect from user input';
    }

    public function description(): string
    {
        return 'Flags redirect($url), redirect()->to/away($url), Redirect::to/away($url), and header("Location: ...") using tainted input, including bypassable str_starts_with() prefix checks.';
    }

    public function category(): Category
    {
        return Category::phpLaravel();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::medium();
    }

    public function cwe(): ?string
    {
        return 'CWE-601';
    }

    public function owasp(): ?string
    {
        return 'A01:2021';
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

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];

            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                if ($args === []) {
                    continue;
                }

                $src = $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope, TaintState::REDIRECT);
                if ($src === null) {
                    continue;
                }

                if ($fn === 'redirect') {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        sprintf('redirect() passes user-controlled input (%s) directly as the redirect destination (open redirect).', $src),
                        'Validate redirect targets against an exact parsed host allowlist (parse_url($url, PHP_URL_HOST) === "app.example.com") or redirect by named route.',
                        $line,
                        $target->lineAt($line),
                    );
                } elseif ($fn === 'header' && stripos((string) $target->lineAt($call->getStartLine()), 'location') !== false) {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        sprintf('header("Location: ...") constructs a redirect URL directly from user input (%s).', $src),
                        'Restrict redirect destinations to an allowlist of relative internal paths and reject external schemes/hosts.',
                        $line,
                        $target->lineAt($line),
                    );
                }
            }

            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                if (!in_array($method, ['to', 'away', 'intended'], true)) {
                    continue;
                }
                $args = $call->getArgs();
                if ($args === []) {
                    continue;
                }
                if (!$this->isRedirectReceiver($call->var, $scope)) {
                    continue;
                }
                $line = $call->name->getStartLine();
                $lineText = (string) $target->lineAt($line);

                $src = $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope, TaintState::REDIRECT);
                if ($src !== null) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Redirect ->%s() accepts user-controlled destination (%s). Prefix checks like str_starts_with("https://domain") can be bypassed with "https://domain.evil.com".', $call->name->toString(), $src),
                        'Parse the URL with parse_url() and check both scheme ("https") and exact host against a strict allowlist (or require single-leading-slash relative paths).',
                        $line,
                        $lineText,
                    );
                }
            }

            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                if (strtolower($call->class->getLast()) === 'redirect' && in_array(strtolower($call->name->toString()), ['to', 'away'], true)) {
                    $args = $call->getArgs();
                    if ($args !== [] && $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope, TaintState::REDIRECT) !== null) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Redirect::%s() redirects to a user-supplied URL without exact host allowlist validation.', $call->name->toString()),
                            'Ensure the destination is a safe relative path or matches an exact allowed host via parse_url().',
                            $line,
                            $target->lineAt($line),
                        );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * Traverses the AST receiver chain (including multi-line fluent calls like `redirect()\n    ->to($url)`,
     * `redirect()->with(...)->away($url)`, `Redirect::...`, `$redirector = redirect(); $redirector->to($url)`,
     * and `Redirector`-typed parameters) instead of relying on a fragile single-line string check.
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visited
     */
    private function isRedirectReceiver(Expr $expr, array $scope, array $visited = [], int $depth = 0): bool
    {
        if ($depth > 10) {
            return false;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return strtolower($expr->name->toString()) === 'redirect';
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name) {
            return strtolower($expr->class->getLast()) === 'redirect';
        }

        if ($expr instanceof MethodCall) {
            if ($expr->name instanceof Identifier && stripos($expr->name->toString(), 'redirect') !== false) {
                return true;
            }

            return $this->isRedirectReceiver($expr->var, $scope, $visited, $depth + 1);
        }

        if ($expr instanceof PropertyFetch && $expr->name instanceof Identifier) {
            return stripos($expr->name->toString(), 'redirect') !== false;
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            if (stripos($expr->name, 'redirect') !== false) {
                return true;
            }
            if (!isset($visited[$expr->name])) {
                /** @var array<string, Expr> $varExprs */
                $varExprs = $scope['varExprs'] ?? [];
                if (isset($varExprs[$expr->name])) {
                    $visited[$expr->name] = true;
                    if ($this->isRedirectReceiver($varExprs[$expr->name], $scope, $visited, $depth + 1)) {
                        return true;
                    }
                }
            }

            $scopeNode = $scope['node'] ?? null;
            if ($scopeNode instanceof ClassMethod || $scopeNode instanceof Function_) {
                foreach ($scopeNode->getParams() as $param) {
                    if ($param->var instanceof Variable && $param->var->name === $expr->name && $param->type !== null) {
                        $typeName = null;
                        if ($param->type instanceof Name) {
                            $typeName = strtolower($param->type->getLast());
                        } elseif ($param->type instanceof Node\NullableType && $param->type->type instanceof Name) {
                            $typeName = strtolower($param->type->type->getLast());
                        }
                        if ($typeName !== null && str_contains($typeName, 'redirect')) {
                            return true;
                        }
                    }
                }
            }
        }

        return false;
    }
}
