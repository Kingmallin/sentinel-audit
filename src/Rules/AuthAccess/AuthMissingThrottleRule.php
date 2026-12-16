<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class AuthMissingThrottleRule extends AbstractRule
{
    private const AUTH_ROUTE_PATTERNS = [
        '/login', '/signin', '/register', '/signup', '/forgot-password',
        '/reset-password', '/password/email', '/password/reset', '/password/forgot',
        '/otp', '/otp/verify', '/verify-otp', '/2fa', '/verify-code', '/token', '/pin',
    ];

    public function id(): string
    {
        return 'AUTH_MISSING_THROTTLE';
    }

    public function title(): string
    {
        return 'Authentication endpoint missing rate limiting (throttle)';
    }

    public function description(): string
    {
        return 'Flags login, registration, password reset, and OTP routes without throttle middleware, exposing them to credential stuffing and brute-force attacks.';
    }

    public function category(): Category
    {
        return Category::AuthAccess;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Medium;
    }

    public function cwe(): ?string
    {
        return 'CWE-307';
    }

    public function owasp(): ?string
    {
        return 'A07:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->isLaravelRuntime()) {
            return true;
        }

        if ($target->language !== 'php') {
            return false;
        }

        return str_contains(str_replace('\\', '/', strtolower($target->relativePath)), 'routes/')
            || str_contains($target->content, 'Route::');
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->isLaravelRuntime()) {
            $findings = [];
            foreach ((array) ($target->metadata['routes'] ?? []) as $route) {
                if (!is_array($route)) {
                    continue;
                }
                $uri = '/' . ltrim(strtolower((string) ($route['uri'] ?? '')), '/');
                $methods = array_map('strtoupper', (array) ($route['methods'] ?? []));
                $mw = implode(',', array_map('strtolower', (array) ($route['middleware'] ?? [])));

                if (in_array('POST', $methods, true) && $this->isAuthEndpoint($uri) && !str_contains($mw, 'throttle')) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('POST authentication route "%s" has no throttle middleware.', $uri),
                        remediation: 'Add rate limiting such as ->middleware("throttle:5,1") or a named RateLimiter.',
                        snippet: 'POST ' . $uri,
                    );
                }
            }

            return $findings;
        }

        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $findings = [];
        $this->walkStatements($ast, [], $target, $findings);

        return $findings;
    }

    /**
     * @param list<Node> $nodes
     * @param list<string> $inheritedMiddleware
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function walkStatements(array $nodes, array $inheritedMiddleware, ScanTarget $target, array &$findings): void
    {
        foreach ($nodes as $node) {
            if ($node instanceof Node\Stmt\Expression) {
                $this->inspectExpr($node->expr, $inheritedMiddleware, $target, $findings);
            } elseif ($node instanceof Node\Stmt\Namespace_ && $node->stmts !== null) {
                $this->walkStatements($node->stmts, $inheritedMiddleware, $target, $findings);
            }
        }
    }

    /**
     * @param list<string> $inheritedMiddleware
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function inspectExpr(Node\Expr $expr, array $inheritedMiddleware, ScanTarget $target, array &$findings): void
    {
        $chain = $this->flattenRouteChain($expr);
        if ($chain === null) {
            return;
        }

        $chainMiddleware = $inheritedMiddleware;
        $groupClosures = [];
        $postUri = null;
        $postLine = null;

        foreach ($chain as $call) {
            $method = strtolower($call['name']);
            $args = $call['args'];

            if ($method === 'middleware' && isset($args[0])) {
                $chainMiddleware = array_merge($chainMiddleware, $this->extractStringValues($args[0]->value));
            } elseif ($method === 'group') {
                foreach ($args as $arg) {
                    if ($arg->value instanceof Node\Expr\Closure) {
                        $groupClosures[] = $arg->value;
                    } elseif ($arg->value instanceof Node\Expr\Array_) {
                        foreach ($arg->value->items as $item) {
                            if ($item->key instanceof String_ && strtolower($item->key->value) === 'middleware') {
                                $chainMiddleware = array_merge($chainMiddleware, $this->extractStringValues($item->value));
                            }
                        }
                    }
                }
            } elseif ($method === 'post' && isset($args[0]) && $args[0]->value instanceof String_) {
                $postUri = '/' . ltrim(strtolower($args[0]->value->value), '/');
                $postLine = $call['line'];
            }
        }

        foreach ($groupClosures as $closure) {
            $this->walkStatements($closure->stmts, $chainMiddleware, $target, $findings);
        }

        if ($postUri === null || $postLine === null || !$this->isAuthEndpoint($postUri)) {
            return;
        }

        foreach ($chainMiddleware as $mw) {
            if (str_contains(strtolower($mw), 'throttle')) {
                return;
            }
        }

        $findings[] = $this->finding(
            target: $target,
            description: sprintf('Authentication route POST "%s" does not declare throttle middleware.', $postUri),
            remediation: 'Apply Laravel rate limiting (e.g. ->middleware("throttle:5,1") or RateLimiter::for("login", ...)) to mitigate brute-force attacks.',
            line: $postLine,
            snippet: $target->lineAt($postLine),
        );
    }

    /**
     * @return list<array{name: string, args: array<Node\Arg>, line: int}>|null
     */
    private function flattenRouteChain(Node\Expr $expr): ?array
    {
        $calls = [];
        $current = $expr;

        while ($current instanceof MethodCall) {
            if (!$current->name instanceof Identifier) {
                return null;
            }
            $calls[] = [
                'name' => $current->name->toString(),
                'args' => $current->getArgs(),
                'line' => $current->getStartLine(),
            ];
            $current = $current->var;
        }

        if ($current instanceof StaticCall && $current->class instanceof Name && $current->name instanceof Identifier) {
            if (strtolower($current->class->getLast()) !== 'route') {
                return null;
            }
            $calls[] = [
                'name' => $current->name->toString(),
                'args' => $current->getArgs(),
                'line' => $current->getStartLine(),
            ];

            return array_reverse($calls);
        }

        return null;
    }

    /**
     * @return list<string>
     */
    private function extractStringValues(Node\Expr $expr): array
    {
        if ($expr instanceof String_) {
            return [strtolower($expr->value)];
        }
        if ($expr instanceof Node\Expr\Array_) {
            $values = [];
            foreach ($expr->items as $item) {
                if ($item->value instanceof String_) {
                    $values[] = strtolower($item->value->value);
                }
            }

            return $values;
        }

        return [];
    }

    private function isAuthEndpoint(string $uri): bool
    {
        foreach (self::AUTH_ROUTE_PATTERNS as $needle) {
            if ($uri === $needle || str_ends_with($uri, $needle)) {
                return true;
            }
        }

        return false;
    }
}
