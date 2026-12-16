<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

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
        return Category::PhpLaravel;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Medium;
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
            $tainted = $scope['taintedVars'];

            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                if ($args === []) {
                    continue;
                }

                $src = $context->taintAnalyzer->taintSource($args[0]->value, $tainted);
                if ($src === null) {
                    continue;
                }

                if ($fn === 'redirect') {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('redirect() passes user-controlled input (%s) directly as the redirect destination (open redirect).', $src),
                        remediation: 'Validate redirect targets against an exact parsed host allowlist (parse_url($url, PHP_URL_HOST) === "app.example.com") or redirect by named route.',
                        line: $line,
                        snippet: $target->lineAt($line),
                    );
                } elseif ($fn === 'header' && stripos((string) $target->lineAt($call->getStartLine()), 'location') !== false) {
                    $line = $call->getStartLine();
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('header("Location: ...") constructs a redirect URL directly from user input (%s).', $src),
                        remediation: 'Restrict redirect destinations to an allowlist of relative internal paths and reject external schemes/hosts.',
                        line: $line,
                        snippet: $target->lineAt($line),
                    );
                }
            }

            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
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
                $line = $call->name->getStartLine();
                $lineText = (string) $target->lineAt($line);
                if (stripos($lineText, 'redirect') === false) {
                    continue;
                }

                $src = $context->taintAnalyzer->taintSource($args[0]->value, $tainted);
                if ($src !== null) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Redirect ->%s() accepts user-controlled destination (%s). Prefix checks like str_starts_with("https://domain") can be bypassed with "https://domain.evil.com".', $call->name->toString(), $src),
                        remediation: 'Parse the URL with parse_url() and check both scheme ("https") and exact host against a strict allowlist (or require single-leading-slash relative paths).',
                        line: $line,
                        snippet: $lineText,
                    );
                }
            }

            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (strtolower($call->class->getLast()) === 'redirect' && in_array(strtolower($call->name->toString()), ['to', 'away'], true)) {
                    $args = $call->getArgs();
                    if ($args !== [] && $context->taintAnalyzer->taintSource($args[0]->value, $tainted) !== null) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Redirect::%s() redirects to a user-supplied URL without exact host allowlist validation.', $call->name->toString()),
                            remediation: 'Ensure the destination is a safe relative path or matches an exact allowed host via parse_url().',
                            line: $line,
                            snippet: $target->lineAt($line),
                        );
                    }
                }
            }
        }

        return $findings;
    }
}
