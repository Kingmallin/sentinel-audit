<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\TaintState;

/**
 * Detects high-impact PHP/Laravel injection classes:
 *  - Server-Side Template Injection: Blade::render($tainted) (CWE-1336)
 *  - Variable Overwrite: extract($_GET/$_POST/$_REQUEST/$_COOKIE) (CWE-621)
 *  - LDAP Injection: ldap_search() with tainted filter without ldap_escape() (CWE-90)
 *  - Email Header CRLF Injection: mail() with tainted headers (CWE-93)
 *  - CSV Formula Injection: fputcsv() exporting unescaped DB/user strings (CWE-1236)
 */
final class PhpDangerousInjectionRule extends AbstractRule
{
    public function id(): string
    {
        return 'PHP_DANGEROUS_INJECTION';
    }

    public function title(): string
    {
        return 'SSTI (Blade::render), extract() overwrite, LDAP/Email header, or CSV formula injection';
    }

    public function description(): string
    {
        return 'Detects Blade::render() SSTI, extract() on superglobals, unescaped LDAP filters, tainted mail() headers, and unescaped CSV formula exports.';
    }

    public function category(): Category
    {
        return Category::phpLaravel();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-94';
    }

    public function owasp(): ?string
    {
        return 'A03:2021';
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

            // 1. Blade::render($tainted) — Server-Side Template Injection -> RCE (CWE-1336)
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                if (strtolower($call->class->getLast()) === 'blade' && in_array(strtolower($call->name->toString()), ['render', 'compilestring'], true)) {
                    $args = $call->getArgs();
                    if ($args !== [] && !$args[0]->value instanceof String_) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Blade::%s() compiles and executes a dynamic template string. Passing user input enables Server-Side Template Injection (SSTI) and arbitrary PHP code execution (CWE-1336).', $call->name->toString()),
                            'Never pass user-supplied strings to Blade::render() or Blade::compileString(). Render a static Blade view file and pass user data only as escaped template variables.',
                            $line,
                            $target->lineAt($line),
                            Severity::critical(),
                        );
                    }
                }
            }

            // 2. extract(), ldap_search(), mail(), fputcsv()
            $funcCalls = $finder->findInstanceOf($stmts, FuncCall::class);
            $scopeHasLdapEscape = false;
            foreach ($funcCalls as $fc) {
                if ($fc->name instanceof Name && strtolower($fc->name->toString()) === 'ldap_escape') {
                    $scopeHasLdapEscape = true;
                    break;
                }
            }

            foreach ($funcCalls as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                $line = $call->getStartLine();

                // extract($_REQUEST / $_POST / $_GET / $_COOKIE)
                if ($fn === 'extract' && $args !== []) {
                    $src = $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope, TaintState::CODE);
                    $hasExtrSkip = isset($args[1]) && $args[1]->value instanceof ConstFetch
                        && strtoupper($args[1]->value->name->toString()) === 'EXTR_SKIP';

                    if ($src !== null && !$hasExtrSkip) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('extract() called on untrusted input (%s) without EXTR_SKIP allows attackers to overwrite local variables (CWE-621).', $src),
                            'Remove extract() and access explicit validated input keys directly (e.g. $theme = $_POST["theme"] ?? "light").',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                        );
                    }
                    continue;
                }

                // ldap_search($ldap, $dn, $taintedFilter)
                if (in_array($fn, ['ldap_search', 'ldap_list', 'ldap_read'], true) && count($args) >= 3) {
                    $src = $context->taintAnalyzer->taintSourceForScope($args[2]->value, $scope, TaintState::ALL_INJECTION);
                    if ($src !== null && !$scopeHasLdapEscape) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('%s() builds an LDAP filter from untrusted input (%s) without ldap_escape(), enabling LDAP injection and authentication bypass (CWE-90).', $fn, $src),
                            'Escape all untrusted LDAP filter values with ldap_escape($value, "", LDAP_ESCAPE_FILTER) and bind with the user\'s credentials to verify passwords.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                        );
                    }
                    continue;
                }

                // mail($to, $subject, $msg, $additional_headers, $additional_params) — handle PHP 8 named args properly!
                if ($fn === 'mail') {
                    $headersExpr = null;
                    foreach ($args as $idx => $arg) {
                        if ($arg->name !== null) {
                            $argName = strtolower($arg->name->toString());
                            if ($argName === 'additional_headers') {
                                $headersExpr = $arg->value;
                                break;
                            }
                            if ($argName === 'additional_params') {
                                continue;
                            }
                        } elseif ($idx === 3) {
                            $headersExpr = $arg->value;
                            break;
                        }
                    }
                    if ($headersExpr !== null) {
                        $src = $context->taintAnalyzer->taintSourceForScope($headersExpr, $scope, TaintState::HEADER);
                        if ($src !== null) {
                            $findings[] = $this->finding(
                                $target,
                                sprintf('mail() includes untrusted input (%s) in additional email headers, allowing CRLF header/BCC injection (CWE-93).', $src),
                                'Use Symfony Mailer / Laravel Mail instead of raw mail(), strip CR/LF characters, and never place user input directly in From/header lines.',
                                $line,
                                $target->lineAt($line),
                                Severity::medium(),
                            );
                        }
                    }
                    continue;
                }

                // fputcsv($out, $row) without formula-prefix sanitization (CWE-1236)
                if ($fn === 'fputcsv' && count($args) >= 2) {
                    $scopeText = $this->scopeSlice($target, $scope['node'], $stmts);
                    $hasFormulaGuard = preg_match('/[\'"]\s*[=+\-@]|preg_match\s*\([^)]*[=+\-@]|csv_escape|sanitizeCsv/i', $scopeText) === 1;
                    if (!$hasFormulaGuard && str_contains($scopeText, 'php://output')) {
                        $findings[] = $this->finding(
                            $target,
                            'fputcsv() streams database/user fields directly to CSV output without neutralizing spreadsheet formula prefixes (=, +, -, @) (CSV formula injection, CWE-1236).',
                            'Prefix any cell beginning with "=", "+", "-", "@", "\t", or "\r" with a single quote (\') before calling fputcsv().',
                            $line,
                            $target->lineAt($line),
                            Severity::low(),
                        );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * @param list<\PhpParser\Node> $stmts
     */
    private function scopeSlice(ScanTarget $target, ?\PhpParser\Node $node, array $stmts = []): string
    {
        if ($node === null) {
            if ($stmts === []) {
                return $target->content;
            }
            $chunks = [];
            foreach ($stmts as $stmt) {
                $start = $stmt->getStartLine();
                $end = $stmt->getEndLine();
                if ($start > 0 && $end >= $start) {
                    $chunks[] = $target->sliceLines($start, $end);
                }
            }

            return implode("\n", $chunks);
        }
        $lines = $target->lines();
        $start = max(0, $node->getStartLine() - 1);
        $end = max($start, $node->getEndLine() - 1);

        return implode("\n", array_slice($lines, $start, $end - $start + 1));
    }
}
