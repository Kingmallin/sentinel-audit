<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node\Expr;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Include_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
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
 * AST + taint detector for Local File Inclusion (include/require), Path Traversal
 * (readfile, fopen, response()->download/file, naive str_replace('../', '')),
 * Arbitrary File Delete (unlink), and Arbitrary File Write (file_put_contents).
 */
final class PhpPathTraversalAndLfiRule extends AbstractRule
{
    public function id(): string
    {
        return 'PHP_PATH_TRAVERSAL_LFI';
    }

    public function title(): string
    {
        return 'Path traversal, local file inclusion (LFI), or arbitrary file write/delete';
    }

    public function description(): string
    {
        return 'Detects tainted user input flowing into include/require (LFI), readfile/response()->download/file (path traversal), unlink (arbitrary delete), or file_put_contents (arbitrary write).';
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
        return 'CWE-22';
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
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];

            // 1. LFI / RFI: include / require with tainted path
            foreach ($finder->findInstanceOf($stmts, Include_::class) as $inc) {
                $src = $context->taintAnalyzer->taintSourceForScope($inc->expr, $scope, TaintState::PATH);
                if ($src !== null) {
                    $line = $inc->getStartLine();
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Dynamic include/require loads a path derived from untrusted input (%s), enabling Local File Inclusion (LFI) and remote code execution (CWE-98).', $src),
                        'Map page/template identifiers through a strict server-side allowlist rather than concatenating user input into include/require paths.',
                        $line,
                        $target->lineAt($line),
                        Severity::critical(),
                    );
                }
            }

            // 2. Procedural filesystem sinks: readfile, unlink, file_put_contents, fopen, copy, rename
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

                // Naive single-pass str_replace('../', '', $tainted) is bypassed by "....//"
                if ($fn === 'str_replace' && count($args) >= 3) {
                    if (
                        $args[0]->value instanceof String_
                        && str_contains($args[0]->value->value, '..')
                        && $context->taintAnalyzer->taintSourceForScope($args[2]->value, $scope, TaintState::PATH) !== null
                    ) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            $target,
                            'Single-pass str_replace("../", "") path traversal filter is trivially bypassed using nested sequences like "....//".',
                            'Use basename() or validate realpath($path) starts with realpath($baseDir) . DIRECTORY_SEPARATOR.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                        );
                    }
                    continue;
                }

                $src = $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope, TaintState::PATH);
                if ($src === null) {
                    continue;
                }

                $line = $call->getStartLine();
                if ($fn === 'file_put_contents') {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('file_put_contents() writes to a path derived from untrusted input (%s), enabling arbitrary file write and potential RCE (CWE-94).', $src),
                        'Generate server-controlled filenames (e.g. UUIDs) in a non-executable directory outside webroot and verify realpath() containment.',
                        $line,
                        $target->lineAt($line),
                        Severity::critical(),
                    );
                } elseif ($fn === 'unlink') {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('unlink() deletes a filesystem path derived from untrusted input (%s), enabling arbitrary file deletion via path traversal.', $src),
                        'Validate filenames against a strict allowlist/ID lookup and confirm realpath() remains inside the intended directory.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                } elseif (in_array($fn, ['readfile', 'fopen'], true)) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('%s() reads a file path derived from untrusted input (%s), exposing arbitrary server files via path traversal.', $fn, $src),
                        'Use basename() plus realpath() prefix verification against the allowed storage directory, or look up files by opaque database ID.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                }
            }

            // 3. Laravel response()->download($path) / response()->file($path) (Storage::* is owned by CloudStorageSecurityRule)
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                if (!in_array($method, ['download', 'file'], true)) {
                    continue;
                }
                if (!$this->isResponseReceiver($call->var, $varExprs)) {
                    continue;
                }
                $args = $call->getArgs();
                if ($args === []) {
                    continue;
                }
                $line = $call->name->getStartLine();
                $lineText = (string) $target->lineAt($line);

                $src = $context->taintAnalyzer->taintSourceForScope($args[0]->value, $scope, TaintState::PATH);
                if ($src !== null) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('response()->%s() serves a path built from untrusted input (%s) without verified realpath containment (path traversal).', $call->name->toString(), $src),
                        'Look up files by database ID or validate with basename() and verify realpath($fullPath) starts with realpath($baseDir) . DIRECTORY_SEPARATOR.',
                        $line,
                        $lineText,
                        Severity::high(),
                    );
                }
            }
        }

        return $findings;
    }

    /**
     * Restricts ->download() / ->file() checks to Laravel response() / ResponseFactory receivers,
     * leaving Storage::disk(...)->download() exclusively to CloudStorageSecurityRule.
     *
     * @param array<string, Expr> $varExprs
     */
    private function isResponseReceiver(Expr $expr, array $varExprs, int $depth = 0): bool
    {
        if ($depth > 8) {
            return false;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            return strtolower($expr->name->toString()) === 'response';
        }

        if ($expr instanceof StaticCall && $expr->class instanceof Name) {
            return strtolower($expr->class->getLast()) === 'response';
        }

        if ($expr instanceof MethodCall) {
            return $this->isResponseReceiver($expr->var, $varExprs, $depth + 1);
        }

        if ($expr instanceof Variable && is_string($expr->name)) {
            if (isset($varExprs[$expr->name])) {
                return $this->isResponseReceiver($varExprs[$expr->name], $varExprs, $depth + 1);
            }

            return preg_match('/^response(?:factory)?$/i', $expr->name) === 1;
        }

        if ($expr instanceof PropertyFetch && $expr->name instanceof Identifier) {
            return preg_match('/^response(?:factory)?$/i', $expr->name->toString()) === 1;
        }

        return false;
    }
}
