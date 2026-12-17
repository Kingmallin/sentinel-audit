<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\Echo_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpSymbolIndex;

/**
 * Detects sensitive data exposure in PHP & Laravel:
 *  - Logging plaintext passwords, tokens, or secrets (CWE-532)
 *  - Returning password reset/verification tokens in HTTP responses (CWE-200)
 *  - Exposing hidden sensitive attributes via ->makeVisible(['password', 'remember_token']) (CWE-200)
 *  - Returning raw DB::table('users') rows directly in JSON responses (CWE-200)
 *  - Echoing exception stack traces / raw DB errors to clients (CWE-209)
 */
final class PhpSensitiveDataExposureRule extends AbstractRule
{
    private const LOG_METHODS = ['info', 'debug', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency', 'log'];
    private const SENSITIVE_LOG_REGEX = '/[\'"](?:password|passwd|secret|token|api_?key|authorization|credit_?card|cvv)[\'"]|\$(?:password|secret|token|resetToken|apiKey)\b/i';
    private const SENSITIVE_VISIBLE_FIELDS = ['password', 'password_hash', 'remember_token', 'two_factor_secret', 'api_token', 'secret'];

    public function id(): string
    {
        return 'PHP_SENSITIVE_DATA_EXPOSURE';
    }

    public function title(): string
    {
        return 'Sensitive credential/token logged, exposed in response, or stack trace echoed';
    }

    public function description(): string
    {
        return 'Flags logging passwords/tokens via Log::*, returning reset tokens or full raw user DB records in JSON responses, calling makeVisible() on password/remember_token, and echoing exception stack traces.';
    }

    public function category(): Category
    {
        return Category::secretsConfig();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-200';
    }

    public function owasp(): ?string
    {
        return 'A02:2021';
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

        $normPath = ltrim(str_replace('\\', '/', $target->relativePath), './');
        $isCliFile = preg_match('#(?:^|/)(?:bin|console/commands)/#i', $normPath) === 1
            || str_starts_with(ltrim($target->content), '#!');

        $cliClassNames = [];
        foreach ($finder->findInstanceOf($ast, Class_::class) as $classNode) {
            if ($classNode->name === null) {
                continue;
            }
            $isCliClass = false;
            if ($classNode->extends instanceof Name) {
                $extShort = strtolower($classNode->extends->getLast());
                if ($extShort === 'command' || $extShort === 'consolecommand') {
                    $isCliClass = true;
                }
            }
            if (!$isCliClass) {
                foreach ($classNode->implements as $iface) {
                    if (strtolower($iface->getLast()) === 'messagecomponentinterface') {
                        $isCliClass = true;
                        break;
                    }
                }
            }
            if ($isCliClass) {
                $short = strtolower($classNode->name->toString());
                $cliClassNames[$short] = true;
                $fqcn = strtolower(PhpSymbolIndex::resolvedNodeName($classNode, $classNode->name->toString()));
                $cliClassNames[$fqcn] = true;
            }
        }

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $scopeText = $this->scopeSlice($target, $scope['node']);

            // 1. Log::info/error/debug(...) containing password/token/secret (CWE-532)
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (strtolower($call->class->getLast()) === 'log' && in_array(strtolower($call->name->toString()), self::LOG_METHODS, true)) {
                    $line = $call->getStartLine();
                    $lineText = (string) $target->lineAt($line);
                    if (preg_match(self::SENSITIVE_LOG_REGEX, $lineText) === 1) {
                        $findings[] = $this->finding(
                            $target,
                            'Log statement records sensitive credential/token data (password, secret, or auth token), risking credential exposure in log files (CWE-532).',
                            'Redact or exclude passwords, tokens, and full query strings containing secrets before writing to application logs.',
                            $line,
                            $lineText,
                            Severity::medium(),
                        );
                    }
                }
            }

            // 2. ->makeVisible(['password', 'remember_token']) & response()->json([...]) exposing reset token or raw users table record
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                $line = $call->name->getStartLine();
                $lineText = (string) $target->lineAt($line);

                if ($method === 'makevisible') {
                    $args = $call->getArgs();
                    $exposed = [];
                    if (isset($args[0]) && $args[0]->value instanceof Array_) {
                        foreach ($args[0]->value->items as $item) {
                            if ($item->value instanceof String_ && in_array(strtolower($item->value->value), self::SENSITIVE_VISIBLE_FIELDS, true)) {
                                $exposed[] = $item->value->value;
                            }
                        }
                    } elseif (isset($args[0]) && $args[0]->value instanceof String_ && in_array(strtolower($args[0]->value->value), self::SENSITIVE_VISIBLE_FIELDS, true)) {
                        $exposed[] = $args[0]->value->value;
                    }

                    if ($exposed !== []) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('makeVisible() exposes sensitive hidden model attribute(s) (%s) in API/JSON serialization (CWE-200).', implode(', ', $exposed)),
                            'Keep password hashes, remember_token, and secrets in $hidden and use explicit API Resource classes to control output fields.',
                            $line,
                            $lineText,
                            Severity::high(),
                        );
                    }
                    continue;
                }

                if ($method === 'json' && stripos($lineText, 'response(') !== false) {
                    // Returning password reset / confirmation token in HTTP response
                    if (
                        preg_match('/[\'"](?:reset_?token|token)[\'"]\s*=>/i', $lineText) === 1
                        && preg_match('/password_resets|reset/i', $scopeText) === 1
                    ) {
                        $findings[] = $this->finding(
                            $target,
                            'Password reset token is returned directly in the HTTP JSON response, allowing anyone to take over accounts without email access (CWE-200).',
                            'Deliver password reset tokens exclusively out-of-band (e.g. via email notification) and return only a generic acknowledgement message.',
                            $line,
                            $lineText,
                            Severity::critical(),
                        );
                    }

                    // Returning raw DB::table('users') record (bypasses Eloquent $hidden and leaks password hash + PII!)
                    if (
                        preg_match('/DB::table\s*\(\s*[\'"]users[\'"]\s*\)/i', $scopeText) === 1
                        && preg_match('/->select\s*\(/i', $scopeText) !== 1
                        && preg_match('/[\'"]user[\'"]\s*=>\s*\$user\b/i', $lineText) === 1
                    ) {
                        $findings[] = $this->finding(
                            $target,
                            'Raw DB::table("users") record is returned directly in JSON response without column selection (bypasses Eloquent $hidden and leaks password hashes and PII, CWE-200).',
                            'Select only safe non-sensitive columns explicitly or serialize through an API Resource, and require authentication.',
                            $line,
                            $lineText,
                            Severity::critical(),
                        );
                    }
                }
            }

            // 3. Echoing exception message / stack trace directly to client (CWE-209)
            // Skip CLI-only files/classes (bin/, Console/Commands/, Command, MessageComponentInterface) where echo writes to server stdout
            $scopeClassLower = isset($scope['className']) && is_string($scope['className'])
                ? strtolower($scope['className'])
                : '';
            $scopeClassShort = $scopeClassLower;
            $lastSlash = strrpos($scopeClassShort, '\\');
            if ($lastSlash !== false) {
                $scopeClassShort = substr($scopeClassShort, $lastSlash + 1);
            }
            $isCliEchoScope = $isCliFile
                || ($scopeClassLower !== '' && (isset($cliClassNames[$scopeClassLower]) || isset($cliClassNames[$scopeClassShort])));

            if (!$isCliEchoScope) {
                foreach ($finder->findInstanceOf($stmts, Echo_::class) as $echo) {
                    $line = $echo->getStartLine();
                    $lineText = (string) $target->lineAt($line);
                    if (preg_match('/->getTraceAsString\s*\(|->getMessage\s*\(/i', $lineText) === 1) {
                        $findings[] = $this->finding(
                            $target,
                            'Raw exception message or stack trace is echoed directly to the client, exposing internal paths, schema details, or SQL queries (CWE-209).',
                            'Log exception details server-side and return a generic error message to the user.',
                            $line,
                            $lineText,
                            Severity::low(),
                        );
                    }
                }
            }
        }

        return $findings;
    }

    private function scopeSlice(ScanTarget $target, ?\PhpParser\Node $node): string
    {
        if ($node === null) {
            return $target->content;
        }
        $lines = $target->lines();
        $start = max(0, $node->getStartLine() - 1);
        $end = max($start, $node->getEndLine() - 1);

        return implode("\n", array_slice($lines, $start, $end - $start + 1));
    }
}
