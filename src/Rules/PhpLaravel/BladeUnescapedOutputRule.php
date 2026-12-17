<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Expression;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class BladeUnescapedOutputRule extends AbstractRule
{
    private const SAFE_HELPER_PATTERNS = [
        '/\bcsrf_field\s*\(/i',
        '/\bmethod_field\s*\(/i',
        '/\bhtmlspecialchars\s*\(/i',
        '/\bhtmlentities\s*\(/i',
        '/\bpurifier::clean\s*\(/i',
        '/\bclean\s*\(/i',
        '/\be\s*\(/i',
        '/\bvite::/i',
        '/\bmix\s*\(/i',
        '/\basset\s*\(/i',
    ];

    public function id(): string
    {
        return 'BLADE_UNESCAPED_OUTPUT';
    }

    public function title(): string
    {
        return 'Unescaped Blade output ({!! ... !!}) or unsafe JSON inside <script> (XSS)';
    }

    public function description(): string
    {
        return 'Detects raw unescaped {!! ... !!} expressions in Blade templates, including json_encode() inside <script> blocks without JSON_HEX_TAG or with JSON_UNESCAPED_SLASHES.';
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
        return 'CWE-79';
    }

    public function owasp(): ?string
    {
        return 'A03:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->language === 'blade';
    }

    private const SAFE_JSON_VALUE_FUNCTIONS = [
        'csrf_token',
        'trans',
        'trans_choice',
        '__',
        'config',
        'route',
        'url',
        'asset',
        'secure_asset',
        'mix',
    ];

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];
        $customSafeHelpers = (array) $this->option($context, 'allowed_helpers', []);

        if (!preg_match_all('/\{!!\s*(.+?)\s*!!\}/s', $target->content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return [];
        }

        $safeMarkdownConfigured = null;

        foreach ($matches as $match) {
            $expr = trim($match[1][0]);
            $offset = (int) $match[0][1];
            $line = $target->lineFromOffset($offset);

            // Skip static string literals
            if (preg_match('/^[\'"][^\$]*[\'"]$/', $expr) === 1) {
                continue;
            }

            // Special handling for json_encode(...) inside <script> tags
            if (preg_match('/\bjson_encode\s*\(/i', $expr) === 1) {
                if ($this->isSafeJsonEncodeExpr($expr, $context)) {
                    continue;
                }
                $hasHexTag = stripos($expr, 'JSON_HEX_TAG') !== false;
                $hasUnescapedSlashes = stripos($expr, 'JSON_UNESCAPED_SLASHES') !== false;
                if (!$hasHexTag || $hasUnescapedSlashes) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf(
                            'Unescaped Blade "{!! %s !!}" outputs JSON without JSON_HEX_TAG (or with JSON_UNESCAPED_SLASHES), allowing "</script>" tag breakout XSS.',
                            $this->truncateSnippet($expr, 80)
                        ),
                        'Use Laravel\'s @json($data) / Js::from($data) directive or pass JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP to json_encode() without JSON_UNESCAPED_SLASHES.',
                        $line,
                        $match[0][0],
                        Severity::medium(),
                    );
                }
                continue;
            }

            // Suppress safe Markdown rendering when Markdown provider/config enforces BOTH html_input => escape AND allow_unsafe_links => false
            if (
                preg_match('/\bmd_to_html\s*\(/i', $expr) === 1
                || preg_match('/->\s*excerpt\s*\(/i', $expr) === 1
            ) {
                if ($safeMarkdownConfigured === null) {
                    $safeMarkdownConfigured = $this->hasSafeMarkdownConfig($context);
                }
                if ($safeMarkdownConfigured) {
                    continue;
                }
            }

            $isAllowed = false;
            foreach (self::SAFE_HELPER_PATTERNS as $pattern) {
                if (preg_match($pattern, $expr) === 1) {
                    $isAllowed = true;
                    break;
                }
            }
            if (!$isAllowed) {
                $exprLower = strtolower($expr);
                foreach ($customSafeHelpers as $helper) {
                    if (str_contains($exprLower, strtolower((string) $helper))) {
                        $isAllowed = true;
                        break;
                    }
                }
            }
            if ($isAllowed) {
                continue;
            }

            $isDirectRequest = preg_match('/\$request\b|request\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\b/i', $expr) === 1;

            $findings[] = $this->finding(
                $target,
                sprintf(
                    'Unescaped Blade output "{!! %s !!}" bypasses HTML entity encoding%s (XSS vulnerability).',
                    $this->truncateSnippet($expr, 80),
                    $isDirectRequest ? ' directly on request input' : ''
                ),
                'Use escaped {{ ... }} output by default, or sanitize trusted HTML strictly via HTMLPurifier before rendering with {!! !!}.',
                $line,
                $match[0][0],
                $isDirectRequest ? Severity::critical() : Severity::high(),
            );
        }

        return $findings;
    }

    /**
     * Returns true when `{!! json_encode($arg, ...) !!}` only serializes safe literals
     * or safe framework helpers (csrf_token(), trans(), __(), config(), route(), etc.).
     */
    private function isSafeJsonEncodeExpr(string $expr, ScanContext $context): bool
    {
        $ast = $context->phpParser->parse('<?php ' . $expr . ';', null);
        if ($ast === null || count($ast) !== 1 || !$ast[0] instanceof Expression) {
            return false;
        }

        $call = $ast[0]->expr;
        if (!$call instanceof FuncCall || !$call->name instanceof Name) {
            return false;
        }
        if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
            return false;
        }
        if (strtolower($call->name->toString()) !== 'json_encode') {
            return false;
        }

        $args = $call->getArgs();
        if ($args === []) {
            return true;
        }

        return $this->isSafeJsonValueNode($args[0]->value, 0);
    }

    private function isSafeJsonValueNode(Expr $node, int $depth): bool
    {
        if ($depth > 8) {
            return false;
        }

        if ($node instanceof String_) {
            return stripos($node->value, '</script') === false;
        }

        if ($node instanceof Scalar && !$node instanceof InterpolatedString) {
            return true;
        }

        if ($node instanceof ConstFetch || $node instanceof ClassConstFetch) {
            return true;
        }

        if ($node instanceof Concat) {
            return $this->isSafeJsonValueNode($node->left, $depth + 1)
                && $this->isSafeJsonValueNode($node->right, $depth + 1);
        }

        if ($node instanceof Array_) {
            foreach ($node->items as $item) {
                if ($item === null) {
                    continue;
                }
                if ($item->key instanceof Expr && !$this->isSafeJsonValueNode($item->key, $depth + 1)) {
                    return false;
                }
                if (!$this->isSafeJsonValueNode($item->value, $depth + 1)) {
                    return false;
                }
            }

            return true;
        }

        if ($node instanceof FuncCall && $node->name instanceof Name) {
            if (method_exists($node, 'isFirstClassCallable') && $node->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($node->name->toString());
            if (!in_array($fn, self::SAFE_JSON_VALUE_FUNCTIONS, true)) {
                return false;
            }
            foreach ($node->getArgs() as $arg) {
                if (!$this->isSafeJsonValueNode($arg->value, $depth + 1)) {
                    return false;
                }
            }

            return true;
        }

        if ($node instanceof StaticCall && $node->class instanceof Name && $node->name instanceof Identifier) {
            if (method_exists($node, 'isFirstClassCallable') && $node->isFirstClassCallable()) {
                return false;
            }
            $cls = strtolower($node->class->getLast());
            $m = strtolower($node->name->toString());
            $safeStatic = ($cls === 'config' && $m === 'get')
                || ($cls === 'lang' && in_array($m, ['get', 'choice'], true))
                || ($cls === 'url' && in_array($m, ['route', 'to', 'asset', 'current'], true))
                || ($cls === 'vite' && $m === 'asset');
            if (!$safeStatic) {
                return false;
            }
            foreach ($node->getArgs() as $arg) {
                if (!$this->isSafeJsonValueNode($arg->value, $depth + 1)) {
                    return false;
                }
            }

            return true;
        }

        return false;
    }

    /**
     * Checks whether the scanned project configures CommonMark/Markdown with BOTH
     * `'html_input' => 'escape'` AND `'allow_unsafe_links' => false`.
     */
    private function hasSafeMarkdownConfig(ScanContext $context): bool
    {
        foreach ($context->targetsByPath as $relPath => $candidate) {
            if ($candidate->language !== 'php') {
                continue;
            }
            $norm = strtolower(str_replace('\\', '/', $relPath));
            $base = basename($norm);
            $isMarkdownConfig = str_contains($norm, 'markdownserviceprovider')
                || $base === 'markdown.php'
                || (str_contains($norm, 'markdown') && (str_contains($norm, 'provider') || str_contains($norm, 'config/')));
            if (!$isMarkdownConfig) {
                continue;
            }
            $hasEscapedHtmlInput = preg_match('/[\'"]html_input[\'"]\s*=>\s*[\'"]escape[\'"]/i', $candidate->content) === 1;
            $hasDisallowUnsafeLinks = preg_match('/[\'"]allow_unsafe_links[\'"]\s*=>\s*false\b/i', $candidate->content) === 1;
            if ($hasEscapedHtmlInput && $hasDisallowUnsafeLinks) {
                return true;
            }
        }

        return false;
    }
}
