<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

/**
 * Lightweight intra-file JavaScript / TypeScript / Vue <script> analyzer providing:
 *  - Alias tracking for browser globals (location, localStorage, sessionStorage, document, cookie, eval, Function),
 *    including window/globalThis/self/document, computed bracket access, TypeScript annotations, and destructuring defaults
 *  - String constant folding ('inner' + 'HTML', ['a','b'].join('_'), ['b','a'].reverse().join(''),
 *    String.fromCharCode(...), hex char codes, JS \uXXXX / \xXX escapes, atob('...'),
 *    Buffer.from('...', 'base64').toString('utf8'), and template literals)
 *  - Inline obfuscated secret extraction (even when not assigned to a named const/let/var)
 *  - Tainted source tracking (location.search, location.hash, URLSearchParams, route.query, event.data, window.name)
 */
final class JsAnalyzer
{
    private const MAX_RHS_LEN = 4096;
    private const MAX_DESTRUCTURING_SCAN = 2048;
    private const MAX_FOLD_DEPTH = 32;
    private const MAX_NESTING_DEPTH = 32;

    private const GLOBAL_MAP = [
        'window.location' => 'location',
        'globalThis.location' => 'location',
        'self.location' => 'location',
        'document.location' => 'location',
        'location' => 'location',
        'window.localStorage' => 'localStorage',
        'globalThis.localStorage' => 'localStorage',
        'self.localStorage' => 'localStorage',
        'localStorage' => 'localStorage',
        'window.sessionStorage' => 'sessionStorage',
        'globalThis.sessionStorage' => 'sessionStorage',
        'self.sessionStorage' => 'sessionStorage',
        'sessionStorage' => 'sessionStorage',
        'window.eval' => 'eval',
        'globalThis.eval' => 'eval',
        'self.eval' => 'eval',
        'eval' => 'eval',
        'window.Function' => 'Function',
        'globalThis.Function' => 'Function',
        'self.Function' => 'Function',
        'Function' => 'Function',
        'window.document' => 'document',
        'globalThis.document' => 'document',
        'self.document' => 'document',
        'document' => 'document',
        'document.cookie' => 'cookie',
        'window.document.cookie' => 'cookie',
        'globalThis.document.cookie' => 'cookie',
        'self.document.cookie' => 'cookie',
    ];

    /**
     * @return array{
     *   aliases: array<string, string>,
     *   stringConstants: array<string, string>,
     *   taintedVars: array<string, string>,
     *   decodedSecrets: list<array{line: int, decoded: string, raw: string}>
     * }
     */
    public function analyze(string $code, int $lineOffset = 0): array
    {
        $aliases = [];
        $stringConstants = [];
        $taintedVars = [];
        $decodedSecrets = [];
        $seenDecoded = [];

        $recordDecoded = static function (int $line, string $decoded, string $raw) use (&$decodedSecrets, &$seenDecoded): void {
            if ($decoded === '' || preg_match('/^[\x20-\x7E\r\n\t]+$/', $decoded) !== 1) {
                return;
            }
            $key = $line . '|' . $decoded;
            if (isset($seenDecoded[$key])) {
                return;
            }
            $seenDecoded[$key] = true;
            $decodedSecrets[] = ['line' => $line, 'decoded' => $decoded, 'raw' => $raw];
        };

        $newlineOffsets = $this->buildNewlineOffsets($code);

        // 1. Parse all const/let/var declarations once (supporting TS annotations, multiline `+`, quoted `;`, and trailing comments)
        $declarations = $this->extractVarDeclarations($code, $newlineOffsets, $lineOffset);

        foreach ($declarations as $decl) {
            $var = $decl['var'];
            $rhs = $decl['rhs'];
            $line = $decl['line'];

            if (preg_match('/\.constructor\s*(?:\.\s*constructor|\[\s*[\'"]constructor[\'"]\s*\])/', $rhs) === 1) {
                $aliases[$var] = 'Function';
                continue;
            }

            $resolvedGlobal = $this->resolveGlobalAlias($rhs, $stringConstants);
            if ($resolvedGlobal !== null) {
                $aliases[$var] = $resolvedGlobal;
            }

            $folded = $this->foldStringExpression($rhs, $stringConstants);
            if ($folded !== null) {
                $stringConstants[$var] = $folded;
                if ($this->isObfuscatedStringExpr($rhs)) {
                    $recordDecoded($line, $folded, $decl['raw']);
                }
            }

            if (preg_match('/URLSearchParams|location\.search|location\.hash|route\.query|\$route\.query|event\.data|(?:window|self|top|globalThis)\.name\b/i', $rhs) === 1) {
                $taintedVars[$var] = $rhs;
            }
        }

        // 2. Destructuring aliases (supports nested default values like `const { location = { href: 'http://x' }, localStorage: ls } = window`)
        foreach ($this->extractDestructuringAliases($code) as $alias => $targetGlobal) {
            $aliases[$alias] = $targetGlobal;
        }

        // 3. Second & third pass for chained constants (a + b, `${a}${b}`) and alias chains (const s2 = s1; window[k])
        for ($pass = 0; $pass < 2; $pass++) {
            foreach ($declarations as $decl) {
                $var = $decl['var'];
                $rhs = $decl['rhs'];
                $line = $decl['line'];

                if (!isset($stringConstants[$var])) {
                    $folded = $this->foldStringExpression($rhs, $stringConstants);
                    if ($folded !== null) {
                        $stringConstants[$var] = $folded;
                        if ($this->isObfuscatedStringExpr($rhs)) {
                            $recordDecoded($line, $folded, $decl['raw']);
                        }
                    }
                }

                if (!isset($aliases[$var])) {
                    $cleanRhs = $this->stripTsAssertions($rhs);
                    if (isset($aliases[$cleanRhs])) {
                        $aliases[$var] = $aliases[$cleanRhs];
                    } else {
                        $resolvedGlobal = $this->resolveGlobalAlias($rhs, $stringConstants);
                        if ($resolvedGlobal !== null) {
                            $aliases[$var] = $resolvedGlobal;
                        }
                    }
                }
            }
        }

        // 4. Standalone inline obfuscated expressions (not assigned to a variable):
        //    atob(...) [balanced-paren aware!], Buffer.from(..., 'base64').toString(...) [balanced-paren aware!],
        //    String.fromCharCode(...), [...].join(...)
        if (preg_match_all('/\batob\s*\(/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $matchStart = (int) $m[0][1];
                $openParen = $matchStart + strlen($m[0][0]) - 1;
                $bal = $this->extractBalancedParenArg($code, $openParen, self::MAX_RHS_LEN);
                if ($bal === null) {
                    continue;
                }
                $foldedArg = $this->foldStringExpression($bal['inner'], $stringConstants);
                if ($foldedArg !== null) {
                    $decoded = base64_decode($foldedArg, true);
                    if ($decoded !== false) {
                        $line = $this->lineAtOffset($newlineOffsets, $matchStart, $lineOffset);
                        $raw = substr($code, $matchStart, $bal['closePos'] - $matchStart + 1);
                        $recordDecoded($line, $decoded, $raw);
                    }
                }
            }
        }

        if (preg_match_all('/\bBuffer\.from\s*\(/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $matchStart = (int) $m[0][1];
                $openParen = $matchStart + strlen($m[0][0]) - 1;
                $bal = $this->extractBalancedParenArg($code, $openParen, self::MAX_RHS_LEN);
                if ($bal === null) {
                    continue;
                }
                $after = substr($code, $bal['closePos'] + 1, 64);
                if (preg_match('/^\s*\.toString\s*\([^)]*\)/', $after, $tsMatch) !== 1) {
                    continue;
                }
                $argParts = $this->splitTopLevelComma($bal['inner']);
                if (count($argParts) < 2) {
                    continue;
                }
                if ($this->foldStringExpression($argParts[1], $stringConstants) !== 'base64') {
                    continue;
                }
                $foldedArg = $this->foldStringExpression($argParts[0], $stringConstants);
                if ($foldedArg !== null) {
                    $decoded = base64_decode($foldedArg, true);
                    if ($decoded !== false) {
                        $line = $this->lineAtOffset($newlineOffsets, $matchStart, $lineOffset);
                        $raw = substr($code, $matchStart, $bal['closePos'] - $matchStart + 1) . $tsMatch[0];
                        $recordDecoded($line, $decoded, $raw);
                    }
                }
            }
        }

        if (preg_match_all('/String\.fromCharCode\s*\(\s*(?:\.\.\.\s*\[\s*)?([0-9a-fA-FxX,\s]+)(?:\s*\])?\s*\)/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $decoded = $this->decodeCharCodes($m[1][0]);
                if ($decoded !== null) {
                    $line = $this->lineAtOffset($newlineOffsets, (int) $m[0][1], $lineOffset);
                    $recordDecoded($line, $decoded, $m[0][0]);
                }
            }
        }

        if (preg_match_all('/\[[^\]]{1,4096}\](?:\.reverse\s*\(\s*\))?\.join\s*\(\s*(?:([\'"])(?:\\\\.|(?!\1)[^\\\\])*+\1)?\s*\)/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $folded = $this->foldStringExpression($m[0][0], $stringConstants);
                if ($folded !== null) {
                    $line = $this->lineAtOffset($newlineOffsets, (int) $m[0][1], $lineOffset);
                    $recordDecoded($line, $folded, $m[0][0]);
                }
            }
        }

        // Inline split-concatenated string literals (including 1-char splits like 's' + 'k' + '_')
        if (preg_match_all('/(?:(?:\'(?:\\\\.|[^\'\\\\\n])*+\'|"(?:\\\\.|[^"\\\\\n])*+")\s*\+\s*)++(?:\'(?:\\\\.|[^\'\\\\\n])*+\'|"(?:\\\\.|[^"\\\\\n])*+")/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $folded = $this->foldStringExpression($m[0][0], $stringConstants);
                if ($folded !== null && strlen($folded) >= 12) {
                    $line = $this->lineAtOffset($newlineOffsets, (int) $m[0][1], $lineOffset);
                    $recordDecoded($line, $folded, $m[0][0]);
                }
            }
        }

        return [
            'aliases' => $aliases,
            'stringConstants' => $stringConstants,
            'taintedVars' => $taintedVars,
            'decodedSecrets' => $decodedSecrets,
        ];
    }

    /**
     * Folds JS string expressions: literals (with \uXXXX / \xXX escapes), template literals,
     * 'a' + 'b', atob('a') + atob('b'), ['a','b'].join('_'), ['b','a'].reverse().join(''),
     * String.fromCharCode(...), atob(...), Buffer.from(..., 'base64').toString(), and known constant variables.
     *
     * @param array<string, string> $knownConstants
     */
    public function foldStringExpression(string $expr, array $knownConstants = [], int $depth = 0): ?string
    {
        if ($depth > self::MAX_FOLD_DEPTH || strlen($expr) > self::MAX_RHS_LEN) {
            return null;
        }

        $expr = $this->stripTsAssertions(trim($expr));
        if ($expr === '') {
            return null;
        }

        // Strip enclosing balanced parentheses (quote-aware!)
        if (str_starts_with($expr, '(') && str_ends_with($expr, ')')) {
            $inner = substr($expr, 1, -1);
            if ($this->hasBalancedParens($inner)) {
                return $this->foldStringExpression($inner, $knownConstants, $depth + 1);
            }
        }

        // Check top-level `+` concatenation FIRST so `atob('a') + atob('b')` and `` `sk_` + `live_123` `` fold cleanly
        if (str_contains($expr, '+')) {
            $parts = $this->splitTopLevelPlus($expr);
            if (count($parts) >= 2) {
                $out = '';
                foreach ($parts as $p) {
                    $folded = $this->foldStringExpression($p, $knownConstants, $depth + 1);
                    if ($folded === null) {
                        return null;
                    }
                    $out .= $folded;
                }

                return $out;
            }
        }

        // Direct string literal ('...' or "...") — possessive quantifier prevents catastrophic ReDoS!
        if (preg_match('/^([\'"])((?:\\\\.|(?!\1)[^\\\\])*+)\1$/', $expr, $m) === 1) {
            return $this->unescapeJsString($m[2]);
        }

        // Template literal with constant or known-constant interpolations (rejects unescaped internal backticks!)
        if (str_starts_with($expr, '`') && str_ends_with($expr, '`') && strlen($expr) >= 2) {
            return $this->foldTemplateLiteral(substr($expr, 1, -1), $knownConstants, $depth + 1);
        }

        // Known constant variable
        if (isset($knownConstants[$expr])) {
            return $knownConstants[$expr];
        }

        // atob(innerExpr)
        if (preg_match('/^atob\s*\((.+)\)$/s', $expr, $m) === 1 && $this->hasBalancedParens($m[1])) {
            $inner = $this->foldStringExpression($m[1], $knownConstants, $depth + 1);
            if ($inner !== null) {
                $decoded = base64_decode($inner, true);
                if ($decoded !== false) {
                    return $decoded;
                }
            }

            return null;
        }

        // Buffer.from(innerExpr, 'base64').toString(...)
        if (preg_match('/^Buffer\.from\s*\((.+)\)\s*\.toString\s*\([^)]*\)$/s', $expr, $m) === 1 && $this->hasBalancedParens($m[1])) {
            $argParts = $this->splitTopLevelComma($m[1]);
            if (count($argParts) >= 2 && $this->foldStringExpression($argParts[1], $knownConstants, $depth + 1) === 'base64') {
                $inner = $this->foldStringExpression($argParts[0], $knownConstants, $depth + 1);
                if ($inner !== null) {
                    $decoded = base64_decode($inner, true);
                    if ($decoded !== false) {
                        return $decoded;
                    }
                }
            }

            return null;
        }

        // String.fromCharCode(97, 0x62, 99) or String.fromCharCode(...[97, 0x62, 99])
        if (preg_match('/^String\.fromCharCode\s*\(\s*(?:\.\.\.\s*\[\s*)?([0-9a-fA-FxX,\s]+)(?:\s*\])?\s*\)$/s', $expr, $m) === 1) {
            return $this->decodeCharCodes($m[1]);
        }

        // ['a', 'b', ...].reverse().join('_') or ['a', 'b', ...].join() (default separator is ',' per JS spec!)
        if (preg_match('/^\[([^\]]+)\](\.reverse\s*\(\s*\))?\.join\s*\(\s*(?:([\'"])((?:\\\\.|(?!\3)[^\\\\])*+)\3)?\s*\)$/s', $expr, $m) === 1) {
            $parts = $this->splitTopLevelComma($m[1]);
            $values = [];
            foreach ($parts as $p) {
                $folded = $this->foldStringExpression($p, $knownConstants, $depth + 1);
                if ($folded === null) {
                    return null;
                }
                $values[] = $folded;
            }
            if (($m[2] ?? '') !== '') {
                $values = array_reverse($values);
            }
            $sep = (isset($m[3]) && $m[3] !== '') ? $this->unescapeJsString($m[4] ?? '') : ',';

            return implode($sep, $values);
        }

        return null;
    }

    /**
     * Extracts variable declarations (`const`/`let`/`var`), supporting TypeScript type annotations,
     * multiline `+` / array / paren expressions, semicolons inside string literals, and trailing comments.
     * Caps RHS scanning at MAX_RHS_LEN and MAX_NESTING_DEPTH to prevent quadratic blowups on minified JS.
     *
     * @param list<int> $newlineOffsets
     * @return list<array{var: string, rhs: string, line: int, raw: string}>
     */
    private function extractVarDeclarations(string $code, array $newlineOffsets, int $lineOffset): array
    {
        $decls = [];
        $len = strlen($code);

        if (!preg_match_all('/\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)(?:\s*:\s*(?:[^=\n;]|=>)+)?\s*=(?!=)/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return [];
        }

        $codeBreakChars = "'\"`/\r\n()[]{};";

        foreach ($matches as $m) {
            $var = $m[1][0];
            $declStart = (int) $m[0][1];
            $rhsStart = $declStart + strlen($m[0][0]);
            $scanLimit = min($len, $rhsStart + self::MAX_RHS_LEN);

            $inQuote = null;
            $parenDepth = 0;
            $bracketDepth = 0;
            $braceDepth = 0;
            $tplBraceDepth = 0;
            $rhsEnd = $scanLimit;
            $aborted = false;
            $terminated = false;

            $i = $rhsStart;
            while ($i < $scanLimit) {
                if ($inQuote !== null) {
                    $qChars = $inQuote === '`' ? '\\`${}' : ('\\' . $inQuote . "\n\r");
                    $span = strcspn($code, $qChars, $i, $scanLimit - $i);
                    $i += $span;
                    if ($i >= $scanLimit) {
                        break;
                    }
                    $ch = $code[$i];

                    if ($ch === '\\') {
                        $i += 2;
                        continue;
                    }
                    if ($inQuote === '`' && $ch === '$' && $i + 1 < $scanLimit && $code[$i + 1] === '{') {
                        $tplBraceDepth++;
                        $i += 2;
                        continue;
                    }
                    if ($inQuote === '`' && $tplBraceDepth > 0) {
                        if ($ch === '{') {
                            $tplBraceDepth++;
                        } elseif ($ch === '}') {
                            $tplBraceDepth--;
                        }
                        $i++;
                        continue;
                    }
                    if ($ch === $inQuote) {
                        $inQuote = null;
                        $i++;
                        continue;
                    }
                    if ($inQuote !== '`' && ($ch === "\n" || $ch === "\r")) {
                        $rhsEnd = $i;
                        $terminated = true;
                        break;
                    }
                    $i++;
                    continue;
                }

                $span = strcspn($code, $codeBreakChars, $i, $scanLimit - $i);
                $i += $span;
                if ($i >= $scanLimit) {
                    break;
                }
                $ch = $code[$i];

                if ($ch === "\n" || $ch === "\r") {
                    // Allow multiline expressions inside () / [] or across trailing/leading `+` / `.`
                    if ($parenDepth > 0 || $bracketDepth > 0) {
                        $i++;
                        continue;
                    }
                    if ($braceDepth === 0 && $this->isMultilineContinuation($code, $rhsStart, $i, $scanLimit)) {
                        $i++;
                        continue;
                    }
                    $rhsEnd = $i;
                    $terminated = true;
                    break;
                }
                if ($ch === "'" || $ch === '"' || $ch === '`') {
                    $inQuote = $ch;
                    $i++;
                    continue;
                }
                if ($ch === '/') {
                    if ($i + 1 < $scanLimit && ($code[$i + 1] === '/' || $code[$i + 1] === '*')) {
                        $rhsEnd = $i;
                        $terminated = true;
                        break;
                    }
                    $i++;
                    continue;
                }
                if ($ch === '(') {
                    $parenDepth++;
                    if ($parenDepth > self::MAX_NESTING_DEPTH) {
                        $aborted = true;
                        break;
                    }
                } elseif ($ch === ')') {
                    $parenDepth = max(0, $parenDepth - 1);
                } elseif ($ch === '[') {
                    $bracketDepth++;
                    if ($bracketDepth > self::MAX_NESTING_DEPTH) {
                        $aborted = true;
                        break;
                    }
                } elseif ($ch === ']') {
                    $bracketDepth = max(0, $bracketDepth - 1);
                } elseif ($ch === '{') {
                    $braceDepth++;
                    if ($braceDepth > self::MAX_NESTING_DEPTH) {
                        $aborted = true;
                        break;
                    }
                } elseif ($ch === '}') {
                    $braceDepth = max(0, $braceDepth - 1);
                } elseif ($ch === ';' && $parenDepth === 0 && $bracketDepth === 0 && $braceDepth === 0) {
                    $rhsEnd = $i;
                    $terminated = true;
                    break;
                }
                $i++;
            }

            // Skip oversized or pathologically nested minified declarations (e.g. giant 1-line function bodies)
            if ($aborted || (!$terminated && $scanLimit < $len)) {
                continue;
            }

            $rhs = trim(substr($code, $rhsStart, $rhsEnd - $rhsStart));
            if ($rhs === '' || strlen($rhs) > self::MAX_RHS_LEN) {
                continue;
            }

            $decls[] = [
                'var' => $var,
                'rhs' => $rhs,
                'line' => $this->lineAtOffset($newlineOffsets, $declStart, $lineOffset),
                'raw' => trim(substr($code, $declStart, $rhsEnd - $declStart)),
            ];
        }

        return $decls;
    }

    /**
     * Checks whether a newline at `$nlPos` continues a multiline string concat or fluent call
     * (e.g. `const k = 'a' +\n 'b'` or `const k = 'a'\n + 'b'` or `const k = ['a']\n .join('')`).
     */
    private function isMultilineContinuation(string $code, int $rhsStart, int $nlPos, int $scanLimit): bool
    {
        $prev = $nlPos - 1;
        while ($prev >= $rhsStart && ($code[$prev] === ' ' || $code[$prev] === "\t")) {
            $prev--;
        }
        if ($prev >= $rhsStart && $code[$prev] === '+') {
            return true;
        }

        $next = $nlPos + 1;
        while ($next < $scanLimit && ($code[$next] === ' ' || $code[$next] === "\t" || $code[$next] === "\r" || $code[$next] === "\n")) {
            $next++;
        }
        if ($next < $scanLimit && ($code[$next] === '+' || $code[$next] === '.')) {
            return true;
        }

        return false;
    }

    /**
     * Extracts destructuring aliases from `const/let/var { ... } = window|globalThis|self|document`,
     * handling nested `{}` defaults like `const { location = { href: 'http://x' }, localStorage: ls } = window`.
     * Bounded to MAX_DESTRUCTURING_SCAN bytes so unclosed `{` never scans to EOF.
     *
     * @return array<string, string>
     */
    private function extractDestructuringAliases(string $code): array
    {
        $aliases = [];
        $len = strlen($code);

        if (!preg_match_all('/\b(?:const|let|var)\s*\{/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return [];
        }

        foreach ($matches as $m) {
            $openBracePos = (int) $m[0][1] + strlen($m[0][0]) - 1;
            $scanLimit = min($len, $openBracePos + self::MAX_DESTRUCTURING_SCAN);
            $depth = 0;
            $inQuote = null;
            $closeBracePos = -1;

            $i = $openBracePos;
            while ($i < $scanLimit) {
                if ($inQuote !== null) {
                    $span = strcspn($code, '\\' . $inQuote, $i, $scanLimit - $i);
                    $i += $span;
                    if ($i >= $scanLimit) {
                        break;
                    }
                    if ($code[$i] === '\\') {
                        $i += 2;
                        continue;
                    }
                    $inQuote = null;
                    $i++;
                    continue;
                }

                $span = strcspn($code, "'\"`{}", $i, $scanLimit - $i);
                $i += $span;
                if ($i >= $scanLimit) {
                    break;
                }
                $ch = $code[$i];

                if ($ch === "'" || $ch === '"' || $ch === '`') {
                    $inQuote = $ch;
                } elseif ($ch === '{') {
                    $depth++;
                    if ($depth > 16) {
                        break;
                    }
                } elseif ($ch === '}') {
                    $depth--;
                    if ($depth === 0) {
                        $closeBracePos = $i;
                        break;
                    }
                }
                $i++;
            }

            if ($closeBracePos < 0) {
                continue;
            }

            $after = substr($code, $closeBracePos + 1, 64);
            if (preg_match('/^\s*(?::\s*[^=\n;]+)?=\s*(window|globalThis|self|document)\b/', $after, $afterMatch) !== 1) {
                continue;
            }
            $sourceObj = $afterMatch[1];

            $body = substr($code, $openBracePos + 1, $closeBracePos - $openBracePos - 1);
            foreach ($this->splitTopLevelComma($body) as $part) {
                // Split on top-level `=` BEFORE `:` so `location = { href: 'http://x' }` keeps `location`!
                $lhs = $this->stripTopLevelDefault(trim($part));
                if ($lhs === '') {
                    continue;
                }
                if (str_contains($lhs, ':')) {
                    [$orig, $alias] = array_map('trim', explode(':', $lhs, 2));
                } else {
                    $orig = $lhs;
                    $alias = $lhs;
                }

                $targetGlobal = self::GLOBAL_MAP[$sourceObj . '.' . $orig] ?? self::GLOBAL_MAP[$orig] ?? null;
                if ($targetGlobal !== null && preg_match('/^[a-zA-Z_$][\w$]*$/', $alias) === 1) {
                    $aliases[$alias] = $targetGlobal;
                }
            }
        }

        return $aliases;
    }

    /**
     * Strips a top-level `= defaultValue` initializer from a destructuring binding element
     * (quote-, brace-, bracket-, and paren-aware).
     */
    private function stripTopLevelDefault(string $part): string
    {
        $len = strlen($part);
        $inQuote = null;
        $depth = 0;

        for ($i = 0; $i < $len; $i++) {
            $ch = $part[$i];
            if ($inQuote !== null) {
                if ($ch === '\\' && $i + 1 < $len) {
                    $i++;
                    continue;
                }
                if ($ch === $inQuote) {
                    $inQuote = null;
                }
                continue;
            }
            if ($ch === "'" || $ch === '"' || $ch === '`') {
                $inQuote = $ch;
            } elseif ($ch === '(' || $ch === '[' || $ch === '{') {
                $depth++;
            } elseif ($ch === ')' || $ch === ']' || $ch === '}') {
                $depth = max(0, $depth - 1);
            } elseif ($ch === '=' && $depth === 0) {
                return trim(substr($part, 0, $i));
            }
        }

        return trim($part);
    }

    /**
     * @param array<string, string> $knownConstants
     */
    private function resolveGlobalAlias(string $rhs, array $knownConstants): ?string
    {
        $rhs = $this->normalizeGlobalTargetExpr($this->stripTsAssertions($rhs));
        if ($rhs === '') {
            return null;
        }

        if (isset(self::GLOBAL_MAP[$rhs])) {
            return self::GLOBAL_MAP[$rhs];
        }

        // Bracket access with literal OR computed expression:
        // window['local' + 'Storage'], globalThis[k], document['cookie'], window.document['cookie']
        if (preg_match('/^(window|globalThis|self|document|(?:window|globalThis|self)\.document)\s*\[\s*(.+)\s*\]$/s', $rhs, $m) === 1) {
            $prop = $this->foldStringExpression($m[2], $knownConstants);
            if ($prop !== null) {
                $fullKey = $m[1] . '.' . $prop;
                if (isset(self::GLOBAL_MAP[$fullKey])) {
                    return self::GLOBAL_MAP[$fullKey];
                }
            }
        }

        return null;
    }

    /**
     * Strips trailing TypeScript non-null assertions (`!`) and top-level `as <Type>` assertions
     * without disturbing quoted strings or nested expressions.
     */
    private function stripTsAssertions(string $expr): string
    {
        $expr = trim($expr);
        if ($expr === '') {
            return '';
        }

        for ($iter = 0; $iter < 4; $iter++) {
            $before = $expr;

            // Strip trailing non-null `!` (only when not preceded by `=` or `!`)
            while (str_ends_with($expr, '!') && !str_ends_with($expr, '!=') && !str_ends_with($expr, '!!')) {
                $expr = rtrim(substr($expr, 0, -1));
            }

            // Strip trailing top-level `as <Type>` outside quotes and brackets
            $asPos = $this->findTopLevelTsAs($expr);
            if ($asPos !== null) {
                $expr = rtrim(substr($expr, 0, $asPos));
            }

            if ($expr === $before) {
                break;
            }
        }

        return $expr;
    }

    /**
     * Finds the starting byte offset of a top-level TypeScript ` as <Type>` suffix outside quotes and brackets.
     */
    private function findTopLevelTsAs(string $expr): ?int
    {
        if (stripos($expr, 'as') === false) {
            return null;
        }

        $len = strlen($expr);
        $inQuote = null;
        $tplBraceDepth = 0;
        $depth = 0;
        $lastAsPos = null;

        for ($i = 0; $i < $len; $i++) {
            $ch = $expr[$i];
            if ($inQuote !== null) {
                if ($ch === '\\' && $i + 1 < $len) {
                    $i++;
                    continue;
                }
                if ($inQuote === '`' && $ch === '$' && $i + 1 < $len && $expr[$i + 1] === '{') {
                    $tplBraceDepth++;
                    $i++;
                    continue;
                }
                if ($inQuote === '`' && $tplBraceDepth > 0) {
                    if ($ch === '{') {
                        $tplBraceDepth++;
                    } elseif ($ch === '}') {
                        $tplBraceDepth--;
                    }
                    continue;
                }
                if ($ch === $inQuote) {
                    $inQuote = null;
                }
                continue;
            }

            if ($ch === "'" || $ch === '"' || $ch === '`') {
                $inQuote = $ch;
            } elseif ($ch === '(' || $ch === '[' || $ch === '{') {
                $depth++;
            } elseif ($ch === ')' || $ch === ']' || $ch === '}') {
                $depth = max(0, $depth - 1);
            } elseif (
                $depth === 0
                && $ch === 'a'
                && $i + 2 < $len
                && $expr[$i + 1] === 's'
                && $i > 0
                && ctype_space($expr[$i - 1])
                && ctype_space($expr[$i + 2])
            ) {
                // Ensure the tail after `as ` looks like a TS type expression (not a binary `+` expression!)
                $tail = trim(substr($expr, $i + 2));
                if ($tail !== '' && !str_contains($tail, '+') && !str_contains($tail, ';')) {
                    $lastAsPos = $i;
                }
            }
        }

        return $lastAsPos;
    }

    /**
     * Normalizes parenthesized TS casts and inline non-null `!` on global access chains:
     * `(window as any).localStorage` -> `window.localStorage`, `window!.document!.cookie` -> `window.document.cookie`.
     */
    private function normalizeGlobalTargetExpr(string $expr): string
    {
        $expr = preg_replace('/^\(\s*(window|globalThis|self|document)\s+as\s+[^)]+\s*\)/', '$1', $expr) ?? $expr;
        $expr = preg_replace('/\b(window|globalThis|self|document)\s*!(?=\s*[.\[])/', '$1', $expr) ?? $expr;

        return trim($expr);
    }

    /**
     * Extracts balanced `(...)` inner content starting at `$openParenPos` (quote-aware and length-capped).
     *
     * @return array{inner: string, closePos: int}|null
     */
    private function extractBalancedParenArg(string $code, int $openParenPos, int $maxLen): ?array
    {
        $len = strlen($code);
        if ($openParenPos >= $len || $code[$openParenPos] !== '(') {
            return null;
        }

        $scanLimit = min($len, $openParenPos + $maxLen + 2);
        $depth = 0;
        $inQuote = null;
        $tplBraceDepth = 0;

        for ($i = $openParenPos; $i < $scanLimit; $i++) {
            $ch = $code[$i];
            if ($inQuote !== null) {
                if ($ch === '\\' && $i + 1 < $scanLimit) {
                    $i++;
                    continue;
                }
                if ($inQuote === '`' && $ch === '$' && $i + 1 < $scanLimit && $code[$i + 1] === '{') {
                    $tplBraceDepth++;
                    $i++;
                    continue;
                }
                if ($inQuote === '`' && $tplBraceDepth > 0) {
                    if ($ch === '{') {
                        $tplBraceDepth++;
                    } elseif ($ch === '}') {
                        $tplBraceDepth--;
                    }
                    continue;
                }
                if ($ch === $inQuote) {
                    $inQuote = null;
                }
                continue;
            }

            if ($ch === "'" || $ch === '"' || $ch === '`') {
                $inQuote = $ch;
            } elseif ($ch === '(') {
                $depth++;
            } elseif ($ch === ')') {
                $depth--;
                if ($depth === 0) {
                    return [
                        'inner' => trim(substr($code, $openParenPos + 1, $i - $openParenPos - 1)),
                        'closePos' => $i,
                    ];
                }
            }
        }

        return null;
    }

    private function isObfuscatedStringExpr(string $rhs): bool
    {
        return stripos($rhs, 'atob(') !== false
            || stripos($rhs, 'Buffer.from(') !== false
            || stripos($rhs, 'fromCharCode(') !== false
            || str_contains($rhs, '+')
            || stripos($rhs, '.join(') !== false
            || (str_starts_with($rhs, '`') && str_contains($rhs, '${'))
            || preg_match('/\\\\(?:u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2})/', $rhs) === 1;
    }

    private function decodeCharCodes(string $csv): ?string
    {
        $nums = array_filter(array_map('trim', explode(',', $csv)), static fn (string $s): bool => $s !== '');
        if ($nums === []) {
            return null;
        }
        $out = '';
        foreach ($nums as $n) {
            if (preg_match('/^(?:0[xX][0-9a-fA-F]+|\d+)$/', $n) !== 1) {
                return null;
            }
            $code = (str_starts_with($n, '0x') || str_starts_with($n, '0X'))
                ? (int) hexdec($n)
                : (int) $n;
            if ($code < 9 || $code > 126) {
                return null;
            }
            $out .= chr($code);
        }

        return $out;
    }

    /**
     * Decodes JavaScript string escape sequences (`\n`, `\r`, `\t`, `\\`, `\'`, `\"`, `\xXX`, `\uXXXX`, `\u{XXXXX}`)
     * without using PHP's C-centric `stripcslashes()`.
     */
    private function unescapeJsString(string $raw): string
    {
        if (!str_contains($raw, '\\')) {
            return $raw;
        }

        $out = '';
        $len = strlen($raw);
        for ($i = 0; $i < $len; $i++) {
            $ch = $raw[$i];
            if ($ch !== '\\' || $i + 1 >= $len) {
                $out .= $ch;
                continue;
            }

            $next = $raw[++$i];
            switch ($next) {
                case '\\':
                    $out .= '\\';
                    break;
                case "'":
                    $out .= "'";
                    break;
                case '"':
                    $out .= '"';
                    break;
                case '`':
                    $out .= '`';
                    break;
                case 'n':
                    $out .= "\n";
                    break;
                case 'r':
                    $out .= "\r";
                    break;
                case 't':
                    $out .= "\t";
                    break;
                case 'b':
                    $out .= "\x08";
                    break;
                case 'f':
                    $out .= "\x0C";
                    break;
                case 'v':
                    $out .= "\x0B";
                    break;
                case '0':
                    $out .= "\0";
                    break;
                case 'x':
                    if ($i + 2 < $len) {
                        $hex = substr($raw, $i + 1, 2);
                        if (preg_match('/^[0-9a-fA-F]{2}$/', $hex) === 1) {
                            $out .= chr((int) hexdec($hex));
                            $i += 2;
                            break;
                        }
                    }
                    $out .= 'x';
                    break;
                case 'u':
                    if ($i + 1 < $len && $raw[$i + 1] === '{') {
                        $close = strpos($raw, '}', $i + 2);
                        if ($close !== false) {
                            $hex = substr($raw, $i + 2, $close - $i - 2);
                            if (preg_match('/^[0-9a-fA-F]{1,6}$/', $hex) === 1) {
                                $cp = (int) hexdec($hex);
                                $encoded = self::codePointToUtf8($cp);
                                if ($encoded !== null) {
                                    $out .= $encoded;
                                    $i = $close;
                                    break;
                                }
                            }
                        }
                    } elseif ($i + 4 < $len) {
                        $hex = substr($raw, $i + 1, 4);
                        if (preg_match('/^[0-9a-fA-F]{4}$/', $hex) === 1) {
                            $cp = (int) hexdec($hex);
                            $encoded = self::codePointToUtf8($cp);
                            if ($encoded !== null) {
                                $out .= $encoded;
                                $i += 4;
                                break;
                            }
                        }
                    }
                    $out .= 'u';
                    break;
                default:
                    $out .= $next;
                    break;
            }
        }

        return $out;
    }

    private static function codePointToUtf8(int $cp): ?string
    {
        if ($cp < 0 || $cp > 0x10FFFF) {
            return null;
        }
        if ($cp <= 0x7F) {
            return chr($cp);
        }
        if ($cp <= 0x7FF) {
            return chr(0xC0 | ($cp >> 6))
                . chr(0x80 | ($cp & 0x3F));
        }
        if ($cp <= 0xFFFF) {
            return chr(0xE0 | ($cp >> 12))
                . chr(0x80 | (($cp >> 6) & 0x3F))
                . chr(0x80 | ($cp & 0x3F));
        }

        return chr(0xF0 | ($cp >> 18))
            . chr(0x80 | (($cp >> 12) & 0x3F))
            . chr(0x80 | (($cp >> 6) & 0x3F))
            . chr(0x80 | ($cp & 0x3F));
    }

    /**
     * Folds a template literal body, rejecting unescaped internal backticks (so `` `foo` || `bar` ``
     * and `` `a` ? `b` : `c` `` never mis-fold into a single literal!).
     *
     * @param array<string, string> $knownConstants
     */
    private function foldTemplateLiteral(string $body, array $knownConstants, int $depth = 0): ?string
    {
        if ($depth > self::MAX_FOLD_DEPTH) {
            return null;
        }

        $out = '';
        $chunkStart = 0;
        $len = strlen($body);
        $i = 0;

        while ($i < $len) {
            $ch = $body[$i];

            if ($ch === '\\' && $i + 1 < $len) {
                $i += 2;
                continue;
            }

            // Unescaped backtick outside `${...}` means this was NOT a single template literal!
            if ($ch === '`') {
                return null;
            }

            if ($ch === '$' && $i + 1 < $len && $body[$i + 1] === '{') {
                if ($i > $chunkStart) {
                    $out .= $this->unescapeJsString(substr($body, $chunkStart, $i - $chunkStart));
                }

                // Scan matching `}` respecting nested quotes and braces
                $exprStart = $i + 2;
                $j = $exprStart;
                $braceDepth = 1;
                $inQuote = null;
                while ($j < $len && $braceDepth > 0) {
                    $c = $body[$j];
                    if ($inQuote !== null) {
                        if ($c === '\\' && $j + 1 < $len) {
                            $j += 2;
                            continue;
                        }
                        if ($c === $inQuote) {
                            $inQuote = null;
                        }
                        $j++;
                        continue;
                    }
                    if ($c === "'" || $c === '"' || $c === '`') {
                        $inQuote = $c;
                    } elseif ($c === '{') {
                        $braceDepth++;
                    } elseif ($c === '}') {
                        $braceDepth--;
                        if ($braceDepth === 0) {
                            break;
                        }
                    }
                    $j++;
                }

                if ($braceDepth !== 0) {
                    return null;
                }

                $innerExpr = substr($body, $exprStart, $j - $exprStart);
                $val = $this->foldStringExpression($innerExpr, $knownConstants, $depth + 1);
                if ($val === null) {
                    return null;
                }
                $out .= $val;
                $i = $j + 1;
                $chunkStart = $i;
                continue;
            }

            $i++;
        }

        if ($chunkStart < $len) {
            $out .= $this->unescapeJsString(substr($body, $chunkStart));
        }

        return $out;
    }

    /**
     * Precomputes sorted byte offsets of every "\n" in $code for O(log L) line lookups.
     *
     * @return list<int>
     */
    private function buildNewlineOffsets(string $code): array
    {
        $offsets = [];
        $pos = 0;
        while (($nl = strpos($code, "\n", $pos)) !== false) {
            $offsets[] = $nl;
            $pos = $nl + 1;
        }

        return $offsets;
    }

    /**
     * O(log L) binary search line number lookup using precomputed newline offsets.
     *
     * @param list<int> $newlineOffsets
     */
    private function lineAtOffset(array $newlineOffsets, int $offset, int $lineOffset): int
    {
        if ($offset <= 0 || $newlineOffsets === []) {
            return 1 + $lineOffset;
        }

        $lo = 0;
        $hi = count($newlineOffsets);
        while ($lo < $hi) {
            $mid = ($lo + $hi) >> 1;
            if ($newlineOffsets[$mid] < $offset) {
                $lo = $mid + 1;
            } else {
                $hi = $mid;
            }
        }

        return $lo + 1 + $lineOffset;
    }

    /**
     * Quote-aware parenthesis balance checker so `("a(") + (")b")` and `("a)b")` never misparse.
     */
    private function hasBalancedParens(string $expr): bool
    {
        $depth = 0;
        $inQuote = null;
        $tplBraceDepth = 0;
        $len = strlen($expr);

        for ($i = 0; $i < $len; $i++) {
            $ch = $expr[$i];
            if ($inQuote !== null) {
                if ($ch === '\\' && $i + 1 < $len) {
                    $i++;
                    continue;
                }
                if ($inQuote === '`' && $ch === '$' && $i + 1 < $len && $expr[$i + 1] === '{') {
                    $tplBraceDepth++;
                    $i++;
                    continue;
                }
                if ($inQuote === '`' && $tplBraceDepth > 0) {
                    if ($ch === '{') {
                        $tplBraceDepth++;
                    } elseif ($ch === '}') {
                        $tplBraceDepth--;
                    } elseif ($ch === '(') {
                        $depth++;
                    } elseif ($ch === ')') {
                        $depth--;
                        if ($depth < 0) {
                            return false;
                        }
                    }
                    continue;
                }
                if ($ch === $inQuote) {
                    $inQuote = null;
                }
                continue;
            }

            if ($ch === "'" || $ch === '"' || $ch === '`') {
                $inQuote = $ch;
            } elseif ($ch === '(') {
                $depth++;
            } elseif ($ch === ')') {
                $depth--;
                if ($depth < 0) {
                    return false;
                }
            }
        }

        return $depth === 0 && $inQuote === null;
    }

    /**
     * @return list<string>
     */
    private function splitTopLevelComma(string $expr): array
    {
        $parts = [];
        $buf = '';
        $inQuote = null;
        $tplBraceDepth = 0;
        $depth = 0;
        $len = strlen($expr);

        for ($i = 0; $i < $len; $i++) {
            $ch = $expr[$i];
            if ($inQuote !== null) {
                $buf .= $ch;
                if ($ch === '\\' && $i + 1 < $len) {
                    $buf .= $expr[++$i];
                } elseif ($inQuote === '`' && $ch === '$' && $i + 1 < $len && $expr[$i + 1] === '{') {
                    $tplBraceDepth++;
                    $buf .= $expr[++$i];
                } elseif ($inQuote === '`' && $tplBraceDepth > 0) {
                    if ($ch === '{') {
                        $tplBraceDepth++;
                    } elseif ($ch === '}') {
                        $tplBraceDepth--;
                    }
                } elseif ($ch === $inQuote) {
                    $inQuote = null;
                }
                continue;
            }
            if ($ch === "'" || $ch === '"' || $ch === '`') {
                $inQuote = $ch;
                $buf .= $ch;
            } elseif ($ch === '(' || $ch === '[' || $ch === '{') {
                $depth++;
                $buf .= $ch;
            } elseif ($ch === ')' || $ch === ']' || $ch === '}') {
                $depth = max(0, $depth - 1);
                $buf .= $ch;
            } elseif ($ch === ',' && $depth === 0) {
                if (trim($buf) !== '') {
                    $parts[] = trim($buf);
                }
                $buf = '';
            } else {
                $buf .= $ch;
            }
        }
        if (trim($buf) !== '') {
            $parts[] = trim($buf);
        }

        return $parts;
    }

    /**
     * @return list<string>
     */
    private function splitTopLevelPlus(string $expr): array
    {
        $parts = [];
        $buf = '';
        $inQuote = null;
        $tplBraceDepth = 0;
        $depth = 0;
        $len = strlen($expr);

        for ($i = 0; $i < $len; $i++) {
            $ch = $expr[$i];
            if ($inQuote !== null) {
                $buf .= $ch;
                if ($ch === '\\' && $i + 1 < $len) {
                    $buf .= $expr[++$i];
                } elseif ($inQuote === '`' && $ch === '$' && $i + 1 < $len && $expr[$i + 1] === '{') {
                    $tplBraceDepth++;
                    $buf .= $expr[++$i];
                } elseif ($inQuote === '`' && $tplBraceDepth > 0) {
                    if ($ch === '{') {
                        $tplBraceDepth++;
                    } elseif ($ch === '}') {
                        $tplBraceDepth--;
                    }
                } elseif ($ch === $inQuote) {
                    $inQuote = null;
                }
                continue;
            }

            if ($ch === "'" || $ch === '"' || $ch === '`') {
                $inQuote = $ch;
                $buf .= $ch;
            } elseif ($ch === '(' || $ch === '[' || $ch === '{') {
                $depth++;
                $buf .= $ch;
            } elseif ($ch === ')' || $ch === ']' || $ch === '}') {
                $depth = max(0, $depth - 1);
                $buf .= $ch;
            } elseif ($ch === '+' && $depth === 0) {
                if (trim($buf) !== '') {
                    $parts[] = trim($buf);
                }
                $buf = '';
            } else {
                $buf .= $ch;
            }
        }

        if (trim($buf) !== '') {
            $parts[] = trim($buf);
        }

        return $parts;
    }
}
