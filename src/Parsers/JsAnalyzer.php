<?php

declare(strict_types=1);

namespace SentinelAudit\Parsers;

/**
 * Lightweight intra-file JavaScript / TypeScript / Vue <script> analyzer providing:
 *  - Alias tracking for browser globals (location, window.location, localStorage, sessionStorage, document, window, eval, Function)
 *  - String constant folding ('inner' + 'HTML' => 'innerHTML', ['in','ner','HTML'].join('') => 'innerHTML')
 *  - Base64 literal decoding (atob('...') / Buffer.from('...', 'base64'))
 *  - Tainted source tracking (location.search, location.hash, URLSearchParams, route.query, event.data, window.name)
 */
final class JsAnalyzer
{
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

        // 1. Track variable aliases to sensitive globals & constructors
        // e.g. const loc = window.location; const { location: nav } = window; const store = window.localStorage;
        $globalMap = [
            'window.location' => 'location',
            'document.location' => 'location',
            'location' => 'location',
            'window.localStorage' => 'localStorage',
            'localStorage' => 'localStorage',
            'window.sessionStorage' => 'sessionStorage',
            'sessionStorage' => 'sessionStorage',
            'window.eval' => 'eval',
            'eval' => 'eval',
            'window.Function' => 'Function',
            'Function' => 'Function',
        ];

        // Direct assignments: const x = window.location; const s = localStorage; const fn = ({}).constructor.constructor;
        if (preg_match_all('/\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*([^;\n]+)/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $var = $m[1][0];
                $rhs = trim($m[2][0]);
                $offset = (int) $m[0][1];
                $line = substr_count(substr($code, 0, $offset), "\n") + 1 + $lineOffset;

                // Indirect Function constructor alias: ({}).constructor.constructor / [].constructor.constructor / ''.constructor.constructor / Object.constructor
                if (preg_match('/\.constructor\s*(?:\.\s*constructor|\[\s*[\'"]constructor[\'"]\s*\])/', $rhs) === 1) {
                    $aliases[$var] = 'Function';
                    continue;
                }

                // Direct global alias (including bracket access like window['localStorage'] or globalThis['eval'])
                $normalizedRhs = preg_replace('/\b(?:window|globalThis|self)\s*\[\s*[\'"]([^\'"]+)[\'"]\s*\]/', '$1', $rhs) ?? $rhs;
                foreach ($globalMap as $expr => $canonical) {
                    if ($normalizedRhs === $expr || $rhs === $expr) {
                        $aliases[$var] = $canonical;
                        break;
                    }
                }

                // String constant folding: 'inner' + 'HTML' or ['in','ner','HTML'].join('') or atob('...')
                $folded = $this->foldStringExpression($rhs, $stringConstants);
                if ($folded !== null) {
                    $stringConstants[$var] = $folded;
                    if (stripos($rhs, 'atob(') !== false || str_contains($rhs, '+') || stripos($rhs, '.join(') !== false) {
                        $decodedSecrets[] = ['line' => $line, 'decoded' => $folded, 'raw' => $m[0][0]];
                    }
                }

                // Taint tracking from browser/URL/message/window.name sources
                if (preg_match('/URLSearchParams|location\.search|location\.hash|route\.query|\$route\.query|event\.data|window\.name|self\.name|\bname\b(?=\s*(?:;|$|\)|,))/i', $rhs) === 1) {
                    // Be careful not to mark arbitrary variables named `name` unless explicitly `window.name` / `self.name` / `top.name`
                    if (preg_match('/URLSearchParams|location\.search|location\.hash|route\.query|\$route\.query|event\.data|(?:window|self|top)\.name\b/i', $rhs) === 1) {
                        $taintedVars[$var] = $rhs;
                    }
                }
            }
        }

        // Destructuring aliases: const { location: loc } = window; const { localStorage: storage } = window;
        if (preg_match_all('/\b(?:const|let|var)\s*\{\s*([^}]+)\}\s*=\s*(?:window|globalThis|self|document)\b/', $code, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                foreach (explode(',', $m[1]) as $part) {
                    $part = trim($part);
                    if (str_contains($part, ':')) {
                        [$orig, $alias] = array_map('trim', explode(':', $part, 2));
                    } else {
                        $orig = $part;
                        $alias = $part;
                    }
                    if (isset($globalMap[$orig]) && preg_match('/^[a-zA-Z_$][\w$]*$/', $alias) === 1) {
                        $aliases[$alias] = $globalMap[$orig];
                    }
                }
            }
        }

        // Second pass for chained string folding (e.g. const a = 'sk_live_'; const b = '1234...'; const key = a + b;)
        if (preg_match_all('/\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*([^;\n]+)/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $var = $m[1][0];
                $rhs = trim($m[2][0]);
                $offset = (int) $m[0][1];
                $line = substr_count(substr($code, 0, $offset), "\n") + 1 + $lineOffset;

                if (!isset($stringConstants[$var])) {
                    $folded = $this->foldStringExpression($rhs, $stringConstants);
                    if ($folded !== null) {
                        $stringConstants[$var] = $folded;
                        if (stripos($rhs, 'atob(') !== false || str_contains($rhs, '+') || stripos($rhs, '.join(') !== false) {
                            $decodedSecrets[] = ['line' => $line, 'decoded' => $folded, 'raw' => $m[0][0]];
                        }
                    }
                }

                // Propagate alias chains: const loc2 = loc;
                if (!isset($aliases[$var]) && isset($aliases[$rhs])) {
                    $aliases[$var] = $aliases[$rhs];
                }
            }
        }

        // Standalone atob('...') expressions (even when not assigned to a named variable)
        if (preg_match_all('/\batob\s*\(\s*([^)\n]+)\)/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $m) {
                $arg = trim($m[1][0]);
                $foldedArg = $this->foldStringExpression($arg, $stringConstants);
                if ($foldedArg !== null) {
                    $decoded = base64_decode($foldedArg, true);
                    if ($decoded !== false && $decoded !== '' && preg_match('/^[\x20-\x7E]+$/', $decoded) === 1) {
                        $line = substr_count(substr($code, 0, (int) $m[0][1]), "\n") + 1 + $lineOffset;
                        $decodedSecrets[] = ['line' => $line, 'decoded' => $decoded, 'raw' => $m[0][0]];
                    }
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
     * Folds simple JS string expressions: literals, 'a' + 'b', ['a', 'b'].join(''), atob('...'), and known constant vars.
     *
     * @param array<string, string> $knownConstants
     */
    public function foldStringExpression(string $expr, array $knownConstants = []): ?string
    {
        $expr = trim($expr);
        if ($expr === '') {
            return null;
        }

        // Direct string literal
        if (preg_match('/^([\'"])((?:\\\\.|(?!\1).)*)\1$/', $expr, $m) === 1) {
            return stripcslashes($m[2]);
        }

        // Known constant variable
        if (isset($knownConstants[$expr])) {
            return $knownConstants[$expr];
        }

        // atob(innerExpr)
        if (preg_match('/^atob\s*\((.+)\)$/', $expr, $m) === 1) {
            $inner = $this->foldStringExpression($m[1], $knownConstants);
            if ($inner !== null) {
                $decoded = base64_decode($inner, true);
                if ($decoded !== false) {
                    return $decoded;
                }
            }

            return null;
        }

        // ['a', 'b', ...].join('')
        if (preg_match('/^\[([^\]]+)\]\.join\s*\(\s*[\'"]?[\'"]?\s*\)$/', $expr, $m) === 1) {
            $parts = array_map('trim', explode(',', $m[1]));
            $out = '';
            foreach ($parts as $p) {
                $folded = $this->foldStringExpression($p, $knownConstants);
                if ($folded === null) {
                    return null;
                }
                $out .= $folded;
            }

            return $out;
        }

        // Concatenation: a + b + c
        if (str_contains($expr, '+')) {
            $parts = $this->splitTopLevelPlus($expr);
            if (count($parts) >= 2) {
                $out = '';
                foreach ($parts as $p) {
                    $folded = $this->foldStringExpression($p, $knownConstants);
                    if ($folded === null) {
                        return null;
                    }
                    $out .= $folded;
                }

                return $out;
            }
        }

        return null;
    }

    /**
     * @return list<string>
     */
    private function splitTopLevelPlus(string $expr): array
    {
        $parts = [];
        $buf = '';
        $inQuote = null;
        $depth = 0;
        $len = strlen($expr);

        for ($i = 0; $i < $len; $i++) {
            $ch = $expr[$i];
            if ($inQuote !== null) {
                $buf .= $ch;
                if ($ch === '\\' && $i + 1 < $len) {
                    $buf .= $expr[++$i];
                } elseif ($ch === $inQuote) {
                    $inQuote = null;
                }
                continue;
            }

            if ($ch === "'" || $ch === '"') {
                $inQuote = $ch;
                $buf .= $ch;
            } elseif ($ch === '(' || $ch === '[') {
                $depth++;
                $buf .= $ch;
            } elseif ($ch === ')' || $ch === ']') {
                $depth = max(0, $depth - 1);
                $buf .= $ch;
            } elseif ($ch === '+' && $depth === 0) {
                $parts[] = trim($buf);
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
