<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\VueFrontend;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class FrontendTokenInStorageRule extends AbstractRule
{
    public function id(): string
    {
        return 'FRONTEND_TOKEN_IN_STORAGE';
    }

    public function title(): string
    {
        return 'Auth token, payment data, or insecure auth cookie stored in browser JS';
    }

    public function description(): string
    {
        return 'Flags storing JWTs, tokens, passwords, or payment card numbers in localStorage/sessionStorage, or writing auth/session cookies via document.cookie (which cannot be HttpOnly).';
    }

    public function category(): Category
    {
        return Category::vueFrontend();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::medium();
    }

    public function cwe(): ?string
    {
        return 'CWE-922';
    }

    public function owasp(): ?string
    {
        return 'A04:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if (in_array($target->language, ['vue', 'javascript', 'typescript'], true)) {
            return true;
        }

        return in_array($target->language, ['html', 'blade', 'php'], true)
            && stripos($target->content, '<script') !== false;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $blocks = $this->extractScriptBlocks($target, $context);
        if ($blocks === []) {
            return [];
        }

        $findings = [];
        foreach ($blocks as [$code, $lineOffset]) {
            $findings = array_merge($findings, $this->analyzeScript($code, $lineOffset, $target, $context));
        }

        return $findings;
    }

    /**
     * @return list<array{0: string, 1: int}>
     */
    private function extractScriptBlocks(ScanTarget $target, ScanContext $context): array
    {
        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);

            return $doc->script !== null ? [[$doc->script, $doc->scriptStartLine - 1]] : [];
        }

        if (in_array($target->language, ['javascript', 'typescript'], true)) {
            return [[$target->content, 0]];
        }

        $blocks = [];
        if (preg_match_all('/<script\b[^>]*>(.*?)<\/script>/is', $target->content, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[1] as $match) {
                if (trim($match[0]) === '') {
                    continue;
                }
                $lineOffset = substr_count(substr($target->content, 0, (int) $match[1]), "\n");
                $blocks[] = [$match[0], $lineOffset];
            }
        }

        return $blocks;
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeScript(string $code, int $lineOffset, ScanTarget $target, ScanContext $context): array
    {
        $code = $this->stripJsCommentsPreservingLines($code);
        $findings = [];
        $seenKeys = [];
        $jsInfo = $context->jsAnalyzer->analyze($code, $lineOffset);
        $stringConstants = $jsInfo['stringConstants'];

        $storageReceivers = ['localStorage', 'sessionStorage'];
        $docReceivers = ['document'];
        foreach ($jsInfo['aliases'] as $alias => $canonical) {
            if ($canonical === 'localStorage' || $canonical === 'sessionStorage') {
                $storageReceivers[] = preg_quote($alias, '/');
            } elseif ($canonical === 'document') {
                $docReceivers[] = preg_quote($alias, '/');
            }
        }
        $storageReceivers = array_values(array_unique($storageReceivers));
        $docReceivers = array_values(array_unique($docReceivers));

        $receiverGroup = '(?:' . implode('|', $storageReceivers) . ')';
        $docGroup = '(?:' . implode('|', $docReceivers) . ')';

        $emitStorageFinding = function (string $keyName, int $line, string $fallbackSnippet) use ($target, &$findings, &$seenKeys): void {
            $kind = $this->classifySensitiveStorageKey($keyName);
            if ($kind === null) {
                return;
            }
            $dedup = 'storage:' . $line . ':' . strtolower($keyName);
            if (isset($seenKeys[$dedup])) {
                return;
            }
            $seenKeys[$dedup] = true;
            $isPayment = $kind === 'payment';

            $findings[] = $this->finding(
                $target,
                sprintf(
                    'Sensitive %s key "%s" is persisted in browser Web Storage, making it readable by any script on the origin.',
                    $isPayment ? 'payment/PII' : 'auth',
                    $keyName
                ),
                $isPayment
                    ? 'Never persist raw payment card details or PII in browser storage; use PCI-compliant tokenized payment elements.'
                    : 'Store session identifiers or tokens in HttpOnly, Secure, SameSite cookies (e.g. Laravel Sanctum SPA cookie authentication) instead of localStorage/sessionStorage.',
                $line,
                $target->lineAt($line) ?? $fallbackSnippet,
                $isPayment ? Severity::critical() : Severity::medium(),
            );
        };

        // 1a. storage.setItem(keyExpr, value) — supports literals, stringConstants variables, concat, atob(), join(), etc.
        if (preg_match_all('/\b' . $receiverGroup . '\.setItem\s*\(/i', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $openParenPos = (int) $match[0][1] + strlen($match[0][0]) - 1;
                $rawKeyExpr = $this->extractFirstCallArg($code, $openParenPos);
                if ($rawKeyExpr === null) {
                    continue;
                }
                $foldedKey = $context->jsAnalyzer->foldStringExpression($rawKeyExpr, $stringConstants);
                if ($foldedKey === null) {
                    continue;
                }
                $line = substr_count(substr($code, 0, (int) $match[0][1]), "\n") + 1 + $lineOffset;
                $emitStorageFinding($foldedKey, $line, $match[0][0]);
            }
        }

        // 1b. storage[expr](keyExpr, value) (computed setItem) OR storage[keyExpr] = value (bracket write)
        if (preg_match_all('/\b' . $receiverGroup . '\s*\[/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $openBracketPos = (int) $match[0][1] + strlen($match[0][0]) - 1;
                $bracket = $this->extractBracketExpr($code, $openBracketPos);
                if ($bracket === null) {
                    continue;
                }
                $foldedProp = $context->jsAnalyzer->foldStringExpression($bracket['expr'], $stringConstants);
                if ($foldedProp === null) {
                    continue;
                }
                $after = ltrim(substr($code, $bracket['endPos'] + 1));
                $line = substr_count(substr($code, 0, (int) $match[0][1]), "\n") + 1 + $lineOffset;

                // Computed method call: storage['set' + 'Item'](keyExpr, val)
                if (str_starts_with($after, '(') && strtolower($foldedProp) === 'setitem') {
                    $parenOffset = strpos($code, '(', $bracket['endPos'] + 1);
                    if ($parenOffset !== false) {
                        $rawKeyExpr = $this->extractFirstCallArg($code, $parenOffset);
                        if ($rawKeyExpr !== null) {
                            $foldedKey = $context->jsAnalyzer->foldStringExpression($rawKeyExpr, $stringConstants);
                            if ($foldedKey !== null) {
                                $emitStorageFinding($foldedKey, $line, $match[0][0]);
                            }
                        }
                    }
                    continue;
                }

                // Computed property assignment: storage[keyExpr] = val (skip == / ===)
                if (str_starts_with($after, '=') && !str_starts_with($after, '==')) {
                    $emitStorageFinding($foldedProp, $line, $match[0][0]);
                }
            }
        }

        // 1c. Dot-property storage writes: localStorage.token = ..., storage.auth_token = ...
        if (preg_match_all('/\b' . $receiverGroup . '\.([a-zA-Z_$][\w$]*)\s*=(?!=)/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $propName = $match[1][0];
                if (in_array(strtolower($propName), ['setitem', 'getitem', 'removeitem', 'clear', 'key', 'length'], true)) {
                    continue;
                }
                $line = substr_count(substr($code, 0, (int) $match[0][1]), "\n") + 1 + $lineOffset;
                $emitStorageFinding($propName, $line, $match[0][0]);
            }
        }

        // 1d. Inline computed global storage: window['local' + 'Storage'].setItem(...) / window[...][key] = ...
        if (preg_match_all('/\b(?:window|globalThis|self)\s*\[/', $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $openBracketPos = (int) $match[0][1] + strlen($match[0][0]) - 1;
                $bracket = $this->extractBracketExpr($code, $openBracketPos);
                if ($bracket === null) {
                    continue;
                }
                $foldedGlobal = $context->jsAnalyzer->foldStringExpression($bracket['expr'], $stringConstants);
                if ($foldedGlobal !== 'localStorage' && $foldedGlobal !== 'sessionStorage') {
                    continue;
                }
                $restPos = $bracket['endPos'] + 1;
                $rest = substr($code, $restPos);
                $line = substr_count(substr($code, 0, (int) $match[0][1]), "\n") + 1 + $lineOffset;

                if (preg_match('/^\s*\.setItem\s*\(/i', $rest, $sm) === 1) {
                    $parenPos = $restPos + strlen($sm[0]) - 1;
                    $rawKey = $this->extractFirstCallArg($code, $parenPos);
                    if ($rawKey !== null) {
                        $foldedKey = $context->jsAnalyzer->foldStringExpression($rawKey, $stringConstants);
                        if ($foldedKey !== null) {
                            $emitStorageFinding($foldedKey, $line, $match[0][0]);
                        }
                    }
                } elseif (preg_match('/^\s*\.([a-zA-Z_$][\w$]*)\s*=(?!=)/', $rest, $pm) === 1) {
                    $emitStorageFinding($pm[1], $line, $match[0][0]);
                } elseif (preg_match('/^\s*\[/', $rest, $bm) === 1) {
                    $innerBracketPos = $restPos + strlen($bm[0]) - 1;
                    $innerBracket = $this->extractBracketExpr($code, $innerBracketPos);
                    if ($innerBracket !== null) {
                        $foldedProp = $context->jsAnalyzer->foldStringExpression($innerBracket['expr'], $stringConstants);
                        if ($foldedProp !== null) {
                            $afterInner = ltrim(substr($code, $innerBracket['endPos'] + 1));
                            if (str_starts_with($afterInner, '(') && strtolower($foldedProp) === 'setitem') {
                                $parenOffset = strpos($code, '(', $innerBracket['endPos'] + 1);
                                if ($parenOffset !== false) {
                                    $rawKey = $this->extractFirstCallArg($code, $parenOffset);
                                    if ($rawKey !== null) {
                                        $foldedKey = $context->jsAnalyzer->foldStringExpression($rawKey, $stringConstants);
                                        if ($foldedKey !== null) {
                                            $emitStorageFinding($foldedKey, $line, $match[0][0]);
                                        }
                                    }
                                }
                            } elseif (str_starts_with($afterInner, '=') && !str_starts_with($afterInner, '==')) {
                                $emitStorageFinding($foldedProp, $line, $match[0][0]);
                            }
                        }
                    }
                }
            }
        }

        // 2. document.cookie (including aliased document references and balanced computed brackets such as
        //    doc['coo' + 'kie'] and document[['c','o','o','k','i','e'].join('')]) setting auth/token/session cookie in JS
        $cookiePattern = '/\b' . $docGroup . '(?:\.cookie\s*=(?!=)|\s*\[)/i';
        if (preg_match_all($cookiePattern, $code, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($matches as $match) {
                $fullMatch = $match[0][0];
                $matchOffset = (int) $match[0][1];
                $matchEnd = $matchOffset + strlen($fullMatch);
                $rhsStart = $matchEnd;
                $lhsSnippet = $fullMatch;

                if (str_ends_with($fullMatch, '[')) {
                    $openBracketPos = $matchEnd - 1;
                    $bracket = $this->extractBracketExpr($code, $openBracketPos);
                    if ($bracket === null) {
                        continue;
                    }
                    $foldedProp = $context->jsAnalyzer->foldStringExpression($bracket['expr'], $stringConstants);
                    if ($foldedProp === null || strtolower($foldedProp) !== 'cookie') {
                        continue;
                    }
                    $afterBracket = substr($code, $bracket['endPos'] + 1);
                    if (preg_match('/^\s*=(?!=)/', $afterBracket, $eqMatch) !== 1) {
                        continue;
                    }
                    $rhsStart = $bracket['endPos'] + 1 + strlen($eqMatch[0]);
                    $lhsSnippet = substr($code, $matchOffset, $rhsStart - $matchOffset);
                }

                $rhs = $this->extractJsStatementRhs($code, $rhsStart);
                if ($rhs === '') {
                    continue;
                }
                $foldedRhs = $context->jsAnalyzer->foldStringExpression($rhs, $stringConstants);
                if ($this->isCookieDeletionRhs($rhs, $foldedRhs)) {
                    continue;
                }
                $inspected = $foldedRhs !== null ? ($rhs . ' ' . $foldedRhs) : $rhs;

                // Match auth/token/session/jwt/sid cookie writes (avoid matching benign "author*" or UI metadata suffixes)
                if (preg_match('/(?:token|auth(?!or(?!iz))|session|(?:^|[^a-z])(?:jwt|sid)(?:[^a-z]|$))/i', $inspected) !== 1) {
                    continue;
                }
                if (preg_match('/(?:_banner|_redirect|_expires|_ttl|_hint|_count|_step|_theme|_provider|_mode|_dismissed|_tips|_tour)\s*=/i', $inspected) === 1) {
                    continue;
                }

                $line = substr_count(substr($code, 0, $matchOffset), "\n") + 1 + $lineOffset;
                $dedup = 'cookie:' . $line;
                if (isset($seenKeys[$dedup])) {
                    continue;
                }
                $seenKeys[$dedup] = true;

                $snippet = $lhsSnippet . ' ' . $rhs;
                $missing = ['HttpOnly (impossible via JS)'];
                if (stripos($inspected, 'secure') === false) {
                    $missing[] = 'Secure';
                }
                if (stripos($inspected, 'samesite') === false) {
                    $missing[] = 'SameSite';
                }

                $findings[] = $this->finding(
                    $target,
                    sprintf('Authentication cookie is written from client-side JavaScript via document.cookie (missing: %s) (CWE-1004).', implode(', ', $missing)),
                    'Issue session/auth cookies exclusively from the server Set-Cookie header with HttpOnly, Secure, and SameSite=Lax/Strict.',
                    $line,
                    $target->lineAt($line) ?? $snippet,
                    Severity::medium(),
                );
            }
        }

        return $findings;
    }

    /**
     * Classifies a Web Storage key name as 'payment', 'auth', or null (benign/safe).
     * Enforces delimiter boundaries on short acronyms (pan, cvv, cvc, ssn, jwt) so words like
     * "panel_open", "company_id", "expanded", "leftPan", and "authorBio" NEVER trigger false positives.
     */
    private function classifySensitiveStorageKey(string $keyName): ?string
    {
        $key = trim($keyName);
        if ($key === '') {
            return null;
        }

        // Exclude benign metadata/UI/counter suffixes
        if (
            preg_match('/[_.-](?:expires|expires_at|expiry|ttl|redirect|banner|hint|count|step|theme|provider|mode|dismissed|tips|tour)$/i', $key) === 1
            || preg_match('/[a-z0-9](?:Expires|ExpiresAt|Expiry|Ttl|Redirect|Banner|Hint|Count|Step|Theme|Provider|Mode|Dismissed|Tips|Tour)$/', $key) === 1
        ) {
            return null;
        }

        // Exclude standalone benign UI/domain words (panel, company, expanded, author/authorBio) unless paired with an explicit secret keyword
        $hasPaymentContext = preg_match('/card|cc(?:$|[_.-]|[A-Z])|(?:^|[_.-])cc|payment|billing|stripe|credit/i', $key) === 1;
        $hasPanWithPayment = $hasPaymentContext && (
            preg_match('/(?:^|[_.-])pan(?:$|[_.-])/i', $key) === 1
            || preg_match('/(?:^|[a-z])(?:Pan|PAN)(?:$|[A-Z0-9_.-])/', $key) === 1
        );
        $hasExplicitSecretWord = preg_match('/(?:token|bearer|secret|password|api_?key|card_?number|credit_?card|authorization|session)/i', $key) === 1
            || preg_match('/(?:^|[_.-])(?:cvv|cvc|ssn|jwt)(?:$|[_.-])/i', $key) === 1
            || $hasPanWithPayment;
        if (
            !$hasExplicitSecretWord
            && (
                preg_match('/(?:^|[_.-])(?:panel|company|expanded)(?:$|[_.-])|panel|company|expanded/i', $key) === 1
                || preg_match('/(?:^|[_.-])author(?!iz)/i', $key) === 1
                || preg_match('/author[A-Z]/', $key) === 1
            )
        ) {
            return null;
        }

        // Payment / PII keys (bare `pan` requires explicit payment context to avoid canvas/map `leftPan` FPs)
        if (
            preg_match('/card_?number|credit_?card/i', $key) === 1
            || preg_match('/(?:^|[_.-])(?:cvv|cvc|ssn)(?:$|[_.-])/i', $key) === 1
            || preg_match('/(?:^|[a-z])(?:Cvv|Cvc|Ssn|CVV|CVC|SSN)(?:$|[A-Z0-9_.-])/', $key) === 1
            || $hasPanWithPayment
        ) {
            return 'payment';
        }

        // Auth / token / secret keys (strict boundaries on jwt; exclude "author*" except "authorization")
        if (
            preg_match('/(?:token|bearer|secret|password|api_?key|session)/i', $key) === 1
            || preg_match('/(?:^|[_.-])jwt(?:$|[_.-])/i', $key) === 1
            || preg_match('/(?:^|[a-z])(?:Jwt|JWT)(?:$|[A-Z0-9_.-])/', $key) === 1
            || preg_match('/(?:^|[_.-])auth(?!or(?!iz))/i', $key) === 1
            || preg_match('/auth(?:Token|Key|Header|Data|User|State|Code|Cred|orization)/i', $key) === 1
        ) {
            return 'auth';
        }

        return null;
    }

    /**
     * Extracts a JS assignment RHS without truncating on semicolons inside string/template literals.
     */
    private function extractJsStatementRhs(string $code, int $startPos): string
    {
        $len = strlen($code);
        $buf = '';
        $inQuote = null;
        $depth = 0;

        for ($i = $startPos; $i < $len; $i++) {
            $ch = $code[$i];
            if ($inQuote !== null) {
                $buf .= $ch;
                if ($ch === '\\' && $i + 1 < $len) {
                    $buf .= $code[++$i];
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
                if ($depth === 0) {
                    break;
                }
                $depth--;
                $buf .= $ch;
            } elseif ($ch === ';' && $depth === 0) {
                break;
            } elseif ($ch === "\n" && $depth === 0) {
                $trimmed = rtrim($buf);
                if ($trimmed !== '' && !str_ends_with($trimmed, '+')) {
                    break;
                }
                $buf .= $ch;
            } else {
                $buf .= $ch;
            }
        }

        return trim($buf);
    }

    private function isCookieDeletionRhs(string $rhs, ?string $foldedRhs): bool
    {
        $combined = $foldedRhs !== null ? ($rhs . ' ' . $foldedRhs) : $rhs;
        if (preg_match('/\bmax-age\s*=\s*(?:0|-\d+)\b/i', $combined) === 1) {
            return true;
        }
        if (preg_match('/\bexpires\s*=\s*[^;\'"`]*\b1970\b|\bnew\s+Date\s*\(\s*0\s*\)/i', $combined) === 1) {
            return true;
        }
        if ($foldedRhs !== null && preg_match('/^[a-zA-Z0-9_.-]+=\s*(?:;|$)/', trim($foldedRhs)) === 1) {
            return true;
        }
        if (
            !str_contains($rhs, '+')
            && !str_contains($rhs, '${')
            && preg_match('/^[\'"`]\s*[a-zA-Z0-9_.-]+=\s*(?:;|[\'"`])/', trim($rhs)) === 1
        ) {
            return true;
        }

        return false;
    }

    /**
     * Strips JS line (// ...) and block (/* ... *\/) comments outside string/template/regex literals
     * while preserving exact byte offsets and line numbers.
     */
    private function stripJsCommentsPreservingLines(string $code): string
    {
        $len = strlen($code);
        $out = '';
        $i = 0;
        $prevKind = 'op';

        while ($i < $len) {
            $ch = $code[$i];
            $next = $i + 1 < $len ? $code[$i + 1] : '';

            if ($ch === '/' && $next === '/') {
                while ($i < $len && $code[$i] !== "\n") {
                    $out .= ' ';
                    $i++;
                }
                continue;
            }

            if ($ch === '/' && $next === '*') {
                $out .= '  ';
                $i += 2;
                while ($i < $len) {
                    if ($code[$i] === '*' && $i + 1 < $len && $code[$i + 1] === '/') {
                        $out .= '  ';
                        $i += 2;
                        break;
                    }
                    $out .= $code[$i] === "\n" ? "\n" : ' ';
                    $i++;
                }
                continue;
            }

            if ($ch === "'" || $ch === '"' || $ch === '`') {
                $quote = $ch;
                $out .= $ch;
                $i++;
                while ($i < $len) {
                    $c = $code[$i];
                    $out .= $c;
                    if ($c === '\\' && $i + 1 < $len) {
                        $out .= $code[++$i];
                    } elseif ($c === $quote) {
                        $i++;
                        break;
                    }
                    $i++;
                }
                $prevKind = 'val';
                continue;
            }

            if ($ch === '/' && $prevKind === 'op') {
                $j = $i + 1;
                $inClass = false;
                $closed = false;
                while ($j < $len && $code[$j] !== "\n") {
                    $rc = $code[$j];
                    if ($rc === '\\' && $j + 1 < $len && $code[$j + 1] !== "\n") {
                        $j += 2;
                        continue;
                    }
                    if ($rc === '[') {
                        $inClass = true;
                    } elseif ($rc === ']') {
                        $inClass = false;
                    } elseif ($rc === '/' && !$inClass) {
                        $j++;
                        while ($j < $len && ctype_alpha($code[$j])) {
                            $j++;
                        }
                        $closed = true;
                        break;
                    }
                    $j++;
                }
                if ($closed && $j > $i + 2) {
                    $out .= substr($code, $i, $j - $i);
                    $i = $j;
                    $prevKind = 'val';
                    continue;
                }
            }

            if (ctype_alpha($ch) || $ch === '_' || $ch === '$') {
                $start = $i;
                $i++;
                while ($i < $len && (ctype_alnum($code[$i]) || $code[$i] === '_' || $code[$i] === '$')) {
                    $i++;
                }
                $word = substr($code, $start, $i - $start);
                $out .= $word;
                $prevKind = in_array($word, ['return', 'throw', 'case', 'in', 'of', 'typeof', 'void', 'delete', 'new', 'else', 'do', 'yield', 'await'], true)
                    ? 'op'
                    : 'val';
                continue;
            }

            if (ctype_digit($ch)) {
                $out .= $ch;
                $i++;
                $prevKind = 'val';
                continue;
            }

            $out .= $ch;
            $i++;
            if (!ctype_space($ch)) {
                $prevKind = ($ch === ')' || $ch === ']') ? 'val' : 'op';
            }
        }

        return $out;
    }

    /**
     * Extracts the first argument of a JS call starting at the opening `(` offset.
     */
    private function extractFirstCallArg(string $code, int $openParenPos): ?string
    {
        $len = strlen($code);
        if ($openParenPos >= $len || $code[$openParenPos] !== '(') {
            return null;
        }

        $buf = '';
        $depth = 0;
        $inQuote = null;

        for ($i = $openParenPos + 1; $i < $len; $i++) {
            $ch = $code[$i];
            if ($inQuote !== null) {
                $buf .= $ch;
                if ($ch === '\\' && $i + 1 < $len) {
                    $buf .= $code[++$i];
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
                if ($depth === 0 && $ch === ')') {
                    break;
                }
                $depth = max(0, $depth - 1);
                $buf .= $ch;
            } elseif ($ch === ',' && $depth === 0) {
                break;
            } elseif ($ch === "\n" && $depth === 0 && trim($buf) !== '' && !str_ends_with(trim($buf), '+')) {
                break;
            } else {
                $buf .= $ch;
            }
        }

        $trimmed = trim($buf);

        return $trimmed !== '' ? $trimmed : null;
    }

    /**
     * Extracts the expression inside balanced `[...]` starting at `$openBracketPos`.
     *
     * @return array{expr: string, endPos: int}|null
     */
    private function extractBracketExpr(string $code, int $openBracketPos): ?array
    {
        $len = strlen($code);
        if ($openBracketPos >= $len || $code[$openBracketPos] !== '[') {
            return null;
        }

        $buf = '';
        $depth = 0;
        $inQuote = null;

        for ($i = $openBracketPos + 1; $i < $len; $i++) {
            $ch = $code[$i];
            if ($inQuote !== null) {
                $buf .= $ch;
                if ($ch === '\\' && $i + 1 < $len) {
                    $buf .= $code[++$i];
                } elseif ($ch === $inQuote) {
                    $inQuote = null;
                }
                continue;
            }
            if ($ch === "'" || $ch === '"' || $ch === '`') {
                $inQuote = $ch;
                $buf .= $ch;
            } elseif ($ch === '[' || $ch === '(') {
                $depth++;
                $buf .= $ch;
            } elseif ($ch === ']') {
                if ($depth === 0) {
                    $trimmed = trim($buf);

                    return $trimmed !== '' ? ['expr' => $trimmed, 'endPos' => $i] : null;
                }
                $depth--;
                $buf .= $ch;
            } elseif ($ch === ')') {
                $depth = max(0, $depth - 1);
                $buf .= $ch;
            } elseif ($ch === "\n" && $depth === 0) {
                return null;
            } else {
                $buf .= $ch;
            }
        }

        return null;
    }
}
