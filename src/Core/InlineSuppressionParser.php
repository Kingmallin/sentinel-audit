<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

/**
 * Stateful multi-language parser for inline suppression directives in PHP, JS, TS, Vue, Blade,
 * HTML, .env, YAML, and server config files:
 *   // sentinel-ignore
 *   // sentinel-ignore: RULE_ID_1, RULE_ID_2
 *   // sentinel-ignore RULE_ID -- verified safe reason
 *   // sentinel-ignore-next-line: RULE_ID -- reason
 *   <!-- sentinel-ignore: FORM_MISSING_CSRF -- stateless public form -->
 *   {{-- sentinel-ignore-next-line BLADE_UNESCAPED_OUTPUT -- sanitized markdown --}}
 *   # sentinel-ignore: SECRET_WEAK_LENGTH -- placeholder in CI
 *   // sentinel-ignore-file: RULE_ID -- fixture file
 */
final class InlineSuppressionParser
{
    private const STATE_CODE = 0;
    private const STATE_SINGLE_QUOTE = 1;
    private const STATE_DOUBLE_QUOTE = 2;
    private const STATE_BACKTICK = 3;
    private const STATE_HEREDOC = 4;
    private const STATE_BLOCK_COMMENT = 5;
    private const STATE_HTML_COMMENT = 6;
    private const STATE_BLADE_COMMENT = 7;
    private const STATE_REGEX = 8;

    private const MODE_NONE = 0;
    private const MODE_HASH_ONLY = 1;
    private const MODE_MARKUP = 2;
    private const MODE_JS = 3;
    private const MODE_PHP = 4;
    private const MODE_GENERIC = 5;

    private const SUBMODE_MARKUP = 0;
    private const SUBMODE_PHP = 1;
    private const SUBMODE_JS = 2;

    /** @var array<string, bool> */
    private const REGEX_PRECEDING_KEYWORDS = [
        'return' => true,
        'case' => true,
        'throw' => true,
        'typeof' => true,
        'void' => true,
        'delete' => true,
        'in' => true,
        'instanceof' => true,
        'new' => true,
        'of' => true,
        'yield' => true,
        'await' => true,
        'else' => true,
        'do' => true,
        'export' => true,
        'default' => true,
    ];

    /** @var list<string> */
    private const NON_JS_SCRIPT_TYPES = [
        'application/json',
        'application/ld+json',
        'text/template',
        'text/html',
        'text/plain',
        'importmap',
        'speculationrules',
    ];

    /**
     * @return array{
     *   file: list<string>,
     *   lines: array<int, list<string>>,
     *   fileReasons: array<string, ?string>,
     *   lineReasons: array<int, array<string, ?string>>
     * }
     */
    public function parse(string $content, ?string $language = null): array
    {
        $fileWide = [];
        $lineRules = [];
        $fileReasons = [];
        $lineReasons = [];

        if ($content === '' || !str_contains(strtolower($content), 'sentinel-ignore')) {
            return [
                'file' => [],
                'lines' => [],
                'fileReasons' => [],
                'lineReasons' => [],
            ];
        }

        $mode = $this->resolveMode($language, $content);
        if ($mode === self::MODE_NONE) {
            return [
                'file' => [],
                'lines' => [],
                'fileReasons' => [],
                'lineReasons' => [],
            ];
        }

        $tokenized = $this->tokenizeComments($content, $mode);
        $comments = $tokenized['comments'];
        $codePresentOnLine = $tokenized['codeLines'];

        foreach ($comments as $comment) {
            $kind = $comment['kind'];
            $startLine = $comment['startLine'];
            $endLine = $comment['endLine'];

            foreach ($comment['lines'] as $lineNum => $rawText) {
                if (!str_contains(strtolower($rawText), 'sentinel-ignore')) {
                    continue;
                }

                if ($kind === 'block') {
                    $body = trim(preg_replace('/^\s*\*+\s*/', '', $rawText) ?? $rawText);
                } else {
                    $body = trim($rawText);
                }

                if ($body === '') {
                    continue;
                }

                // Anchor strictly at the start of the comment body (after optional leading @)
                // so prose comments like "// Do not add sentinel-ignore-file" never suppress.
                if (preg_match('/^@?sentinel-ignore-file(?=$|[\s:])(.*)$/i', $body, $match) === 1) {
                    $parsed = $this->parseDirectiveTail($match[1]);
                    foreach ($parsed['rules'] as $ruleId) {
                        $fileWide[] = $ruleId;
                        if (!array_key_exists($ruleId, $fileReasons) || $parsed['reason'] !== null) {
                            $fileReasons[$ruleId] = $parsed['reason'];
                        }
                    }
                    continue;
                }

                if (preg_match('/^@?sentinel-ignore-next-line(?=$|[\s:])(.*)$/i', $body, $match) === 1) {
                    $parsed = $this->parseDirectiveTail($match[1]);
                    if ($parsed['rules'] === []) {
                        continue;
                    }

                    // Inside a multiline block/docblock/HTML/Blade comment, target the first code line
                    // after the closing delimiter (instead of targeting the closing `*/` line).
                    $targetLine = ($lineNum < $endLine && !empty($codePresentOnLine[$endLine]))
                        ? $endLine
                        : ($endLine + 1);

                    $this->recordLineRules($lineRules, $lineReasons, $targetLine, $parsed['rules'], $parsed['reason']);
                    continue;
                }

                if (preg_match('/^@?sentinel-ignore(?=$|[\s:])(.*)$/i', $body, $match) === 1) {
                    $parsed = $this->parseDirectiveTail($match[1]);
                    if ($parsed['rules'] === []) {
                        continue;
                    }

                    $this->recordLineRules($lineRules, $lineReasons, $lineNum, $parsed['rules'], $parsed['reason']);

                    // A standalone comment (no non-comment code before OR after on its start/directive/end lines)
                    // also applies to the immediately following line after the comment closes.
                    $isStandalone = empty($codePresentOnLine[$lineNum])
                        && empty($codePresentOnLine[$startLine])
                        && empty($codePresentOnLine[$endLine]);

                    if ($isStandalone) {
                        $this->recordLineRules($lineRules, $lineReasons, $endLine + 1, $parsed['rules'], $parsed['reason']);
                    } elseif ($lineNum < $endLine && !empty($codePresentOnLine[$endLine])) {
                        // Multiline prefix comment immediately preceding code on its closing line
                        $this->recordLineRules($lineRules, $lineReasons, $endLine, $parsed['rules'], $parsed['reason']);
                    }
                }
            }
        }

        return [
            'file' => array_values(array_unique($fileWide)),
            'lines' => $lineRules,
            'fileReasons' => $fileReasons,
            'lineReasons' => $lineReasons,
        ];
    }

    /**
     * @param array{file: list<string>, lines: array<int, list<string>>, fileReasons?: array<string, ?string>, lineReasons?: array<int, array<string, ?string>>} $suppressions
     */
    public function isSuppressed(array $suppressions, string $ruleId, ?int $line): bool
    {
        return $this->matchSuppression($suppressions, $ruleId, $line) !== null;
    }

    /**
     * @param array{file: list<string>, lines: array<int, list<string>>, fileReasons?: array<string, ?string>, lineReasons?: array<int, array<string, ?string>>} $suppressions
     * @return array{scope: string, reason: ?string}|null
     */
    public function matchSuppression(array $suppressions, string $ruleId, ?int $line): ?array
    {
        $normalized = strtoupper($ruleId);
        $fileReasons = $suppressions['fileReasons'] ?? [];

        if (in_array($normalized, $suppressions['file'], true)) {
            return ['scope' => 'file', 'reason' => $fileReasons[$normalized] ?? null];
        }
        if (in_array('*', $suppressions['file'], true)) {
            return ['scope' => 'file', 'reason' => $fileReasons['*'] ?? null];
        }

        if ($line === null) {
            return null;
        }

        $forLine = $suppressions['lines'][$line] ?? [];
        $lineReasons = $suppressions['lineReasons'][$line] ?? [];

        if (in_array($normalized, $forLine, true)) {
            return ['scope' => 'line', 'reason' => $lineReasons[$normalized] ?? null];
        }
        if (in_array('*', $forLine, true)) {
            return ['scope' => 'line', 'reason' => $lineReasons['*'] ?? null];
        }

        return null;
    }

    private function resolveMode(?string $language, string $content): int
    {
        if ($language !== null && trim($language) !== '') {
            $lang = strtolower(trim($language));
            if (in_array($lang, ['json', 'composer-lock', 'sourcemap'], true)) {
                return self::MODE_NONE;
            }
            if (in_array($lang, ['env', 'dotenv', 'yaml', 'yml', 'ini', 'dockerfile', 'conf', 'config'], true)) {
                return self::MODE_HASH_ONLY;
            }
            if (in_array($lang, ['html', 'htm', 'blade', 'vue'], true)) {
                return self::MODE_MARKUP;
            }
            if (in_array($lang, ['javascript', 'typescript', 'js', 'ts', 'jsx', 'tsx', 'mjs', 'cjs'], true)) {
                return self::MODE_JS;
            }
            if (in_array($lang, ['php', 'phtml'], true)) {
                return self::MODE_PHP;
            }
        }

        // Backwards-compatible auto-detection when $language is omitted
        if (preg_match('/<\?(?:php(?:\s|$)|=)/i', $content) === 1) {
            return self::MODE_PHP;
        }

        if (
            str_contains($content, '{{--')
            || str_contains($content, '<!--')
            || preg_match('/<(?:!doctype|html|head|body|div|span|form|input|script|template|section|main|header|footer|p|a|ul|li|table)\b/i', $content) === 1
        ) {
            return self::MODE_MARKUP;
        }

        if ($this->looksLikeHashOnlyConfig($content)) {
            return self::MODE_HASH_ONLY;
        }

        return self::MODE_GENERIC;
    }

    private function looksLikeHashOnlyConfig(string $content): bool
    {
        $lines = preg_split('/\R/', $content) ?: [];
        $hasEnvAssignment = false;

        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }
            if (str_starts_with($trimmed, '//') || str_starts_with($trimmed, '/*')) {
                return false;
            }
            if (preg_match('/^(?:export\s+)?[A-Z_][A-Z0-9_]*\s*=/', $trimmed) === 1) {
                $hasEnvAssignment = true;
                continue;
            }

            return false;
        }

        return $hasEnvAssignment;
    }

    /**
     * Stateful language-aware tokenizer tracking:
     * - Hash-only config modes (.env, YAML, INI, Dockerfile, conf)
     * - Markup modes (HTML, Blade, Vue) with `<script>` -> JS and `<?php` -> PHP transitions
     * - JS/TS regex literals (`STATE_REGEX`) with escapes and `[...]` char classes
     * - JS/TS nested `${...}` template literal expressions via brace-depth stack
     * - PHP heredocs/nowdocs, single/double strings, `//`, `#`, `/* *\/`
     *
     * @return array{
     *   comments: list<array{kind: string, startLine: int, endLine: int, lines: array<int, string>}>,
     *   codeLines: array<int, bool>
     * }
     */
    private function tokenizeComments(string $content, int $mode): array
    {
        $lines = preg_split('/\R/', $content) ?: [];
        $state = self::STATE_CODE;
        $heredocLabel = '';
        $regexInCharClass = false;
        $regexAllowed = true;
        $prevWasDot = false;
        /** @var list<int> $templateBraceStack */
        $templateBraceStack = [];

        $inHtmlTag = false;
        $pendingScriptTag = false;
        $pendingScriptAttrs = '';

        // Initial submode depends on language mode
        if ($mode === self::MODE_JS) {
            $submode = self::SUBMODE_JS;
        } elseif ($mode === self::MODE_PHP) {
            $hasPhpOpenTag = preg_match('/<\?(?:php(?:\s|$)|=)/i', $content) === 1;
            $submode = $hasPhpOpenTag ? self::SUBMODE_MARKUP : self::SUBMODE_PHP;
        } elseif ($mode === self::MODE_MARKUP) {
            $submode = self::SUBMODE_MARKUP;
        } elseif ($mode === self::MODE_GENERIC) {
            $submode = self::SUBMODE_JS;
        } else {
            // MODE_HASH_ONLY
            $submode = self::SUBMODE_MARKUP;
        }

        /** @var list<array{kind: string, startLine: int, endLine: int, lines: array<int, string>}> $comments */
        $comments = [];
        /** @var array{kind: string, startLine: int, endLine: int, lines: array<int, string>}|null $activeComment */
        $activeComment = null;
        /** @var array<int, bool> $codeLines */
        $codeLines = [];

        foreach ($lines as $idx => $line) {
            $lineNum = $idx + 1;
            $len = strlen($line);
            $i = 0;

            if ($state === self::STATE_HEREDOC) {
                $pattern = '/^[ \t]*' . preg_quote($heredocLabel, '/') . '(?![A-Za-z0-9_])/';
                if (preg_match($pattern, $line, $hm) === 1) {
                    $codeLines[$lineNum] = true;
                    $state = self::STATE_CODE;
                    $heredocLabel = '';
                    $i = strlen($hm[0]);
                } else {
                    continue;
                }
            }

            if (
                $state === self::STATE_BLOCK_COMMENT
                || $state === self::STATE_HTML_COMMENT
                || $state === self::STATE_BLADE_COMMENT
            ) {
                if ($activeComment !== null) {
                    $activeComment['lines'][$lineNum] = '';
                    $activeComment['endLine'] = $lineNum;
                }
            }

            while ($i < $len) {
                $ch = $line[$i];

                if ($state === self::STATE_SINGLE_QUOTE) {
                    $codeLines[$lineNum] = true;
                    if ($pendingScriptTag) {
                        $pendingScriptAttrs .= $ch;
                    }
                    if ($ch === '\\' && $i + 1 < $len) {
                        if ($pendingScriptTag) {
                            $pendingScriptAttrs .= $line[$i + 1];
                        }
                        $i += 2;
                        continue;
                    }
                    if ($ch === "'") {
                        $state = self::STATE_CODE;
                        $regexAllowed = false;
                        $prevWasDot = false;
                    }
                    $i++;
                    continue;
                }

                if ($state === self::STATE_DOUBLE_QUOTE) {
                    $codeLines[$lineNum] = true;
                    if ($pendingScriptTag) {
                        $pendingScriptAttrs .= $ch;
                    }
                    if ($ch === '\\' && $i + 1 < $len) {
                        if ($pendingScriptTag) {
                            $pendingScriptAttrs .= $line[$i + 1];
                        }
                        $i += 2;
                        continue;
                    }
                    if ($ch === '"') {
                        $state = self::STATE_CODE;
                        $regexAllowed = false;
                        $prevWasDot = false;
                    }
                    $i++;
                    continue;
                }

                if ($state === self::STATE_BACKTICK) {
                    $codeLines[$lineNum] = true;
                    if ($ch === '\\' && $i + 1 < $len) {
                        $i += 2;
                        continue;
                    }
                    // Nested `${...}` template expressions in JS/TS (not PHP shell backticks)
                    if ($submode === self::SUBMODE_JS && $ch === '$' && $i + 1 < $len && $line[$i + 1] === '{') {
                        $templateBraceStack[] = 1;
                        $state = self::STATE_CODE;
                        $regexAllowed = true;
                        $prevWasDot = false;
                        $i += 2;
                        continue;
                    }
                    if ($ch === '`') {
                        $state = self::STATE_CODE;
                        $regexAllowed = false;
                        $prevWasDot = false;
                    }
                    $i++;
                    continue;
                }

                if ($state === self::STATE_REGEX) {
                    $codeLines[$lineNum] = true;
                    if ($ch === '\\' && $i + 1 < $len) {
                        $i += 2;
                        continue;
                    }
                    if ($ch === '[' && !$regexInCharClass) {
                        $regexInCharClass = true;
                        $i++;
                        continue;
                    }
                    if ($ch === ']' && $regexInCharClass) {
                        $regexInCharClass = false;
                        $i++;
                        continue;
                    }
                    if ($ch === '/' && !$regexInCharClass) {
                        $state = self::STATE_CODE;
                        $regexAllowed = false;
                        $prevWasDot = false;
                        $i++;
                        continue;
                    }
                    $i++;
                    continue;
                }

                if ($state === self::STATE_BLOCK_COMMENT) {
                    $closePos = strpos($line, '*/', $i);
                    if ($closePos !== false) {
                        if ($activeComment !== null) {
                            $activeComment['lines'][$lineNum] = ($activeComment['lines'][$lineNum] ?? '') . substr($line, $i, $closePos - $i);
                            $activeComment['endLine'] = $lineNum;
                            $comments[] = $activeComment;
                            $activeComment = null;
                        }
                        $state = self::STATE_CODE;
                        $i = $closePos + 2;
                    } else {
                        if ($activeComment !== null) {
                            $activeComment['lines'][$lineNum] = ($activeComment['lines'][$lineNum] ?? '') . substr($line, $i);
                            $activeComment['endLine'] = $lineNum;
                        }
                        $i = $len;
                    }
                    continue;
                }

                if ($state === self::STATE_HTML_COMMENT) {
                    $closePos = strpos($line, '-->', $i);
                    if ($closePos !== false) {
                        if ($activeComment !== null) {
                            $activeComment['lines'][$lineNum] = ($activeComment['lines'][$lineNum] ?? '') . substr($line, $i, $closePos - $i);
                            $activeComment['endLine'] = $lineNum;
                            $comments[] = $activeComment;
                            $activeComment = null;
                        }
                        $state = self::STATE_CODE;
                        $i = $closePos + 3;
                    } else {
                        if ($activeComment !== null) {
                            $activeComment['lines'][$lineNum] = ($activeComment['lines'][$lineNum] ?? '') . substr($line, $i);
                            $activeComment['endLine'] = $lineNum;
                        }
                        $i = $len;
                    }
                    continue;
                }

                if ($state === self::STATE_BLADE_COMMENT) {
                    $closePos = strpos($line, '--}}', $i);
                    if ($closePos !== false) {
                        if ($activeComment !== null) {
                            $activeComment['lines'][$lineNum] = ($activeComment['lines'][$lineNum] ?? '') . substr($line, $i, $closePos - $i);
                            $activeComment['endLine'] = $lineNum;
                            $comments[] = $activeComment;
                            $activeComment = null;
                        }
                        $state = self::STATE_CODE;
                        $i = $closePos + 4;
                    } else {
                        if ($activeComment !== null) {
                            $activeComment['lines'][$lineNum] = ($activeComment['lines'][$lineNum] ?? '') . substr($line, $i);
                            $activeComment['endLine'] = $lineNum;
                        }
                        $i = $len;
                    }
                    continue;
                }

                // --- STATE_CODE ---

                // Skip whitespace without marking code on line
                if ($ch === ' ' || $ch === "\t" || $ch === "\r" || $ch === "\x0B") {
                    if ($pendingScriptTag) {
                        $pendingScriptAttrs .= $ch;
                    }
                    $i++;
                    continue;
                }

                // === MODE_HASH_ONLY (.env, YAML, INI, Dockerfile, conf) ===
                if ($mode === self::MODE_HASH_ONLY) {
                    if ($ch === '#' && $this->isHashOnlyCommentStart($line, $i)) {
                        $comments[] = [
                            'kind' => 'line',
                            'startLine' => $lineNum,
                            'endLine' => $lineNum,
                            'lines' => [$lineNum => substr($line, $i + 1)],
                        ];
                        $i = $len;
                        continue;
                    }

                    if ($ch === "'") {
                        $codeLines[$lineNum] = true;
                        if ($this->isSingleQuoteStringStart($line, $i)) {
                            $state = self::STATE_SINGLE_QUOTE;
                        }
                        $i++;
                        continue;
                    }

                    if ($ch === '"') {
                        $codeLines[$lineNum] = true;
                        $state = self::STATE_DOUBLE_QUOTE;
                        $i++;
                        continue;
                    }

                    $codeLines[$lineNum] = true;
                    $i++;
                    continue;
                }

                // === SUBMODE_MARKUP (HTML / Blade / Vue / PHP outside <?php and <script>) ===
                if ($submode === self::SUBMODE_MARKUP) {
                    // PHP open tags: <?php or <?=
                    if ($ch === '<' && $i + 1 < $len && $line[$i + 1] === '?') {
                        if ($i + 2 < $len && $line[$i + 2] === '=') {
                            $submode = self::SUBMODE_PHP;
                            $inHtmlTag = false;
                            $pendingScriptTag = false;
                            $pendingScriptAttrs = '';
                            $codeLines[$lineNum] = true;
                            $i += 3;
                            continue;
                        }
                        if (
                            $i + 5 <= $len
                            && strtolower(substr($line, $i, 5)) === '<?php'
                            && ($i + 5 === $len || ctype_space($line[$i + 5]))
                        ) {
                            $submode = self::SUBMODE_PHP;
                            $inHtmlTag = false;
                            $pendingScriptTag = false;
                            $pendingScriptAttrs = '';
                            $codeLines[$lineNum] = true;
                            $i += 5;
                            continue;
                        }
                    }

                    // Blade comment: {{-- ... --}}
                    if ($ch === '{' && substr($line, $i, 4) === '{{--') {
                        $activeComment = [
                            'kind' => 'blade',
                            'startLine' => $lineNum,
                            'endLine' => $lineNum,
                            'lines' => [$lineNum => ''],
                        ];
                        $state = self::STATE_BLADE_COMMENT;
                        $i += 4;
                        continue;
                    }

                    // HTML / XML / Vue template comment: <!-- ... -->
                    if ($ch === '<' && substr($line, $i, 4) === '<!--') {
                        $activeComment = [
                            'kind' => 'html',
                            'startLine' => $lineNum,
                            'endLine' => $lineNum,
                            'lines' => [$lineNum => ''],
                        ];
                        $state = self::STATE_HTML_COMMENT;
                        $i += 4;
                        continue;
                    }

                    // Opening <script ...> tag transitions to JS submode once the tag closes with '>'
                    if (
                        !$inHtmlTag
                        && $ch === '<'
                        && $i + 7 <= $len
                        && strtolower(substr($line, $i, 7)) === '<script'
                        && ($i + 7 === $len || ctype_space($line[$i + 7]) || $line[$i + 7] === '>' || $line[$i + 7] === '/')
                    ) {
                        $inHtmlTag = true;
                        $pendingScriptTag = true;
                        $pendingScriptAttrs = '';
                        $codeLines[$lineNum] = true;
                        $i += 7;
                        continue;
                    }

                    // Opening HTML tag (for attribute quote protection only)
                    if (!$inHtmlTag && $ch === '<' && $i + 1 < $len && (ctype_alpha($line[$i + 1]) || $line[$i + 1] === '/')) {
                        $inHtmlTag = true;
                        $codeLines[$lineNum] = true;
                        $i++;
                        continue;
                    }

                    if ($inHtmlTag) {
                        if ($ch === '"') {
                            $codeLines[$lineNum] = true;
                            if ($pendingScriptTag) {
                                $pendingScriptAttrs .= $ch;
                            }
                            $state = self::STATE_DOUBLE_QUOTE;
                            $i++;
                            continue;
                        }
                        if ($ch === "'") {
                            $codeLines[$lineNum] = true;
                            if ($pendingScriptTag) {
                                $pendingScriptAttrs .= $ch;
                            }
                            $state = self::STATE_SINGLE_QUOTE;
                            $i++;
                            continue;
                        }
                        if ($ch === '>') {
                            $inHtmlTag = false;
                            $codeLines[$lineNum] = true;
                            if ($pendingScriptTag) {
                                $attrs = $pendingScriptAttrs;
                                $pendingScriptTag = false;
                                $pendingScriptAttrs = '';
                                $isSelfClosing = str_ends_with(rtrim($attrs), '/');
                                if (!$isSelfClosing && $this->isJsScriptTag($attrs)) {
                                    $submode = self::SUBMODE_JS;
                                    $regexAllowed = true;
                                    $prevWasDot = false;
                                    $templateBraceStack = [];
                                }
                            }
                            $i++;
                            continue;
                        }
                        if ($pendingScriptTag) {
                            $pendingScriptAttrs .= $ch;
                        }
                    }

                    // All other markup text (including backticks, //, /*, #, stray quotes) is plain text
                    $codeLines[$lineNum] = true;
                    $i++;
                    continue;
                }

                // === SUBMODE_PHP ===
                if ($submode === self::SUBMODE_PHP) {
                    // PHP closing tag
                    if ($ch === '?' && $i + 1 < $len && $line[$i + 1] === '>') {
                        $submode = self::SUBMODE_MARKUP;
                        $inHtmlTag = false;
                        $codeLines[$lineNum] = true;
                        $i += 2;
                        continue;
                    }

                    // PHP heredoc / nowdoc: <<<LABEL, <<<'LABEL', <<<"LABEL"
                    if ($ch === '<' && substr($line, $i, 3) === '<<<') {
                        $rest = substr($line, $i);
                        if (preg_match('/^<<<[ \t]*(?:([\'"])([A-Za-z_][A-Za-z0-9_]*)\1|([A-Za-z_][A-Za-z0-9_]*))[ \t]*$/', $rest, $hdMatch) === 1) {
                            $heredocLabel = $hdMatch[2] !== '' ? $hdMatch[2] : $hdMatch[3];
                            $state = self::STATE_HEREDOC;
                            $codeLines[$lineNum] = true;
                            $i = $len;
                            continue;
                        }
                    }

                    // Block comment: /* ... */
                    if ($ch === '/' && $i + 1 < $len && $line[$i + 1] === '*') {
                        $activeComment = [
                            'kind' => 'block',
                            'startLine' => $lineNum,
                            'endLine' => $lineNum,
                            'lines' => [$lineNum => ''],
                        ];
                        $state = self::STATE_BLOCK_COMMENT;
                        $i += 2;
                        continue;
                    }

                    // Line comment: // ... (terminated by PHP close tag inside PHP blocks)
                    if ($ch === '/' && $i + 1 < $len && $line[$i + 1] === '/') {
                        $bodyStart = $i + 2;
                        $phpClose = strpos($line, '?>', $bodyStart);
                        if ($phpClose !== false) {
                            $comments[] = [
                                'kind' => 'line',
                                'startLine' => $lineNum,
                                'endLine' => $lineNum,
                                'lines' => [$lineNum => substr($line, $bodyStart, $phpClose - $bodyStart)],
                            ];
                            $submode = self::SUBMODE_MARKUP;
                            $inHtmlTag = false;
                            $codeLines[$lineNum] = true;
                            $i = $phpClose + 2;
                            continue;
                        }

                        $comments[] = [
                            'kind' => 'line',
                            'startLine' => $lineNum,
                            'endLine' => $lineNum,
                            'lines' => [$lineNum => substr($line, $bodyStart)],
                        ];
                        $i = $len;
                        continue;
                    }

                    // Hash line comment: # ... (ignore PHP 8 #[Attribute])
                    if ($ch === '#' && $this->isHashCommentStart($line, $i, $len)) {
                        $bodyStart = $i + 1;
                        $phpClose = strpos($line, '?>', $bodyStart);
                        if ($phpClose !== false) {
                            $comments[] = [
                                'kind' => 'line',
                                'startLine' => $lineNum,
                                'endLine' => $lineNum,
                                'lines' => [$lineNum => substr($line, $bodyStart, $phpClose - $bodyStart)],
                            ];
                            $submode = self::SUBMODE_MARKUP;
                            $inHtmlTag = false;
                            $codeLines[$lineNum] = true;
                            $i = $phpClose + 2;
                            continue;
                        }

                        $comments[] = [
                            'kind' => 'line',
                            'startLine' => $lineNum,
                            'endLine' => $lineNum,
                            'lines' => [$lineNum => substr($line, $bodyStart)],
                        ];
                        $i = $len;
                        continue;
                    }

                    if ($ch === "'") {
                        $codeLines[$lineNum] = true;
                        if ($this->isSingleQuoteStringStart($line, $i)) {
                            $state = self::STATE_SINGLE_QUOTE;
                        }
                        $i++;
                        continue;
                    }

                    if ($ch === '"') {
                        $codeLines[$lineNum] = true;
                        $state = self::STATE_DOUBLE_QUOTE;
                        $i++;
                        continue;
                    }

                    if ($ch === '`') {
                        $codeLines[$lineNum] = true;
                        $state = self::STATE_BACKTICK;
                        $i++;
                        continue;
                    }

                    $codeLines[$lineNum] = true;
                    $i++;
                    continue;
                }

                // === SUBMODE_JS (JS / TS / embedded <script> / generic fallback) ===

                // Inside embedded <script> in markup/PHP, exit JS submode on </script>
                if (
                    ($mode === self::MODE_MARKUP || $mode === self::MODE_PHP)
                    && $ch === '<'
                    && $i + 8 <= $len
                    && strtolower(substr($line, $i, 8)) === '</script'
                    && ($i + 8 === $len || ctype_space($line[$i + 8]) || $line[$i + 8] === '>')
                ) {
                    $closeGt = strpos($line, '>', $i + 8);
                    $submode = self::SUBMODE_MARKUP;
                    $inHtmlTag = false;
                    $templateBraceStack = [];
                    $codeLines[$lineNum] = true;
                    $i = $closeGt !== false ? ($closeGt + 1) : $len;
                    continue;
                }

                // Block comment: /* ... */
                if ($ch === '/' && $i + 1 < $len && $line[$i + 1] === '*') {
                    $activeComment = [
                        'kind' => 'block',
                        'startLine' => $lineNum,
                        'endLine' => $lineNum,
                        'lines' => [$lineNum => ''],
                    ];
                    $state = self::STATE_BLOCK_COMMENT;
                    $i += 2;
                    continue;
                }

                // Line comment: // ... (terminated by </script> when inside embedded <script>)
                if ($ch === '/' && $i + 1 < $len && $line[$i + 1] === '/') {
                    $bodyStart = $i + 2;
                    if ($mode === self::MODE_MARKUP || $mode === self::MODE_PHP) {
                        $scriptClose = stripos($line, '</script', $bodyStart);
                        if ($scriptClose !== false) {
                            $comments[] = [
                                'kind' => 'line',
                                'startLine' => $lineNum,
                                'endLine' => $lineNum,
                                'lines' => [$lineNum => substr($line, $bodyStart, $scriptClose - $bodyStart)],
                            ];
                            $closeGt = strpos($line, '>', $scriptClose + 8);
                            $submode = self::SUBMODE_MARKUP;
                            $inHtmlTag = false;
                            $templateBraceStack = [];
                            $codeLines[$lineNum] = true;
                            $i = $closeGt !== false ? ($closeGt + 1) : $len;
                            continue;
                        }
                    }

                    $comments[] = [
                        'kind' => 'line',
                        'startLine' => $lineNum,
                        'endLine' => $lineNum,
                        'lines' => [$lineNum => substr($line, $bodyStart)],
                    ];
                    $i = $len;
                    continue;
                }

                // In MODE_GENERIC only (unknown language), still allow # comments & PHP heredocs
                if ($mode === self::MODE_GENERIC) {
                    if ($ch === '#' && $this->isHashCommentStart($line, $i, $len)) {
                        $comments[] = [
                            'kind' => 'line',
                            'startLine' => $lineNum,
                            'endLine' => $lineNum,
                            'lines' => [$lineNum => substr($line, $i + 1)],
                        ];
                        $i = $len;
                        continue;
                    }
                    if ($ch === '<' && substr($line, $i, 3) === '<<<') {
                        $rest = substr($line, $i);
                        if (preg_match('/^<<<[ \t]*(?:([\'"])([A-Za-z_][A-Za-z0-9_]*)\1|([A-Za-z_][A-Za-z0-9_]*))[ \t]*$/', $rest, $hdMatch) === 1) {
                            $heredocLabel = $hdMatch[2] !== '' ? $hdMatch[2] : $hdMatch[3];
                            $state = self::STATE_HEREDOC;
                            $codeLines[$lineNum] = true;
                            $i = $len;
                            continue;
                        }
                    }
                }

                // Regex literal vs division operator
                if ($ch === '/') {
                    $codeLines[$lineNum] = true;
                    if ($regexAllowed) {
                        $state = self::STATE_REGEX;
                        $regexInCharClass = false;
                        $prevWasDot = false;
                    } else {
                        $regexAllowed = true;
                        $prevWasDot = false;
                    }
                    $i++;
                    continue;
                }

                // Track nested braces inside JS template `${...}` expressions
                if ($ch === '{') {
                    $codeLines[$lineNum] = true;
                    if ($templateBraceStack !== []) {
                        $templateBraceStack[count($templateBraceStack) - 1]++;
                    }
                    $regexAllowed = true;
                    $prevWasDot = false;
                    $i++;
                    continue;
                }

                if ($ch === '}') {
                    $codeLines[$lineNum] = true;
                    if ($templateBraceStack !== []) {
                        $topIdx = count($templateBraceStack) - 1;
                        $templateBraceStack[$topIdx]--;
                        if ($templateBraceStack[$topIdx] === 0) {
                            array_pop($templateBraceStack);
                            $state = self::STATE_BACKTICK;
                            $i++;
                            continue;
                        }
                    }
                    $regexAllowed = true;
                    $prevWasDot = false;
                    $i++;
                    continue;
                }

                // Single-quoted string literal
                if ($ch === "'") {
                    $codeLines[$lineNum] = true;
                    $prevWasDot = false;
                    if ($this->isSingleQuoteStringStart($line, $i)) {
                        $state = self::STATE_SINGLE_QUOTE;
                    }
                    $i++;
                    continue;
                }

                // Double-quoted string literal
                if ($ch === '"') {
                    $codeLines[$lineNum] = true;
                    $prevWasDot = false;
                    $state = self::STATE_DOUBLE_QUOTE;
                    $i++;
                    continue;
                }

                // JS/TS template literal backtick
                if ($ch === '`') {
                    $codeLines[$lineNum] = true;
                    $prevWasDot = false;
                    $state = self::STATE_BACKTICK;
                    $i++;
                    continue;
                }

                // Identifiers & keywords (for regex-preceding keyword detection)
                if (ctype_alpha($ch) || $ch === '_' || $ch === '$') {
                    $start = $i;
                    $i++;
                    while ($i < $len && (ctype_alnum($line[$i]) || $line[$i] === '_' || $line[$i] === '$')) {
                        $i++;
                    }
                    $ident = substr($line, $start, $i - $start);
                    $codeLines[$lineNum] = true;
                    $regexAllowed = !$prevWasDot && isset(self::REGEX_PRECEDING_KEYWORDS[$ident]);
                    $prevWasDot = false;
                    continue;
                }

                // Numeric literals
                if (ctype_digit($ch)) {
                    $i++;
                    while ($i < $len && (ctype_alnum($line[$i]) || $line[$i] === '_' || $line[$i] === '.')) {
                        $i++;
                    }
                    $codeLines[$lineNum] = true;
                    $regexAllowed = false;
                    $prevWasDot = false;
                    continue;
                }

                // ++ / -- keep prefix vs postfix regex allowance
                if (($ch === '+' || $ch === '-') && $i + 1 < $len && $line[$i + 1] === $ch) {
                    $codeLines[$lineNum] = true;
                    $prevWasDot = false;
                    $i += 2;
                    continue;
                }

                if ($ch === '.') {
                    $codeLines[$lineNum] = true;
                    $regexAllowed = false;
                    $prevWasDot = true;
                    $i++;
                    continue;
                }

                if ($ch === ')' || $ch === ']') {
                    $codeLines[$lineNum] = true;
                    $regexAllowed = false;
                    $prevWasDot = false;
                    $i++;
                    continue;
                }

                if (str_contains('([,;:?=!&|^~+-*%<>', $ch)) {
                    $codeLines[$lineNum] = true;
                    $regexAllowed = true;
                    $prevWasDot = false;
                    $i++;
                    continue;
                }

                // Regular non-whitespace code token
                $codeLines[$lineNum] = true;
                $regexAllowed = false;
                $prevWasDot = false;
                $i++;
            }

            // Regex literals never span newlines
            if ($state === self::STATE_REGEX) {
                $state = self::STATE_CODE;
                $regexInCharClass = false;
            }

            // Outside PHP blocks, single/double quoted strings do not span unescaped newlines
            if ($submode !== self::SUBMODE_PHP && ($state === self::STATE_SINGLE_QUOTE || $state === self::STATE_DOUBLE_QUOTE)) {
                if (!$this->endsWithUnescapedBackslash($line)) {
                    $state = self::STATE_CODE;
                }
            }
        }

        // Flush any unclosed multiline comment at EOF
        if ($activeComment !== null) {
            $comments[] = $activeComment;
        }

        return [
            'comments' => $comments,
            'codeLines' => $codeLines,
        ];
    }

    private function isJsScriptTag(string $attrs): bool
    {
        if (preg_match('/\btype\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))/i', $attrs, $m) === 1) {
            $type = strtolower(trim(($m[1] !== '' ? $m[1] : ($m[2] !== '' ? $m[2] : ($m[3] ?? '')))));
            if ($type !== '' && in_array($type, self::NON_JS_SCRIPT_TYPES, true)) {
                return false;
            }
        }

        return true;
    }

    private function isHashOnlyCommentStart(string $line, int $pos): bool
    {
        if ($pos === 0) {
            return true;
        }

        $prev = $line[$pos - 1];

        return $prev === ' ' || $prev === "\t";
    }

    private function isHashCommentStart(string $line, int $pos, int $len): bool
    {
        // PHP 8 attribute #[...]
        if ($pos + 1 < $len && $line[$pos + 1] === '[') {
            return false;
        }

        if ($pos === 0) {
            return true;
        }

        $prev = $line[$pos - 1];

        return $prev === ' ' || $prev === "\t" || $prev === ';' || $prev === '{' || $prev === '}' || $prev === ')';
    }

    private function isSingleQuoteStringStart(string $line, int $pos): bool
    {
        if ($pos === 0) {
            return true;
        }

        $prev = $line[$pos - 1];
        if (!ctype_alnum($prev) && $prev !== '_') {
            return true;
        }

        // Allow PHP binary string prefix b'...' / B'...' when standalone
        if (($prev === 'b' || $prev === 'B') && ($pos === 1 || (!ctype_alnum($line[$pos - 2]) && $line[$pos - 2] !== '_'))) {
            return true;
        }

        return false;
    }

    private function endsWithUnescapedBackslash(string $line): bool
    {
        $count = 0;
        for ($j = strlen($line) - 1; $j >= 0 && $line[$j] === '\\'; $j--) {
            $count++;
        }

        return ($count % 2) === 1;
    }

    /**
     * Parses the tail after `sentinel-ignore*`: optional `:`, optional rule IDs, and optional `-- reason`.
     *
     * Rules:
     * - Truly empty rule spec (`// sentinel-ignore` or `// sentinel-ignore -- reason`) => `['*']`.
     * - Explicit sole wildcard (`*` or `all` as the ENTIRE rule spec before `--`) => `['*']`.
     * - Non-empty rule spec must contain valid uppercase rule IDs (`[A-Z][A-Z0-9_]{2,}`), or comma-delimited `*`.
     * - Stops immediately upon encountering lowercase prose, `all` followed by prose (`All, this is safe`),
     *   or malformed tokens so English words NEVER escalate to `['*']`.
     * - Non-empty invalid/typo rule spec (e.g. `php-xss-output`, `PHP_XSS--reason`) returns `[]` (no suppression).
     *
     * @return array{rules: list<string>, reason: ?string}
     */
    private function parseDirectiveTail(string $tail): array
    {
        $tail = trim($tail);
        if ($tail === '') {
            return ['rules' => ['*'], 'reason' => null];
        }

        // Strip leading colon if present (supports both `: RULE` and `RULE`)
        if (str_starts_with($tail, ':')) {
            $tail = trim(substr($tail, 1));
        }

        $reason = null;
        if (str_starts_with($tail, '--')) {
            $reason = trim(substr($tail, 2));
            $rulePart = '';
        } elseif (preg_match('/^(.*?)\s+--(?:\s+(.*)|$)/', $tail, $m) === 1) {
            $rulePart = trim($m[1]);
            $reason = isset($m[2]) ? trim($m[2]) : '';
        } else {
            $rulePart = $tail;
        }

        if ($reason === '') {
            $reason = null;
        }

        if ($rulePart === '' || $rulePart === '*' || strtolower($rulePart) === 'all') {
            return ['rules' => ['*'], 'reason' => $reason];
        }

        $pos = 0;
        $len = strlen($rulePart);
        $rules = [];
        $hadComma = false;

        while ($pos < $len) {
            while ($pos < $len && ctype_space($rulePart[$pos])) {
                $pos++;
            }
            if ($pos >= $len) {
                break;
            }

            $start = $pos;
            while ($pos < $len && !ctype_space($rulePart[$pos]) && $rulePart[$pos] !== ',') {
                $pos++;
            }
            $token = substr($rulePart, $start, $pos - $start);
            if ($token === '') {
                break;
            }

            $afterToken = $pos;
            while ($afterToken < $len && ctype_space($rulePart[$afterToken])) {
                $afterToken++;
            }
            $followedByComma = ($afterToken < $len && $rulePart[$afterToken] === ',');

            if ($token === '*') {
                if ($rules === [] || $hadComma || $followedByComma) {
                    $rules[] = '*';
                } else {
                    break;
                }
            } elseif (strtolower($token) === 'all') {
                // `all` is ONLY accepted as a wildcard when it is the ENTIRE rule spec before `--`
                // (never in phrases like "All, this is safe" or "PHP_XSS because all input is safe").
                break;
            } elseif (preg_match('/^[A-Z][A-Z0-9_]{2,}$/', $token) === 1) {
                $rules[] = $token;
            } else {
                // Stop immediately on lowercase prose, typos (e.g. php-xss-output), or malformed tokens (PHP_XSS--reason)
                break;
            }

            if ($followedByComma) {
                $pos = $afterToken + 1;
                $hadComma = true;
            } else {
                $hadComma = false;
            }
        }

        return [
            'rules' => array_values(array_unique($rules)),
            'reason' => $reason,
        ];
    }

    /**
     * @param array<int, list<string>> $lineRules
     * @param array<int, array<string, ?string>> $lineReasons
     * @param list<string> $rules
     */
    private function recordLineRules(array &$lineRules, array &$lineReasons, int $line, array $rules, ?string $reason): void
    {
        if ($rules === []) {
            return;
        }

        $existing = $lineRules[$line] ?? [];
        foreach ($rules as $ruleId) {
            if (!in_array($ruleId, $existing, true)) {
                $existing[] = $ruleId;
            }
            if (!isset($lineReasons[$line][$ruleId]) || $reason !== null) {
                $lineReasons[$line][$ruleId] = $reason;
            }
        }
        $lineRules[$line] = $existing;
    }
}
