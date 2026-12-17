<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpTaintAnalyzer;

final class SecretHardcodedCredentialRule extends AbstractRule
{
    /** @var array<string, array{label: string, regex: string, severity: string}> */
    private const PATTERNS = [
        'private_key' => [
            'label' => 'Private cryptographic key block',
            'regex' => '/-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/',
            'severity' => Severity::CRITICAL,
        ],
        'aws_access_key' => [
            'label' => 'AWS Access Key ID',
            'regex' => '/\b(AKIA|ASIA)[0-9A-Z]{16}\b/',
            'severity' => Severity::CRITICAL,
        ],
        'github_token' => [
            'label' => 'GitHub personal/OAuth access token',
            'regex' => '/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/',
            'severity' => Severity::CRITICAL,
        ],
        'stripe_live_key' => [
            'label' => 'Stripe live secret/restricted key',
            'regex' => '/\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/',
            'severity' => Severity::CRITICAL,
        ],
        'webhook_secret' => [
            'label' => 'Hardcoded webhook signing secret (whsec_)',
            'regex' => '/\bwhsec_[0-9a-zA-Z]{16,}\b/',
            'severity' => Severity::HIGH,
        ],
        'slack_token' => [
            'label' => 'Slack API token',
            'regex' => '/\bxox[baprs]-[0-9A-Za-z-]{18,}\b/',
            'severity' => Severity::CRITICAL,
        ],
        'google_api_key' => [
            'label' => 'Google API key',
            'regex' => '/\bAIza[0-9A-Za-z\-_]{35}\b/',
            'severity' => Severity::HIGH,
        ],
        'jwt_token' => [
            'label' => 'Hardcoded JWT bearer token',
            'regex' => '/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/',
            'severity' => Severity::HIGH,
        ],
        'hardcoded_backdoor_comparison' => [
            'label' => 'Hardcoded backdoor password or secret comparison',
            'regex' => '/(?:\$(?:password|passwd|pwd|pass|secret|api_?key|admin_?pass)\s*===?\s*[\'"]([^\'\"\r\n]{4,120})[\'"]|[\'"]([^\'\"\r\n]{4,120})[\'"]\s*===?\s*\$(?:password|passwd|pwd|pass|secret))/i',
            'severity' => Severity::CRITICAL,
        ],
        'hardcoded_assignment' => [
            'label' => 'Hardcoded secret or password literal',
            'regex' => '/(?:(?<![?&])[\'"]?(?:api_?key|api_?secret|secret_?key|jwt_?secret|jwt_?signing_?secret|signing_?secret|webhook_?secret|access_?token|auth_?token|private_?key|db_?password|admin_?password|root_?password|master_?password|client_?secret|stripe_?secret|encryption_?key)[\'"]?\s*(?:=>|=|:)\s*([\'"])((?:(?!\1)[^\r\n]){8,120})\1)/i',
            'severity' => Severity::HIGH,
        ],
    ];

    public function id(): string
    {
        return 'SECRET_HARDCODED_CREDENTIAL';
    }

    public function title(): string
    {
        return 'Hardcoded credential, API key, backdoor password, or private key';
    }

    public function description(): string
    {
        return 'Scans source code, Vue components, compiled JS/HTML bundles, and live pages for hardcoded API keys, webhook secrets, backdoor passwords, private keys, JWTs, and secret literals.';
    }

    public function category(): Category
    {
        return Category::secretsConfig();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::critical();
    }

    public function cwe(): ?string
    {
        return 'CWE-798';
    }

    public function owasp(): ?string
    {
        return 'A07:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->isLive()) {
            return true;
        }

        if ($target->language === 'env' || $target->isLaravelRuntime()) {
            return false;
        }

        return in_array($target->language, ['php', 'blade', 'vue', 'html', 'javascript', 'typescript', 'json', 'yaml', 'ini', 'config'], true);
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $findings = [];
        $content = $target->content;
        $seenLineTypes = [];

        foreach (self::PATTERNS as $type => $spec) {
            if (!preg_match_all($spec['regex'], $content, $matches, PREG_OFFSET_CAPTURE)) {
                continue;
            }

            foreach ($matches[0] as $idx => $fullMatch) {
                $rawMatch = $fullMatch[0];
                $offset = (int) $fullMatch[1];

                if ($type === 'hardcoded_assignment' || $type === 'hardcoded_backdoor_comparison') {
                    if ($type === 'hardcoded_assignment') {
                        $rawCapturedVal = $matches[2][$idx][0] ?? '';
                    } else {
                        $rawCapturedVal = ($matches[1][$idx][0] ?? '') !== '' ? $matches[1][$idx][0] : ($matches[2][$idx][0] ?? '');
                    }
                    if ($this->isPhpVariableSyntaxLiteral($rawCapturedVal)) {
                        continue;
                    }
                    $capturedVal = strtolower($rawCapturedVal);
                    if ($this->isPlaceholder($capturedVal)) {
                        continue;
                    }
                    if (str_contains($capturedVal, 'env(') || str_contains($capturedVal, 'process.env') || str_contains($capturedVal, 'import.meta')) {
                        continue;
                    }
                }

                $line = $target->lineFromOffset($offset);
                $dedupKey = $line . '|' . $type;
                if (isset($seenLineTypes[$dedupKey])) {
                    continue;
                }
                $seenLineTypes[$dedupKey] = true;

                $contextLabel = $target->isLive()
                    ? 'live web response'
                    : ($target->type->value === 'compiled-asset' ? 'compiled static bundle' : 'source file');

                $findings[] = $this->finding(
                    $target,
                    sprintf('Detected %s embedded in %s.', $spec['label'], $contextLabel),
                    'Revoke and rotate the exposed credential immediately. Move secrets to server-side environment variables or a secret manager and never bundle them into client-side assets.',
                    $line,
                    $this->redact($rawMatch),
                    Severity::from($spec['severity']),
                    null,
                    [
                        'secret_type' => $type,
                    ],
                );
            }
        }

        // Also inspect obfuscated JS/TS/Vue/<script> string expressions (String.fromCharCode, Buffer.from, atob, .reverse().join(), inline concat)
        $scriptBlocks = $this->extractJsBlocks($target, $context);
        foreach ($scriptBlocks as [$script, $lineOffset]) {
            if ($script === '') {
                continue;
            }
            $jsInfo = $context->jsAnalyzer->analyze($script, $lineOffset);
            $decodedEntries = $jsInfo['decodedSecrets'];

            // Also decode spread-array String.fromCharCode(...[...]) which JsAnalyzer may not match directly
            if (preg_match_all('/String\.fromCharCode\s*\(\s*\.\.\.\s*\[\s*([0-9,\s]+)\s*\]\s*\)/', $script, $fcMatches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                foreach ($fcMatches as $m) {
                    $decoded = $this->decodeCharCodes($m[1][0]);
                    if ($decoded !== null) {
                        $ln = substr_count(substr($script, 0, (int) $m[0][1]), "\n") + 1 + $lineOffset;
                        $decodedEntries[] = ['line' => $ln, 'decoded' => $decoded, 'raw' => $m[0][0]];
                    }
                }
            }

            foreach ($decodedEntries as $entry) {
                $decoded = $entry['decoded'];
                $line = $entry['line'];
                $matchedProvider = false;

                foreach (self::PATTERNS as $type => $spec) {
                    if ($type === 'hardcoded_assignment' || $type === 'hardcoded_backdoor_comparison') {
                        continue;
                    }
                    if (preg_match($spec['regex'], $decoded) === 1) {
                        $matchedProvider = true;
                        $dedupKey = $line . '|' . $type;
                        if (!isset($seenLineTypes[$dedupKey])) {
                            $seenLineTypes[$dedupKey] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('Detected obfuscated/encoded %s assembled via string concatenation, atob(), Buffer.from(), String.fromCharCode(), or array join/reverse in frontend code.', $spec['label']),
                                'Revoke and rotate the exposed credential immediately. Obfuscation (splitting, encoding, reversing, or char-code assembly) does not protect secrets shipped to the browser.',
                                $line,
                                $this->redact($decoded),
                                Severity::from($spec['severity']),
                                null,
                                ['secret_type' => $type, 'obfuscated' => true],
                            );
                        }
                        break;
                    }
                }

                // Also catch obfuscated secret literals assigned to secret-named variables/object properties/TS typed vars (with strict anti-FP guards)
                $lineContext = (string) ($target->lineAt($line) ?? $entry['raw']);
                $keyContextRegex = '/[\'"]?\b(?:api_?key|api_?secret|secret_?key|jwt_?secret|jwt_?signing_?secret|signing_?secret|webhook_?secret|access_?token|auth_?token|private_?key|db_?password|admin_?password|root_?password|master_?password|client_?secret|stripe_?secret|encryption_?key)\b[\'"]?\s*(?::\s*[A-Za-z0-9_<>\[\]|&?]+\s*=|[=:])/i';
                if (
                    !$matchedProvider
                    && (preg_match($keyContextRegex, $lineContext) === 1 || preg_match($keyContextRegex, $entry['raw']) === 1)
                    && $this->looksLikeObfuscatedSecretValue($decoded)
                ) {
                    $dedupKey = $line . '|hardcoded_assignment';
                    if (!isset($seenLineTypes[$dedupKey])) {
                        $seenLineTypes[$dedupKey] = true;
                        $findings[] = $this->finding(
                            $target,
                            'Detected obfuscated/encoded hardcoded secret literal assembled via encoding, char-codes, or string manipulation in frontend code.',
                            'Revoke and rotate the exposed secret immediately. Never embed credentials in client-side code; load them server-side from environment variables or a secret manager.',
                            $line,
                            $this->redact($decoded),
                            Severity::high(),
                            null,
                            ['secret_type' => 'hardcoded_assignment', 'obfuscated' => true],
                        );
                    }
                }
            }
        }

        // Inspect PHP AST for hardcoded database passwords in new PDO(..., ..., 'pass'), new mysqli(..., ..., 'pass'), mysqli_connect(..., ..., 'pass')
        if ($target->language === 'php' && $target->isFile() && !$this->isTestOrFixturePath($target->relativePath)) {
            $this->analyzePhpDbConnectionPasswords($target, $context, $seenLineTypes, $findings);
        }

        return $findings;
    }

    /**
     * @param array<string, bool> $seenLineTypes
     * @param list<\SentinelAudit\Core\Finding> $findings
     */
    private function analyzePhpDbConnectionPasswords(
        ScanTarget $target,
        ScanContext $context,
        array &$seenLineTypes,
        array &$findings
    ): void {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return;
        }

        $finder = new NodeFinder();

        foreach ($finder->findInstanceOf($ast, New_::class) as $newNode) {
            if (!$newNode->class instanceof Name) {
                continue;
            }
            $cls = strtolower($newNode->class->getLast());
            if (!in_array($cls, ['pdo', 'mysqli'], true)) {
                continue;
            }
            $args = PhpTaintAnalyzer::safeArgs($newNode);
            $passArg = PhpTaintAnalyzer::resolveNamedArg($args, 2, 'password', 'passwd');
            if ($passArg === null || !$passArg->value instanceof String_) {
                continue;
            }
            $passVal = $passArg->value->value;
            if (!$this->isHardcodedDbPasswordLiteral($passVal)) {
                continue;
            }
            $line = $newNode->getStartLine();
            $dedupKey = $line . '|hardcoded_db_password';
            if (isset($seenLineTypes[$dedupKey])) {
                continue;
            }
            $seenLineTypes[$dedupKey] = true;

            $findings[] = $this->finding(
                $target,
                sprintf('Detected hardcoded database password literal passed to new %s().', $newNode->class->getLast()),
                'Load database credentials from environment variables (e.g. $_ENV / getenv() / Laravel config/database.php) instead of hardcoding passwords in source code.',
                $line,
                sprintf('new %s(..., ..., %s)', $newNode->class->getLast(), $this->redact($passVal)),
                Severity::high(),
                null,
                ['secret_type' => 'hardcoded_db_password'],
            );
        }

        foreach ($finder->findInstanceOf($ast, FuncCall::class) as $call) {
            if (!$call->name instanceof Name) {
                continue;
            }
            $fn = strtolower($call->name->toString());
            if (!in_array($fn, ['mysqli_connect', 'mysql_connect'], true)) {
                continue;
            }
            $args = PhpTaintAnalyzer::safeArgs($call);
            $passArg = PhpTaintAnalyzer::resolveNamedArg($args, 2, 'password', 'passwd');
            if ($passArg === null || !$passArg->value instanceof String_) {
                continue;
            }
            $passVal = $passArg->value->value;
            if (!$this->isHardcodedDbPasswordLiteral($passVal)) {
                continue;
            }
            $line = $call->getStartLine();
            $dedupKey = $line . '|hardcoded_db_password';
            if (isset($seenLineTypes[$dedupKey])) {
                continue;
            }
            $seenLineTypes[$dedupKey] = true;

            $findings[] = $this->finding(
                $target,
                sprintf('Detected hardcoded database password literal passed to %s().', $fn),
                'Load database credentials from environment variables (e.g. $_ENV / getenv() / Laravel config/database.php) instead of hardcoding passwords in source code.',
                $line,
                sprintf('%s(..., ..., %s)', $fn, $this->redact($passVal)),
                Severity::high(),
                null,
                ['secret_type' => 'hardcoded_db_password'],
            );
        }
    }

    private function isPhpVariableSyntaxLiteral(string $value): bool
    {
        $trimmed = trim($value);
        if ($trimmed === '') {
            return false;
        }
        if (str_starts_with($trimmed, '{$') || str_starts_with($trimmed, '${')) {
            return true;
        }

        return preg_match('/^\$[a-zA-Z_][a-zA-Z0-9_]*(?:->[a-zA-Z_][a-zA-Z0-9_]*|\[\s*[\'"]?[a-zA-Z0-9_]+[\'"]?\s*\])*$/', $trimmed) === 1;
    }

    private function isTestOrFixturePath(string $relativePath): bool
    {
        $norm = ltrim(str_replace('\\', '/', $relativePath), './');

        return preg_match('#(?:^|/)(?:tests?|fixtures?)/#i', $norm) === 1;
    }

    private function isHardcodedDbPasswordLiteral(string $value): bool
    {
        if (strlen($value) < 3) {
            return false;
        }
        if ($this->isPhpVariableSyntaxLiteral($value)) {
            return false;
        }
        $lower = strtolower(trim($value));
        if ($lower === '' || preg_match('/^[x*._-]+$/', $lower) === 1) {
            return false;
        }

        $placeholders = [
            'changeme', 'change_me', 'change-me',
            'your_password', 'your-password', 'your_pass', 'your-pass',
            'your_db_password', 'your-db-password', 'placeholder',
            'example', 'replace_me', 'replace-me', 'todo', 'fixme',
            'insert_password', 'password_here', 'enter_password', '<password>',
        ];
        foreach ($placeholders as $needle) {
            if (str_contains($lower, $needle)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @return list<array{0: string, 1: int}>
     */
    private function extractJsBlocks(ScanTarget $target, ScanContext $context): array
    {
        if (in_array($target->language, ['javascript', 'typescript'], true)) {
            return [[$target->content, 0]];
        }

        if ($target->language === 'vue') {
            $doc = $context->vueParser->parse($target->content);

            return $doc->script !== null ? [[$doc->script, $doc->scriptStartLine - 1]] : [];
        }

        if (in_array($target->language, ['html', 'blade', 'php'], true) && stripos($target->content, '<script') !== false) {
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

        return [];
    }

    private function decodeCharCodes(string $csv): ?string
    {
        $nums = array_filter(array_map('trim', explode(',', $csv)), static fn (string $s): bool => $s !== '');
        if ($nums === []) {
            return null;
        }
        $out = '';
        foreach ($nums as $n) {
            if (!ctype_digit($n)) {
                return null;
            }
            $code = (int) $n;
            if ($code < 9 || $code > 126) {
                return null;
            }
            $out .= chr($code);
        }

        return $out;
    }

    private function looksLikeObfuscatedSecretValue(string $decoded): bool
    {
        $len = strlen($decoded);
        if ($len < 10 || $len > 120) {
            return false;
        }
        if (preg_match('/\s/', $decoded) === 1) {
            return false;
        }
        $lower = strtolower($decoded);
        if ($this->isPlaceholder($lower)) {
            return false;
        }
        if (
            str_contains($lower, 'env(')
            || str_contains($lower, 'process.env')
            || str_contains($lower, 'import.meta')
            || str_starts_with($decoded, '/')
            || str_starts_with($lower, 'http://')
            || str_starts_with($lower, 'https://')
        ) {
            return false;
        }
        // Exclude plain lowercase/snake/kebab identifiers or header names (e.g. 'auth_token', 'x-api-key', 'jwt_secret')
        if (preg_match('/^[a-z]+(?:[_.-][a-z]+)*$/', $decoded) === 1) {
            return false;
        }
        // Require at least one digit OR mixed case to avoid flagging simple label/key strings
        $hasDigit = preg_match('/\d/', $decoded) === 1;
        $hasMixedCase = preg_match('/[a-z]/', $decoded) === 1 && preg_match('/[A-Z]/', $decoded) === 1;

        return $hasDigit || $hasMixedCase;
    }

    private function isPlaceholder(string $value): bool
    {
        if ($value === '' || preg_match('/^[x*._-]+$/', $value) === 1) {
            return true;
        }

        // Ignore Laravel/framework dotted config key lookups (e.g. 'jwt.secret', 'database.connections.')
        if (preg_match('/^[a-z][a-z0-9_]*(?:\.[a-z0-9_*]+)+\.?$/', $value) === 1) {
            return true;
        }

        // Ignore Laravel validation rule strings (both single-token like 'required'/'nullable'/'confirmed' and pipe-delimited like 'required|string|min:8')
        if (preg_match('/^(?:required|nullable|confirmed|sometimes|present|filled|string|boolean|integer|numeric|email|url|alpha|alpha_num|alpha_dash|uuid|ulid|array|file|image|accepted|declined|prohibited|exclude|distinct|bail|min:\d+|max:\d+)(?:\|[a-z0-9_:,.-]+)*$/', $value) === 1) {
            return true;
        }

        // Ignore filesystem paths to key/cert/config files (e.g. '*.key', '*.pem', '*.crt', 'storage/...', '/etc/...')
        if (
            preg_match('/\.(?:key|pem|crt|cer|der|p12|pfx|pub|jks|keystore)$/', $value) === 1
            || preg_match('#^(?:/etc/|/var/|/usr/|/opt/|/srv/|/tmp/|/home/|/root/|storage/|app/|config/|resources/|bootstrap/|certs/|keys/|\./|\.\./)#', $value) === 1
        ) {
            return true;
        }

        // Ignore multi-word UI sentences / help messages containing spaces (e.g. 'Enter your API key')
        if (
            str_contains($value, ' ')
            && preg_match('/^(?:bearer|basic|token)\s+\S+$/i', $value) !== 1
            && preg_match('/^[a-z][a-z0-9,\'"().:!?\-\/]*(?:\s+[a-z0-9,\'"().:!?\-\/]+)+$/', $value) === 1
        ) {
            return true;
        }

        $placeholders = ['your_', 'your-', 'example', 'placeholder', 'changeme', 'dummy', 'fake', 'sample', 'todo', 'replace'];
        foreach ($placeholders as $needle) {
            if (str_contains($value, $needle)) {
                return true;
            }
        }

        return false;
    }

    private function redact(string $match): string
    {
        $clean = trim($match);
        $len = strlen($clean);
        if ($len <= 12) {
            return substr($clean, 0, 4) . '****';
        }

        return substr($clean, 0, 8) . '...' . str_repeat('*', 8) . substr($clean, -4);
    }
}
