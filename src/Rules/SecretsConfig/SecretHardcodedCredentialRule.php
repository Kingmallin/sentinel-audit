<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class SecretHardcodedCredentialRule extends AbstractRule
{
    /** @var array<string, array{label: string, regex: string, severity: Severity}> */
    private const PATTERNS = [
        'private_key' => [
            'label' => 'Private cryptographic key block',
            'regex' => '/-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/',
            'severity' => Severity::Critical,
        ],
        'aws_access_key' => [
            'label' => 'AWS Access Key ID',
            'regex' => '/\b(AKIA|ASIA)[0-9A-Z]{16}\b/',
            'severity' => Severity::Critical,
        ],
        'github_token' => [
            'label' => 'GitHub personal/OAuth access token',
            'regex' => '/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/',
            'severity' => Severity::Critical,
        ],
        'stripe_live_key' => [
            'label' => 'Stripe live secret/restricted key',
            'regex' => '/\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/',
            'severity' => Severity::Critical,
        ],
        'webhook_secret' => [
            'label' => 'Hardcoded webhook signing secret (whsec_)',
            'regex' => '/\bwhsec_[0-9a-zA-Z]{16,}\b/',
            'severity' => Severity::High,
        ],
        'slack_token' => [
            'label' => 'Slack API token',
            'regex' => '/\bxox[baprs]-[0-9A-Za-z-]{18,}\b/',
            'severity' => Severity::Critical,
        ],
        'google_api_key' => [
            'label' => 'Google API key',
            'regex' => '/\bAIza[0-9A-Za-z\-_]{35}\b/',
            'severity' => Severity::High,
        ],
        'jwt_token' => [
            'label' => 'Hardcoded JWT bearer token',
            'regex' => '/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/',
            'severity' => Severity::High,
        ],
        'hardcoded_backdoor_comparison' => [
            'label' => 'Hardcoded backdoor password or secret comparison',
            'regex' => '/(?:\$(?:password|passwd|pwd|pass|secret|api_?key|admin_?pass)\s*===?\s*[\'"]([^\'"]{4,120})[\'"]|[\'"]([^\'"]{4,120})[\'"]\s*===?\s*\$(?:password|passwd|pwd|pass|secret))/i',
            'severity' => Severity::Critical,
        ],
        'hardcoded_assignment' => [
            'label' => 'Hardcoded secret or password literal',
            'regex' => '/(?:[\'"]?(?:api_?key|api_?secret|secret_?key|jwt_?secret|jwt_?signing_?secret|signing_?secret|webhook_?secret|access_?token|auth_?token|private_?key|db_?password|admin_?password|root_?password|master_?password|client_?secret|stripe_?secret|encryption_?key)[\'"]?\s*(?:=>|=|:)\s*[\'"]([^\'"]{8,120})[\'"])/i',
            'severity' => Severity::High,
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
        return Category::SecretsConfig;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::Critical;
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

        foreach (self::PATTERNS as $type => $spec) {
            if (!preg_match_all($spec['regex'], $content, $matches, PREG_OFFSET_CAPTURE)) {
                continue;
            }

            foreach ($matches[0] as $idx => $fullMatch) {
                $rawMatch = $fullMatch[0];
                $offset = (int) $fullMatch[1];

                if ($type === 'hardcoded_assignment' || $type === 'hardcoded_backdoor_comparison') {
                    $capturedVal = strtolower(
                        ($matches[1][$idx][0] ?? '') !== '' ? $matches[1][$idx][0] : ($matches[2][$idx][0] ?? '')
                    );
                    if ($this->isPlaceholder($capturedVal)) {
                        continue;
                    }
                    if (str_contains($capturedVal, 'env(') || str_contains($capturedVal, 'process.env') || str_contains($capturedVal, 'import.meta')) {
                        continue;
                    }
                }

                $line = $target->lineFromOffset($offset);
                $contextLabel = $target->isLive()
                    ? 'live web response'
                    : ($target->type->value === 'compiled-asset' ? 'compiled static bundle' : 'source file');

                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Detected %s embedded in %s.', $spec['label'], $contextLabel),
                    remediation: 'Revoke and rotate the exposed credential immediately. Move secrets to server-side environment variables or a secret manager and never bundle them into client-side assets.',
                    line: $line,
                    snippet: $this->redact($rawMatch),
                    severity: $spec['severity'],
                    metadata: [
                        'secret_type' => $type,
                    ],
                );
            }
        }

        // Also inspect split / base64-decoded (atob) JS/TS/Vue string expressions for obfuscated provider keys
        if (in_array($target->language, ['vue', 'javascript', 'typescript'], true)) {
            $script = $target->content;
            $lineOffset = 0;
            if ($target->language === 'vue') {
                $doc = $context->vueParser->parse($target->content);
                $script = $doc->script ?? '';
                $lineOffset = $doc->scriptStartLine - 1;
            }
            if ($script !== '') {
                $jsInfo = $context->jsAnalyzer->analyze($script, $lineOffset);
                foreach ($jsInfo['decodedSecrets'] as $entry) {
                    $decoded = $entry['decoded'];
                    foreach (self::PATTERNS as $type => $spec) {
                        if ($type === 'hardcoded_assignment' || $type === 'hardcoded_backdoor_comparison') {
                            continue;
                        }
                        if (preg_match($spec['regex'], $decoded) === 1) {
                            $findings[] = $this->finding(
                                target: $target,
                                description: sprintf('Detected obfuscated/encoded %s assembled via string concatenation or atob() in frontend code.', $spec['label']),
                                remediation: 'Revoke and rotate the exposed credential immediately. Obfuscation (splitting or base64 encoding) does not protect secrets shipped to the browser.',
                                line: $entry['line'],
                                snippet: $this->redact($decoded),
                                severity: $spec['severity'],
                                metadata: ['secret_type' => $type, 'obfuscated' => true],
                            );
                            break;
                        }
                    }
                }
            }
        }

        return $findings;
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
