<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\BinaryOp\Equal;
use PhpParser\Node\Expr\BinaryOp\NotEqual;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class PhpWeakCryptoHashRule extends AbstractRule
{
    private const SENSITIVE_NAME_REGEX = '/password|passwd|pwd|secret|token|auth|api_?key|signing_?key|encryption_?key|private_?key|\bcode\b|session|reset|otp|csrf|nonce|sig(?:nature)?|hmac|hash/i';
    private const WEAK_CIPHERS_REGEX = '/(?:ecb|des|rc4|rc2|bf-|cast5|idea|seed)/i';

    public function id(): string
    {
        return 'PHP_WEAK_CRYPTO_HASH';
    }

    public function title(): string
    {
        return 'Weak cryptography, predictable randomness, ECB cipher, or loose hash/HMAC comparison';
    }

    public function description(): string
    {
        return 'Flags md5()/sha1() on passwords/keys/tokens, rand()/mt_rand()/uniqid() for security values, insecure ECB/legacy ciphers or hardcoded keys in openssl_encrypt(), and loose == comparisons on hashes/signatures/OTPs.';
    }

    public function category(): Category
    {
        return Category::PhpLaravel;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-328';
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

        // 1. md5() / sha1() / openssl_encrypt() weak cipher or hardcoded key
        foreach ($finder->findInstanceOf($ast, FuncCall::class) as $call) {
            if (!$call->name instanceof Name) {
                continue;
            }
            $fn = strtolower($call->name->toString());
            $line = $call->getStartLine();
            $lineText = $target->lineAt($line) ?? '';

            if (in_array($fn, ['md5', 'sha1'], true)) {
                if (preg_match(self::SENSITIVE_NAME_REGEX, $lineText) === 1 || preg_match('/microtime|time\s*\(|uniqid|rand\s*\(/i', $lineText) === 1) {
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('Weak hash function %s() is used in a password, API key, reset token, or security-sensitive context.', $fn),
                        remediation: 'Use password_hash() / Hash::make() (bcrypt/Argon2id) for passwords and bin2hex(random_bytes(32)) or hash_hmac("sha256", ...) for keys and tokens.',
                        line: $line,
                        snippet: $lineText,
                        severity: Severity::High,
                    );
                }
                continue;
            }

            if (in_array($fn, ['openssl_encrypt', 'openssl_decrypt'], true)) {
                $args = $call->getArgs();
                $cipher = isset($args[1]) && $args[1]->value instanceof String_ ? $args[1]->value->value : '';
                $hasWeakCipher = $cipher !== '' && preg_match(self::WEAK_CIPHERS_REGEX, $cipher) === 1;
                $hasHardcodedKey = isset($args[2]) && $args[2]->value instanceof String_ && $args[2]->value->value !== '';

                if ($hasWeakCipher || $hasHardcodedKey) {
                    $reasons = [];
                    if ($hasWeakCipher) {
                        $reasons[] = sprintf('weak cipher mode "%s"', $cipher);
                    }
                    if ($hasHardcodedKey) {
                        $reasons[] = 'a hardcoded encryption key literal';
                    }
                    $findings[] = $this->finding(
                        target: $target,
                        description: sprintf('%s() uses %s (CWE-327).', $fn, implode(' and ', $reasons)),
                        remediation: 'Use authenticated encryption (e.g. Laravel Crypt::encryptString() or AES-256-GCM with a random IV) and load keys from secure environment configuration.',
                        line: $line,
                        snippet: $lineText,
                        severity: Severity::High,
                    );
                }
            }
        }

        // 2. Non-CSPRNG rand()/mt_rand()/uniqid() assigned to security/token/code variables
        foreach ($finder->findInstanceOf($ast, Assign::class) as $assign) {
            if (!$assign->var instanceof Variable || !is_string($assign->var->name)) {
                continue;
            }
            if (preg_match(self::SENSITIVE_NAME_REGEX, $assign->var->name) !== 1) {
                continue;
            }

            $weakRandCalls = $finder->find($assign->expr, static function ($node): bool {
                return $node instanceof FuncCall
                    && $node->name instanceof Name
                    && in_array(strtolower($node->name->toString()), ['rand', 'mt_rand', 'uniqid', 'str_shuffle'], true);
            });

            if ($weakRandCalls !== []) {
                $line = $assign->getStartLine();
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Security-sensitive variable "$%s" is generated using predictable non-cryptographic randomness (rand/mt_rand/uniqid).', $assign->var->name),
                    remediation: 'Use random_int() for numeric OTP/reset codes or bin2hex(random_bytes(32)) / Str::random(40) for tokens.',
                    line: $line,
                    snippet: $target->lineAt($line),
                    severity: Severity::High,
                );
            }
        }

        // 3. Loose comparison (== / !=) on signatures, HMACs, OTP codes, or password hashes (timing attack + PHP type juggling null == null / 0e magic hashes)
        foreach ($finder->find($ast, static fn ($n): bool => $n instanceof Equal || $n instanceof NotEqual) as $cmp) {
            $line = $cmp->getStartLine();
            $lineText = $target->lineAt($line) ?? '';
            if (preg_match('/signature|hmac|expected|otp|\bcode\b|token|password_hash|hash|md5\s*\(|sha1\s*\(/i', $lineText) === 1) {
                $isOtpOrAuth = preg_match('/\bcode\b|otp|signature|hmac|password_hash/i', $lineText) === 1;
                $findings[] = $this->finding(
                    target: $target,
                    description: 'Loose equality comparison (== / !=) used on a signature, hash, or verification code. Vulnerable to PHP type juggling (null == null, "0e..." magic hashes) and timing side-channels (CWE-208 / CWE-287).',
                    remediation: 'Validate both values are non-empty strings and compare cryptographic secrets/MACs/OTPs using constant-time hash_equals($expected, $provided).',
                    line: $line,
                    snippet: $lineText,
                    severity: $isOtpOrAuth ? Severity::High : Severity::Medium,
                );
            }
        }

        return $findings;
    }
}
