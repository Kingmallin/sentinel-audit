<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class ConfigSensitiveFileRule extends AbstractRule
{
    public function id(): string
    {
        return 'CONFIG_SENSITIVE_FILE';
    }

    public function title(): string
    {
        return 'Exposed sensitive file or missing .env gitignore protection';
    }

    public function description(): string
    {
        return 'Flags private keys (*.pem, *.key, id_rsa), phpinfo scripts, SQLite DBs in webroot (public/), or missing .env exclusion in .gitignore.';
    }

    public function category(): Category
    {
        return Category::SecretsConfig;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-538';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if (!$target->isFile()) {
            return false;
        }

        $path = ltrim(str_replace('\\', '/', strtolower($target->relativePath)), './');
        $base = basename($path);

        return $path === '.gitignore'
            || in_array($base, ['id_rsa', 'id_ed25519', 'phpinfo.php', 'info.php'], true)
            || str_ends_with($base, '.pem')
            || str_ends_with($base, '.key')
            || ((str_ends_with($base, '.sqlite') || str_ends_with($base, '.sqlite3')) && str_contains($path, 'public/'))
            || ($target->language === 'php' && str_contains(strtolower($target->content), 'phpinfo('));
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $path = str_replace('\\', '/', strtolower($target->relativePath));
        $base = basename($path);

        if ($base === '.gitignore') {
            $ignoresEnv = preg_match('/^\s*\/?\.env(?:\.\*)?\s*$/m', $target->content) === 1;
            if (!$ignoresEnv) {
                return [$this->finding(
                    target: $target,
                    description: '.gitignore does not exclude ".env", risking accidental commit of application secrets to version control.',
                    remediation: 'Add ".env" and ".env.*" (with "!.env.example") to .gitignore.',
                    severity: Severity::High,
                )];
            }

            return [];
        }

        if (in_array($base, ['id_rsa', 'id_ed25519'], true) || str_ends_with($base, '.pem') || str_ends_with($base, '.key')) {
            return [$this->finding(
                target: $target,
                description: sprintf('Sensitive cryptographic key file "%s" exists inside the scanned repository/directory.', $target->relativePath),
                remediation: 'Remove private keys from the repository, add *.pem/*.key to .gitignore, and provision keys securely via deployment secrets.',
                severity: Severity::Critical,
            )];
        }

        if ((str_ends_with($base, '.sqlite') || str_ends_with($base, '.sqlite3')) && str_contains($path, 'public/')) {
            return [$this->finding(
                target: $target,
                description: sprintf('SQLite database file "%s" is placed inside a web-accessible public/ directory.', $target->relativePath),
                remediation: 'Move SQLite database files outside public/ (e.g. database/database.sqlite) so they cannot be downloaded over HTTP.',
                severity: Severity::Critical,
            )];
        }

        if ($target->language === 'php') {
            $ast = $context->phpParser->parse($target->content, $target->identifier);
            if ($ast === null) {
                return [];
            }
            $finder = new \PhpParser\NodeFinder();
            foreach ($finder->findInstanceOf($ast, \PhpParser\Node\Expr\FuncCall::class) as $call) {
                if ($call->name instanceof \PhpParser\Node\Name && strtolower($call->name->toString()) === 'phpinfo') {
                    $line = $call->getStartLine();

                    return [$this->finding(
                        target: $target,
                        description: 'Call to phpinfo() found, which exposes PHP version, loaded extensions, paths, and environment variables.',
                        remediation: 'Remove phpinfo() calls from all deployable code and public endpoints.',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::High,
                    )];
                }
            }
        }

        return [];
    }
}
