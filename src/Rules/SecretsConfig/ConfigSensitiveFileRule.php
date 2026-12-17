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
        return Category::secretsConfig();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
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

        $path = preg_replace('#^(?:\./)+#', '', str_replace('\\', '/', strtolower($target->relativePath))) ?? '';
        $base = basename($path);

        $isSensitiveSqlDump = (str_ends_with($base, '.sql') || $target->language === 'sql')
            && preg_match('#(?:^|/)migrations/#', $path) !== 1
            && stripos($target->content, 'insert into') !== false;

        return $path === '.gitignore'
            || in_array($base, ['id_rsa', 'id_ed25519', 'phpinfo.php', 'info.php'], true)
            || str_ends_with($base, '.pem')
            || str_ends_with($base, '.key')
            || ((str_ends_with($base, '.sqlite') || str_ends_with($base, '.sqlite3')) && str_contains($path, 'public/'))
            || $isSensitiveSqlDump
            || ($target->language === 'php' && str_contains(strtolower($target->content), 'phpinfo('));
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $path = str_replace('\\', '/', strtolower($target->relativePath));
        $base = basename($path);

        if ($base === '.gitignore') {
            if (!$this->projectUsesDotenv($context)) {
                return [];
            }

            $ignoresEnv = preg_match('/^\s*\/?\.env(?:\.\*)?\s*$/m', $target->content) === 1;
            if (!$ignoresEnv) {
                return [$this->finding(
                    $target,
                    '.gitignore does not exclude ".env", risking accidental commit of application secrets to version control.',
                    'Add ".env" and ".env.*" (with "!.env.example") to .gitignore.',
                    null,
                    null,
                    Severity::high(),
                )];
            }

            return [];
        }

        if (str_ends_with($base, '.sql') || $target->language === 'sql') {
            return $this->analyzeSqlDump($target);
        }

        if (in_array($base, ['id_rsa', 'id_ed25519'], true) || str_ends_with($base, '.pem') || str_ends_with($base, '.key')) {
            return [$this->finding(
                $target,
                sprintf('Sensitive cryptographic key file "%s" exists inside the scanned repository/directory.', $target->relativePath),
                'Remove private keys from the repository, add *.pem/*.key to .gitignore, and provision keys securely via deployment secrets.',
                null,
                null,
                Severity::critical(),
            )];
        }

        if ((str_ends_with($base, '.sqlite') || str_ends_with($base, '.sqlite3')) && str_contains($path, 'public/')) {
            return [$this->finding(
                $target,
                sprintf('SQLite database file "%s" is placed inside a web-accessible public/ directory.', $target->relativePath),
                'Move SQLite database files outside public/ (e.g. database/database.sqlite) so they cannot be downloaded over HTTP.',
                null,
                null,
                Severity::critical(),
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
                        $target,
                        'Call to phpinfo() found, which exposes PHP version, loaded extensions, paths, and environment variables.',
                        'Remove phpinfo() calls from all deployable code and public endpoints.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    )];
                }
            }
        }

        return [];
    }

    private function projectUsesDotenv(ScanContext $context): bool
    {
        // Isolated single-target .gitignore scan (no other project files present)
        if (count($context->allRelativePaths) <= 1 && $context->rootDir === null) {
            return true;
        }

        foreach ($context->allRelativePaths as $relPath) {
            $base = strtolower(basename(str_replace('\\', '/', $relPath)));
            if (
                $base === '.env'
                || $base === '.env.example'
                || $base === '.env.local'
                || $base === '.env.dist'
                || $base === '.env.sample'
                || $base === '.env.testing'
                || $base === 'artisan'
            ) {
                return true;
            }
        }

        if ($context->rootDir !== null) {
            $root = rtrim($context->rootDir, '/\\');
            foreach (['artisan', '.env', '.env.example', '.env.local'] as $marker) {
                if (is_file($root . DIRECTORY_SEPARATOR . $marker)) {
                    return true;
                }
            }
        }

        foreach ($context->targetsByPath as $relPath => $candidate) {
            $base = strtolower(basename(str_replace('\\', '/', $relPath)));
            if ($base === 'composer.json' || $base === 'composer.lock') {
                if (preg_match('/phpdotenv|laravel\/framework|laravel\/lumen-framework|symfony\/dotenv/i', $candidate->content) === 1) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Flags committed SQL database dumps containing INSERT rows for sensitive user, admin,
     * or payment tables with password/card/email records.
     *
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeSqlDump(ScanTarget $target): array
    {
        $pattern = '/\bINSERT\s+(?:IGNORE\s+)?INTO\s+(?:[`"\[\w]+\.)?[`"\[]?(users|user_info|admin_info|admins|orders_info|payments|customers|customer_info|payment_info|credit_cards)[`"\]]?\b([^;]{0,4000})/is';
        if (!preg_match_all($pattern, $target->content, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return [];
        }

        $matchedTables = [];
        $firstLine = null;

        foreach ($matches as $match) {
            $table = strtolower($match[1][0]);
            $body = $match[2][0];
            if (stripos($body, 'values') === false) {
                continue;
            }

            $hasSensitiveData = preg_match('/\b(?:pass(?:word|wd|hash|_hash)?|admin_password|user_password|pwd|secret|token|remember_token)\b/i', $body) === 1
                || preg_match('/\b(?:card_?num(?:ber)?|card_?name|cc_?num(?:ber)?|cvv|cvc|exp_?date|iban|account_?number|routing_?number)\b/i', $body) === 1
                || preg_match('/\bemail\b|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i', $body) === 1
                || preg_match('/\$2[ayb]\$\d{2}\$|[\'"][0-9a-f]{32}[\'"]|[\'"][0-9a-f]{40}[\'"]/i', $body) === 1;

            if (!$hasSensitiveData) {
                continue;
            }

            if ($firstLine === null) {
                $firstLine = $target->lineFromOffset((int) $match[0][1]);
            }
            $matchedTables[$table] = true;
        }

        if ($matchedTables === []) {
            return [];
        }

        $tableList = implode(', ', array_keys($matchedTables));

        return [$this->finding(
            $target,
            sprintf(
                'Committed SQL database dump "%s" contains INSERT rows with sensitive user/admin/payment data (tables: %s).',
                $target->relativePath,
                $tableList
            ),
            'Remove database dumps containing credentials, emails, or payment data from version control, scrub git history, rotate exposed credentials, and commit schema-only migrations instead.',
            $firstLine,
            $firstLine !== null ? $target->lineAt($firstLine) : null,
            Severity::high(),
            null,
            ['tables' => array_keys($matchedTables)],
        )];
    }
}
