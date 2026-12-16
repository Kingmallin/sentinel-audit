<?php

declare(strict_types=1);

namespace SentinelAudit\Config;

use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\RuleInterface;
use SentinelAudit\Core\Severity;

final class Config
{
    /**
     * @param list<string> $paths
     * @param list<string> $exclude
     * @param array<string, bool> $packs
     * @param list<string> $ignoreRules
     * @param array<string, RuleConfig> $rules
     * @param list<array<string, mixed>> $ignoreFindings
     * @param list<string> $knownTables
     * @param list<string> $knownColumns
     * @param array<string, mixed> $live
     * @param list<array<string, mixed>> $customRules
     * @param list<string> $onlyPacks
     * @param list<string> $onlyRules
     */
    public function __construct(
        public Severity $minSeverity = Severity::Info,
        public Severity $failOn = Severity::High,
        public array $paths = ['.'],
        public bool $includeCompiled = true,
        public int $maxFileSizeBytes = 2097152,
        public array $exclude = [
            'vendor/**',
            'node_modules/**',
            '.git/**',
            'tests/**',
            'test/**',
            'storage/framework/**',
            'storage/logs/**',
            'bootstrap/cache/**',
            '.phpunit.cache/**',
        ],
        public array $packs = [
            'forms-db' => true,
            'auth-access' => true,
            'secrets-config' => true,
            'php-laravel' => true,
            'vue-frontend' => true,
            'live-http' => true,
            'custom' => true,
        ],
        public array $ignoreRules = [],
        public array $rules = [],
        public array $ignoreFindings = [],
        public ?string $baseline = null,
        public bool $autoDiscoverSchema = true,
        public array $knownTables = [],
        public array $knownColumns = [],
        public array $live = [],
        public array $customRules = [],
        public array $onlyPacks = [],
        public array $onlyRules = [],
    ) {
        $this->live = array_replace([
            'max_pages' => 15,
            'max_depth' => 2,
            'timeout' => 10,
            'verify_tls' => true,
            'follow_redirects' => true,
            'user_agent' => 'SentinelAudit/1.0 (+security-scanner)',
            'headers' => [],
            'check_sensitive_paths' => true,
            'sensitive_paths' => [
                '/.env',
                '/.git/HEAD',
                '/phpinfo.php',
                '/composer.json',
                '/storage/logs/laravel.log',
                '/_ignition/health-check',
                '/telescope',
            ],
            'scan_linked_scripts' => true,
            'max_linked_scripts' => 10,
            'check_reflected_xss' => true,
            'rate_limit_ms' => 100,
        ], $this->live);
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $defaults = new self();

        $packs = $defaults->packs;
        if (isset($data['packs']) && is_array($data['packs'])) {
            foreach ($data['packs'] as $pack => $enabled) {
                $packs[strtolower((string) $pack)] = (bool) $enabled;
            }
        }

        $rules = [];
        if (isset($data['rules']) && is_array($data['rules'])) {
            foreach ($data['rules'] as $ruleId => $rawRuleConfig) {
                if (is_array($rawRuleConfig) || is_bool($rawRuleConfig)) {
                    $rules[strtoupper((string) $ruleId)] = RuleConfig::fromRaw($rawRuleConfig);
                }
            }
        }

        $ignoreRules = isset($data['ignore_rules']) && is_array($data['ignore_rules'])
            ? array_values(array_map(static fn (mixed $r): string => strtoupper((string) $r), $data['ignore_rules']))
            : [];

        $schema = isset($data['schema']) && is_array($data['schema']) ? $data['schema'] : [];

        return new self(
            minSeverity: isset($data['min_severity']) && is_string($data['min_severity'])
                ? Severity::fromString($data['min_severity'])
                : $defaults->minSeverity,
            failOn: isset($data['fail_on']) && is_string($data['fail_on'])
                ? Severity::fromString($data['fail_on'])
                : $defaults->failOn,
            paths: isset($data['paths']) && is_array($data['paths'])
                ? array_values(array_map('strval', $data['paths']))
                : $defaults->paths,
            includeCompiled: isset($data['include_compiled']) ? (bool) $data['include_compiled'] : $defaults->includeCompiled,
            maxFileSizeBytes: isset($data['max_file_size_bytes']) ? (int) $data['max_file_size_bytes'] : $defaults->maxFileSizeBytes,
            exclude: isset($data['exclude']) && is_array($data['exclude'])
                ? array_values(array_map('strval', $data['exclude']))
                : $defaults->exclude,
            packs: $packs,
            ignoreRules: $ignoreRules,
            rules: $rules,
            ignoreFindings: isset($data['ignore_findings']) && is_array($data['ignore_findings'])
                ? array_values(array_filter($data['ignore_findings'], 'is_array'))
                : [],
            baseline: isset($data['baseline']) && is_string($data['baseline']) && $data['baseline'] !== ''
                ? $data['baseline']
                : null,
            autoDiscoverSchema: isset($schema['auto_discover']) ? (bool) $schema['auto_discover'] : true,
            knownTables: isset($schema['known_tables']) && is_array($schema['known_tables'])
                ? array_values(array_map(static fn (mixed $v): string => strtolower((string) $v), $schema['known_tables']))
                : [],
            knownColumns: isset($schema['known_columns']) && is_array($schema['known_columns'])
                ? array_values(array_map(static fn (mixed $v): string => strtolower((string) $v), $schema['known_columns']))
                : [],
            live: isset($data['live']) && is_array($data['live']) ? $data['live'] : [],
            customRules: isset($data['custom_rules']) && is_array($data['custom_rules'])
                ? array_values(array_filter($data['custom_rules'], 'is_array'))
                : [],
        );
    }

    public function ruleConfig(string $ruleId): RuleConfig
    {
        return $this->rules[strtoupper($ruleId)] ?? new RuleConfig();
    }

    public function isPackEnabled(Category $category): bool
    {
        if ($this->onlyPacks !== [] && !in_array($category->value, $this->onlyPacks, true)) {
            return false;
        }

        return $this->packs[$category->value] ?? true;
    }

    public function isRuleEnabled(RuleInterface $rule): bool
    {
        $id = strtoupper($rule->id());

        if ($this->onlyRules !== [] && !in_array($id, $this->onlyRules, true)) {
            return false;
        }

        if (!$this->isPackEnabled($rule->category())) {
            return false;
        }

        if (in_array($id, $this->ignoreRules, true)) {
            return false;
        }

        return $this->ruleConfig($id)->enabled;
    }

    public function isTargetExcludedForRule(string $ruleId, string $relativePath): bool
    {
        $ruleConfig = $this->ruleConfig($ruleId);
        foreach ($ruleConfig->excludePaths as $pattern) {
            if (self::matchesGlob($relativePath, $pattern)) {
                return true;
            }
        }

        return false;
    }

    public function isFindingIgnored(Finding $finding): bool
    {
        foreach ($this->ignoreFindings as $entry) {
            $rule = isset($entry['rule']) ? strtoupper((string) $entry['rule']) : '*';
            if ($rule !== '*' && $rule !== strtoupper($finding->ruleId)) {
                continue;
            }

            if (isset($entry['path']) && is_string($entry['path']) && $entry['path'] !== '') {
                if (!self::matchesGlob($finding->target, $entry['path'])) {
                    continue;
                }
            }

            if (isset($entry['line']) && is_int($entry['line']) && $finding->line !== $entry['line']) {
                continue;
            }

            return true;
        }

        return false;
    }

    public function isPathExcluded(string $relativePath): bool
    {
        $normalized = ltrim(str_replace('\\', '/', $relativePath), './');
        foreach ($this->exclude as $pattern) {
            if (self::matchesGlob($normalized, $pattern)) {
                return true;
            }
        }

        return false;
    }

    public static function matchesGlob(string $path, string $pattern): bool
    {
        $path = ltrim(str_replace('\\', '/', $path), './');
        $pattern = ltrim(str_replace('\\', '/', $pattern), './');

        if ($pattern === '' || $path === '') {
            return false;
        }

        if ($path === $pattern) {
            return true;
        }

        $regex = preg_quote($pattern, '#');
        $regex = str_replace('\*\*/', '(?:.*/)?', $regex);
        $regex = str_replace('\*\*', '.*', $regex);
        $regex = str_replace('\*', '[^/]*', $regex);
        $regex = str_replace('\?', '[^/]', $regex);

        return preg_match('#^' . $regex . '$#i', $path) === 1;
    }

    /**
     * @return array<string, mixed>
     */
    public static function starterTemplate(): array
    {
        return [
            'min_severity' => 'low',
            'fail_on' => 'high',
            'include_compiled' => true,
            'exclude' => [
                'vendor/**',
                'node_modules/**',
                '.git/**',
                'storage/framework/**',
                'storage/logs/**',
                'bootstrap/cache/**',
            ],
            'packs' => [
                'forms-db' => true,
                'auth-access' => true,
                'secrets-config' => true,
                'php-laravel' => true,
                'vue-frontend' => true,
                'live-http' => true,
                'custom' => true,
            ],
            'ignore_rules' => [],
            'schema' => [
                'auto_discover' => true,
                'known_tables' => ['users', 'orders', 'payments', 'admins'],
                'known_columns' => ['is_admin', 'role', 'role_id', 'permissions', 'balance', 'password_hash'],
            ],
            'rules' => [
                'SECRET_WEAK_LENGTH' => [
                    'enabled' => true,
                    'options' => [
                        'min_secret_length' => 32,
                        'min_password_length' => 12,
                    ],
                ],
                'SECRET_LOW_ENTROPY' => [
                    'enabled' => true,
                    'options' => [
                        'min_entropy' => 3.5,
                    ],
                ],
                'FORM_DB_ACTION_INPUT' => [
                    'enabled' => true,
                    'options' => [
                        'action_names' => [
                            'delete', 'insert', 'update', 'drop', 'truncate',
                            'table', 'tbl', 'table_name', 'db_table', 'sql', 'query', 'where', 'column',
                        ],
                    ],
                ],
                'AUTH_UNPROTECTED_ROUTE' => [
                    'enabled' => true,
                    'options' => [
                        'allowed_public_routes' => [
                            '/login', '/logout', '/register', '/forgot-password', '/reset-password',
                            '/health', '/up', '/webhooks/*',
                        ],
                    ],
                ],
            ],
            'ignore_findings' => [],
            'baseline' => null,
            'live' => [
                'max_pages' => 15,
                'max_depth' => 2,
                'timeout' => 10,
                'verify_tls' => true,
                'check_sensitive_paths' => true,
                'scan_linked_scripts' => true,
                'headers' => [],
            ],
            'custom_rules' => [
                [
                    'id' => 'CUSTOM_EXAMPLE_DEBUG_COMMENT',
                    'enabled' => false,
                    'type' => 'regex',
                    'title' => 'Hardcoded bypass flag detected',
                    'description' => 'Found a custom debug bypass flag that must not ship to production.',
                    'severity' => 'high',
                    'languages' => ['php', 'vue', 'javascript', 'typescript'],
                    'pattern' => '/BYPASS_AUTH\s*=\s*true/i',
                    'remediation' => 'Remove temporary authentication bypass flags before deployment.',
                ],
            ],
        ];
    }
}
