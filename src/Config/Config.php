<?php

declare(strict_types=1);

namespace SentinelAudit\Config;

use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\RuleInterface;
use SentinelAudit\Core\Severity;

final class Config
{
    public Severity $minSeverity;
    public Severity $failOn;
    /** @var list<string> */
    public array $paths;
    public bool $includeCompiled;
    public int $maxFileSizeBytes;
    /** @var list<string> */
    public array $exclude;
    /** @var array<string, bool> */
    public array $packs;
    /** @var list<string> */
    public array $ignoreRules;
    /** @var array<string, RuleConfig> */
    public array $rules;
    /** @var list<array<string, mixed>> */
    public array $ignoreFindings;
    public ?string $baseline;
    public bool $autoDiscoverSchema;
    /** @var list<string> */
    public array $knownTables;
    /** @var list<string> */
    public array $knownColumns;
    /** @var array<string, mixed> */
    public array $live;
    /** @var list<array<string, mixed>> */
    public array $customRules;
    /** @var list<string> */
    public array $onlyPacks;
    /** @var list<string> */
    public array $onlyRules;
    public bool $composerAudit;
    public ?string $targetPhpVersion;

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
        ?Severity $minSeverity = null,
        ?Severity $failOn = null,
        array $paths = ['.'],
        bool $includeCompiled = true,
        int $maxFileSizeBytes = 2097152,
        array $exclude = [
            'vendor/**',
            '**/vendor/**',
            'node_modules/**',
            '**/node_modules/**',
            '.git/**',
            'tests/**',
            '**/tests/**',
            'test/**',
            '**/test/**',
            'storage/framework/**',
            '**/storage/framework/**',
            'storage/logs/**',
            '**/storage/logs/**',
            'bootstrap/cache/**',
            '**/bootstrap/cache/**',
            '.phpunit.cache/**',
            '**/.phpunit.cache/**',
        ],
        array $packs = [
            'forms-db' => true,
            'auth-access' => true,
            'secrets-config' => true,
            'php-laravel' => true,
            'vue-frontend' => true,
            'live-http' => true,
            'custom' => true,
        ],
        array $ignoreRules = [],
        array $rules = [],
        array $ignoreFindings = [],
        ?string $baseline = null,
        bool $autoDiscoverSchema = true,
        array $knownTables = [],
        array $knownColumns = [],
        array $live = [],
        array $customRules = [],
        array $onlyPacks = [],
        array $onlyRules = [],
        bool $composerAudit = false,
        ?string $targetPhpVersion = null
    ) {
        $this->minSeverity = $minSeverity ?? Severity::info();
        $this->failOn = $failOn ?? Severity::high();
        $this->paths = $paths !== [] ? $paths : ['.'];
        $this->includeCompiled = $includeCompiled;
        $this->maxFileSizeBytes = $maxFileSizeBytes > 0 ? $maxFileSizeBytes : 2097152;
        $this->exclude = $exclude;
        $this->packs = $packs;
        $this->ignoreRules = $ignoreRules;
        $this->rules = $rules;
        $this->ignoreFindings = $ignoreFindings;
        $this->baseline = $baseline;
        $this->autoDiscoverSchema = $autoDiscoverSchema;
        $this->knownTables = $knownTables;
        $this->knownColumns = $knownColumns;
        $this->customRules = $customRules;
        $this->onlyPacks = $onlyPacks;
        $this->onlyRules = $onlyRules;
        $this->composerAudit = $composerAudit;
        $this->targetPhpVersion = ($targetPhpVersion !== null && trim($targetPhpVersion) !== '')
            ? trim($targetPhpVersion)
            : null;
        $this->live = array_replace(self::defaultLiveConfig(), $live);
    }

    public static function defaults(): self
    {
        return new self();
    }

    /**
     * @return array<string, mixed>
     */
    public static function defaultLiveConfig(): array
    {
        return [
            'authorized' => false,
            'max_pages' => 15,
            'max_depth' => 2,
            'timeout' => 10,
            'verify_tls' => true,
            'follow_redirects' => true,
            'user_agent' => 'SentinelAudit/1.3 (+security-scanner)',
            'headers' => [],
            'check_sensitive_paths' => true,
            'sensitive_paths' => [
                '/.env',
                '/.env.example',
                '/.env.local',
                '/.env.production',
                '/.env.backup',
                '/.env.bak',
                '/.git/HEAD',
                '/phpinfo.php',
                '/composer.json',
                '/composer.lock',
                '/storage/logs/laravel.log',
                '/_ignition/health-check',
                '/telescope',
            ],
            'scan_linked_scripts' => true,
            'max_linked_scripts' => 10,
            'check_reflected_xss' => true,
            'check_traversal_probes' => true,
            'discover_routes' => true,
            'max_discovered_routes' => 25,
            'probe_parameterized_routes' => true,
            'rate_limit_ms' => 100,
        ];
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
            ? array_values(array_map(static fn ($r): string => strtoupper((string) $r), $data['ignore_rules']))
            : [];

        $schema = isset($data['schema']) && is_array($data['schema']) ? $data['schema'] : [];
        $onlyPacks = isset($data['only_packs']) && is_array($data['only_packs'])
            ? array_values(array_map(static fn ($v): string => strtolower((string) $v), $data['only_packs']))
            : [];
        $onlyRules = isset($data['only_rules']) && is_array($data['only_rules'])
            ? array_values(array_map(static fn ($v): string => strtoupper((string) $v), $data['only_rules']))
            : [];

        return new self(
            isset($data['min_severity']) && is_string($data['min_severity'])
                ? Severity::fromString($data['min_severity'])
                : $defaults->minSeverity,
            isset($data['fail_on']) && is_string($data['fail_on'])
                ? Severity::fromString($data['fail_on'])
                : $defaults->failOn,
            isset($data['paths']) && is_array($data['paths']) && $data['paths'] !== []
                ? array_values(array_map('strval', $data['paths']))
                : $defaults->paths,
            isset($data['include_compiled']) ? (bool) $data['include_compiled'] : $defaults->includeCompiled,
            isset($data['max_file_size_bytes']) && is_numeric($data['max_file_size_bytes']) && (int) $data['max_file_size_bytes'] > 0
                ? (int) $data['max_file_size_bytes']
                : $defaults->maxFileSizeBytes,
            isset($data['exclude']) && is_array($data['exclude'])
                ? array_values(array_map('strval', $data['exclude']))
                : $defaults->exclude,
            $packs,
            $ignoreRules,
            $rules,
            isset($data['ignore_findings']) && is_array($data['ignore_findings'])
                ? array_values(array_filter($data['ignore_findings'], 'is_array'))
                : [],
            isset($data['baseline']) && is_string($data['baseline']) && $data['baseline'] !== ''
                ? $data['baseline']
                : null,
            isset($schema['auto_discover']) ? (bool) $schema['auto_discover'] : true,
            isset($schema['known_tables']) && is_array($schema['known_tables'])
                ? array_values(array_map(static fn ($v): string => strtolower((string) $v), $schema['known_tables']))
                : [],
            isset($schema['known_columns']) && is_array($schema['known_columns'])
                ? array_values(array_map(static fn ($v): string => strtolower((string) $v), $schema['known_columns']))
                : [],
            isset($data['live']) && is_array($data['live']) ? $data['live'] : [],
            isset($data['custom_rules']) && is_array($data['custom_rules'])
                ? array_values(array_filter($data['custom_rules'], 'is_array'))
                : [],
            $onlyPacks,
            $onlyRules,
            isset($data['composer_audit'])
                ? (is_array($data['composer_audit']) ? (bool) ($data['composer_audit']['enabled'] ?? false) : (bool) $data['composer_audit'])
                : false,
            isset($data['target_php_version']) && is_string($data['target_php_version']) && trim($data['target_php_version']) !== ''
                ? trim($data['target_php_version'])
                : null
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $rulesArray = [];
        foreach ($this->rules as $ruleId => $ruleConfig) {
            $entry = ['enabled' => $ruleConfig->enabled];
            if ($ruleConfig->severityOverride !== null) {
                $entry['severity'] = $ruleConfig->severityOverride->value;
            }
            if ($ruleConfig->excludePaths !== []) {
                $entry['exclude'] = $ruleConfig->excludePaths;
            }
            if ($ruleConfig->options !== []) {
                $entry['options'] = $ruleConfig->options;
            }
            $rulesArray[$ruleId] = $entry;
        }

        return [
            'min_severity' => $this->minSeverity->value,
            'fail_on' => $this->failOn->value,
            'paths' => $this->paths,
            'include_compiled' => $this->includeCompiled,
            'max_file_size_bytes' => $this->maxFileSizeBytes,
            'exclude' => $this->exclude,
            'packs' => $this->packs,
            'ignore_rules' => $this->ignoreRules,
            'rules' => $rulesArray,
            'ignore_findings' => $this->ignoreFindings,
            'baseline' => $this->baseline,
            'schema' => [
                'auto_discover' => $this->autoDiscoverSchema,
                'known_tables' => $this->knownTables,
                'known_columns' => $this->knownColumns,
            ],
            'live' => $this->live,
            'custom_rules' => $this->customRules,
            'only_packs' => $this->onlyPacks,
            'only_rules' => $this->onlyRules,
            'composer_audit' => $this->composerAudit,
            'target_php_version' => $this->targetPhpVersion,
        ];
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
        $normalized = self::normalizeRelativePath($relativePath);
        foreach ($this->exclude as $pattern) {
            if (self::matchesGlob($normalized, $pattern)) {
                return true;
            }
        }

        return false;
    }

    public static function matchesGlob(string $path, string $pattern): bool
    {
        $path = self::normalizeRelativePath($path);
        $pattern = self::normalizeRelativePath($pattern);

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

    private static function normalizeRelativePath(string $path): string
    {
        $normalized = str_replace('\\', '/', $path);
        $cleaned = preg_replace('#^(?:\./|/)+#', '', $normalized);

        return is_string($cleaned) ? $cleaned : $normalized;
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
                'tests/**',
                'test/**',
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
                'authorized' => false,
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
