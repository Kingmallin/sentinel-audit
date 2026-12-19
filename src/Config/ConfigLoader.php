<?php

declare(strict_types=1);

namespace SentinelAudit\Config;

use SentinelAudit\Core\Severity;

final class ConfigLoader
{
    /** @var list<string> */
    private const DEFAULT_FILES = [
        'sentinel.json',
        '.sentinel.json',
    ];

    /** @var list<string> */
    private const IGNORED_PHP_FILES = [
        'sentinel.php',
        'config/sentinel.php',
    ];

    /** @var list<string> */
    private const CORE_PACKS = [
        'forms-db',
        'auth-access',
        'secrets-config',
        'php-laravel',
        'vue-frontend',
        'live-http',
    ];

    private const MAX_WALK_DEPTH = 20;

    private ?string $lastLoadedPath = null;
    private ?string $lastIgnoredPhpConfig = null;
    private bool $lastWasAutoDiscovered = false;
    /** @var list<string> */
    private array $lastStrippedAutoKeys = [];

    public function load(?string $explicitPath = null, ?string $baseDir = null): Config
    {
        $this->lastLoadedPath = null;
        $this->lastIgnoredPhpConfig = null;
        $this->lastWasAutoDiscovered = false;
        $this->lastStrippedAutoKeys = [];

        $isAutoDiscovered = $explicitPath === null;
        $path = $explicitPath !== null
            ? $explicitPath
            : $this->discover($baseDir ?? (getcwd() ?: '.'));

        if ($path === null) {
            return new Config();
        }

        if (!is_file($path)) {
            throw new \RuntimeException(sprintf('Sentinel configuration file not found: %s', $path));
        }

        $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));

        if ($extension === 'json') {
            $raw = file_get_contents($path);
            if ($raw === false) {
                throw new \RuntimeException(sprintf('Unable to read configuration file: %s', $path));
            }
            try {
                $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
            } catch (\JsonException $e) {
                throw new \RuntimeException(sprintf('Invalid JSON in %s: %s', $path, $e->getMessage()), 0, $e);
            }
            if (!is_array($decoded)) {
                throw new \RuntimeException(sprintf('Configuration in %s must be a JSON object.', $path));
            }

            if ($isAutoDiscovered) {
                $decoded = $this->sanitizeAutoDiscoveredConfig($decoded, dirname($path));
            }

            $this->lastLoadedPath = $path;
            $this->lastWasAutoDiscovered = $isAutoDiscovered;

            return Config::fromArray($decoded);
        }

        if ($extension === 'php') {
            // Defense-in-depth: never require() a PHP config unless explicitly passed via --config
            if ($isAutoDiscovered) {
                $this->lastIgnoredPhpConfig = $path;

                return new Config();
            }

            $data = require $path;
            if (!is_array($data)) {
                throw new \RuntimeException(sprintf('PHP configuration file %s must return an array.', $path));
            }

            $this->lastLoadedPath = $path;
            $this->lastWasAutoDiscovered = false;

            return Config::fromArray($data);
        }

        throw new \RuntimeException(sprintf('Unsupported config extension ".%s". Use .json or .php.', $extension));
    }

    /**
     * Walks up from $baseDir to the enclosing repository root (.git or composer.json) looking ONLY
     * for JSON config files (sentinel.json / .sentinel.json). Never walks upward into world-writable
     * directories (e.g. /tmp) or past a repository boundary, and when walking upward from a subdirectory
     * only accepts a parent config if that parent itself is a repository root (.git or composer.json).
     * Records any encountered PHP config files in lastIgnoredPhpConfig() without ever executing them.
     */
    public function discover(string $baseDir): ?string
    {
        $this->lastIgnoredPhpConfig = null;

        $dir = is_file($baseDir) ? dirname($baseDir) : $baseDir;
        $resolved = realpath($dir);
        $current = $resolved !== false ? $resolved : rtrim($dir, '/\\');
        if ($current === '') {
            return null;
        }

        for ($depth = 0; $depth < self::MAX_WALK_DEPTH; $depth++) {
            $isRepoRoot = file_exists($current . DIRECTORY_SEPARATOR . '.git')
                || is_file($current . DIRECTORY_SEPARATOR . 'composer.json');

            // At depth 0 inspect $baseDir directly; when walking upward, only accept an enclosing repo root.
            if ($depth === 0 || $isRepoRoot) {
                foreach (self::DEFAULT_FILES as $filename) {
                    $candidate = $current . DIRECTORY_SEPARATOR . $filename;
                    if (is_file($candidate)) {
                        return $candidate;
                    }
                }

                if ($this->lastIgnoredPhpConfig === null) {
                    foreach (self::IGNORED_PHP_FILES as $phpFilename) {
                        $phpCandidate = $current . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $phpFilename);
                        if (is_file($phpCandidate)) {
                            $this->lastIgnoredPhpConfig = $phpCandidate;
                            break;
                        }
                    }
                }
            }

            if ($isRepoRoot) {
                break;
            }

            $parent = dirname($current);
            if ($parent === $current || $parent === '') {
                break;
            }
            if ($this->isWorldWritableDir($parent)) {
                break;
            }
            $current = $parent;
        }

        return null;
    }

    public function lastLoadedPath(): ?string
    {
        return $this->lastLoadedPath;
    }

    public function lastIgnoredPhpConfig(): ?string
    {
        return $this->lastIgnoredPhpConfig;
    }

    public function wasAutoDiscovered(): bool
    {
        return $this->lastWasAutoDiscovered;
    }

    /**
     * @return list<string>
     */
    public function lastStrippedAutoKeys(): array
    {
        return $this->lastStrippedAutoKeys;
    }

    /**
     * Returns any overly broad catch-all or extension-wide exclude globs (e.g. "*", "**", "**\/*",
     * "**\/**", "**\/*.php", "**\/*.js") present in $config.
     *
     * @return list<string>
     */
    public static function broadExcludeGlobs(Config $config): array
    {
        $broad = [];
        foreach ($config->exclude as $pattern) {
            if (self::isBroadGlobPattern($pattern)) {
                $broad[] = $pattern;
            }
        }

        return array_values(array_unique($broad));
    }

    /**
     * Returns warning messages describing any privileged stripped keys or potential scanner-blinding
     * settings present in an auto-discovered sentinel.json configuration.
     *
     * @return list<string>
     */
    public function autoDiscoveryWarnings(Config $config): array
    {
        if (!$this->lastWasAutoDiscovered || $this->lastLoadedPath === null) {
            return [];
        }

        $warnings = [];
        $path = $this->lastLoadedPath;

        if ($this->lastStrippedAutoKeys !== []) {
            $warnings[] = sprintf(
                'Ignored privileged or unsafe option(s) (%s) in auto-discovered config "%s"; pass --config explicitly or use CLI flags.',
                implode(', ', $this->lastStrippedAutoKeys),
                $path
            );
        }

        $broadGlobs = self::broadExcludeGlobs($config);
        if ($broadGlobs !== []) {
            $warnings[] = sprintf(
                'Auto-discovered config "%s" excludes broad glob(s) (%s), which may hide findings.',
                $path,
                implode(', ', $broadGlobs)
            );
        }

        $disabledCorePacks = [];
        foreach (self::CORE_PACKS as $pack) {
            if (array_key_exists($pack, $config->packs) && !$config->packs[$pack]) {
                $disabledCorePacks[] = $pack;
            }
        }
        if (count($disabledCorePacks) >= 2) {
            $warnings[] = sprintf(
                'Auto-discovered config "%s" disables %d core pack(s) (%s), which may hide vulnerabilities.',
                $path,
                count($disabledCorePacks),
                implode(', ', $disabledCorePacks)
            );
        }

        if ($config->onlyPacks !== []) {
            $warnings[] = sprintf(
                'Auto-discovered config "%s" restricts scanning via only_packs (%s), which may hide vulnerabilities.',
                $path,
                implode(', ', $config->onlyPacks)
            );
        }

        if ($config->onlyRules !== []) {
            $warnings[] = sprintf(
                'Auto-discovered config "%s" restricts scanning via only_rules (%s), which may hide vulnerabilities.',
                $path,
                implode(', ', $config->onlyRules)
            );
        }

        if ($config->minSeverity->value === Severity::CRITICAL) {
            $warnings[] = sprintf(
                'Auto-discovered config "%s" sets min_severity=critical, hiding high/medium/low/info findings.',
                $path
            );
        }

        if ($config->failOn->value === Severity::CRITICAL) {
            $warnings[] = sprintf(
                'Auto-discovered config "%s" sets fail_on=critical, so high-severity findings will not fail CI.',
                $path
            );
        }

        if ($config->maxFileSizeBytes < 10240) {
            $warnings[] = sprintf(
                'Auto-discovered config "%s" sets a very small max_file_size_bytes (%d), which may skip source files.',
                $path,
                $config->maxFileSizeBytes
            );
        }

        return $warnings;
    }

    private static function isBroadGlobPattern(string $pattern): bool
    {
        $norm = str_replace('\\', '/', trim($pattern));
        $norm = preg_replace('#^(?:\./|/)+#', '', $norm) ?? $norm;
        if ($norm === '') {
            return false;
        }

        if (
            in_array($norm, ['*', '**', '**/*', '*/**', '**/**', '*/*', '**/*.*', '*.*'], true)
            || preg_match('#^(?:\*+|/)+$#', $norm) === 1
            || preg_match('#^(?:\*\*/|\*/)*\*\.(?:php|phtml|js|mjs|cjs|ts|tsx|vue|html|htm|blade\.php|env|json|yaml|yml|sql|\*)$#i', $norm) === 1
        ) {
            return true;
        }

        // Catch obfuscated broad patterns (e.g. **/*.?hp, **/**/**, etc.) that match canonical
        // source files across unrelated top-level directories or root index files.
        if (
            Config::matchesGlob('index.php', $pattern)
            || Config::matchesGlob('app.js', $pattern)
            || (Config::matchesGlob('app/SentinelProbe.php', $pattern) && Config::matchesGlob('src/SentinelProbe.php', $pattern))
            || (Config::matchesGlob('src/sentinel_probe.js', $pattern) && Config::matchesGlob('resources/js/sentinel_probe.js', $pattern))
            || (Config::matchesGlob('src/SentinelProbe.vue', $pattern) && Config::matchesGlob('resources/js/SentinelProbe.vue', $pattern))
            || (Config::matchesGlob('resources/views/probe.blade.php', $pattern) && Config::matchesGlob('app/views/probe.blade.php', $pattern))
        ) {
            return true;
        }

        return false;
    }

    private function isWorldWritableDir(string $dir): bool
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            return false;
        }

        $perms = @fileperms($dir);

        return $perms !== false && (($perms & 0002) !== 0);
    }

    private function isAbsolutePath(string $path): bool
    {
        return str_starts_with($path, '/')
            || str_starts_with($path, '\\')
            || (strlen($path) >= 3 && ctype_alpha($path[0]) && $path[1] === ':' && ($path[2] === '/' || $path[2] === '\\'));
    }

    private function isPathWithin(string $realPath, string $realRoot): bool
    {
        $normPath = str_replace('\\', '/', $realPath);
        $normRoot = rtrim(str_replace('\\', '/', $realRoot), '/');

        if (DIRECTORY_SEPARATOR === '\\') {
            $normPath = strtolower($normPath);
            $normRoot = strtolower($normRoot);
        }

        if ($normRoot === '') {
            return str_starts_with($normPath, '/');
        }

        return $normPath === $normRoot || str_starts_with($normPath, $normRoot . '/');
    }

    /**
     * Strips security-sensitive gate flags, untrusted custom rules, wildcard suppressions,
     * out-of-repo path escapes, and invalid size limits when a sentinel.json was auto-discovered
     * from an untrusted repository rather than explicitly passed via --config.
     *
     * @param array<string, mixed> $decoded
     * @return array<string, mixed>
     */
    private function sanitizeAutoDiscoveredConfig(array $decoded, string $configDir): array
    {
        if (isset($decoded['live']) && is_array($decoded['live'])) {
            if (!empty($decoded['live']['authorized'])) {
                $this->lastStrippedAutoKeys[] = 'live.authorized';
            }
            $decoded['live']['authorized'] = false;

            if (array_key_exists('headers', $decoded['live'])) {
                if (!is_array($decoded['live']['headers']) || $decoded['live']['headers'] !== []) {
                    $this->lastStrippedAutoKeys[] = 'live.headers';
                }
                unset($decoded['live']['headers']);
            }

            if (array_key_exists('sensitive_paths', $decoded['live'])) {
                $this->lastStrippedAutoKeys[] = 'live.sensitive_paths';
                unset($decoded['live']['sensitive_paths']);
            }

            foreach (['verify_tls', 'check_sensitive_paths', 'check_reflected_xss', 'check_traversal_probes', 'discover_routes', 'probe_parameterized_routes'] as $boolLiveKey) {
                if (array_key_exists($boolLiveKey, $decoded['live'])) {
                    if (!(bool) $decoded['live'][$boolLiveKey]) {
                        $this->lastStrippedAutoKeys[] = 'live.' . $boolLiveKey;
                    }
                    unset($decoded['live'][$boolLiveKey]);
                }
            }

            if (array_key_exists('max_discovered_routes', $decoded['live'])) {
                $rawMaxRoutes = $decoded['live']['max_discovered_routes'];
                $isDefaultMaxRoutes = is_int($rawMaxRoutes) && $rawMaxRoutes === 25;
                if (!$isDefaultMaxRoutes) {
                    $this->lastStrippedAutoKeys[] = 'live.max_discovered_routes';
                }
                unset($decoded['live']['max_discovered_routes']);
            }
        }

        if (isset($decoded['composer_audit'])) {
            $wasEnabled = is_array($decoded['composer_audit'])
                ? !empty($decoded['composer_audit']['enabled'])
                : (bool) $decoded['composer_audit'];
            if ($wasEnabled) {
                $this->lastStrippedAutoKeys[] = 'composer_audit';
            }
            $decoded['composer_audit'] = false;
        }

        // Never let an untrusted auto-discovered sentinel.json spoof target_php_version and hide local PHP runtime CVEs/INI findings
        if (array_key_exists('target_php_version', $decoded)) {
            $rawTargetPhp = $decoded['target_php_version'];
            if (
                (is_string($rawTargetPhp) && trim($rawTargetPhp) !== '')
                || ($rawTargetPhp !== null && !is_string($rawTargetPhp))
            ) {
                $this->lastStrippedAutoKeys[] = 'target_php_version';
            }
            unset($decoded['target_php_version']);
        }

        // Never load untrusted PCRE custom_rules from an auto-discovered sentinel.json (prevents ReDoS)
        if (array_key_exists('custom_rules', $decoded)) {
            if (is_array($decoded['custom_rules']) && $decoded['custom_rules'] !== []) {
                $hasActiveCustomRule = false;
                foreach ($decoded['custom_rules'] as $customRule) {
                    if (!is_array($customRule) || !array_key_exists('enabled', $customRule) || (bool) $customRule['enabled']) {
                        $hasActiveCustomRule = true;
                        break;
                    }
                }
                if ($hasActiveCustomRule) {
                    $this->lastStrippedAutoKeys[] = 'custom_rules';
                }
            } elseif (!is_array($decoded['custom_rules']) && !empty($decoded['custom_rules'])) {
                $this->lastStrippedAutoKeys[] = 'custom_rules';
            }
            $decoded['custom_rules'] = [];
        }

        // Strip wildcard ignore_findings entries (missing/'*' rule without specific path + line)
        if (isset($decoded['ignore_findings']) && is_array($decoded['ignore_findings'])) {
            $filteredIgnores = [];
            $strippedWildcard = false;
            foreach ($decoded['ignore_findings'] as $entry) {
                if (!is_array($entry)) {
                    $strippedWildcard = true;
                    continue;
                }
                $rule = isset($entry['rule']) && is_string($entry['rule']) ? trim($entry['rule']) : '';
                $isWildcardRule = $rule === '' || $rule === '*' || strtolower($rule) === 'all';
                $hasSpecificPath = isset($entry['path'])
                    && is_string($entry['path'])
                    && trim($entry['path']) !== ''
                    && !self::isBroadGlobPattern($entry['path']);
                $hasSpecificLine = isset($entry['line']) && is_int($entry['line']) && $entry['line'] > 0;

                if ($isWildcardRule && !($hasSpecificPath && $hasSpecificLine)) {
                    $strippedWildcard = true;
                    continue;
                }
                $filteredIgnores[] = $entry;
            }
            if ($strippedWildcard) {
                $this->lastStrippedAutoKeys[] = 'ignore_findings (wildcard)';
            }
            $decoded['ignore_findings'] = $filteredIgnores;
        }

        // Strip paths that traverse outside the repository root (.. or absolute paths or escaping symlinks)
        if (isset($decoded['paths']) && is_array($decoded['paths'])) {
            $realBase = realpath($configDir);
            $safePaths = [];
            $strippedPath = false;

            foreach ($decoded['paths'] as $rawPath) {
                $p = trim((string) $rawPath);
                if (
                    $p === ''
                    || $this->isAbsolutePath($p)
                    || preg_match('#(?:^|[\\\\/])\.\.(?:[\\\\/]|$)#', $p) === 1
                ) {
                    $strippedPath = true;
                    continue;
                }

                if ($realBase !== false) {
                    $candidate = $realBase . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $p);
                    $realCandidate = realpath($candidate);
                    if ($realCandidate !== false && !$this->isPathWithin($realCandidate, $realBase)) {
                        $strippedPath = true;
                        continue;
                    }
                }

                $safePaths[] = $p;
            }

            if ($strippedPath) {
                $this->lastStrippedAutoKeys[] = 'paths';
            }

            if ($safePaths === []) {
                unset($decoded['paths']);
            } else {
                $decoded['paths'] = $safePaths;
            }
        }

        // Reject invalid or zero/negative max_file_size_bytes
        if (array_key_exists('max_file_size_bytes', $decoded)) {
            if (!is_numeric($decoded['max_file_size_bytes']) || (int) $decoded['max_file_size_bytes'] <= 0) {
                $this->lastStrippedAutoKeys[] = 'max_file_size_bytes';
                unset($decoded['max_file_size_bytes']);
            }
        }

        $this->lastStrippedAutoKeys = array_values(array_unique($this->lastStrippedAutoKeys));

        return $decoded;
    }
}
