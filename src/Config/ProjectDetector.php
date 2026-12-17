<?php

declare(strict_types=1);

namespace SentinelAudit\Config;

use Symfony\Component\Finder\Finder;

/**
 * Read-only project profile detector used by `sentinel-audit init` to tailor starter
 * configuration to the detected PHP frameworks, frontend stack, routes, and baseline state.
 */
final class ProjectDetector
{
    /** @var list<string> */
    private const KNOWN_PUBLIC_ROUTES = [
        '/up',
        '/health',
        '/healthz',
        '/login',
        '/logout',
        '/register',
        '/forgot-password',
        '/reset-password',
        '/sanctum/csrf-cookie',
    ];

    /** @var list<string> */
    private const MODERN_FRAMEWORK_PACKAGE_PREFIXES = [
        'laravel/',
        'illuminate/',
        'symfony/',
        'doctrine/',
        'laravel-doctrine/',
        'laminas/',
        'magento/',
        'yiisoft/',
        'cakephp/',
        'phalcon/',
        'slim/',
        'drupal/',
    ];

    /**
     * Inspect $rootDir without modifying disk and produce both a detected profile summary
     * and a tailored Sentinel Audit configuration array.
     *
     * @return array{
     *   profile: array{
     *     frameworks: list<string>,
     *     php_constraint: ?string,
     *     legacy_php: bool,
     *     has_frontend: bool,
     *     public_routes: list<string>,
     *     baseline_exists: bool
     *   },
     *   config: array<string, mixed>
     * }
     */
    public function detect(string $rootDir): array
    {
        $root = is_dir($rootDir) ? (realpath($rootDir) ?: rtrim($rootDir, "/\\")) : rtrim($rootDir, "/\\");
        $config = Config::starterTemplate();

        // Ensure tests/** and test/** are excluded by default
        foreach (['tests/**', 'test/**'] as $testPattern) {
            if (!in_array($testPattern, $config['exclude'], true)) {
                $config['exclude'][] = $testPattern;
            }
        }

        $frameworks = [];
        $phpConstraint = null;
        $legacyPhp = false;
        $hasFrontend = false;
        $discoveredPublicRoutes = [];
        $baselineExists = is_file($root . DIRECTORY_SEPARATOR . 'sentinel-baseline.json');

        // 1. Inspect composer.json
        $composerPackages = [];
        $composerPath = $root . DIRECTORY_SEPARATOR . 'composer.json';
        if (is_file($composerPath)) {
            $composerJson = $this->readJsonFile($composerPath);
            if ($composerJson !== null) {
                $require = isset($composerJson['require']) && is_array($composerJson['require']) ? $composerJson['require'] : [];
                $requireDev = isset($composerJson['require-dev']) && is_array($composerJson['require-dev']) ? $composerJson['require-dev'] : [];

                if (isset($require['php']) && is_string($require['php']) && trim($require['php']) !== '') {
                    $phpConstraint = trim($require['php']);
                    if ($this->constraintAllowsLegacyPhp($phpConstraint)) {
                        $legacyPhp = true;
                    }
                }

                foreach (array_keys($require) as $pkg) {
                    $composerPackages[strtolower((string) $pkg)] = true;
                }
                foreach (array_keys($requireDev) as $pkg) {
                    $composerPackages[strtolower((string) $pkg)] = true;
                }
            }
        }

        // Check .php-version if composer.json did not specify PHP constraint
        $phpVersionFile = $root . DIRECTORY_SEPARATOR . '.php-version';
        if ($phpConstraint === null && is_file($phpVersionFile)) {
            $pin = trim((string) @file_get_contents($phpVersionFile));
            if ($pin !== '') {
                $phpConstraint = $pin;
                if ($this->constraintAllowsLegacyPhp($pin)) {
                    $legacyPhp = true;
                }
            }
        }

        // Framework detection from composer packages & directory markers
        $isLaravel = isset($composerPackages['laravel/framework'])
            || isset($composerPackages['illuminate/foundation'])
            || is_file($root . DIRECTORY_SEPARATOR . 'artisan');
        if ($isLaravel) {
            $frameworks[] = 'Laravel';
        }

        $isDoctrine = isset($composerPackages['doctrine/orm'])
            || isset($composerPackages['doctrine/dbal'])
            || isset($composerPackages['laravel-doctrine/orm']);
        if ($isDoctrine) {
            $frameworks[] = 'Doctrine';
            foreach (['var/cache/**', 'storage/proxies/**'] as $doctrineExclude) {
                if (!in_array($doctrineExclude, $config['exclude'], true)) {
                    $config['exclude'][] = $doctrineExclude;
                }
            }
            $config['schema']['auto_discover'] = true;
        }

        if (isset($composerPackages['symfony/framework-bundle'])) {
            $frameworks[] = 'Symfony';
            foreach (['var/cache/**', 'var/log/**'] as $sfExclude) {
                if (!in_array($sfExclude, $config['exclude'], true)) {
                    $config['exclude'][] = $sfExclude;
                }
            }
        }

        if (isset($composerPackages['inertiajs/inertia-laravel'])) {
            $frameworks[] = 'Inertia';
            $hasFrontend = true;
        }

        if (isset($composerPackages['livewire/livewire'])) {
            $frameworks[] = 'Livewire';
        }

        // 2. Inspect package.json for Vue / Vite / Nuxt / frontend stack
        $packageJsonPath = $root . DIRECTORY_SEPARATOR . 'package.json';
        if (is_file($packageJsonPath)) {
            $hasFrontend = true;
            $pkgJson = $this->readJsonFile($packageJsonPath);
            if ($pkgJson !== null) {
                $npmPackages = [];
                foreach (['dependencies', 'devDependencies'] as $section) {
                    if (isset($pkgJson[$section]) && is_array($pkgJson[$section])) {
                        foreach (array_keys($pkgJson[$section]) as $dep) {
                            $npmPackages[strtolower((string) $dep)] = true;
                        }
                    }
                }

                if (isset($npmPackages['vue']) || isset($npmPackages['@inertiajs/vue3']) || isset($npmPackages['@inertiajs/vue2'])) {
                    $frameworks[] = 'Vue';
                }
                if (isset($npmPackages['vite']) || isset($npmPackages['laravel-vite-plugin'])) {
                    $frameworks[] = 'Vite';
                }
                if (isset($npmPackages['nuxt']) || isset($npmPackages['nuxt3'])) {
                    $frameworks[] = 'Nuxt';
                }
                if (isset($npmPackages['react'])) {
                    $frameworks[] = 'React';
                }
            }
        }

        // 3. Light filesystem scan for .vue / .js / HTML <script> / compiled assets & legacy PHP files
        if (is_dir($root)) {
            $fsSignals = $this->scanFilesystemSignals($root);
            if ($fsSignals['has_vue']) {
                $hasFrontend = true;
                if (!in_array('Vue', $frameworks, true)) {
                    $frameworks[] = 'Vue';
                }
            }
            if ($fsSignals['has_js'] || $fsSignals['has_html_script'] || $fsSignals['has_compiled_dir']) {
                $hasFrontend = true;
            }
            if ($fsSignals['has_legacy_ext']) {
                $legacyPhp = true;
            } elseif ($fsSignals['has_phtml']) {
                $hasModernMarker = $frameworks !== []
                    || $this->hasModernComposerFramework($composerPackages)
                    || ($phpConstraint !== null && !$this->constraintAllowsLegacyPhp($phpConstraint));
                if (!$hasModernMarker) {
                    $legacyPhp = true;
                }
            }
        }

        if (!$hasFrontend) {
            $config['packs']['vue-frontend'] = false;
            $config['include_compiled'] = false;
        }

        // 4. Lightly scan routes/*.php for common public routes
        $routesDir = $root . DIRECTORY_SEPARATOR . 'routes';
        if (is_dir($routesDir)) {
            $discoveredPublicRoutes = $this->discoverPublicRoutes($routesDir);
            if ($discoveredPublicRoutes !== []) {
                $existingAllowed = [];
                if (
                    isset($config['rules']['AUTH_UNPROTECTED_ROUTE']['options']['allowed_public_routes'])
                    && is_array($config['rules']['AUTH_UNPROTECTED_ROUTE']['options']['allowed_public_routes'])
                ) {
                    $existingAllowed = $config['rules']['AUTH_UNPROTECTED_ROUTE']['options']['allowed_public_routes'];
                }

                $mergedRoutes = array_values(array_unique(array_merge($existingAllowed, $discoveredPublicRoutes)));
                $config['rules']['AUTH_UNPROTECTED_ROUTE']['options']['allowed_public_routes'] = $mergedRoutes;
            }
        }

        // 5. Link sentinel-baseline.json if present
        if ($baselineExists) {
            $config['baseline'] = 'sentinel-baseline.json';
        }

        $frameworks = array_values(array_unique($frameworks));

        return [
            'profile' => [
                'frameworks' => $frameworks,
                'php_constraint' => $phpConstraint,
                'legacy_php' => $legacyPhp,
                'has_frontend' => $hasFrontend,
                'public_routes' => $discoveredPublicRoutes,
                'baseline_exists' => $baselineExists,
            ],
            'config' => $config,
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    private function readJsonFile(string $path): ?array
    {
        $raw = @file_get_contents($path);
        if (!is_string($raw) || trim($raw) === '') {
            return null;
        }

        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            return null;
        }

        return is_array($decoded) ? $decoded : null;
    }

    private function constraintAllowsLegacyPhp(string $constraint): bool
    {
        $trimmed = trim($constraint);
        if ($trimmed === '') {
            return false;
        }

        // Split OR alternatives (`||` or `|`). If ANY branch allows PHP < 8.2, return true.
        $branches = preg_split('/\s*\|\|?\s*/', $trimmed) ?: [];
        foreach ($branches as $branch) {
            $branch = trim($branch);
            if ($branch === '') {
                continue;
            }

            if ($this->branchAllowsLegacyPhp($branch)) {
                return true;
            }
        }

        return false;
    }

    private function branchAllowsLegacyPhp(string $branch): bool
    {
        // Handle hyphen ranges like "7.4 - 8.3" or "8.2 - 8.4" by inspecting the lower bound
        if (preg_match('/^(\d+(?:\.\d+)*)\s+-\s+\d/', $branch, $hyphenMatch) === 1) {
            $lower = $this->parseMajorMinor($hyphenMatch[1]);

            return $lower !== null && $this->isLegacyMajorMinor($lower[0], $lower[1]);
        }

        // Collapse whitespace after operators (e.g. "!= 8.1.0" -> "!=8.1.0", ">= 8.2" -> ">=8.2")
        $normalized = preg_replace('/(>=|<=|!=|==|[<>^~=!])\s+/', '$1', $branch) ?? $branch;
        $clauses = preg_split('/[\s,]+/', trim($normalized)) ?: [];

        $hasLowerBound = false;
        $effectiveLower = [0, 0];
        $hasUpperOnly = false;

        foreach ($clauses as $clause) {
            $clause = trim($clause);
            if ($clause === '') {
                continue;
            }

            // Exclusions like "!=8.1.0" never lower the minimum supported PHP version
            if (str_starts_with($clause, '!=')) {
                continue;
            }

            // Upper bounds like "<9.0" or "<=8.1" do not establish a lower bound
            if (str_starts_with($clause, '<')) {
                $hasUpperOnly = true;
                continue;
            }

            // Unbounded wildcards ("*", "x", "X") allow any PHP version including legacy
            if (preg_match('/^[xX*]$/', $clause) === 1) {
                $hasLowerBound = true;
                // Keep $effectiveLower unchanged (max with [0, 0])
                continue;
            }

            // Strip leading operators (^, ~, >=, >, ==, =) and optional 'v'
            $isStrictGreater = str_starts_with($clause, '>') && !str_starts_with($clause, '>=');
            $versionPart = ltrim($clause, '^~>=vV');

            // Wildcard major like "7.*" / "8.*" or single-digit "^7" / "^8"
            $parsed = $this->parseMajorMinor($versionPart);
            if ($parsed === null) {
                continue;
            }

            [$major, $minor] = $parsed;
            // For strict `>8.1` (without patch), next minor is 8.2; for `>8.1.0`, 8.1.1 is still 8.1!
            if ($isStrictGreater && preg_match('/^\d+\.\d+$/', $versionPart) === 1) {
                $minor++;
            }

            if (!$hasLowerBound || $major > $effectiveLower[0] || ($major === $effectiveLower[0] && $minor > $effectiveLower[1])) {
                $effectiveLower = [$major, $minor];
                $hasLowerBound = true;
            }
        }

        if ($hasLowerBound) {
            return $this->isLegacyMajorMinor($effectiveLower[0], $effectiveLower[1]);
        }

        // A branch with ONLY an upper bound (e.g. "<8.2" or "<=8.1") has implicit lower bound 0.0
        return $hasUpperOnly;
    }

    /**
     * @return array{0: int, 1: int}|null
     */
    private function parseMajorMinor(string $version): ?array
    {
        if (preg_match('/^(\d+)\.(\d+)/', $version, $m) === 1) {
            return [(int) $m[1], (int) $m[2]];
        }

        if (preg_match('/^(\d+)(?:\.[*xX])?$/', $version, $m) === 1) {
            return [(int) $m[1], 0];
        }

        return null;
    }

    private function isLegacyMajorMinor(int $major, int $minor): bool
    {
        return $major < 8 || ($major === 8 && $minor < 2);
    }

    /**
     * @param array<string, bool> $composerPackages
     */
    private function hasModernComposerFramework(array $composerPackages): bool
    {
        foreach (array_keys($composerPackages) as $pkg) {
            foreach (self::MODERN_FRAMEWORK_PACKAGE_PREFIXES as $prefix) {
                if (str_starts_with($pkg, $prefix)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @return array{has_vue: bool, has_js: bool, has_html_script: bool, has_compiled_dir: bool, has_legacy_ext: bool, has_phtml: bool}
     */
    private function scanFilesystemSignals(string $root): array
    {
        $hasVue = false;
        $hasJs = false;
        $hasHtmlScript = false;
        $hasCompiledDir = is_dir($root . DIRECTORY_SEPARATOR . 'dist')
            || is_dir($root . DIRECTORY_SEPARATOR . 'build')
            || is_dir($root . DIRECTORY_SEPARATOR . 'public' . DIRECTORY_SEPARATOR . 'build');
        $hasLegacyExt = false;
        $hasPhtml = false;

        try {
            $finder = (new Finder())
                ->files()
                ->in($root)
                ->depth('<= 4')
                ->ignoreDotFiles(true)
                ->ignoreVCS(true)
                ->ignoreUnreadableDirs()
                ->exclude(['vendor', 'node_modules', '.git', 'storage', 'var', 'bootstrap/cache', '.phpunit.cache'])
                ->name('/\.(?:vue|js|mjs|cjs|ts|jsx|tsx|html|htm|shtml|xhtml|php5|phtml|index)$/i');

            $inspected = 0;
            foreach ($finder as $file) {
                $inspected++;
                $ext = strtolower($file->getExtension());
                if ($ext === 'vue') {
                    $hasVue = true;
                } elseif (in_array($ext, ['js', 'mjs', 'cjs', 'ts', 'jsx', 'tsx'], true)) {
                    $hasJs = true;
                } elseif (in_array($ext, ['html', 'htm', 'shtml', 'xhtml'], true)) {
                    if (!$hasHtmlScript) {
                        $real = $file->getRealPath();
                        if ($real !== false) {
                            $sample = @file_get_contents($real, false, null, 0, 65536);
                            if (is_string($sample) && stripos($sample, '<script') !== false) {
                                $hasHtmlScript = true;
                            }
                        }
                    }
                } elseif ($ext === 'phtml') {
                    $hasPhtml = true;
                } elseif (in_array($ext, ['php5', 'index'], true)) {
                    $hasLegacyExt = true;
                }

                if (($hasVue && $hasJs && $hasHtmlScript && $hasLegacyExt && $hasPhtml) || $inspected >= 1500) {
                    break;
                }
            }
        } catch (\Throwable $e) {
            // Gracefully ignore unreadable subdirectories
        }

        return [
            'has_vue' => $hasVue,
            'has_js' => $hasJs,
            'has_html_script' => $hasHtmlScript,
            'has_compiled_dir' => $hasCompiledDir,
            'has_legacy_ext' => $hasLegacyExt,
            'has_phtml' => $hasPhtml,
        ];
    }

    /**
     * @return list<string>
     */
    private function discoverPublicRoutes(string $routesDir): array
    {
        $found = [];
        $files = @glob(rtrim($routesDir, '/\\') . DIRECTORY_SEPARATOR . '*.php');
        if (!is_array($files)) {
            return [];
        }

        foreach ($files as $file) {
            if (!is_file($file)) {
                continue;
            }
            $content = @file_get_contents($file);
            if (!is_string($content) || $content === '') {
                continue;
            }

            if (preg_match_all(
                '/Route::(?:get|post|put|patch|delete|any|options)\s*\(\s*[\'"]([^\'"]+)[\'"]/i',
                $content,
                $matches
            )) {
                foreach ($matches[1] as $rawUri) {
                    $uri = '/' . ltrim(trim($rawUri), '/');
                    if ($this->isCommonPublicRoute($uri)) {
                        $found[] = $uri;
                    }
                }
            }

            if (preg_match_all(
                '/Route::match\s*\(\s*\[[^\]]*\]\s*,\s*[\'"]([^\'"]+)[\'"]/i',
                $content,
                $matchCalls
            )) {
                foreach ($matchCalls[1] as $rawUri) {
                    $uri = '/' . ltrim(trim($rawUri), '/');
                    if ($this->isCommonPublicRoute($uri)) {
                        $found[] = $uri;
                    }
                }
            }
        }

        $unique = array_values(array_unique($found));
        sort($unique, SORT_STRING);

        return $unique;
    }

    private function isCommonPublicRoute(string $uri): bool
    {
        $lower = strtolower($uri);

        return in_array($lower, self::KNOWN_PUBLIC_ROUTES, true);
    }
}
