<?php

declare(strict_types=1);

namespace SentinelAudit\Collectors;

use PhpParser\Node;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\Expression;
use PhpParser\Node\Stmt\Namespace_;
use PhpParser\NodeFinder;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Parsers\PhpAstParser;

/**
 * Extracts safe, read-only GET route paths from scanned repository targets
 * (Laravel PHP route files, Laravel runtime introspection, OpenAPI/Swagger specs,
 * and non-Laravel legacy PHP entrypoints) to seed live DAST scans.
 */
final class LiveRouteExtractor
{
    /**
     * Exact segment or word tokens that indicate destructive or side-effecting operations
     * and must NEVER be probed automatically via GET.
     *
     * @var list<string>
     */
    private const DESTRUCTIVE_TOKENS = [
        'delete',
        'destroy',
        'remove',
        'logout',
        'signout',
        'sign-out',
        'log-out',
        'opt-out',
        'revoke',
        'ban',
        'disable',
        'enable',
        'deactivate',
        'suspend',
        'impersonate',
        'restore',
        'wipe',
        'uninstall',
        'rollback',
        'restart',
        'approve',
        'reject',
        'reset',
        'drop',
        'truncate',
        'seed',
        'migrate',
        'clear',
        'purge',
        'flush',
        'webhook',
        'webhooks',
        'callback',
        'callbacks',
        'pay',
        'checkout',
        'charge',
        'refund',
        'cancel',
        'unsubscribe',
        'verify',
        'confirm',
        'install',
        'setup',
        'export-all',
        'shutdown',
        'reboot',
    ];

    /**
     * Compound hyphenated destructive phrases checked directly against normalized hyphenated segments.
     *
     * @var list<string>
     */
    private const DESTRUCTIVE_COMPOUNDS = [
        'sign-out',
        'log-out',
        'export-all',
        'opt-out',
    ];

    /**
     * Route parameter names that should NOT be substituted with a numeric sample ID (`1`).
     *
     * @var list<string>
     */
    private const UNSAFE_PARAM_NAMES = [
        'any',
        'all',
        'wildcard',
        'fallback',
        'catchall',
        'catch_all',
        'slug',
        'uuid',
        'guid',
        'ulid',
        'token',
        'hash',
        'signature',
        'sig',
        'code',
        'path',
        'file',
        'filename',
        'filepath',
        'url',
        'uri',
        'redirect',
        'email',
        'username',
        'key',
        'secret',
        'locale',
        'lang',
        'language',
        'version',
        'type',
        'action',
        'method',
        'format',
        'ext',
        'extension',
        'query',
        'search',
        'q',
        'name',
        'domain',
        'host',
        'ip',
    ];

    /**
     * Suffixes indicating non-numeric / sensitive route parameters to skip.
     *
     * @var list<string>
     */
    private const UNSAFE_PARAM_SUFFIXES = [
        '_token',
        '_hash',
        '_code',
        '_slug',
        '_uuid',
        '_guid',
        '_path',
        '_file',
        '_key',
        '_secret',
        '_signature',
        '_url',
        '_uri',
        '_email',
    ];

    /**
     * Basenames of config, library, layout, and helper PHP files to skip when extracting
     * legacy (non-Laravel) PHP webroot endpoints.
     *
     * @var list<string>
     */
    private const LEGACY_SKIP_BASENAMES = [
        'config.php',
        'configuration.php',
        'settings.php',
        'db.php',
        'database.php',
        'conn.php',
        'connect.php',
        'connection.php',
        'pdo.php',
        'mysqli.php',
        'functions.php',
        'function.php',
        'helpers.php',
        'helper.php',
        'utils.php',
        'util.php',
        'common.php',
        'shared.php',
        'init.php',
        'bootstrap.php',
        'autoload.php',
        'loader.php',
        'sidenav.php',
        'sidebar.php',
        'nav.php',
        'navbar.php',
        'navigation.php',
        'menu.php',
        'header.php',
        'footer.php',
        'head.php',
        'layout.php',
        'template.php',
        'partials.php',
        'includes.php',
        'inc.php',
        'constants.php',
        'env.php',
        'router.php',
        'sentinel.php',
        'phpunit.php',
        'composer.php',
        'server.php',
    ];

    private PhpAstParser $phpParser;

    public function __construct(?PhpAstParser $phpParser = null)
    {
        $this->phpParser = $phpParser ?? new PhpAstParser();
    }

    /**
     * Extracts safe, read-only GET route paths from a local project directory.
     *
     * @return list<array{path: string, source: string, route_source: string, route_group: string}>
     */
    public function extractFromDirectory(
        string $dir,
        Config $config,
        ?int $maxRoutes = null,
        ?bool $probeParameterized = null
    ): array {
        if (!is_dir($dir)) {
            return [];
        }

        $effectiveMax = $maxRoutes !== null
            ? max(0, $maxRoutes)
            : max(0, (int) ($config->live['max_discovered_routes'] ?? 25));
        if ($effectiveMax === 0) {
            return [];
        }

        $effectiveParameterized = $probeParameterized !== null
            ? $probeParameterized
            : (bool) ($config->live['probe_parameterized_routes'] ?? true);

        $collected = (new FileTargetCollector())->collect([$dir], $config);
        $hasArtisan = is_file(rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . 'artisan');

        return $this->extractFromTargets(
            $collected['targets'],
            $effectiveMax,
            $effectiveParameterized,
            $hasArtisan ? true : null
        );
    }

    /**
     * Extracts safe, read-only GET route paths from already-collected ScanTargets.
     *
     * @param list<ScanTarget> $targets
     * @return list<array{path: string, source: string, route_source: string, route_group: string}>
     */
    public function extractFromTargets(
        array $targets,
        int $maxRoutes = 25,
        bool $probeParameterized = true,
        ?bool $isLaravelAppOverride = null
    ): array {
        $maxRoutes = max(0, $maxRoutes);
        if ($maxRoutes === 0 || $targets === []) {
            return [];
        }

        $isLaravelApp = $isLaravelAppOverride !== null
            ? $isLaravelAppOverride
            : $this->detectLaravelApp($targets);
        $customApiPrefix = $this->detectLaravelApiPrefix($targets);

        /** @var list<array{path: string, source: string, route_source: string, route_group: string}> $staticRoutes */
        $staticRoutes = [];
        /** @var list<array{path: string, source: string, route_source: string, route_group: string}> $parameterizedRoutes */
        $parameterizedRoutes = [];
        /** @var array<string, bool> $seen */
        $seen = [];

        foreach ($targets as $target) {
            // 1. Laravel runtime introspection target
            if ($target->isLaravelRuntime()) {
                $runtimeSource = $target->relativePath !== '' ? $target->relativePath : 'laravel://runtime';
                foreach ($this->extractFromLaravelRuntime($target, $customApiPrefix) as $runtimeRoute) {
                    $this->addCandidate(
                        $runtimeRoute['path'],
                        'laravel_runtime',
                        $runtimeSource,
                        $runtimeRoute['route_group'],
                        $probeParameterized,
                        $staticRoutes,
                        $parameterizedRoutes,
                        $seen
                    );
                }
                continue;
            }

            if (!$target->isFile()) {
                continue;
            }

            $relNorm = $this->normalizeRelPath($target->relativePath);
            $relLower = strtolower($relNorm);
            $baseLower = strtolower(basename($relNorm));

            // 2. Laravel PHP route files (routes/*.php)
            if ($target->language === 'php' && $this->isLaravelRouteFile($relLower)) {
                $isApiRouteFile = $relLower === 'routes/api.php' || str_ends_with($relLower, '/routes/api.php');
                $apiPrefix = $isApiRouteFile
                    ? ($customApiPrefix !== null ? $customApiPrefix : 'api')
                    : '';

                foreach ($this->extractFromLaravelRouteFile($target) as $rawPath) {
                    $prefixed = $this->applyApiPrefixIfNeeded($rawPath, $apiPrefix);
                    $lowerPrefixed = strtolower('/' . ltrim($prefixed, '/'));
                    $routeGroup = ($isApiRouteFile || $lowerPrefixed === '/api' || str_starts_with($lowerPrefixed, '/api/'))
                        ? 'api'
                        : 'web';
                    $this->addCandidate(
                        $prefixed,
                        'repo_routes',
                        $relNorm,
                        $routeGroup,
                        $probeParameterized,
                        $staticRoutes,
                        $parameterizedRoutes,
                        $seen
                    );
                }
                continue;
            }

            // 3. OpenAPI / Swagger JSON specs
            if ($this->isOpenApiJsonTarget($target, $baseLower)) {
                $decoded = json_decode($target->content, true);
                if (is_array($decoded)) {
                    foreach (self::extractRawPathsFromOpenApiArray($decoded) as $rawPath) {
                        $this->addCandidate(
                            $rawPath,
                            'openapi',
                            $relNorm,
                            'api',
                            $probeParameterized,
                            $staticRoutes,
                            $parameterizedRoutes,
                            $seen
                        );
                    }
                }
                continue;
            }

            // 4. OpenAPI / Swagger YAML specs
            if ($this->isOpenApiYamlTarget($target, $baseLower)) {
                foreach (self::extractRawPathsFromOpenApiYaml($target->content) as $rawPath) {
                    $this->addCandidate(
                        $rawPath,
                        'openapi',
                        $relNorm,
                        'api',
                        $probeParameterized,
                        $staticRoutes,
                        $parameterizedRoutes,
                        $seen
                    );
                }
                continue;
            }

            // 5. Non-Laravel / legacy PHP webroot endpoints
            if (!$isLaravelApp && $target->language === 'php') {
                $legacyPath = $this->extractLegacyPhpEndpointPath($relNorm);
                if ($legacyPath !== null) {
                    $legacyGroup = (str_starts_with($relLower, 'api/') || str_starts_with($relLower, 'public/api/'))
                        ? 'api'
                        : 'web';
                    $this->addCandidate(
                        $legacyPath,
                        'legacy_php',
                        $relNorm,
                        $legacyGroup,
                        $probeParameterized,
                        $staticRoutes,
                        $parameterizedRoutes,
                        $seen
                    );
                }
            }
        }

        $ordered = array_merge($staticRoutes, $parameterizedRoutes);

        return array_slice($ordered, 0, $maxRoutes);
    }

    /**
     * Extracts safe, read-only GET route paths from a decoded OpenAPI / Swagger specification array.
     *
     * @param array<string, mixed> $spec
     * @return list<array{path: string, source: string, route_source: string, route_group: string}>
     */
    public static function extractFromOpenApiArray(
        array $spec,
        int $maxRoutes = 25,
        bool $probeParameterized = true,
        string $source = 'openapi',
        ?string $routeSource = null,
        string $routeGroup = 'api'
    ): array {
        $maxRoutes = max(0, $maxRoutes);
        if ($maxRoutes === 0) {
            return [];
        }

        $effectiveRouteSource = ($routeSource !== null && trim($routeSource) !== '')
            ? trim($routeSource)
            : $source;
        $effectiveRouteGroup = trim($routeGroup) !== '' ? strtolower(trim($routeGroup)) : 'api';

        /** @var list<array{path: string, source: string, route_source: string, route_group: string}> $staticRoutes */
        $staticRoutes = [];
        /** @var list<array{path: string, source: string, route_source: string, route_group: string}> $parameterizedRoutes */
        $parameterizedRoutes = [];
        /** @var array<string, bool> $seen */
        $seen = [];

        foreach (self::extractRawPathsFromOpenApiArray($spec) as $rawPath) {
            self::addCandidateStatic(
                $rawPath,
                $source,
                $effectiveRouteSource,
                $effectiveRouteGroup,
                $probeParameterized,
                $staticRoutes,
                $parameterizedRoutes,
                $seen
            );
        }

        $ordered = array_merge($staticRoutes, $parameterizedRoutes);

        return array_slice($ordered, 0, $maxRoutes);
    }

    /**
     * Validates that a URL path (and optional query string) is strictly safe and non-destructive
     * for automated GET probing. Rejects schemes, protocol-relative URLs, userinfo, control chars
     * (raw or percent-encoded), encoded slashes/backslashes/dot-segments, wildcards, unresolved
     * template placeholders, and destructive/side-effect path segments or query parameters.
     */
    public static function isSafeGetProbePath(string $path): bool
    {
        if ($path === '' || strlen($path) > 2048) {
            return false;
        }

        // Reject control characters, whitespace, backslashes, userinfo, schemes, and protocol-relative hosts
        if (
            preg_match('/[\x00-\x20\x7F\\\\]/', $path) === 1
            || str_contains($path, '://')
            || str_starts_with($path, '//')
            || str_contains($path, '@')
            || str_contains($path, '#')
        ) {
            return false;
        }

        // Reject wildcard / unresolved template / HTML-unsafe chars
        if (preg_match('/[*${}<>"\'`]/', $path) === 1) {
            return false;
        }

        // Reject percent-encoded control chars (%00-%1F, %7F) and backslashes (%5C) across up to 2 decoding passes
        foreach (self::decodePasses($path, 2) as $pathVariant) {
            if (preg_match('/[\x00-\x1F\x7F\\\\]/', $pathVariant) === 1) {
                return false;
            }
        }

        // Split path and optional query string so BOTH are validated
        $pathOnly = $path;
        $queryString = null;
        $qPos = strpos($path, '?');
        if ($qPos !== false) {
            $pathOnly = substr($path, 0, $qPos);
            $queryString = substr($path, $qPos + 1);
        }

        if ($pathOnly === '') {
            return false;
        }

        $segments = explode('/', ltrim($pathOnly, '/'));
        foreach ($segments as $segment) {
            if ($segment === '') {
                continue;
            }

            foreach (self::decodePasses($segment, 2) as $segForm) {
                if (
                    $segForm === ''
                    || preg_match('/[\x00-\x1F\x7F\\\\\/]/', $segForm) === 1
                ) {
                    return false;
                }

                $segNoMatrix = explode(';', $segForm, 2)[0];
                if (
                    $segForm === '.'
                    || $segForm === '..'
                    || $segNoMatrix === '.'
                    || $segNoMatrix === '..'
                ) {
                    return false;
                }

                if (self::isDestructiveSegment($segForm)) {
                    return false;
                }
            }
        }

        if ($queryString !== null && $queryString !== '' && !self::isSafeQueryString($queryString)) {
            return false;
        }

        return true;
    }

    /**
     * Returns raw string plus up to $maxPasses iterative rawurldecode() forms.
     *
     * @return list<string>
     */
    private static function decodePasses(string $value, int $maxPasses = 2): array
    {
        $forms = [$value];
        $current = $value;
        for ($i = 0; $i < $maxPasses; $i++) {
            $decoded = rawurldecode($current);
            if ($decoded === $current) {
                break;
            }
            $forms[] = $decoded;
            $current = $decoded;
        }

        return $forms;
    }

    private static function isSafeQueryString(string $queryString): bool
    {
        $pairs = preg_split('/[&;]/', $queryString);
        if (!is_array($pairs)) {
            return false;
        }

        foreach ($pairs as $pair) {
            if ($pair === '') {
                continue;
            }

            $eqPos = strpos($pair, '=');
            $parts = $eqPos === false
                ? [$pair]
                : [substr($pair, 0, $eqPos), substr($pair, $eqPos + 1)];

            foreach ($parts as $rawPart) {
                if ($rawPart === '') {
                    continue;
                }

                $forms = self::decodePasses($rawPart, 2);
                $plusDecoded = str_replace('+', ' ', $rawPart);
                if ($plusDecoded !== $rawPart) {
                    $forms = array_merge($forms, self::decodePasses($plusDecoded, 2));
                }

                foreach (array_values(array_unique($forms)) as $form) {
                    if (preg_match('/[\x00-\x1F\x7F\\\\]/', $form) === 1) {
                        return false;
                    }
                    if (self::isDestructiveSegment($form)) {
                        return false;
                    }
                }
            }
        }

        return true;
    }

    private static function isDestructiveSegment(string $segment): bool
    {
        // Strip common web script extensions before checking destructive keywords
        $withoutExt = preg_replace('/\.(?:php[0-9]?|phtml|html?|json|xml|do|action|aspx?)$/i', '', $segment);
        $rawBase = is_string($withoutExt) ? $withoutExt : $segment;
        $lowerBase = strtolower($rawBase);

        if ($lowerBase === '') {
            return false;
        }

        if (in_array($lowerBase, self::DESTRUCTIVE_TOKENS, true)) {
            return true;
        }

        // Acronym-aware camelCase splitting (e.g. XMLDeleteUser -> XML-Delete-User, userLogOut -> user-Log-Out)
        $camelSplit = preg_replace(
            ['/([a-z0-9])([A-Z])/', '/([A-Z]+)([A-Z][a-z])/'],
            '$1-$2',
            $rawBase
        );
        $lowerCamel = strtolower(is_string($camelSplit) ? $camelSplit : $rawBase);

        // Normalize all non-alphanumeric separators (/, space, _, -, ., etc.) to '-' for compound checks
        $hyphenated = preg_replace('/[^a-z0-9]+/', '-', $lowerCamel);
        $hyphenated = trim(is_string($hyphenated) ? $hyphenated : $lowerCamel, '-');

        if ($hyphenated === '') {
            return false;
        }

        if (in_array($hyphenated, self::DESTRUCTIVE_TOKENS, true)) {
            return true;
        }

        foreach (self::DESTRUCTIVE_COMPOUNDS as $compound) {
            if (
                $hyphenated === $compound
                || str_starts_with($hyphenated, $compound . '-')
                || str_ends_with($hyphenated, '-' . $compound)
                || str_contains($hyphenated, '-' . $compound . '-')
            ) {
                return true;
            }
        }

        $tokens = preg_split('/[^a-z0-9]+/', $lowerCamel);
        if (!is_array($tokens)) {
            return false;
        }

        foreach ($tokens as $token) {
            if ($token !== '' && in_array($token, self::DESTRUCTIVE_TOKENS, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<ScanTarget> $targets
     */
    private function detectLaravelApp(array $targets): bool
    {
        foreach ($targets as $target) {
            if ($target->isLaravelRuntime()) {
                return true;
            }
            if (!$target->isFile()) {
                continue;
            }
            $relLower = strtolower($this->normalizeRelPath($target->relativePath));
            if (
                $relLower === 'artisan'
                || $relLower === 'routes/web.php'
                || $relLower === 'routes/api.php'
                || $relLower === 'bootstrap/app.php'
                || $relLower === 'app/http/kernel.php'
                || str_ends_with($relLower, '/routes/web.php')
                || str_ends_with($relLower, '/routes/api.php')
                || str_ends_with($relLower, '/bootstrap/app.php')
            ) {
                return true;
            }
            if (
                ($relLower === 'composer.json' || str_ends_with($relLower, '/composer.json'))
                && str_contains($target->content, '"laravel/framework"')
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Reads `bootstrap/app.php` (if present in targets) for Laravel 11+ `->withRouting(apiPrefix: '...')`.
     * Returns null when no custom apiPrefix is configured; returns '' if explicitly empty.
     *
     * @param list<ScanTarget> $targets
     */
    private function detectLaravelApiPrefix(array $targets): ?string
    {
        foreach ($targets as $target) {
            if (!$target->isFile() || $target->language !== 'php') {
                continue;
            }
            $relLower = strtolower($this->normalizeRelPath($target->relativePath));
            if ($relLower !== 'bootstrap/app.php' && !str_ends_with($relLower, '/bootstrap/app.php')) {
                continue;
            }

            $ast = $this->phpParser->parse($target->content, $target->identifier . ':' . md5($target->content));
            if ($ast === null) {
                continue;
            }

            $finder = new NodeFinder();
            foreach ($finder->findInstanceOf($ast, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier || strtolower($call->name->toString()) !== 'withrouting') {
                    continue;
                }
                if (!$this->canReadArgs($call)) {
                    continue;
                }

                $args = $call->getArgs();
                foreach ($args as $idx => $arg) {
                    $isNamedApiPrefix = $arg->name instanceof Identifier
                        && strtolower($arg->name->toString()) === 'apiprefix';
                    $isPositionalApiPrefix = $arg->name === null && $idx === 7;
                    if (!$isNamedApiPrefix && !$isPositionalApiPrefix) {
                        continue;
                    }

                    $str = $this->extractStringLiteral($arg->value);
                    if ($str !== null) {
                        return trim($str, '/');
                    }
                }
            }
        }

        return null;
    }

    private function isLaravelRouteFile(string $relLower): bool
    {
        if (preg_match('#(?:^|/)routes/.+\.php$#', $relLower) !== 1) {
            return false;
        }

        $base = basename($relLower);

        return !in_array($base, ['console.php', 'channels.php'], true);
    }

    /**
     * @return list<string>
     */
    private function extractFromLaravelRouteFile(ScanTarget $target): array
    {
        $ast = $this->phpParser->parse($target->content, $target->identifier . ':' . md5($target->content));
        if ($ast === null) {
            return [];
        }

        /** @var list<string> $paths */
        $paths = [];
        $this->walkRouteStatements($ast, '', [], $paths);

        return $paths;
    }

    /**
     * @param list<Node> $stmts
     * @param list<string> $routerVarNames
     * @param list<string> $paths
     */
    private function walkRouteStatements(array $stmts, string $inheritedPrefix, array $routerVarNames, array &$paths): void
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Expression) {
                $this->inspectRouteExpr($stmt->expr, $inheritedPrefix, $routerVarNames, $paths);
                continue;
            }

            if ($stmt instanceof Namespace_ && $stmt->stmts !== null) {
                $this->walkRouteStatements($stmt->stmts, $inheritedPrefix, $routerVarNames, $paths);
            }
        }
    }

    /**
     * @param list<string> $routerVarNames
     * @param list<string> $paths
     */
    private function inspectRouteExpr(Node\Expr $expr, string $inheritedPrefix, array $routerVarNames, array &$paths): void
    {
        $chain = $this->flattenRouteChain($expr, $routerVarNames);
        if ($chain === null) {
            return;
        }

        $chainPrefix = $inheritedPrefix;
        /** @var list<Node> $groupBodies */
        $groupBodies = [];
        /** @var list<string>|null $onlyActions */
        $onlyActions = null;
        /** @var list<string>|null $exceptActions */
        $exceptActions = null;
        /** @var array{method: string, uri: string}|null $routeDef */
        $routeDef = null;

        foreach ($chain as $call) {
            $methodName = strtolower($call['name']);
            $args = $call['args'];

            if ($methodName === 'prefix' && isset($args[0])) {
                $prefixStr = $this->extractStringLiteral($args[0]->value);
                if ($prefixStr !== null) {
                    $chainPrefix = $this->joinRoutePrefix($chainPrefix, $prefixStr);
                }
                continue;
            }

            if ($methodName === 'only') {
                $onlyActions = $this->extractStringListFromArgs($args);
                continue;
            }

            if ($methodName === 'except') {
                $exceptActions = $this->extractStringListFromArgs($args);
                continue;
            }

            if ($methodName === 'group') {
                foreach ($args as $arg) {
                    if ($arg->value instanceof Closure || $arg->value instanceof ArrowFunction) {
                        $groupBodies[] = $arg->value;
                    } elseif ($arg->value instanceof Array_) {
                        foreach ($arg->value->items as $item) {
                            if ($item === null || !$item->key instanceof String_) {
                                continue;
                            }
                            if (strtolower($item->key->value) === 'prefix') {
                                $prefixStr = $this->extractStringLiteral($item->value);
                                if ($prefixStr !== null) {
                                    $chainPrefix = $this->joinRoutePrefix($chainPrefix, $prefixStr);
                                }
                            }
                        }
                    }
                }
                continue;
            }

            if (in_array($methodName, ['get', 'any', 'view', 'resource', 'apiresource'], true)) {
                $uriStr = isset($args[0]) ? $this->extractStringLiteral($args[0]->value) : null;
                if ($uriStr !== null) {
                    $routeDef = [
                        'method' => $methodName,
                        'uri' => $uriStr,
                    ];
                }
                continue;
            }

            if ($methodName === 'match' && isset($args[0], $args[1])) {
                $httpMethods = array_map('strtolower', $this->extractStringListFromExpr($args[0]->value));
                if (in_array('get', $httpMethods, true)) {
                    $uriStr = $this->extractStringLiteral($args[1]->value);
                    if ($uriStr !== null) {
                        $routeDef = [
                            'method' => 'match',
                            'uri' => $uriStr,
                        ];
                    }
                }
            }
        }

        foreach ($groupBodies as $body) {
            if ($body instanceof Closure) {
                $childVars = $routerVarNames;
                if (isset($body->params[0]) && $body->params[0]->var instanceof Variable && is_string($body->params[0]->var->name)) {
                    $childVars[] = $body->params[0]->var->name;
                }
                $this->walkRouteStatements($body->stmts, $chainPrefix, array_values(array_unique($childVars)), $paths);
            } elseif ($body instanceof ArrowFunction) {
                $childVars = $routerVarNames;
                if (isset($body->params[0]) && $body->params[0]->var instanceof Variable && is_string($body->params[0]->var->name)) {
                    $childVars[] = $body->params[0]->var->name;
                }
                $this->inspectRouteExpr($body->expr, $chainPrefix, array_values(array_unique($childVars)), $paths);
            }
        }

        if ($routeDef === null) {
            return;
        }

        if ($routeDef['method'] === 'resource' || $routeDef['method'] === 'apiresource') {
            $resourceBase = $this->buildResourceBasePath($chainPrefix, $routeDef['uri']);
            if ($resourceBase === null) {
                return;
            }

            $active = ['index', 'show'];
            if ($onlyActions !== null && $onlyActions !== []) {
                $active = array_values(array_intersect($active, $onlyActions));
            }
            if ($exceptActions !== null && $exceptActions !== []) {
                $active = array_values(array_diff($active, $exceptActions));
            }

            if (in_array('index', $active, true)) {
                $paths[] = $resourceBase;
            }
            if (in_array('show', $active, true)) {
                $paths[] = rtrim($resourceBase, '/') . '/{id}';
            }

            return;
        }

        $paths[] = $this->joinRoutePrefix($chainPrefix, $routeDef['uri']);
    }

    /**
     * Converts a Laravel resource name (e.g. `items`, `/items`, `photos.comments`) into its base URL path.
     */
    private function buildResourceBasePath(string $prefix, string $resourceUri): ?string
    {
        $trimmed = trim($resourceUri, '/');
        if ($trimmed === '') {
            return null;
        }

        if (str_contains($trimmed, '.')) {
            $parts = array_values(array_filter(explode('.', $trimmed), static fn (string $p): bool => $p !== ''));
            if ($parts === []) {
                return null;
            }
            $built = [];
            $lastIdx = count($parts) - 1;
            foreach ($parts as $idx => $part) {
                $built[] = $part;
                if ($idx < $lastIdx) {
                    $built[] = '{id}';
                }
            }

            return $this->joinRoutePrefix($prefix, implode('/', $built));
        }

        return $this->joinRoutePrefix($prefix, $trimmed);
    }

    /**
     * @param list<string> $routerVarNames
     * @return list<array{name: string, args: list<Node\Arg>}>|null
     */
    private function flattenRouteChain(Node\Expr $expr, array $routerVarNames): ?array
    {
        $calls = [];
        $current = $expr;

        while ($current instanceof MethodCall) {
            if (!$current->name instanceof Identifier) {
                return null;
            }
            if (!$this->canReadArgs($current)) {
                return null;
            }
            $calls[] = [
                'name' => $current->name->toString(),
                'args' => $current->getArgs(),
            ];
            $current = $current->var;
        }

        if ($current instanceof StaticCall && $current->class instanceof Name && $current->name instanceof Identifier) {
            if (!$this->canReadArgs($current)) {
                return null;
            }
            if (strtolower($current->class->getLast()) !== 'route') {
                return null;
            }
            $calls[] = [
                'name' => $current->name->toString(),
                'args' => $current->getArgs(),
            ];

            return array_reverse($calls);
        }

        if (
            $current instanceof Variable
            && is_string($current->name)
            && $calls !== []
            && in_array($current->name, $routerVarNames, true)
        ) {
            return array_reverse($calls);
        }

        return null;
    }

    /**
     * Guards against PHP 8.1+ first-class callables (`foo(...)`) and PHP 8.6+ partial function
     * applications (`foo(?, ...)`) before calling CallLike::getArgs().
     */
    private function canReadArgs(Node $call): bool
    {
        if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
            return false;
        }
        if (method_exists($call, 'isPartialFunctionApplication') && $call->isPartialFunctionApplication()) {
            return false;
        }

        return method_exists($call, 'getArgs');
    }

    private function extractStringLiteral(Node\Expr $expr): ?string
    {
        if ($expr instanceof String_) {
            return $expr->value;
        }

        if ($expr instanceof Concat) {
            $left = $this->extractStringLiteral($expr->left);
            $right = $this->extractStringLiteral($expr->right);
            if ($left !== null && $right !== null) {
                return $left . $right;
            }
        }

        return null;
    }

    /**
     * @param list<Node\Arg> $args
     * @return list<string>
     */
    private function extractStringListFromArgs(array $args): array
    {
        $values = [];
        foreach ($args as $arg) {
            $values = array_merge($values, $this->extractStringListFromExpr($arg->value));
        }

        return $values;
    }

    /**
     * @return list<string>
     */
    private function extractStringListFromExpr(Node\Expr $expr): array
    {
        $single = $this->extractStringLiteral($expr);
        if ($single !== null) {
            return [strtolower(trim($single))];
        }

        if ($expr instanceof Array_) {
            $values = [];
            foreach ($expr->items as $item) {
                if ($item === null) {
                    continue;
                }
                $itemStr = $this->extractStringLiteral($item->value);
                if ($itemStr !== null) {
                    $values[] = strtolower(trim($itemStr));
                }
            }

            return $values;
        }

        return [];
    }

    private function joinRoutePrefix(string $prefix, string $uri): string
    {
        $cleanPrefix = trim($prefix, '/');
        $cleanUri = trim($uri, '/');

        if ($cleanPrefix === '' && $cleanUri === '') {
            return '/';
        }
        if ($cleanPrefix === '') {
            return '/' . $cleanUri;
        }
        if ($cleanUri === '') {
            return '/' . $cleanPrefix;
        }

        return '/' . $cleanPrefix . '/' . $cleanUri;
    }

    private function applyApiPrefixIfNeeded(string $path, string $apiPrefix): string
    {
        $cleanPrefix = trim($apiPrefix, '/');
        if ($cleanPrefix === '') {
            return $path;
        }

        $normalized = '/' . ltrim($path, '/');
        $lowerNorm = strtolower($normalized);
        $lowerPrefix = '/' . strtolower($cleanPrefix);

        if ($lowerNorm === $lowerPrefix || str_starts_with($lowerNorm, $lowerPrefix . '/')) {
            return $normalized;
        }

        return $this->joinRoutePrefix($cleanPrefix, $normalized);
    }

    /**
     * @return list<array{path: string, route_group: string}>
     */
    private function extractFromLaravelRuntime(ScanTarget $target, ?string $customApiPrefix = null): array
    {
        $routes = $target->metadata['routes'] ?? [];
        if (!is_array($routes)) {
            return [];
        }

        $cleanCustomPrefix = $customApiPrefix !== null ? strtolower(trim($customApiPrefix, '/')) : '';
        $entries = [];
        foreach ($routes as $route) {
            if (!is_array($route)) {
                continue;
            }
            $methods = array_map('strtoupper', array_map('strval', (array) ($route['methods'] ?? [])));
            if (!in_array('GET', $methods, true)) {
                continue;
            }
            $uri = trim((string) ($route['uri'] ?? ''));
            if ($uri === '') {
                continue;
            }

            $normalizedPath = '/' . ltrim($uri, '/');
            $lowerPath = strtolower($normalizedPath);
            $middleware = array_map('strtolower', array_map('strval', (array) ($route['middleware'] ?? [])));

            $isApi = in_array('api', $middleware, true)
                || $lowerPath === '/api'
                || str_starts_with($lowerPath, '/api/')
                || ($cleanCustomPrefix !== '' && ($lowerPath === '/' . $cleanCustomPrefix || str_starts_with($lowerPath, '/' . $cleanCustomPrefix . '/')));

            $entries[] = [
                'path' => $normalizedPath,
                'route_group' => $isApi ? 'api' : 'web',
            ];
        }

        return $entries;
    }

    private function isOpenApiJsonTarget(ScanTarget $target, string $baseLower): bool
    {
        if ($target->language !== 'json') {
            return false;
        }

        if (in_array($baseLower, ['openapi.json', 'swagger.json', 'api-docs.json'], true)) {
            return true;
        }

        return str_contains($target->content, '"paths"')
            && (str_contains($target->content, '"openapi"') || str_contains($target->content, '"swagger"'));
    }

    private function isOpenApiYamlTarget(ScanTarget $target, string $baseLower): bool
    {
        if ($target->language !== 'yaml') {
            return false;
        }

        if (in_array($baseLower, ['openapi.yaml', 'openapi.yml', 'swagger.yaml', 'swagger.yml', 'api-docs.yaml', 'api-docs.yml'], true)) {
            return true;
        }

        $hasOpenApiKey = false;
        $hasPathsKey = false;
        foreach ($target->lines() as $line) {
            if (!$hasOpenApiKey) {
                $trimmedLeft = ltrim($line, " \t");
                if (
                    preg_match('/\A(?:openapi|swagger)[ \t]*:/', $trimmedLeft) === 1
                ) {
                    $hasOpenApiKey = true;
                }
            }
            if (!$hasPathsKey && preg_match('/\Apaths[ \t]*:/', $line) === 1) {
                $hasPathsKey = true;
            }
            if ($hasOpenApiKey && $hasPathsKey) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $spec
     * @return list<string>
     */
    private static function extractRawPathsFromOpenApiArray(array $spec): array
    {
        if (!isset($spec['openapi']) && !isset($spec['swagger'])) {
            return [];
        }
        if (!isset($spec['paths']) || !is_array($spec['paths'])) {
            return [];
        }

        $basePrefix = self::extractOpenApiBasePrefix($spec);
        $rawPaths = [];

        foreach ($spec['paths'] as $pathKey => $pathItem) {
            if (!is_string($pathKey) || !is_array($pathItem)) {
                continue;
            }
            $lowerOps = array_change_key_case($pathItem, CASE_LOWER);
            if (!array_key_exists('get', $lowerOps)) {
                continue;
            }

            $cleanKey = '/' . ltrim($pathKey, '/');
            if ($basePrefix !== '' && !str_starts_with(strtolower($cleanKey), strtolower($basePrefix) . '/') && strtolower($cleanKey) !== strtolower($basePrefix)) {
                $cleanKey = rtrim($basePrefix, '/') . $cleanKey;
            }
            $rawPaths[] = $cleanKey;
        }

        return $rawPaths;
    }

    /**
     * @param array<string, mixed> $spec
     */
    private static function extractOpenApiBasePrefix(array $spec): string
    {
        if (isset($spec['basePath']) && is_string($spec['basePath'])) {
            $bp = trim($spec['basePath']);
            if ($bp !== '' && $bp !== '/' && !str_contains($bp, '{') && str_starts_with($bp, '/')) {
                return rtrim($bp, '/');
            }
        }

        if (isset($spec['servers']) && is_array($spec['servers']) && isset($spec['servers'][0]) && is_array($spec['servers'][0])) {
            $serverUrl = isset($spec['servers'][0]['url']) && is_string($spec['servers'][0]['url'])
                ? trim($spec['servers'][0]['url'])
                : '';
            if ($serverUrl !== '' && !str_contains($serverUrl, '{')) {
                if (str_starts_with($serverUrl, '/') && !str_starts_with($serverUrl, '//')) {
                    return rtrim($serverUrl, '/');
                }
                if (preg_match('/^https?:\/\//i', $serverUrl) === 1) {
                    $parsedPath = parse_url($serverUrl, PHP_URL_PATH);
                    if (is_string($parsedPath) && $parsedPath !== '' && $parsedPath !== '/') {
                        return rtrim($parsedPath, '/');
                    }
                }
            }
        }

        return '';
    }

    /**
     * Safe line-by-line OpenAPI / Swagger YAML extractor (zero YAML extension required).
     * Tracks top-level `paths:` -> `<indent>/path:` -> `<methodIndent>get:`.
     *
     * @return list<string>
     */
    private static function extractRawPathsFromOpenApiYaml(string $yaml): array
    {
        if ($yaml === '') {
            return [];
        }

        $lines = preg_split('/\R/', $yaml);
        if (!is_array($lines)) {
            return [];
        }

        $basePrefix = '';
        $inPaths = false;
        $pathIndent = null;
        $methodIndent = null;
        $currentPath = null;
        $currentPathRecorded = false;
        $rawPaths = [];

        foreach ($lines as $rawLine) {
            // Ignore empty lines and comments
            $trimmed = trim($rawLine);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }

            $indent = strlen($rawLine) - strlen(ltrim($rawLine, " \t"));

            // Top-level YAML key (indent 0)
            if ($indent === 0) {
                if (preg_match('/^basePath\s*:\s*["\']?(\/[^\s"\'#]*)["\']?/i', $trimmed, $bm) === 1) {
                    $bp = trim($bm[1]);
                    if ($bp !== '/' && !str_contains($bp, '{')) {
                        $basePrefix = rtrim($bp, '/');
                    }
                }

                if (preg_match('/^paths\s*:\s*(?:#.*)?$/', $trimmed) === 1) {
                    $inPaths = true;
                    $pathIndent = null;
                    $methodIndent = null;
                    $currentPath = null;
                    $currentPathRecorded = false;
                } else {
                    $inPaths = false;
                    $currentPath = null;
                    $methodIndent = null;
                }
                continue;
            }

            if (!$inPaths) {
                continue;
            }

            // Detect path entries directly under `paths:`
            if ($pathIndent === null || $indent <= $pathIndent) {
                if (preg_match('/^["\']?(\/(?:[^"\'#\s:{}]++|\{[^}]*+\})*+)["\']?\s*:/', $trimmed, $pm) === 1) {
                    $pathIndent = $indent;
                    $currentPath = $pm[1];
                    $methodIndent = null;
                    $currentPathRecorded = false;
                } else {
                    $currentPath = null;
                    $methodIndent = null;
                }
                continue;
            }

            if ($currentPath === null) {
                continue;
            }

            // First indentation level under a path key represents HTTP operations (get, post, parameters, etc.)
            if ($methodIndent === null) {
                $methodIndent = $indent;
            }

            if ($indent === $methodIndent && !$currentPathRecorded) {
                if (preg_match('/^["\']?get["\']?\s*:/i', $trimmed) === 1) {
                    $resolved = $currentPath;
                    if (
                        $basePrefix !== ''
                        && !str_starts_with(strtolower($resolved), strtolower($basePrefix) . '/')
                        && strtolower($resolved) !== strtolower($basePrefix)
                    ) {
                        $resolved = $basePrefix . $resolved;
                    }
                    $rawPaths[] = $resolved;
                    $currentPathRecorded = true;
                }
            }
        }

        return $rawPaths;
    }

    /**
     * Maps non-Laravel legacy PHP scripts under `api/*.php`, `public/api/*.php`, `web/*.php`,
     * or root-level `*.php` to clean webroot URL paths, skipping config/library/layout files.
     */
    private function extractLegacyPhpEndpointPath(string $relNorm): ?string
    {
        $lowerRel = strtolower($relNorm);
        $baseLower = strtolower(basename($relNorm));

        if (
            in_array($baseLower, self::LEGACY_SKIP_BASENAMES, true)
            || str_starts_with($baseLower, '_')
            || str_ends_with($baseLower, '.inc.php')
            || str_ends_with($baseLower, '.blade.php')
            || str_ends_with($baseLower, 'test.php')
            || str_ends_with($baseLower, 'controller.php')
            || str_ends_with($baseLower, 'model.php')
            || str_ends_with($baseLower, 'migration.php')
        ) {
            return null;
        }

        // Only match standard .php scripts
        if (!str_ends_with($lowerRel, '.php')) {
            return null;
        }

        // public/api/*.php (or nested public/api/**/*.php) -> /api/...
        if (str_starts_with($lowerRel, 'public/api/')) {
            return '/' . substr($relNorm, strlen('public/'));
        }

        // api/*.php (or nested api/**/*.php) -> /api/...
        if (str_starts_with($lowerRel, 'api/')) {
            return '/' . $relNorm;
        }

        // web/*.php -> /web/...
        if (str_starts_with($lowerRel, 'web/')) {
            return '/' . $relNorm;
        }

        // Root-level *.php (excluding index.php which is already probed as '/')
        if (!str_contains($relNorm, '/')) {
            if ($baseLower === 'index.php') {
                return null;
            }

            return '/' . $relNorm;
        }

        return null;
    }

    /**
     * @param list<array{path: string, source: string, route_source: string, route_group: string}> $staticRoutes
     * @param list<array{path: string, source: string, route_source: string, route_group: string}> $parameterizedRoutes
     * @param array<string, bool> $seen
     */
    private function addCandidate(
        string $rawPath,
        string $source,
        string $routeSource,
        string $routeGroup,
        bool $probeParameterized,
        array &$staticRoutes,
        array &$parameterizedRoutes,
        array &$seen
    ): void {
        self::addCandidateStatic(
            $rawPath,
            $source,
            $routeSource,
            $routeGroup,
            $probeParameterized,
            $staticRoutes,
            $parameterizedRoutes,
            $seen
        );
    }

    /**
     * @param list<array{path: string, source: string, route_source: string, route_group: string}> $staticRoutes
     * @param list<array{path: string, source: string, route_source: string, route_group: string}> $parameterizedRoutes
     * @param array<string, bool> $seen
     */
    private static function addCandidateStatic(
        string $rawPath,
        string $source,
        string $routeSource,
        string $routeGroup,
        bool $probeParameterized,
        array &$staticRoutes,
        array &$parameterizedRoutes,
        array &$seen
    ): void {
        $resolved = self::resolveProbePath($rawPath, $probeParameterized);
        if ($resolved === null) {
            return;
        }

        $cleanPath = $resolved['path'];
        if (isset($seen[$cleanPath])) {
            return;
        }
        $seen[$cleanPath] = true;

        $entry = [
            'path' => $cleanPath,
            'source' => $source,
            'route_source' => $routeSource,
            'route_group' => $routeGroup,
        ];

        if ($resolved['is_parameterized']) {
            $parameterizedRoutes[] = $entry;
        } else {
            $staticRoutes[] = $entry;
        }
    }

    /**
     * Normalizes a candidate route path, safely substitutes a single simple numeric/ID parameter
     * with `1` (when `$probeParameterized` is true), and enforces `isSafeGetProbePath()`.
     *
     * @return array{path: string, is_parameterized: bool}|null
     */
    private static function resolveProbePath(string $rawPath, bool $probeParameterized): ?array
    {
        $trimmed = trim($rawPath);
        if (
            $trimmed === ''
            || preg_match('/[\x00-\x20\x7F\\\\]/', $trimmed) === 1
            || str_contains($trimmed, '://')
            || str_starts_with($trimmed, '//')
            || str_contains($trimmed, '@')
            || str_contains($trimmed, '#')
        ) {
            return null;
        }

        $collapsed = preg_replace('#/+#', '/', '/' . ltrim($trimmed, '/'));
        $normalized = is_string($collapsed) ? $collapsed : ('/' . ltrim($trimmed, '/'));
        if ($normalized !== '/') {
            $normalized = rtrim($normalized, '/');
        }

        $hasBrace = str_contains($normalized, '{') || str_contains($normalized, '}');
        if (!$hasBrace) {
            if (!self::isSafeGetProbePath($normalized)) {
                return null;
            }

            return ['path' => $normalized, 'is_parameterized' => false];
        }

        if (!$probeParameterized) {
            return null;
        }

        // Only substitute a single simple numeric/ID parameter occupying a full path segment
        $matchCount = preg_match_all('/\{([^}]*)\}/', $normalized, $matches, PREG_SET_ORDER);
        if ($matchCount !== 1) {
            return null;
        }

        $placeholder = $matches[0][0];
        $inner = $matches[0][1];

        // Skip optional parameters like {id?}
        if ($inner === '' || str_ends_with($inner, '?')) {
            return null;
        }

        // Handle Laravel route-model binding column syntax ({user:id} vs {user:slug})
        $paramName = $inner;
        if (str_contains($inner, ':')) {
            $parts = explode(':', $inner, 2);
            if (strtolower($parts[1]) !== 'id') {
                return null;
            }
            $paramName = $parts[0];
        }

        if (preg_match('/^[A-Za-z][A-Za-z0-9_]*$/', $paramName) !== 1) {
            return null;
        }

        $lowerParam = strtolower($paramName);
        if (in_array($lowerParam, self::UNSAFE_PARAM_NAMES, true)) {
            return null;
        }
        foreach (self::UNSAFE_PARAM_SUFFIXES as $suffix) {
            if (str_ends_with($lowerParam, $suffix)) {
                return null;
            }
        }

        // Ensure the placeholder occupies a full path segment (e.g. /users/{id}, not /users/pre-{id})
        $segments = explode('/', ltrim($normalized, '/'));
        $replaced = false;
        foreach ($segments as $idx => $seg) {
            if ($seg === $placeholder) {
                $segments[$idx] = '1';
                $replaced = true;
            } elseif (str_contains($seg, '{') || str_contains($seg, '}')) {
                return null;
            }
        }

        if (!$replaced) {
            return null;
        }

        $finalPath = '/' . implode('/', $segments);
        if (!self::isSafeGetProbePath($finalPath)) {
            return null;
        }

        return ['path' => $finalPath, 'is_parameterized' => true];
    }

    private function normalizeRelPath(string $path): string
    {
        $norm = str_replace('\\', '/', $path);
        $cleaned = preg_replace('#^(?:\./|/)+#', '', $norm);

        return is_string($cleaned) ? $cleaned : $norm;
    }
}
