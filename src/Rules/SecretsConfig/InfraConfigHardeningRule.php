<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\SecretsConfig;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

/**
 * Infrastructure & web-server hardening checks for Dockerfiles, Docker Compose YAML,
 * Nginx (.conf), and Apache (.htaccess / .conf).
 */
final class InfraConfigHardeningRule extends AbstractRule
{
    /** @var list<string> */
    private const NON_ROOT_BASE_PREFIXES = [
        'serversideup/php',
        'bitnami/',
        'chainguard/',
        'cgr.dev/chainguard/',
    ];

    private const SECRET_KEY_REGEX = '/(?:^|_)(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_TOKEN|ACCESS_TOKEN|DB_PASS|JWT_SECRET|TOKEN)(?:$|_)/i';
    private const NON_SECRET_KEY_SUFFIX_REGEX = '/(?:_URL|_URI|_LIFETIME|_POLICY|_PREFIX|_COOKIE|_STORE|_MANAGER|_PROVIDER|_ISSUER|_AUDIENCE|_ENDPOINT|_TTL|_EXPIRY|_EXPIRES|_MAX_AGE|_HEADER|_NAME|_FIELD|_PARAM|_TYPE|_FORMAT|_ALGO|_ALGORITHM|_DRIVER|_PATH|_FILE|_DIR|_LENGTH|_LEN|_ENABLED|_MODE)$/i';
    private const PLACEHOLDER_VALUE_REGEX = '/^(?:changeme|change[_-]?me|replace[_-]?me|your[_-]?.*|example.*|placeholder|dummy|sample|test|testing|secret|password|token|xxx+|null|none|false|true|0|<[^>]+>|\$\{?[^}]+\}?|todo)$/i';

    public function id(): string
    {
        return 'INFRA_CONFIG_HARDENING';
    }

    public function title(): string
    {
        return 'Insecure container or web-server infrastructure configuration';
    }

    public function description(): string
    {
        return 'Detects container and web-server hardening flaws in Dockerfiles, Docker Compose, Nginx, and Apache configs (root containers, privileged mode, docker.sock mounts, alias traversal, weak TLS, PHP execution in uploads, and exposed dotfiles).';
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
        return 'CWE-250';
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

        $base = strtolower(basename(str_replace('\\', '/', $target->relativePath)));
        if ($target->language === 'dockerfile' || $target->language === 'conf' || $base === '.htaccess') {
            return true;
        }

        if ($target->language === 'yaml' && preg_match('/docker-?compose|^compose(?:\.[^.]+)?\.ya?ml$/i', $base) === 1) {
            return true;
        }

        return false;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $base = strtolower(basename(str_replace('\\', '/', $target->relativePath)));

        if ($target->language === 'dockerfile') {
            return $this->analyzeDockerfile($target);
        }

        if ($target->language === 'yaml') {
            return $this->analyzeDockerCompose($target);
        }

        if ($base === '.htaccess') {
            return $this->analyzeApache($target);
        }

        // `.conf` may be Nginx or Apache
        $findings = [];
        if ($this->looksLikeNginx($target->content)) {
            $findings = array_merge($findings, $this->analyzeNginx($target));
        }
        if ($this->looksLikeApache($target->content)) {
            $findings = array_merge($findings, $this->analyzeApache($target));
        }

        return $findings;
    }

    /**
     * @return list<Finding>
     */
    private function analyzeDockerfile(ScanTarget $target): array
    {
        $findings = [];
        $instructions = $this->parseDockerfileInstructions($target);

        $finalFromLine = null;
        $finalBaseImage = '';
        $finalUser = null;
        $finalUserLine = null;
        $finalIsNonRootBase = false;

        /** @var array<string, ?string> $stageUsers */
        $stageUsers = [];
        /** @var array<string, ?int> $stageUserLines */
        $stageUserLines = [];
        /** @var array<string, bool> $stageNonRoot */
        $stageNonRoot = [];
        $currentStageAlias = null;

        foreach ($instructions as $inst) {
            $keyword = $inst['keyword'];
            $args = $inst['args'];
            $line = $inst['line'];

            if ($keyword === 'FROM') {
                $finalFromLine = $line;
                $finalBaseImage = $this->extractFromImage($args);
                $lowerImage = strtolower($finalBaseImage);
                $currentStageAlias = $this->extractFromAlias($args);

                if (array_key_exists($lowerImage, $stageUsers)) {
                    // Multi-stage inheritance from an earlier build stage (e.g. `FROM base AS production`)
                    $finalUser = $stageUsers[$lowerImage];
                    $finalUserLine = $stageUserLines[$lowerImage] ?? $line;
                    $finalIsNonRootBase = $stageNonRoot[$lowerImage] ?? false;
                } else {
                    // External base image resets stage USER unless it is a known non-root image
                    $finalUser = null;
                    $finalUserLine = null;
                    $finalIsNonRootBase = $this->isKnownNonRootBaseImage($finalBaseImage);
                }

                if ($currentStageAlias !== null) {
                    $stageUsers[$currentStageAlias] = $finalUser;
                    $stageUserLines[$currentStageAlias] = $finalUserLine;
                    $stageNonRoot[$currentStageAlias] = $finalIsNonRootBase;
                }
                continue;
            }

            if ($keyword === 'USER') {
                $userToken = trim(preg_split('/\s+/', trim($args))[0] ?? '');
                $userPart = explode(':', trim($userToken, '"\''))[0];
                $finalUser = strtolower($userPart);
                $finalUserLine = $line;
                if ($currentStageAlias !== null) {
                    $stageUsers[$currentStageAlias] = $finalUser;
                    $stageUserLines[$currentStageAlias] = $finalUserLine;
                }
                continue;
            }

            if ($keyword === 'RUN') {
                if (preg_match('/\bchmod\b[^;&|\n]*\b0?777\b/i', $args) === 1) {
                    $findings[] = $this->finding(
                        $target,
                        'Dockerfile RUN instruction sets world-writable 777 permissions (`chmod ... 777`), violating least privilege (CWE-732).',
                        'Grant least-privilege permissions (such as 0755 for directories and 0644/0640 for files) owned by the non-root application user.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                        null,
                        [],
                        'CWE-732'
                    );
                }

                if ($this->hasRemotePipeToShell($args)) {
                    $findings[] = $this->finding(
                        $target,
                        'Dockerfile RUN instruction pipes a remote download directly into a shell (`curl/wget | sh/bash`), creating a supply-chain RCE risk.',
                        'Download version-pinned artifacts, verify their SHA-256 checksum, and execute only verified installers.',
                        $line,
                        $target->lineAt($line),
                        Severity::critical()
                    );
                }
                continue;
            }

            if ($keyword === 'ADD') {
                if (preg_match('/^(?:--[a-z0-9-]+=\S+\s+)*https?:\/\//i', trim($args)) === 1) {
                    $findings[] = $this->finding(
                        $target,
                        'Dockerfile uses `ADD` with an HTTP(S) URL, which fetches remote files without cryptographic checksum verification.',
                        'Use `RUN curl -fsSL ...` followed by SHA-256 checksum verification, or copy local build artifacts with `COPY`.',
                        $line,
                        $target->lineAt($line),
                        Severity::high()
                    );
                }
                continue;
            }

            if ($keyword === 'ENV' || $keyword === 'ARG') {
                foreach ($this->extractEnvArgAssignments($keyword, $args) as $pair) {
                    $key = $pair['key'];
                    $val = $pair['value'];
                    if (
                        preg_match(self::SECRET_KEY_REGEX, $key) === 1
                        && preg_match(self::NON_SECRET_KEY_SUFFIX_REGEX, $key) !== 1
                        && $this->isHardcodedSecretValue($val)
                    ) {
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Dockerfile %s instruction hardcodes a sensitive value for "%s", baking secrets into image layers and build history (CWE-798).', $keyword, $key),
                            'Pass secrets at runtime via environment injection / secret managers or Docker BuildKit `--mount=type=secret`, never in ENV/ARG defaults.',
                            $line,
                            sprintf('%s %s=<redacted>', $keyword, $key),
                            Severity::high(),
                            null,
                            ['key' => $key],
                            'CWE-798'
                        );
                    }
                }
            }
        }

        // Evaluate final stage USER
        if ($finalFromLine !== null) {
            if ($finalUser === 'root' || $finalUser === '0') {
                $findings[] = $this->finding(
                    $target,
                    sprintf('Dockerfile final stage explicitly switches to root (`USER %s`), running the container with UID 0 privileges.', $finalUser),
                    'Switch to a dedicated non-root user (e.g. `USER www-data` or `USER 1000:1000`) in the final stage.',
                    $finalUserLine,
                    $finalUserLine !== null ? $target->lineAt($finalUserLine) : 'USER ' . $finalUser,
                    Severity::high()
                );
            } elseif ($finalUser === null && !$finalIsNonRootBase) {
                $findings[] = $this->finding(
                    $target,
                    sprintf('Dockerfile final stage (`FROM %s`) has no `USER` instruction, so the container runs as root (UID 0) by default.', $finalBaseImage !== '' ? $finalBaseImage : 'unknown'),
                    'Add a non-root `USER` instruction (e.g. `USER www-data` or a dedicated non-root UID) to the final stage, or use a non-root base image.',
                    $finalFromLine,
                    $target->lineAt($finalFromLine),
                    Severity::high()
                );
            }
        }

        return $findings;
    }

    /**
     * @return list<Finding>
     */
    private function analyzeDockerCompose(ScanTarget $target): array
    {
        $findings = [];
        $lines = $target->lines();
        $inCapAdd = false;
        $capAddIndent = 0;

        foreach ($lines as $idx => $rawLine) {
            $lineNum = $idx + 1;
            $trimmed = ltrim($rawLine);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }

            $indent = strlen($rawLine) - strlen($trimmed);
            $code = $this->stripYamlInlineComment($rawLine);

            // Track multi-line `cap_add:` blocks
            if ($inCapAdd) {
                if ($indent <= $capAddIndent && !str_starts_with(trim($code), '-')) {
                    $inCapAdd = false;
                } elseif (preg_match('/^\s*-\s*["\']?(?:CAP_)?(SYS_ADMIN|ALL)["\']?\s*$/i', $code, $m) === 1) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Docker Compose grants dangerous Linux capability "%s" via `cap_add`, enabling container escape to the host.', strtoupper($m[1])),
                        'Drop all capabilities (`cap_drop: [ALL]`) and add only the minimal required capability instead of SYS_ADMIN or ALL.',
                        $lineNum,
                        $rawLine,
                        Severity::critical()
                    );
                }
            }

            // Inline `cap_add: [SYS_ADMIN]` or start of `cap_add:` block
            if (preg_match('/^\s*cap_add\s*:\s*(.*)$/i', $code, $m) === 1) {
                $rest = trim($m[1]);
                if ($rest === '') {
                    $inCapAdd = true;
                    $capAddIndent = $indent;
                } elseif (preg_match('/\b(?:CAP_)?(SYS_ADMIN|ALL)\b/i', $rest, $cm) === 1) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Docker Compose grants dangerous Linux capability "%s" via `cap_add`, enabling container escape to the host.', strtoupper($cm[1])),
                        'Drop all capabilities (`cap_drop: [ALL]`) and avoid SYS_ADMIN or ALL.',
                        $lineNum,
                        $rawLine,
                        Severity::critical()
                    );
                }
            }

            // `privileged: true` (unquoted or quoted)
            if (preg_match('/^\s*privileged\s*:\s*[\'"]?true[\'"]?(?:\s|$)/i', $code) === 1) {
                $findings[] = $this->finding(
                    $target,
                    'Docker Compose runs a container with `privileged: true`, granting full host kernel and device access.',
                    'Remove `privileged: true` and grant only specific, minimal capabilities if strictly required.',
                    $lineNum,
                    $rawLine,
                    Severity::critical()
                );
            }

            // `/var/run/docker.sock` mount
            if (stripos($code, '/var/run/docker.sock') !== false) {
                $findings[] = $this->finding(
                    $target,
                    'Docker Compose mounts `/var/run/docker.sock` into a container, granting root-equivalent control over the Docker host daemon.',
                    'Remove the Docker socket mount or isolate access behind a strictly filtered read-only proxy.',
                    $lineNum,
                    $rawLine,
                    Severity::critical()
                );
            }

            // Explicit `0.0.0.0:3306|5432|6379|27017` public DB port binds
            if (preg_match('/0\.0\.0\.0:(3306|5432|6379|27017)(?::\d+)?(?:\/(?:tcp|udp))?\b/', $code, $pm) === 1) {
                $findings[] = $this->finding(
                    $target,
                    sprintf('Docker Compose binds database port %s on all network interfaces (`0.0.0.0:%s`), exposing the datastore beyond localhost.', $pm[1], $pm[1]),
                    sprintf('Bind database ports to loopback (`127.0.0.1:%s:%s`) or keep the datastore on an internal Docker network without publishing host ports.', $pm[1], $pm[1]),
                    $lineNum,
                    $rawLine,
                    Severity::high()
                );
            }
        }

        return $findings;
    }

    /**
     * @return list<Finding>
     */
    private function analyzeNginx(ScanTarget $target): array
    {
        $findings = [];
        $lines = $target->lines();

        $braceDepth = 0;

        // Stack of active `location` blocks so nested blocks (e.g. `location ~ \.php$` inside `location /uploads`) inherit upload context
        /**
         * @var list<array{
         *   depth: int,
         *   modifier: string,
         *   path: string,
         *   line: int,
         *   isUploads: bool,
         *   uploadsPath: string,
         *   isDotfile: bool,
         *   hasDeny: bool,
         *   hasAllowAll: bool
         * }> $locationStack
         */
        $locationStack = [];

        // Track active `server` block context
        $inServer = false;
        $serverDepth = 0;
        $serverStartLine = 0;
        $serverHasRoot = false;
        $serverHasFastcgi = false;
        $serverHasDotfileDeny = false;

        foreach ($lines as $idx => $rawLine) {
            $lineNum = $idx + 1;
            $code = $this->stripHashComment($rawLine);
            $trimmed = trim($code);
            if ($trimmed === '') {
                continue;
            }

            // Detect `server {` block entry
            if (!$inServer && preg_match('/^server\s*\{/i', $trimmed) === 1) {
                $inServer = true;
                $serverDepth = $braceDepth;
                $serverStartLine = $lineNum;
                $serverHasRoot = false;
                $serverHasFastcgi = false;
                $serverHasDotfileDeny = false;
            }

            // Detect `location ... {` block entry and push onto stack
            if (preg_match('/^location\s+(?:(=|~\*|~|\^~)\s+)?([^\s{]+)\s*\{/i', $trimmed, $lm) === 1) {
                $locMod = trim($lm[1]);
                $locPath = trim($lm[2], '"\'');
                $parentLoc = $locationStack !== [] ? $locationStack[count($locationStack) - 1] : null;
                $selfIsUploads = $this->isStaticUploadsLocationPath($locPath);
                $parentIsUploads = $parentLoc !== null && $parentLoc['isUploads'];
                $effectiveIsUploads = $selfIsUploads || $parentIsUploads;
                $effectiveUploadsPath = $selfIsUploads
                    ? $locPath
                    : ($parentIsUploads ? $parentLoc['uploadsPath'] : '');

                $isDotfile = $inServer && (
                    preg_match('/(?:\/|\))\\\\\./', $locPath) === 1
                    || preg_match('/\\\\\.\(?[^)]*(?:env|git|ht)/i', $locPath) === 1
                );

                $locationStack[] = [
                    'depth' => $braceDepth,
                    'modifier' => $locMod,
                    'path' => $locPath,
                    'line' => $lineNum,
                    'isUploads' => $effectiveIsUploads,
                    'uploadsPath' => $effectiveUploadsPath,
                    'isDotfile' => $isDotfile,
                    'hasDeny' => false,
                    'hasAllowAll' => false,
                ];
            }

            $topIdx = $locationStack !== [] ? count($locationStack) - 1 : null;
            $currentLocation = $topIdx !== null ? $locationStack[$topIdx] : null;

            if ($inServer) {
                if (preg_match('/\broot\s+[^;]+;/i', $trimmed) === 1) {
                    $serverHasRoot = true;
                }
                if (preg_match('/\bfastcgi_pass\s+[^;]+;/i', $trimmed) === 1) {
                    $serverHasFastcgi = true;
                }
                // Recognize security/dotfile include snippets such as `include snippets/deny-dotfiles.conf;`
                if (
                    preg_match('/\binclude\s+([^;]+);/i', $trimmed, $incMatch) === 1
                    && preg_match('/(?:deny|dotfile|dotfiles|hidden|security|hardening|common)/i', $incMatch[1]) === 1
                ) {
                    $serverHasDotfileDeny = true;
                }
            }

            // Track actual deny/allow directives inside a dotfile location block
            if ($topIdx !== null && $locationStack[$topIdx]['isDotfile']) {
                if (preg_match('/\b(?:deny\s+all|return\s+(?:403|404))\b/i', $trimmed) === 1) {
                    $locationStack[$topIdx]['hasDeny'] = true;
                }
                if (preg_match('/\ballow\s+all\b/i', $trimmed) === 1) {
                    $locationStack[$topIdx]['hasAllowAll'] = true;
                }
            }

            // 1. Off-by-slash `alias` path traversal
            if ($currentLocation !== null && preg_match('/\balias\s+([^;]+);/i', $trimmed, $am) === 1) {
                $aliasTarget = trim($am[1], " \t\"'");
                $locMod = $currentLocation['modifier'];
                $locPath = $currentLocation['path'];
                $locLine = $currentLocation['line'];
                $isPrefixLocation = ($locMod === '' || $locMod === '^~');
                if (
                    $isPrefixLocation
                    && str_starts_with($locPath, '/')
                    && strlen($locPath) > 1
                    && !str_ends_with($locPath, '/')
                    && str_ends_with($aliasTarget, '/')
                ) {
                    $findings[] = $this->finding(
                        $target,
                        sprintf(
                            'Nginx off-by-slash `alias` path traversal: `location %s` (no trailing slash) paired with `alias %s` (with trailing slash) allows `../` parent-directory reads (CWE-22).',
                            $locPath,
                            $aliasTarget
                        ),
                        sprintf('Add a trailing slash to the location prefix (`location %s/`) so both `location` and `alias` end with `/`.', $locPath),
                        $lineNum,
                        $rawLine,
                        Severity::high(),
                        null,
                        ['location_line' => $locLine],
                        'CWE-22'
                    );
                }
            }

            // 2. `autoindex on;`
            if (preg_match('/\bautoindex\s+on\s*;/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    $target,
                    'Nginx enables directory listing via `autoindex on;`, exposing server files to unauthenticated browsing (CWE-548).',
                    'Disable directory indexing with `autoindex off;` or remove the directive.',
                    $lineNum,
                    $rawLine,
                    Severity::medium(),
                    null,
                    [],
                    'CWE-548'
                );
            }

            // 3. `proxy_ssl_verify off;`
            if (preg_match('/\bproxy_ssl_verify\s+off\s*;/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    $target,
                    'Nginx disables upstream TLS certificate verification via `proxy_ssl_verify off;`, enabling MITM attacks against backend services (CWE-295).',
                    'Set `proxy_ssl_verify on;` and configure `proxy_ssl_trusted_certificate` with the expected CA bundle.',
                    $lineNum,
                    $rawLine,
                    Severity::high(),
                    null,
                    [],
                    'CWE-295'
                );
            }

            // 4. Weak `ssl_protocols` (SSLv2/SSLv3/TLSv1/TLSv1.1 — never TLSv1.2/TLSv1.3)
            if (preg_match('/\bssl_protocols\s+([^;]+);/i', $trimmed, $sm) === 1) {
                if (preg_match_all('/(?<![A-Za-z0-9_.])(SSLv2|SSLv3|TLSv1(?:\.1)?)(?![.\d])/i', $sm[1], $weakMatches) > 0) {
                    $weakList = implode(', ', array_unique($weakMatches[1]));
                    $findings[] = $this->finding(
                        $target,
                        sprintf('Nginx `ssl_protocols` enables deprecated/insecure TLS protocol(s): %s (CWE-327).', $weakList),
                        'Restrict `ssl_protocols` to `TLSv1.2 TLSv1.3;`.',
                        $lineNum,
                        $rawLine,
                        Severity::high(),
                        null,
                        [],
                        'CWE-327'
                    );
                }
            }

            // 5. `fastcgi_pass` inside an uploads location block (including nested `location ~ \.php$` inside `location /uploads`)
            if ($currentLocation !== null && $currentLocation['isUploads'] && preg_match('/\bfastcgi_pass\b/i', $trimmed) === 1) {
                $uploadsLabel = $currentLocation['uploadsPath'] !== '' ? $currentLocation['uploadsPath'] : $currentLocation['path'];
                $findings[] = $this->finding(
                    $target,
                    sprintf('Nginx executes PHP via `fastcgi_pass` inside uploads location `%s`, turning uploaded files into remote code execution (CWE-434).', $uploadsLabel),
                    'Remove `fastcgi_pass` from upload directories and explicitly deny `.php` execution under `/uploads`.',
                    $lineNum,
                    $rawLine,
                    Severity::critical(),
                    null,
                    [],
                    'CWE-434'
                );
            }

            // 6. `merge_slashes off;`
            if (preg_match('/\bmerge_slashes\s+off\s*;/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    $target,
                    'Nginx disables URI slash merging via `merge_slashes off;`, allowing repeated-slash paths (e.g. `//.env` or `//admin`) to bypass single-slash `location` deny rules protecting dotfiles or restricted prefixes (CWE-22).',
                    'Set `merge_slashes on;` (the secure default) or remove `merge_slashes off;`.',
                    $lineNum,
                    $rawLine,
                    Severity::high(),
                    null,
                    [],
                    'CWE-22'
                );
            }

            // Update brace depth and close active blocks
            $braceDepth += substr_count($trimmed, '{') - substr_count($trimmed, '}');
            if ($braceDepth < 0) {
                $braceDepth = 0;
            }

            while ($locationStack !== [] && $braceDepth <= $locationStack[count($locationStack) - 1]['depth']) {
                $closedLoc = array_pop($locationStack);
                if ($inServer && $closedLoc['isDotfile'] && $closedLoc['hasDeny'] && !$closedLoc['hasAllowAll']) {
                    $serverHasDotfileDeny = true;
                }
            }

            if ($inServer && $braceDepth <= $serverDepth) {
                if ($serverHasRoot && $serverHasFastcgi && !$serverHasDotfileDeny) {
                    $findings[] = $this->finding(
                        $target,
                        'Nginx PHP vhost `server` block (with `root` and `fastcgi_pass`) lacks a dotfile deny rule (`location ~ /\.`), risking `.env` and `.git` disclosure (CWE-538).',
                        'Add `location ~ /\.(?!well-known).* { deny all; }` inside the `server` block.',
                        $serverStartLine,
                        $target->lineAt($serverStartLine),
                        Severity::medium(),
                        null,
                        [],
                        'CWE-538'
                    );
                }
                $inServer = false;
            }
        }

        return $findings;
    }

    /**
     * @return list<Finding>
     */
    private function analyzeApache(ScanTarget $target): array
    {
        $findings = [];
        $lines = $target->lines();

        $inSensitiveFilesBlock = false;
        $sensitiveFilesPattern = '';
        $inUploadExtFilesBlock = false;
        $uploadExtPattern = '';

        foreach ($lines as $idx => $rawLine) {
            $lineNum = $idx + 1;
            $code = $this->stripHashComment($rawLine);
            $trimmed = trim($code);
            if ($trimmed === '') {
                continue;
            }

            // Track `<FilesMatch ...>` and `<Files ...>` blocks
            if (preg_match('/^<Files(?:Match)?\s+([^>]+)>/i', $trimmed, $fm) === 1) {
                $pattern = trim($fm[1], " \t\"'");
                if (preg_match('/(?:\.env|\.git|\.sql|env|git|sql)/i', $pattern) === 1 && preg_match('/\\\\?\.(?:env|git|sql)|(?:env|git|sql)/i', $pattern) === 1) {
                    // Confirm pattern targets dotfiles/sql files rather than unrelated words
                    if (preg_match('/(?:\.|\\.)(?:env|git|sql)|\((?:[^)]*\b(?:env|git|sql)\b[^)]*)\)/i', $pattern) === 1) {
                        $inSensitiveFilesBlock = true;
                        $sensitiveFilesPattern = $pattern;
                    }
                }
                if (preg_match('/\b(?:jpg|jpeg|png|gif|svg|webp)\b/i', $pattern) === 1) {
                    $inUploadExtFilesBlock = true;
                    $uploadExtPattern = $pattern;
                }
                continue;
            }

            if (preg_match('/^<\/Files(?:Match)?>/i', $trimmed) === 1) {
                $inSensitiveFilesBlock = false;
                $sensitiveFilesPattern = '';
                $inUploadExtFilesBlock = false;
                $uploadExtPattern = '';
                continue;
            }

            // 1. `Options +Indexes` / `Options Indexes` without `-Indexes`
            if (preg_match('/^Options\s+(.+)$/i', $trimmed, $om) === 1) {
                $opts = $om[1];
                if (preg_match('/(?:^|\s)\+?Indexes(?:\s|$)/i', $opts) === 1 && preg_match('/(?:^|\s)-Indexes(?:\s|$)/i', $opts) !== 1) {
                    $findings[] = $this->finding(
                        $target,
                        'Apache configuration enables directory listing via `Options Indexes`, exposing webroot directory contents (CWE-548).',
                        'Replace `Indexes` with `Options -Indexes`.',
                        $lineNum,
                        $rawLine,
                        Severity::medium(),
                        null,
                        [],
                        'CWE-548'
                    );
                }
            }

            // 2. `php_flag display_errors on`
            if (preg_match('/^php_(?:admin_)?(?:flag|value)\s+display_errors\s+(?:on|1|true)\b/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    $target,
                    'Apache configuration enables `display_errors on`, leaking PHP stack traces, file paths, and sensitive internals to visitors (CWE-209).',
                    'Set `php_flag display_errors off` and log errors securely server-side.',
                    $lineNum,
                    $rawLine,
                    Severity::high(),
                    null,
                    [],
                    'CWE-209'
                );
            }

            // 3. `AddType` / `AddHandler` / `SetHandler` PHP execution mapped to image/upload extensions
            if (preg_match('/^(?:AddType|AddHandler)\s+[^\n]*(?:php|x-httpd-php)[^\n]*\.(?:jpg|jpeg|png|gif|svg|webp|ico|bmp)\b/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    $target,
                    'Apache maps image/upload file extensions to the PHP handler (`AddType`/`AddHandler`), enabling arbitrary PHP execution via uploaded images (CWE-434).',
                    'Remove image extensions from PHP `AddType`/`AddHandler` directives and restrict PHP execution strictly to `.php` files outside upload directories.',
                    $lineNum,
                    $rawLine,
                    Severity::critical(),
                    null,
                    [],
                    'CWE-434'
                );
            }

            if ($inUploadExtFilesBlock && preg_match('/^SetHandler\s+[^\n]*(?:php|x-httpd-php)/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    $target,
                    sprintf('Apache `<FilesMatch "%s">` maps image/upload extensions to PHP via `SetHandler`, enabling RCE through uploaded images (CWE-434).', $uploadExtPattern),
                    'Never map image or upload extensions to a PHP handler.',
                    $lineNum,
                    $rawLine,
                    Severity::critical(),
                    null,
                    [],
                    'CWE-434'
                );
            }

            // 4. `Allow from all` / `Require all granted` inside `<FilesMatch>` matching `.env`/`.git`/`.sql`
            if ($inSensitiveFilesBlock && preg_match('/^(?:Allow\s+from\s+all|Require\s+all\s+granted)\b/i', $trimmed) === 1) {
                $findings[] = $this->finding(
                    $target,
                    sprintf('Apache `<FilesMatch "%s">` explicitly grants public access (`%s`) to sensitive dotfiles or SQL dumps (CWE-538).', $sensitiveFilesPattern, $trimmed),
                    'Use `Require all denied` (Apache 2.4+) or `Deny from all` for `.env`, `.git`, and `.sql` files.',
                    $lineNum,
                    $rawLine,
                    Severity::critical(),
                    null,
                    [],
                    'CWE-538'
                );
            }
        }

        return $findings;
    }

    /**
     * @return list<array{keyword: string, args: string, line: int}>
     */
    private function parseDockerfileInstructions(ScanTarget $target): array
    {
        $instructions = [];
        $lines = $target->lines();
        $total = count($lines);
        $i = 0;

        while ($i < $total) {
            $raw = $lines[$i];
            $trimmed = trim($raw);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                $i++;
                continue;
            }

            $startLine = $i + 1;
            $combined = $trimmed;

            while (str_ends_with($combined, '\\') && ($i + 1) < $total) {
                $combined = rtrim(substr($combined, 0, -1)) . ' ';
                // Advance past inline `# comment` or blank lines inside a `\`-continued instruction without terminating continuation
                while (($i + 1) < $total) {
                    $i++;
                    $next = trim($lines[$i]);
                    if ($next === '' || str_starts_with($next, '#')) {
                        continue;
                    }
                    $combined .= $next;
                    break;
                }
            }

            if (preg_match('/^([A-Za-z]+)\s+(.*)$/', $combined, $m) === 1) {
                $instructions[] = [
                    'keyword' => strtoupper($m[1]),
                    'args' => trim($m[2]),
                    'line' => $startLine,
                ];
            }

            $i++;
        }

        return $instructions;
    }

    private function extractFromImage(string $args): string
    {
        $tokens = preg_split('/\s+/', trim($args)) ?: [];
        foreach ($tokens as $token) {
            if ($token === '' || str_starts_with($token, '--')) {
                continue;
            }

            return $token;
        }

        return '';
    }

    private function extractFromAlias(string $args): ?string
    {
        if (preg_match('/\bAS\s+([A-Za-z0-9._-]+)\b/i', $args, $m) === 1) {
            return strtolower($m[1]);
        }

        return null;
    }

    private function isStaticUploadsLocationPath(string $path): bool
    {
        $clean = trim($path, " \t\"'");
        if (preg_match('/(?:^|\^|\/)api(?:\/|$)/i', $clean) === 1) {
            return false;
        }

        return preg_match('/(?:^|\^)(?:\/(?:public|var\/www|wp-content|content|assets|static|app))?\/(?:uploads|media|storage|files)(?:\/|$|\.|\[|\()/i', $clean) === 1
            || preg_match('/(?:^|\^)\/upload(?:\/|\.|\[|\()/i', $clean) === 1
            || preg_match('/\/uploads(?:\/|$|\.|\[|\()/i', $clean) === 1;
    }

    private function isKnownNonRootBaseImage(string $image): bool
    {
        $lower = strtolower(trim($image));
        if ($lower === '') {
            return false;
        }

        foreach (self::NON_ROOT_BASE_PREFIXES as $prefix) {
            if (str_starts_with($lower, $prefix) || str_contains($lower, '/' . $prefix)) {
                return true;
            }
        }

        if (str_contains($lower, 'distroless/') && str_contains($lower, ':nonroot')) {
            return true;
        }

        return false;
    }

    /**
     * Detects single- and multi-stage remote pipe-to-shell commands inside Dockerfile `RUN` instructions
     * (e.g. `curl ... | sh`, `curl ... | base64 -d | sh`, `wget -qO- ... | gunzip | bash`, `sh -c "$(curl ...)"`).
     */
    private function hasRemotePipeToShell(string $args): bool
    {
        if (preg_match('/\b(?:bash|sh|zsh)\s+-c\s+["\']?\$\(\s*(?:curl|wget)\b/i', $args) === 1) {
            return true;
        }

        $pipelines = preg_split('/(?:&&|\|\||;|\r?\n)/', $args);
        if (!is_array($pipelines)) {
            $pipelines = [$args];
        }

        foreach ($pipelines as $pipeline) {
            $stages = explode('|', $pipeline);
            if (count($stages) < 2) {
                continue;
            }
            $sawRemoteFetch = false;
            foreach ($stages as $stage) {
                $trimmed = trim($stage);
                if ($trimmed === '') {
                    continue;
                }
                if (!$sawRemoteFetch) {
                    if (preg_match('/\b(?:curl|wget)\b/i', $trimmed) === 1) {
                        $sawRemoteFetch = true;
                    }
                    continue;
                }
                if (preg_match('/^(?:(?:sudo|env)\s+(?:[A-Z_][A-Z0-9_]*=\S+\s+)*)*(?:\/(?:usr\/)?(?:local\/)?bin\/)?(?:sh|bash|zsh|ash|dash|ksh)\b/i', $trimmed) === 1) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @return list<array{key: string, value: string}>
     */
    private function extractEnvArgAssignments(string $keyword, string $args): array
    {
        $pairs = [];
        $trimmed = trim($args);

        // Modern `KEY=VALUE` form (possibly multiple per ENV line) ALWAYS starts with `KEY=`.
        // Note: Do NOT check `str_contains($trimmed, '=')` because legacy `ENV JWT_SECRET c3VwZXJzZWNyZXRrZXk=`
        // has a whitespace-delimited key followed by a Base64 value containing `=`.
        if (preg_match('/^[A-Za-z_][A-Za-z0-9_]*=/', $trimmed) === 1) {
            if (preg_match_all('/(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\'[^\']*\'|\S+)/', $trimmed, $matches, PREG_SET_ORDER) > 0) {
                foreach ($matches as $m) {
                    $pairs[] = [
                        'key' => $m[1],
                        'value' => trim($m[2], "\"'"),
                    ];
                }
            }

            return $pairs;
        }

        // Legacy `ENV KEY VALUE` form (ARG without `=` has no default value)
        if ($keyword === 'ENV' && preg_match('/^([A-Za-z_][A-Za-z0-9_]*)\s+(.+)$/', $trimmed, $m) === 1) {
            $pairs[] = [
                'key' => $m[1],
                'value' => trim($m[2], "\"'"),
            ];
        }

        return $pairs;
    }

    private function isHardcodedSecretValue(string $value): bool
    {
        $val = trim($value);
        if (strlen($val) < 6) {
            return false;
        }
        if (str_starts_with($val, '$')) {
            return false;
        }
        if (preg_match('/^https?:\/\//i', $val) === 1) {
            return false;
        }
        if (preg_match(self::PLACEHOLDER_VALUE_REGEX, $val) === 1) {
            return false;
        }

        return true;
    }

    private function stripHashComment(string $line): string
    {
        $inSingle = false;
        $inDouble = false;
        $len = strlen($line);
        for ($i = 0; $i < $len; $i++) {
            $ch = $line[$i];
            if ($ch === "'" && !$inDouble) {
                $inSingle = !$inSingle;
            } elseif ($ch === '"' && !$inSingle) {
                $inDouble = !$inDouble;
            } elseif ($ch === '#' && !$inSingle && !$inDouble) {
                return substr($line, 0, $i);
            }
        }

        return $line;
    }

    private function stripYamlInlineComment(string $line): string
    {
        return $this->stripHashComment($line);
    }

    private function looksLikeNginx(string $content): bool
    {
        return preg_match('/\b(?:server\s*\{|location\s+[^\{]+\{|autoindex\s+|proxy_ssl_verify\s+|ssl_protocols\s+|fastcgi_pass\s+|alias\s+[^;]+;|merge_slashes\s+)/i', $content) === 1;
    }

    private function looksLikeApache(string $content): bool
    {
        return preg_match('/(?:<(?:VirtualHost|Directory|FilesMatch|Files)\b|\bOptions\s+[+\-]?(?:Indexes|FollowSymLinks|ExecCGI)|\bphp_(?:admin_)?(?:flag|value)\s+|\b(?:AddType|AddHandler|SetHandler)\s+|\bRequire\s+all\s+|\bAllow\s+from\s+)/i', $content) === 1;
    }
}
