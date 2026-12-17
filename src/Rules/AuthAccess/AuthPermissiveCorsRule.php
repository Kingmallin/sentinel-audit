<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\AuthAccess;

use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpSymbolIndex;

final class AuthPermissiveCorsRule extends AbstractRule
{
    public function id(): string
    {
        return 'AUTH_PERMISSIVE_CORS';
    }

    public function title(): string
    {
        return 'Overly permissive CORS/WebSocket origin configuration or dynamic Origin reflection';
    }

    public function description(): string
    {
        return 'Detects wildcard CORS/Reverb origins ("*"), unanchored allowed_origins_patterns regexes, dynamic Access-Control-Allow-Origin reflection, and Ratchet WebSocket servers missing OriginCheck (CSWSH).';
    }

    public function category(): Category
    {
        return Category::authAccess();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-942';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        if ($target->isLaravelRuntime() || $target->isLive()) {
            return true;
        }

        if ($target->language !== 'php') {
            return false;
        }

        $path = str_replace('\\', '/', strtolower($target->relativePath));

        return str_ends_with($path, 'config/cors.php')
            || str_ends_with($path, 'config/reverb.php')
            || stripos($target->content, 'Access-Control-Allow-Origin') !== false
            || stripos($target->content, 'WsServer') !== false;
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        if ($target->isLive()) {
            return $this->analyzeLiveHeaders($target);
        }

        if ($target->isLaravelRuntime()) {
            return $this->analyzeRuntime($target);
        }

        $path = str_replace('\\', '/', strtolower($target->relativePath));
        if (str_ends_with($path, 'config/cors.php')) {
            return $this->analyzeCorsFile($target);
        }

        if (str_ends_with($path, 'config/reverb.php')) {
            return $this->analyzeReverbConfig($target, $context);
        }

        return array_merge(
            $this->analyzeDynamicCorsReflection($target),
            $this->analyzeRatchetWsServer($target, $context)
        );
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeLiveHeaders(ScanTarget $target): array
    {
        $headers = $target->metadata['headers'] ?? [];
        if (!is_array($headers)) {
            return [];
        }

        $acao = trim((string) ($headers['access-control-allow-origin'] ?? ''));
        $acac = strtolower(trim((string) ($headers['access-control-allow-credentials'] ?? '')));

        if ($acao === '*' && $acac === 'true') {
            return [$this->finding(
                $target,
                'Live response sends Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true.',
                'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins when credentials are enabled.',
                null,
                'Access-Control-Allow-Origin: * / Access-Control-Allow-Credentials: true',
                Severity::critical(),
            )];
        }

        if ($acao === '*') {
            return [$this->finding(
                $target,
                'Live response allows cross-origin requests from any origin (Access-Control-Allow-Origin: *).',
                'Restrict Access-Control-Allow-Origin to trusted frontend origins unless this endpoint is intentionally a public read-only API.',
                null,
                'Access-Control-Allow-Origin: *',
                Severity::low(),
            )];
        }

        return [];
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeRuntime(ScanTarget $target): array
    {
        $cors = $target->metadata['config']['cors'] ?? null;
        if (!is_array($cors)) {
            return [];
        }

        $origins = (array) ($cors['allowed_origins'] ?? []);
        $creds = (bool) ($cors['supports_credentials'] ?? false);

        if (in_array('*', $origins, true)) {
            return [$this->finding(
                $target,
                $creds
                    ? 'Runtime CORS configuration allows wildcard "*" origins with supports_credentials=true.'
                    : 'Runtime CORS configuration allows wildcard "*" origins.',
                'Specify explicit allowed frontend origins in config/cors.php instead of ["*"].',
                null,
                null,
                $creds ? Severity::critical() : Severity::medium(),
            )];
        }

        return [];
    }

    /**
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeCorsFile(ScanTarget $target): array
    {
        $findings = [];
        $supportsCredentials = preg_match('/[\'"]supports_credentials[\'"]\s*=>\s*true\b/i', $target->content) === 1;

        if (preg_match('/[\'"]allowed_origins[\'"]\s*=>\s*\[[^\]]*[\'"]\*[\'"][^\]]*\]/s', $target->content, $originMatch, PREG_OFFSET_CAPTURE) === 1) {
            $line = $target->lineFromOffset((int) $originMatch[0][1]);
            $findings[] = $this->finding(
                $target,
                $supportsCredentials
                    ? 'config/cors.php allows wildcard origin ("*") together with supports_credentials => true.'
                    : 'config/cors.php uses wildcard allowed_origins => ["*"], permitting any domain to issue cross-origin API calls.',
                'Replace ["*"] with an explicit allowlist of trusted frontend origins via env("FRONTEND_URL").',
                $line,
                $target->lineAt($line),
                $supportsCredentials ? Severity::critical() : Severity::medium(),
            );
        }

        // Check allowed_origins_patterns for unanchored regex patterns (e.g. '/example\.com/' matches evil-example.com.attacker.net)
        if (preg_match('/[\'"]allowed_origins_patterns[\'"]\s*=>\s*\[(.*?)\]/s', $target->content, $patBlock, PREG_OFFSET_CAPTURE) === 1) {
            $blockOffset = (int) $patBlock[1][1];
            if (preg_match_all('/[\'"]([^\'"]+)[\'"]/', $patBlock[1][0], $patMatches, PREG_OFFSET_CAPTURE)) {
                foreach ($patMatches[1] as $m) {
                    $regex = trim($m[0]);
                    if ($regex === '') {
                        continue;
                    }
                    // Strip regex delimiters like /.../i
                    $delim = $regex[0];
                    $inner = $regex;
                    if (in_array($delim, ['/', '#', '~'], true) && strrpos($regex, $delim) > 0) {
                        $inner = substr($regex, 1, strrpos($regex, $delim) - 1);
                    }
                    if (!str_starts_with($inner, '^') || !str_ends_with($inner, '$')) {
                        $line = $target->lineFromOffset($blockOffset + (int) $m[1]);
                        $findings[] = $this->finding(
                            $target,
                            sprintf(
                                'CORS allowed_origins_patterns entry "%s" is not anchored with both ^ and $%s, allowing attacker domains to match as a substring.',
                                $regex,
                                $supportsCredentials ? ' while supports_credentials => true' : ''
                            ),
                            'Anchor origin regex patterns strictly with ^https://...$ (and escape dots) or prefer exact strings in allowed_origins.',
                            $line,
                            $target->lineAt($line),
                            $supportsCredentials ? Severity::high() : Severity::medium(),
                        );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * Audits Laravel Reverb `config/reverb.php` for wildcard `'allowed_origins' => ['*']` (CSWSH / CWE-942).
     *
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeReverbConfig(ScanTarget $target, ScanContext $context): array
    {
        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $findings = [];
        $flaggedLines = [];

        foreach ($finder->findInstanceOf($ast, Array_::class) as $arr) {
            foreach ($arr->items as $item) {
                if (
                    $item === null
                    || !$item->key instanceof String_
                    || strtolower(trim($item->key->value)) !== 'allowed_origins'
                ) {
                    continue;
                }

                if ($this->exprAllowsWildcardOrigin($item->value)) {
                    $line = $item->getStartLine();
                    if (isset($flaggedLines[$line])) {
                        continue;
                    }
                    $flaggedLines[$line] = true;

                    $findings[] = $this->finding(
                        $target,
                        'Laravel Reverb config/reverb.php configures allowed_origins with wildcard ("*"), permitting any external origin to open cross-origin WebSocket connections (Cross-Site WebSocket Hijacking / CSWSH, CWE-942).',
                        'Replace ["*"] in config/reverb.php allowed_origins with an explicit list of trusted frontend origins (e.g. [parse_url(env("APP_URL"), PHP_URL_HOST)] or explicit origin domains).',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                        null,
                        [],
                        'CWE-942',
                    );
                }
            }
        }

        return $findings;
    }

    private function exprAllowsWildcardOrigin(Expr $expr): bool
    {
        if ($expr instanceof String_) {
            return trim($expr->value) === '*';
        }

        if ($expr instanceof Array_) {
            foreach ($expr->items as $item) {
                if ($item !== null && $this->exprAllowsWildcardOrigin($item->value)) {
                    return true;
                }
            }

            return false;
        }

        if ($expr instanceof FuncCall && $expr->name instanceof Name) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($expr->name->toString());
            $args = $expr->getArgs();
            if ($fn === 'env' && isset($args[1])) {
                return $this->exprAllowsWildcardOrigin($args[1]->value);
            }
            if (in_array($fn, ['explode', 'array_filter', 'array_map'], true)) {
                foreach ($args as $arg) {
                    if ($this->exprAllowsWildcardOrigin($arg->value)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Detects Ratchet WebSocket servers (`new WsServer(...)` wrapped in `IoServer::factory` / `HttpServer`)
     * that omit `Ratchet\Http\OriginCheck`, enabling Cross-Site WebSocket Hijacking (CWE-346).
     *
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeRatchetWsServer(ScanTarget $target, ScanContext $context): array
    {
        if (stripos($target->content, 'WsServer') === false) {
            return [];
        }

        $ast = $context->phpParser->parse($target->content, $target->identifier);
        if ($ast === null) {
            return [];
        }

        $finder = new NodeFinder();
        $wsServerNodes = [];
        $hasHttpOrIoServer = false;
        $hasOriginCheck = false;

        foreach ($finder->findInstanceOf($ast, New_::class) as $newExpr) {
            if (!$newExpr->class instanceof Name) {
                continue;
            }
            $resolved = strtolower(PhpSymbolIndex::resolvedName($newExpr->class));
            $short = str_contains($resolved, '\\') ? substr($resolved, (int) strrpos($resolved, '\\') + 1) : $resolved;

            if ($short === 'wsserver') {
                $wsServerNodes[] = $newExpr;
            } elseif ($short === 'httpserver' || $short === 'ioserver') {
                $hasHttpOrIoServer = true;
            } elseif ($short === 'origincheck') {
                $hasOriginCheck = true;
            }
        }

        if ($wsServerNodes === [] || $hasOriginCheck) {
            return [];
        }

        if (!$hasHttpOrIoServer) {
            foreach ($finder->findInstanceOf($ast, StaticCall::class) as $sc) {
                if (!$sc->class instanceof Name || !$sc->name instanceof Identifier) {
                    continue;
                }
                $resolved = strtolower(PhpSymbolIndex::resolvedName($sc->class));
                $short = str_contains($resolved, '\\') ? substr($resolved, (int) strrpos($resolved, '\\') + 1) : $resolved;
                if ($short === 'ioserver' && strtolower($sc->name->toString()) === 'factory') {
                    $hasHttpOrIoServer = true;
                    break;
                }
            }
        }

        if (!$hasHttpOrIoServer) {
            return [];
        }

        $findings = [];
        $flaggedLines = [];
        foreach ($wsServerNodes as $wsNode) {
            $line = $wsNode->getStartLine();
            if (isset($flaggedLines[$line])) {
                continue;
            }
            $flaggedLines[$line] = true;

            $findings[] = $this->finding(
                $target,
                'Ratchet WsServer is wrapped in IoServer/HttpServer without Ratchet\\Http\\OriginCheck, allowing any website to establish cross-origin WebSocket connections (Cross-Site WebSocket Hijacking / CSWSH, CWE-346).',
                'Wrap WsServer with new \\Ratchet\\Http\\OriginCheck(new WsServer(...), ["trusted-origin.example"]) inside HttpServer to validate the WebSocket Origin header.',
                $line,
                $target->lineAt($line),
                Severity::high(),
                null,
                [],
                'CWE-346',
            );
        }

        return $findings;
    }

    /**
     * Detects PHP/Laravel code reflecting arbitrary request Origin headers into Access-Control-Allow-Origin.
     *
     * @return list<\SentinelAudit\Core\Finding>
     */
    private function analyzeDynamicCorsReflection(ScanTarget $target): array
    {
        $findings = [];
        $patterns = [
            '/->header\s*\(\s*[\'"]Access-Control-Allow-Origin[\'"]\s*,\s*(?:\$request->header\s*\(|request\(\)->header\s*\(|\$_SERVER\s*\[\s*[\'"]HTTP_ORIGIN[\'"]\s*\])/i',
            '/header\s*\(\s*[\'"]Access-Control-Allow-Origin:\s*[\'"]\s*\.\s*(?:\$_SERVER\s*\[\s*[\'"]HTTP_ORIGIN[\'"]\s*\]|\$request->header)/i',
        ];

        $hasCreds = preg_match('/Access-Control-Allow-Credentials[\'"]?\s*(?:,|=>|:)\s*[\'"]?true/i', $target->content) === 1;

        foreach ($patterns as $regex) {
            if (preg_match_all($regex, $target->content, $matches, PREG_OFFSET_CAPTURE)) {
                foreach ($matches[0] as $match) {
                    $line = $target->lineFromOffset((int) $match[1]);
                    $findings[] = $this->finding(
                        $target,
                        sprintf(
                            'Response reflects the client-supplied Origin header directly into Access-Control-Allow-Origin%s, allowing any website to make credentialed cross-origin requests.',
                            $hasCreds ? ' with Access-Control-Allow-Credentials: true' : ''
                        ),
                        'Validate the Origin header against an exact allowlist of trusted origins before setting Access-Control-Allow-Origin.',
                        $line,
                        $target->lineAt($line),
                        $hasCreds ? Severity::critical() : Severity::high(),
                    );
                }
            }
        }

        return $findings;
    }
}
