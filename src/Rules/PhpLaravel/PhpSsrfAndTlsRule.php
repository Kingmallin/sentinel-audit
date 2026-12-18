<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\Array_;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\AssignOp\Coalesce as AssignCoalesce;
use PhpParser\Node\Expr\AssignOp\Concat as AssignConcat;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\Cast;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\ErrorSuppress;
use PhpParser\Node\Expr\Exit_;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\New_;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Expr\Throw_ as ThrowExpr;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\InterpolatedStringPart;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\Int_;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt\ClassLike;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\Declare_;
use PhpParser\Node\Stmt\Do_;
use PhpParser\Node\Stmt\Echo_;
use PhpParser\Node\Stmt\Else_;
use PhpParser\Node\Stmt\ElseIf_;
use PhpParser\Node\Stmt\Expression;
use PhpParser\Node\Stmt\For_;
use PhpParser\Node\Stmt\Foreach_;
use PhpParser\Node\Stmt\Function_;
use PhpParser\Node\Stmt\If_;
use PhpParser\Node\Stmt\Return_;
use PhpParser\Node\Stmt\Switch_;
use PhpParser\Node\Stmt\TryCatch;
use PhpParser\Node\Stmt\While_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Parsers\PhpSymbolIndex;
use SentinelAudit\Parsers\TaintState;

final class PhpSsrfAndTlsRule extends AbstractRule
{
    private const HTTP_METHODS = [
        'get', 'post', 'put', 'patch', 'delete', 'head', 'send',
        'getasync', 'postasync', 'putasync', 'patchasync', 'deleteasync', 'headasync', 'sendasync',
    ];
    private const HTTP_VERBS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];
    private const GUZZLE_HTTP_OPTION_KEYS = [
        'base_uri', 'verify', 'allow_redirects', 'timeout', 'connect_timeout',
        'headers', 'http_errors', 'proxy', 'cert', 'ssl_key', 'cookies', 'auth', 'handler',
    ];
    private const LOCAL_PATH_HELPERS = [
        'storage_path',
        'base_path',
        'public_path',
        'resource_path',
        'app_path',
        'config_path',
        'dirname',
        'realpath',
        'sys_get_temp_dir',
    ];

    public function id(): string
    {
        return 'PHP_SSRF_AND_TLS';
    }

    public function title(): string
    {
        return 'Server-Side Request Forgery (SSRF) or disabled TLS certificate verification';
    }

    public function description(): string
    {
        return 'Flags user-controlled URLs passed into file_get_contents(), curl_init(), or Laravel Http::get/post(), and detects disabled TLS verification (CURLOPT_SSL_VERIFYPEER=false, Http::withoutVerifying()).';
    }

    public function category(): Category
    {
        return Category::phpLaravel();
    }

    public function defaultSeverity(): Severity
    {
        return Severity::high();
    }

    public function cwe(): ?string
    {
        return 'CWE-918';
    }

    public function owasp(): ?string
    {
        return 'A10:2021';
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
        $seenKeys = [];

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            /** @var array<string, Expr> $varExprs */
            $varExprs = $scope['varExprs'] ?? [];
            $scopeText = $this->scopeSlice($target, $scope['node']);
            $localFileGetContentsCallIds = $this->collectLocalFileGetContentsCallIds($stmts);

            // Track per-scope cURL URL expressions, Guzzle client variables, and whether dynamic URLs are fetched
            $curlHandleHasDynamicUrl = [];
            $curlHandleHasLiteralUrl = [];
            $scopeHasDynamicCurlUrl = false;
            $scopeHasDynamicHttpUrl = false;
            $scopeHasDynamicGuzzleUrl = false;
            $scopeHasDynamicFileGetContentsUrl = false;
            $guzzleClientVars = $this->findGuzzleClientVars($stmts, $scope, $finder, $target->content, $varExprs);
            $redirectFlaggedInScope = false;
            $curlEnablesFollowLocation = false;

            // Pre-scan cURL URL sources (curl_init, curl_setopt CURLOPT_URL, curl_setopt_array CURLOPT_URL) & file_get_contents outbound URLs
            foreach ($finder->findInstanceOf($stmts, Assign::class) as $assign) {
                if (
                    $assign->var instanceof Variable && is_string($assign->var->name)
                    && $assign->expr instanceof FuncCall && $assign->expr->name instanceof Name
                    && strtolower($assign->expr->name->toString()) === 'curl_init'
                    && (!method_exists($assign->expr, 'isFirstClassCallable') || !$assign->expr->isFirstClassCallable())
                ) {
                    $cArgs = $assign->expr->getArgs();
                    if (isset($cArgs[0])) {
                        if ($this->isDynamicOrTaintedUrl($cArgs[0]->value, $scope, $context)) {
                            $curlHandleHasDynamicUrl[$assign->var->name] = true;
                            $scopeHasDynamicCurlUrl = true;
                        } elseif ($this->isHardcodedStringExpr($cArgs[0]->value, $varExprs)) {
                            $curlHandleHasLiteralUrl[$assign->var->name] = true;
                        }
                    }
                }
            }
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();
                if ($fn === 'curl_init' && isset($args[0]) && $this->isDynamicOrTaintedUrl($args[0]->value, $scope, $context)) {
                    $scopeHasDynamicCurlUrl = true;
                } elseif (
                    $fn === 'file_get_contents'
                    && isset($args[0])
                    && $this->isDynamicOrTaintedUrl($args[0]->value, $scope, $context)
                    && !isset($localFileGetContentsCallIds[spl_object_id($call)])
                ) {
                    $scopeHasDynamicFileGetContentsUrl = true;
                } elseif (
                    $fn === 'curl_setopt'
                    && count($args) >= 3
                    && $args[1]->value instanceof ConstFetch
                    && strtoupper($args[1]->value->name->toString()) === 'CURLOPT_URL'
                ) {
                    $hName = ($args[0]->value instanceof Variable && is_string($args[0]->value->name)) ? $args[0]->value->name : null;
                    if ($this->isDynamicOrTaintedUrl($args[2]->value, $scope, $context)) {
                        $scopeHasDynamicCurlUrl = true;
                        if ($hName !== null) {
                            $curlHandleHasDynamicUrl[$hName] = true;
                            unset($curlHandleHasLiteralUrl[$hName]);
                        }
                    } elseif ($hName !== null && $this->isHardcodedStringExpr($args[2]->value, $varExprs)) {
                        $curlHandleHasLiteralUrl[$hName] = true;
                    }
                } elseif (
                    $fn === 'curl_setopt'
                    && count($args) >= 3
                    && $args[1]->value instanceof ConstFetch
                    && strtoupper($args[1]->value->name->toString()) === 'CURLOPT_FOLLOWLOCATION'
                    && $this->isTruthyExpr($args[2]->value, $varExprs)
                ) {
                    $curlEnablesFollowLocation = true;
                } elseif ($fn === 'curl_setopt_array' && count($args) >= 2) {
                    $optsArr = $this->resolveArrayExpr($args[1]->value, $varExprs);
                    if ($optsArr !== null) {
                        $hName = ($args[0]->value instanceof Variable && is_string($args[0]->value->name)) ? $args[0]->value->name : null;
                        foreach ($optsArr->items as $item) {
                            if ($item !== null && $item->key instanceof ConstFetch) {
                                $optName = strtoupper($item->key->name->toString());
                                if ($optName === 'CURLOPT_FOLLOWLOCATION' && $this->isTruthyExpr($item->value, $varExprs)) {
                                    $curlEnablesFollowLocation = true;
                                } elseif ($optName === 'CURLOPT_URL') {
                                    if ($this->isDynamicOrTaintedUrl($item->value, $scope, $context)) {
                                        $scopeHasDynamicCurlUrl = true;
                                        if ($hName !== null) {
                                            $curlHandleHasDynamicUrl[$hName] = true;
                                            unset($curlHandleHasLiteralUrl[$hName]);
                                        }
                                    } elseif ($hName !== null && $this->isHardcodedStringExpr($item->value, $varExprs)) {
                                        $curlHandleHasLiteralUrl[$hName] = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Pre-scan Http:: and Guzzle dynamic URL usage for redirect-option & DNS-rebinding correlation
            foreach ($finder->findInstanceOf($stmts, New_::class) as $newExpr) {
                if (!$newExpr->class instanceof Name) {
                    continue;
                }
                if (method_exists($newExpr, 'isFirstClassCallable') && $newExpr->isFirstClassCallable()) {
                    continue;
                }
                $newArgs = $newExpr->getArgs();
                $optsArr = isset($newArgs[0]) ? $this->resolveArrayExpr($newArgs[0]->value, $varExprs) : null;
                if ($optsArr !== null && $this->isGuzzleClientClass($newExpr->class, $target->content, $optsArr)) {
                    foreach ($optsArr->items as $item) {
                        if ($item !== null && $item->key instanceof String_ && strtolower($item->key->value) === 'base_uri') {
                            if ($this->isDynamicOrTaintedUrl($item->value, $scope, $context)) {
                                $scopeHasDynamicGuzzleUrl = true;
                            }
                        }
                    }
                }
            }
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $sc) {
                if (!$sc->class instanceof Name || !$sc->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($sc, 'isFirstClassCallable') && $sc->isFirstClassCallable()) {
                    continue;
                }
                if (strtolower($sc->class->getLast()) === 'http') {
                    $sm = strtolower($sc->name->toString());
                    $sArgs = $sc->getArgs();
                    if ((in_array($sm, self::HTTP_METHODS, true) || $sm === 'baseurl') && $sArgs !== [] && $this->isDynamicOrTaintedUrl($sArgs[0]->value, $scope, $context)) {
                        $scopeHasDynamicHttpUrl = true;
                    }
                }
            }
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $mc) {
                if (!$mc->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($mc, 'isFirstClassCallable') && $mc->isFirstClassCallable()) {
                    continue;
                }
                $mm = strtolower($mc->name->toString());
                $mArgs = $mc->getArgs();
                if ((in_array($mm, self::HTTP_METHODS, true) || $mm === 'baseurl') && $mArgs !== []) {
                    if ($this->isHttpFacadeChain($mc->var) && $this->isDynamicOrTaintedUrl($mArgs[0]->value, $scope, $context)) {
                        $scopeHasDynamicHttpUrl = true;
                    } elseif ($mm !== 'baseurl' && $this->isGuzzleReceiver($mc->var, $guzzleClientVars, $target->content, $varExprs) && $this->isDynamicOrTaintedUrl($mArgs[0]->value, $scope, $context)) {
                        $scopeHasDynamicGuzzleUrl = true;
                    }
                } elseif (in_array($mm, ['request', 'requestasync'], true) && count($mArgs) >= 2 && $this->isGuzzleRequestCall($mc, $guzzleClientVars, $target->content, $varExprs)) {
                    if ($this->isDynamicOrTaintedUrl($mArgs[1]->value, $scope, $context)) {
                        $scopeHasDynamicGuzzleUrl = true;
                    }
                }
            }

            // Hardened cURL check: DNS pinned via CURLOPT_RESOLVE + private/reserved IP rejection
            // + no CURLOPT_FOLLOWLOCATION => true (PHP cURL defaults FOLLOWLOCATION to false).
            $hasHardenedCurlPinning = !$curlEnablesFollowLocation
                && stripos($scopeText, 'CURLOPT_RESOLVE') !== false
                && preg_match('/\bFILTER_FLAG_NO_PRIV_RANGE\b/i', $scopeText) === 1
                && preg_match('/\bFILTER_FLAG_NO_RES_RANGE\b/i', $scopeText) === 1;

            // 1. file_get_contents($taintedUrl), curl_init($taintedUrl), curl_setopt(...), curl_setopt_array(...), stream_context_create(...)
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();

                if (in_array($fn, ['file_get_contents', 'curl_init'], true) && $args !== []) {
                    if ($fn === 'curl_init' && $hasHardenedCurlPinning && preg_match('/CURLOPT_PROTOCOLS|PHP_URL_SCHEME|\[\s*[\'"]scheme[\'"]\s*\]|FILTER_VALIDATE_URL|https?:\/\//i', $scopeText) === 1) {
                        continue;
                    }
                    if ($fn === 'file_get_contents' && isset($localFileGetContentsCallIds[spl_object_id($call)])) {
                        continue;
                    }
                    $src = $this->ssrfTaintSource($args[0]->value, $scope, $context);
                    if ($src !== null) {
                        $line = $call->getStartLine();
                        $key = 'ssrf_fn:' . $line . ':' . $fn;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('%s() fetches a URL/resource derived from untrusted input (%s), enabling Server-Side Request Forgery (SSRF) against internal services and cloud metadata endpoints.', $fn, $src),
                                'Restrict outbound requests to an explicit host/scheme allowlist, resolve DNS and block all private/loopback/link-local IP ranges (including IPv6 & 169.254.169.254), and disable untrusted redirects.',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
                    }
                    continue;
                }

                // stream_context_create(['ssl' => ['verify_peer' => false]]) / stream_context_set_default(...) / stream_context_set_option(...)
                if (in_array($fn, ['stream_context_create', 'stream_context_set_default'], true) && isset($args[0])) {
                    $ctxOpts = $this->resolveArrayExpr($args[0]->value, $varExprs);
                    if ($ctxOpts !== null) {
                        $this->checkStreamSslContextOptions($ctxOpts, $fn . '()', $varExprs, $target, $findings, $seenKeys);
                    }
                    continue;
                }
                if ($fn === 'stream_context_set_option') {
                    if (count($args) >= 4
                        && $args[1]->value instanceof String_ && strtolower($args[1]->value->value) === 'ssl'
                        && $args[2]->value instanceof String_ && in_array(strtolower($args[2]->value->value), ['verify_peer', 'verify_peer_name'], true)
                        && $this->isFalsyExpr($args[3]->value, $varExprs)) {
                        $line = $call->getStartLine();
                        $key = 'tls_stream:' . $line . ':' . strtolower($args[2]->value->value);
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('stream_context_set_option() disables TLS certificate validation via ssl.%s = false, exposing outbound traffic to MITM interception (CWE-295).', $args[2]->value->value),
                                'Keep ssl.verify_peer = true and ssl.verify_peer_name = true with a valid CA bundle.',
                                $line,
                                $target->lineAt($line),
                                Severity::medium(),
                            );
                        }
                    } elseif (count($args) === 2) {
                        $ctxOpts = $this->resolveArrayExpr($args[1]->value, $varExprs);
                        if ($ctxOpts !== null) {
                            $this->checkStreamSslContextOptions($ctxOpts, 'stream_context_set_option()', $varExprs, $target, $findings, $seenKeys);
                        }
                    }
                    continue;
                }

                if ($fn === 'curl_setopt' && count($args) >= 3 && $args[1]->value instanceof ConstFetch) {
                    $opt = strtoupper($args[1]->value->name->toString());
                    $val = $args[2]->value;
                    $line = $call->getStartLine();

                    if ($this->isFalsyExpr($val, $varExprs) && in_array($opt, ['CURLOPT_SSL_VERIFYPEER', 'CURLOPT_SSL_VERIFYHOST'], true)) {
                        $key = 'tls_curl:' . $line . ':' . $opt;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('cURL disables TLS certificate validation via %s = false/0, exposing outbound traffic to MITM interception (CWE-295).', $opt),
                                'Keep CURLOPT_SSL_VERIFYPEER = true and CURLOPT_SSL_VERIFYHOST = 2 with an up-to-date CA bundle.',
                                $line,
                                $target->lineAt($line),
                                Severity::medium(),
                            );
                        }
                    } elseif ($opt === 'CURLOPT_URL') {
                        if ($hasHardenedCurlPinning && preg_match('/CURLOPT_PROTOCOLS|PHP_URL_SCHEME|\[\s*[\'"]scheme[\'"]\s*\]|FILTER_VALIDATE_URL|https?:\/\//i', $scopeText) === 1) {
                            continue;
                        }
                        $src = $this->ssrfTaintSource($val, $scope, $context);
                        if ($src !== null) {
                            $key = 'ssrf_curl_url:' . $line;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    sprintf('curl_setopt(..., CURLOPT_URL, ...) sets a URL derived from untrusted input (%s), enabling SSRF against internal services and cloud metadata endpoints.', $src),
                                    'Restrict outbound URLs to an explicit host/scheme allowlist, block private/loopback/link-local IPs with CURLOPT_RESOLVE, and disable redirects.',
                                    $line,
                                    $target->lineAt($line),
                                    Severity::high(),
                                );
                            }
                        }
                    } elseif ($opt === 'CURLOPT_FOLLOWLOCATION' && $this->isTruthyExpr($val, $varExprs)) {
                        $hName = ($args[0]->value instanceof Variable && is_string($args[0]->value->name)) ? $args[0]->value->name : null;
                        $isDynamicTarget = $hName !== null
                            ? (isset($curlHandleHasDynamicUrl[$hName]) || (!isset($curlHandleHasLiteralUrl[$hName]) && $scopeHasDynamicCurlUrl))
                            : $scopeHasDynamicCurlUrl;
                        if ($isDynamicTarget) {
                            $redirectFlaggedInScope = true;
                            $key = 'ssrf_redir:' . $line;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    'cURL enables CURLOPT_FOLLOWLOCATION on a dynamic/user-controlled URL, allowing SSRF protections to be bypassed via HTTP 3xx redirects to internal or cloud-metadata hosts (CWE-918).',
                                    'Set `CURLOPT_FOLLOWLOCATION => false` (or manually validate every redirect Location target IP before following).',
                                    $line,
                                    $target->lineAt($line),
                                    Severity::high(),
                                );
                            }
                        }
                    }
                    continue;
                }

                if ($fn === 'curl_setopt_array' && count($args) >= 2) {
                    $optsArr = $this->resolveArrayExpr($args[1]->value, $varExprs);
                    if ($optsArr === null) {
                        continue;
                    }
                    $hName = ($args[0]->value instanceof Variable && is_string($args[0]->value->name)) ? $args[0]->value->name : null;
                    foreach ($optsArr->items as $item) {
                        if ($item === null || !$item->key instanceof ConstFetch) {
                            continue;
                        }
                        $opt = strtoupper($item->key->name->toString());
                        $val = $item->value;
                        $line = $item->getStartLine();

                        if ($this->isFalsyExpr($val, $varExprs) && in_array($opt, ['CURLOPT_SSL_VERIFYPEER', 'CURLOPT_SSL_VERIFYHOST'], true)) {
                            $key = 'tls_curl:' . $line . ':' . $opt;
                            if (!isset($seenKeys[$key])) {
                                $seenKeys[$key] = true;
                                $findings[] = $this->finding(
                                    $target,
                                    sprintf('curl_setopt_array() disables TLS certificate validation via %s => false/0, exposing outbound traffic to MITM interception (CWE-295).', $opt),
                                    'Keep CURLOPT_SSL_VERIFYPEER => true and CURLOPT_SSL_VERIFYHOST => 2 with an up-to-date CA bundle.',
                                    $line,
                                    $target->lineAt($line),
                                    Severity::medium(),
                                );
                            }
                        } elseif ($opt === 'CURLOPT_URL') {
                            if ($hasHardenedCurlPinning && preg_match('/CURLOPT_PROTOCOLS|PHP_URL_SCHEME|\[\s*[\'"]scheme[\'"]\s*\]|FILTER_VALIDATE_URL|https?:\/\//i', $scopeText) === 1) {
                                continue;
                            }
                            $src = $this->ssrfTaintSource($val, $scope, $context);
                            if ($src !== null) {
                                $key = 'ssrf_curl_url:' . $line;
                                if (!isset($seenKeys[$key])) {
                                    $seenKeys[$key] = true;
                                    $findings[] = $this->finding(
                                        $target,
                                        sprintf('curl_setopt_array() sets CURLOPT_URL from untrusted input (%s), enabling Server-Side Request Forgery (SSRF) against internal services and cloud metadata endpoints.', $src),
                                        'Restrict outbound URLs to an explicit host/scheme allowlist, resolve and pin IPs via CURLOPT_RESOLVE, and disable untrusted redirects.',
                                        $line,
                                        $target->lineAt($line),
                                        Severity::high(),
                                    );
                                }
                            }
                        } elseif ($opt === 'CURLOPT_FOLLOWLOCATION' && $this->isTruthyExpr($val, $varExprs)) {
                            $isDynamicTarget = $hName !== null
                                ? (isset($curlHandleHasDynamicUrl[$hName]) || (!isset($curlHandleHasLiteralUrl[$hName]) && $scopeHasDynamicCurlUrl))
                                : $scopeHasDynamicCurlUrl;
                            if ($isDynamicTarget) {
                                $redirectFlaggedInScope = true;
                                $key = 'ssrf_redir:' . $line;
                                if (!isset($seenKeys[$key])) {
                                    $seenKeys[$key] = true;
                                    $findings[] = $this->finding(
                                        $target,
                                        'curl_setopt_array() enables CURLOPT_FOLLOWLOCATION on a dynamic/user-controlled URL, allowing HTTP 3xx redirects to bypass SSRF checks and reach internal or metadata endpoints (CWE-918).',
                                        'Set `CURLOPT_FOLLOWLOCATION => false` (or manually re-validate every redirect target before following).',
                                        $line,
                                        $target->lineAt($line),
                                        Severity::high(),
                                    );
                                }
                            }
                        }
                    }
                }
            }

            // 1b. Guzzle new Client(['verify' => false, 'allow_redirects' => true, 'base_uri' => $tainted]) (resolving $varExprs)
            foreach ($finder->findInstanceOf($stmts, New_::class) as $newExpr) {
                if (!$newExpr->class instanceof Name) {
                    continue;
                }
                if (method_exists($newExpr, 'isFirstClassCallable') && $newExpr->isFirstClassCallable()) {
                    continue;
                }
                $args = $newExpr->getArgs();
                $optsArr = isset($args[0]) ? $this->resolveArrayExpr($args[0]->value, $varExprs) : null;
                if ($optsArr === null || !$this->isGuzzleClientClass($newExpr->class, $target->content, $optsArr)) {
                    continue;
                }
                $this->checkHttpOptionsArray(
                    $optsArr,
                    'Guzzle Client',
                    $scopeHasDynamicGuzzleUrl,
                    $scope,
                    $context,
                    $target,
                    $findings,
                    $seenKeys,
                    $redirectFlaggedInScope
                );
            }

            // 2. Laravel Http::withoutVerifying(), Http::withOptions(...), Http::maxRedirects(...), Http::baseUrl($tainted), & Http::get($taintedUrl)
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                if (strtolower($call->class->getLast()) !== 'http') {
                    continue;
                }
                $method = strtolower($call->name->toString());
                $line = $call->getStartLine();
                $args = $call->getArgs();

                if ($method === 'withoutverifying') {
                    $key = 'tls_http:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'Laravel Http::withoutVerifying() disables TLS certificate verification, exposing requests to MITM attacks (CWE-295).',
                            'Remove withoutVerifying() and configure a valid CA certificate bundle instead.',
                            $line,
                            $target->lineAt($line),
                            Severity::medium(),
                        );
                    }
                    continue;
                }

                if ($method === 'withoptions' && isset($args[0])) {
                    $optsArr = $this->resolveArrayExpr($args[0]->value, $varExprs);
                    if ($optsArr !== null) {
                        $this->checkHttpOptionsArray(
                            $optsArr,
                            'Http::withOptions()',
                            $scopeHasDynamicHttpUrl,
                            $scope,
                            $context,
                            $target,
                            $findings,
                            $seenKeys,
                            $redirectFlaggedInScope
                        );
                    }
                    continue;
                }

                if ($method === 'baseurl' && isset($args[0])) {
                    $src = $this->ssrfTaintSource($args[0]->value, $scope, $context);
                    if ($src !== null) {
                        $key = 'ssrf_baseurl:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('Http::baseUrl() sets the outbound HTTP base URL from untrusted input (%s), enabling Server-Side Request Forgery (SSRF, CWE-918).', $src),
                                'Keep base URLs hardcoded in server configuration or validate target hosts against a strict allowlist and block internal/metadata IPs.',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
                    }
                    continue;
                }

                if ($method === 'maxredirects' && isset($args[0]) && $args[0]->value instanceof Int_ && $args[0]->value->value > 0 && $scopeHasDynamicHttpUrl) {
                    $redirectFlaggedInScope = true;
                    $key = 'ssrf_redir:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('Http::maxRedirects(%d) follows HTTP redirects on a dynamic/user-controlled URL, allowing SSRF bypass via 3xx redirect to internal/metadata endpoints (CWE-918).', $args[0]->value->value),
                            'Disable redirects with `Http::withoutRedirecting()` (or `maxRedirects(0)`) when requesting user-influenced URLs.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                        );
                    }
                    continue;
                }

                if (in_array($method, self::HTTP_METHODS, true)) {
                    if ($args !== [] && $this->ssrfTaintSource($args[0]->value, $scope, $context) !== null) {
                        $key = 'ssrf_http:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('Http::%s() issues an outbound HTTP request to a user-controlled URL (SSRF risk; basic host denylists can be bypassed via IPv6, DNS rebinding, or redirects).', $call->name->toString()),
                                'Validate target URLs against an explicit domain allowlist, block all private/link-local/loopback resolved IPs, and disable redirects.',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
                    }
                }
            }

            // 3. Chained Http::...->get($taintedUrl), ->baseUrl($tainted), ->withOptions(...), ->maxRedirects(...), and Guzzle $client->request/requestAsync/get/*Async()
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                $line = $call->name->getStartLine();
                $lineText = (string) $target->lineAt($line);
                $args = $call->getArgs();

                if ($method === 'withoutverifying') {
                    $key = 'tls_http:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            'HTTP client disables TLS verification via ->withoutVerifying() (CWE-295).',
                            'Enable full TLS certificate verification in all production HTTP requests.',
                            $line,
                            $lineText,
                            Severity::medium(),
                        );
                    }
                    continue;
                }

                if ($method === 'withoptions' && isset($args[0])) {
                    $optsArr = $this->resolveArrayExpr($args[0]->value, $varExprs);
                    if ($optsArr !== null) {
                        $this->checkHttpOptionsArray(
                            $optsArr,
                            '->withOptions()',
                            $scopeHasDynamicHttpUrl || $scopeHasDynamicGuzzleUrl,
                            $scope,
                            $context,
                            $target,
                            $findings,
                            $seenKeys,
                            $redirectFlaggedInScope
                        );
                    }
                    continue;
                }

                if ($method === 'baseurl' && isset($args[0]) && $this->isHttpFacadeChain($call->var)) {
                    $src = $this->ssrfTaintSource($args[0]->value, $scope, $context);
                    if ($src !== null) {
                        $key = 'ssrf_baseurl:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('HTTP client ->baseUrl() sets the outbound base URL from untrusted input (%s), enabling Server-Side Request Forgery (SSRF, CWE-918).', $src),
                                'Keep base URLs hardcoded in server configuration or validate target hosts against a strict allowlist and block internal/metadata IPs.',
                                $line,
                                $lineText,
                                Severity::high(),
                            );
                        }
                    }
                    continue;
                }

                if ($method === 'maxredirects' && isset($args[0]) && $args[0]->value instanceof Int_ && $args[0]->value->value > 0 && ($scopeHasDynamicHttpUrl || $scopeHasDynamicGuzzleUrl)) {
                    $redirectFlaggedInScope = true;
                    $key = 'ssrf_redir:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('HTTP client ->maxRedirects(%d) follows HTTP redirects on a dynamic/user-controlled URL, allowing SSRF bypass via 3xx redirect (CWE-918).', $args[0]->value->value),
                            'Disable redirects with `->withoutRedirecting()` (or `->maxRedirects(0)`) when requesting user-influenced URLs.',
                            $line,
                            $lineText,
                            Severity::high(),
                        );
                    }
                    continue;
                }

                // Guzzle $client->request($method, $taintedUrl, $options) / requestAsync(...)
                if (in_array($method, ['request', 'requestasync'], true) && count($args) >= 2 && $this->isGuzzleRequestCall($call, $guzzleClientVars, $target->content, $varExprs)) {
                    $urlExpr = $args[1]->value;
                    $isTaintedUrl = $this->ssrfTaintSource($urlExpr, $scope, $context) !== null;
                    $isDynamicUrl = $this->isDynamicOrTaintedUrl($urlExpr, $scope, $context);
                    if ($isTaintedUrl) {
                        $key = 'ssrf_guzzle:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('Guzzle HTTP client ->%s() issues an outbound request to a user-controlled URL (SSRF risk, CWE-918).', $call->name->toString()),
                                'Enforce a strict URL allowlist, block private/internal IP ranges, and pass `["allow_redirects" => false]`.',
                                $line,
                                $lineText,
                                Severity::high(),
                            );
                        }
                    }
                    if (isset($args[2])) {
                        $optsArr = $this->resolveArrayExpr($args[2]->value, $varExprs);
                        if ($optsArr !== null) {
                            $this->checkHttpOptionsArray(
                                $optsArr,
                                'Guzzle ->' . $call->name->toString() . '()',
                                $isDynamicUrl,
                                $scope,
                                $context,
                                $target,
                                $findings,
                                $seenKeys,
                                $redirectFlaggedInScope
                            );
                        }
                    }
                    continue;
                }

                $isGuzzleRecv = $this->isGuzzleReceiver($call->var, $guzzleClientVars, $target->content, $varExprs);
                $isHttpOrGuzzleChain = $this->isHttpFacadeChain($call->var)
                    || $isGuzzleRecv
                    || preg_match('/\bHttp::|->withoutVerifying|->withHeaders|->withOptions|->maxRedirects|->withToken|->timeout|->baseUrl/i', $lineText) === 1;

                if (in_array($method, self::HTTP_METHODS, true) && $isHttpOrGuzzleChain) {
                    if ($args !== [] && $this->ssrfTaintSource($args[0]->value, $scope, $context) !== null) {
                        $key = 'ssrf_http:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                sprintf('Outbound HTTP client ->%s() requests a user-controlled URL (SSRF risk).', $call->name->toString()),
                                'Enforce a strict URL allowlist and block private/internal IP ranges and untrusted redirects.',
                                $line,
                                $lineText,
                                Severity::high(),
                            );
                        }
                    }
                    if (isset($args[1]) && $isGuzzleRecv) {
                        $optsArr = $this->resolveArrayExpr($args[1]->value, $varExprs);
                        if ($optsArr !== null) {
                            $isDynamicUrl = $args !== [] && $this->isDynamicOrTaintedUrl($args[0]->value, $scope, $context);
                            $this->checkHttpOptionsArray(
                                $optsArr,
                                'Guzzle ->' . $call->name->toString() . '()',
                                $isDynamicUrl,
                                $scope,
                                $context,
                                $target,
                                $findings,
                                $seenKeys,
                                $redirectFlaggedInScope
                            );
                        }
                    }
                }
            }

            // 4. DNS-rebinding SSRF (TOCTOU, CWE-367): checks gethostbyname()/dns_get_record() then requests a dynamic/tainted outbound HTTP URL without CURLOPT_RESOLVE pinning
            $hasDynamicOutboundHttp = $scopeHasDynamicHttpUrl
                || $scopeHasDynamicGuzzleUrl
                || $scopeHasDynamicCurlUrl
                || $scopeHasDynamicFileGetContentsUrl;
            if (
                preg_match('/\b(?:gethostbyname|gethostbynamel|dns_get_record)\s*\(/i', $scopeText) === 1
                && $hasDynamicOutboundHttp
                && stripos($scopeText, 'CURLOPT_RESOLVE') === false
            ) {
                foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                    if ($call->name instanceof Name && in_array(strtolower($call->name->toString()), ['gethostbyname', 'gethostbynamel', 'dns_get_record'], true)) {
                        $line = $call->getStartLine();
                        $key = 'dns_rebind:' . $line;
                        if (!isset($seenKeys[$key])) {
                            $seenKeys[$key] = true;
                            $findings[] = $this->finding(
                                $target,
                                'SSRF protection resolves DNS via gethostbyname()/dns_get_record() and then makes an outbound request using the original URL without IP pinning (CURLOPT_RESOLVE), leaving it vulnerable to DNS rebinding TOCTOU (CWE-367).',
                                'Pin the validated IP address with cURL CURLOPT_RESOLVE (or connect directly to the validated IP while setting Host/SNI) and disable redirects.',
                                $line,
                                $target->lineAt($line),
                                Severity::high(),
                            );
                        }
                        break;
                    }
                }
            }

            // 5. SSRF-validated URLs fetched via Http:: / Guzzle / curl_exec WITHOUT disabling redirects (CWE-918)
            $hasSsrfValidation = preg_match('/\b(?:FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE|gethostbyname|gethostbynamel|dns_get_record)\b/i', $scopeText) === 1
                || (
                    preg_match('/\bparse_url\s*\(/i', $scopeText) === 1
                    && preg_match('/PHP_URL_HOST|PHP_URL_SCHEME|\[\s*[\'"]host[\'"]\s*\]/i', $scopeText) === 1
                );

            $redirectsExplicitlyDisabled = preg_match('/->withoutRedirecting\s*\(|Http::withoutRedirecting\s*\(|[\'"]allow_redirects[\'"]\s*=>\s*(?:false|0)\b|maxRedirects\s*\(\s*0\s*\)|CURLOPT_FOLLOWLOCATION\s*(?:,|=>)\s*(?:false|0)\b|CURLOPT_MAXREDIRS\s*(?:,|=>)\s*0\b/i', $scopeText) === 1;

            if (!$redirectFlaggedInScope && $hasSsrfValidation && !$redirectsExplicitlyDisabled) {
                $fetchLine = null;
                $clientLabel = null;

                if ($scopeHasDynamicHttpUrl) {
                    foreach ($finder->find($stmts, static fn (Node $n): bool => $n instanceof StaticCall || $n instanceof MethodCall) as $c) {
                        if ($c instanceof StaticCall && $c->class instanceof Name && strtolower($c->class->getLast()) === 'http'
                            && $c->name instanceof Identifier && in_array(strtolower($c->name->toString()), self::HTTP_METHODS, true)) {
                            $fetchLine = $c->getStartLine();
                            $clientLabel = 'Http::' . $c->name->toString() . '()';
                            break;
                        }
                        if ($c instanceof MethodCall && $c->name instanceof Identifier
                            && in_array(strtolower($c->name->toString()), self::HTTP_METHODS, true)
                            && $this->isHttpFacadeChain($c->var)) {
                            $fetchLine = $c->name->getStartLine();
                            $clientLabel = 'Http::...->' . $c->name->toString() . '()';
                            break;
                        }
                    }
                } elseif ($scopeHasDynamicGuzzleUrl) {
                    foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $mc) {
                        if (!$mc->name instanceof Identifier) {
                            continue;
                        }
                        $mm = strtolower($mc->name->toString());
                        if (
                            (in_array($mm, ['request', 'requestasync'], true) && $this->isGuzzleRequestCall($mc, $guzzleClientVars, $target->content, $varExprs))
                            || (in_array($mm, self::HTTP_METHODS, true) && $this->isGuzzleReceiver($mc->var, $guzzleClientVars, $target->content, $varExprs))
                        ) {
                            $fetchLine = $mc->name->getStartLine();
                            $clientLabel = 'Guzzle ->' . $mc->name->toString() . '()';
                            break;
                        }
                    }
                } elseif ($scopeHasDynamicCurlUrl && !$hasHardenedCurlPinning && stripos($scopeText, 'CURLOPT_RESOLVE') === false) {
                    // PHP cURL defaults CURLOPT_FOLLOWLOCATION to false; never flag hardened cURL that pins DNS via CURLOPT_RESOLVE
                    // (explicit CURLOPT_FOLLOWLOCATION => true is already flagged above).
                }

                if ($fetchLine !== null && $clientLabel !== null) {
                    $key = 'ssrf_no_redir_disable:' . $fetchLine;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('SSRF-validated URL is fetched via %s without explicitly disabling HTTP redirects, allowing an allowed external host to redirect (301/302/307) to internal or cloud-metadata endpoints (CWE-918).', $clientLabel),
                            'Explicitly disable redirects (`Http::withoutRedirecting()`, Guzzle `["allow_redirects" => false]`, or cURL `CURLOPT_FOLLOWLOCATION => false`) when fetching validated external URLs.',
                            $fetchLine,
                            $target->lineAt($fetchLine),
                            Severity::high(),
                        );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * Checks an options array (`Http::withOptions([...])`, `new Client([...])`, Guzzle `$client->request(..., [...])`)
     * for `'verify' => false` (TLS disabled), `'base_uri' => $tainted` (SSRF), and `'allow_redirects' => true/[...]` (SSRF redirect bypass).
     *
     * @param array<string, mixed> $scope
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function checkHttpOptionsArray(
        Array_ $arr,
        string $sourceLabel,
        bool $hasDynamicUrl,
        array $scope,
        ScanContext $context,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys,
        bool &$redirectFlaggedInScope
    ): void {
        /** @var array<string, Expr> $varExprs */
        $varExprs = $scope['varExprs'] ?? [];

        foreach ($arr->items as $item) {
            if ($item === null || !$item->key instanceof String_) {
                continue;
            }
            $optKey = strtolower($item->key->value);
            $val = $item->value;
            $line = $item->getStartLine();

            if ($optKey === 'verify' && $this->isFalsyExpr($val, $varExprs)) {
                $key = 'tls_verify:' . $line;
                if (!isset($seenKeys[$key])) {
                    $seenKeys[$key] = true;
                    $findings[] = $this->finding(
                        $target,
                        sprintf('%s disables TLS certificate validation via `"verify" => false`, exposing outbound traffic to MITM interception (CWE-295).', $sourceLabel),
                        'Remove `"verify" => false` and configure a valid CA certificate bundle instead.',
                        $line,
                        $target->lineAt($line),
                        Severity::medium(),
                    );
                }
            } elseif ($optKey === 'base_uri') {
                $src = $this->ssrfTaintSource($val, $scope, $context);
                if ($src !== null) {
                    $key = 'ssrf_base_uri:' . $line;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('%s sets `"base_uri"` from untrusted input (%s), enabling Server-Side Request Forgery (SSRF, CWE-918).', $sourceLabel, $src),
                            'Use a hardcoded server-side base_uri or validate the host/scheme against a strict allowlist and block internal/metadata IP ranges.',
                            $line,
                            $target->lineAt($line),
                            Severity::high(),
                        );
                    }
                }
            } elseif ($optKey === 'allow_redirects' && $hasDynamicUrl && ($this->isTruthyExpr($val, $varExprs) || $val instanceof Array_)) {
                $redirectFlaggedInScope = true;
                $key = 'ssrf_redir:' . $line;
                if (!isset($seenKeys[$key])) {
                    $seenKeys[$key] = true;
                    $findings[] = $this->finding(
                        $target,
                        sprintf('%s enables `"allow_redirects"` on a dynamic/user-controlled URL, allowing HTTP 3xx redirects to bypass SSRF checks and reach internal or metadata hosts (CWE-918).', $sourceLabel),
                        'Set `"allow_redirects" => false` (or use `Http::withoutRedirecting()`) when fetching user-influenced URLs.',
                        $line,
                        $target->lineAt($line),
                        Severity::high(),
                    );
                }
            }
        }
    }

    /**
     * Checks `stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]])`.
     *
     * @param array<string, Expr> $varExprs
     * @param list<\SentinelAudit\Core\Finding> $findings
     * @param array<string, bool> $seenKeys
     */
    private function checkStreamSslContextOptions(
        Array_ $ctxOpts,
        string $sourceLabel,
        array $varExprs,
        ScanTarget $target,
        array &$findings,
        array &$seenKeys
    ): void {
        foreach ($ctxOpts->items as $item) {
            if ($item === null || !$item->key instanceof String_ || strtolower($item->key->value) !== 'ssl') {
                continue;
            }
            $sslOpts = $this->resolveArrayExpr($item->value, $varExprs);
            if ($sslOpts === null) {
                continue;
            }
            foreach ($sslOpts->items as $sslItem) {
                if ($sslItem === null || !$sslItem->key instanceof String_) {
                    continue;
                }
                $k = strtolower($sslItem->key->value);
                if (in_array($k, ['verify_peer', 'verify_peer_name'], true) && $this->isFalsyExpr($sslItem->value, $varExprs)) {
                    $line = $sslItem->getStartLine();
                    $key = 'tls_stream:' . $line . ':' . $k;
                    if (!isset($seenKeys[$key])) {
                        $seenKeys[$key] = true;
                        $findings[] = $this->finding(
                            $target,
                            sprintf('%s disables TLS certificate validation via `ssl.%s => false`, exposing outbound traffic to MITM interception (CWE-295).', $sourceLabel, $sslItem->key->value),
                            'Keep `verify_peer => true` and `verify_peer_name => true` in SSL stream context options.',
                            $line,
                            $target->lineAt($line),
                            Severity::medium(),
                        );
                    }
                }
            }
        }
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, mixed> $scope
     * @param array<string, Expr> $varExprs
     * @return array<string, bool>
     */
    private function findGuzzleClientVars(array $stmts, array $scope, NodeFinder $finder, string $fileContent, array $varExprs): array
    {
        $vars = [];

        foreach ($finder->findInstanceOf($stmts, Assign::class) as $assign) {
            if (
                $assign->var instanceof Variable && is_string($assign->var->name)
                && $assign->expr instanceof New_ && $assign->expr->class instanceof Name
                && (!method_exists($assign->expr, 'isFirstClassCallable') || !$assign->expr->isFirstClassCallable())
            ) {
                $newArgs = $assign->expr->getArgs();
                $optsArr = isset($newArgs[0]) ? $this->resolveArrayExpr($newArgs[0]->value, $varExprs) : null;
                if ($this->isGuzzleClientClass($assign->expr->class, $fileContent, $optsArr)) {
                    $vars[$assign->var->name] = true;
                }
            }
        }

        $scopeNode = $scope['node'] ?? null;
        if ($scopeNode instanceof ClassMethod || $scopeNode instanceof Function_) {
            foreach ($scopeNode->getParams() as $param) {
                if ($param->var instanceof Variable && is_string($param->var->name) && $param->type instanceof Name) {
                    $resolved = strtolower(ltrim(PhpSymbolIndex::resolvedName($param->type), '\\'));
                    $t = strtolower($param->type->getLast());
                    if (
                        str_starts_with($resolved, 'guzzlehttp\\')
                        || $t === 'httpclientinterface'
                        || ($t === 'clientinterface' && preg_match('/Guzzle|Psr\\\\Http\\\\Client|HttpClient/i', $fileContent) === 1)
                        || ($t === 'client' && $this->isGuzzleClientClass($param->type, $fileContent))
                    ) {
                        $vars[$param->var->name] = true;
                    }
                }
            }
        }

        return $vars;
    }

    private function isGuzzleClientClass(Name $classNode, string $fileContent, ?Array_ $ctorOpts = null): bool
    {
        $resolved = ltrim(PhpSymbolIndex::resolvedName($classNode), '\\');
        $lowerResolved = strtolower($resolved);

        // Resolve FQCN FIRST so aliased imports (`use GuzzleHttp\Client as HttpClient; new HttpClient(...)`) are caught
        if ($lowerResolved === 'guzzlehttp\\client' || str_starts_with($lowerResolved, 'guzzlehttp\\')) {
            return true;
        }

        // Fallback check for explicit `use GuzzleHttp\Client as Alias;` when NameResolver attribute is absent
        $short = $classNode->getLast();
        if (
            !$classNode->isFullyQualified()
            && preg_match('/\buse\s+\\\\?GuzzleHttp\\\\Client\s+as\s+' . preg_quote($short, '/') . '\b/i', $fileContent) === 1
        ) {
            return true;
        }

        if (strtolower($short) !== 'client') {
            return false;
        }

        // Explicitly fully-qualified non-Guzzle client (\Predis\Client, \Twilio\Rest\Client, \Elasticsearch\Client, etc.)
        if ($classNode->isFullyQualified()) {
            return false;
        }

        // Known non-Guzzle client namespaces (via `use Predis\Client;`, `use Twilio\Rest\Client;`, etc.)
        if (preg_match('/^(?:predis|twilio|elasticsearch|elastic|mongodb|aws|stripe|sentry|redis|amqp|kafka|algolia|meilisearch|opensearch|typesense|grpc|soap|ftp|sftp|ssh|ldap|imap|smtp)\\\\/i', $lowerResolved) === 1) {
            return false;
        }
        if (preg_match('/use\s+(?!GuzzleHttp\\\\)[A-Za-z0-9_\\\\]+\\\\Client(?:\s+as\s+Client)?\s*;/i', $fileContent) === 1) {
            return false;
        }

        if (preg_match('/use\s+GuzzleHttp\\\\Client\b/i', $fileContent) === 1) {
            return true;
        }

        if ($ctorOpts !== null && $this->arrayHasGuzzleHttpOption($ctorOpts)) {
            return true;
        }

        return false;
    }

    private function arrayHasGuzzleHttpOption(Array_ $arr): bool
    {
        foreach ($arr->items as $item) {
            if ($item !== null && $item->key instanceof String_ && in_array(strtolower($item->key->value), self::GUZZLE_HTTP_OPTION_KEYS, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, bool> $guzzleClientVars
     * @param array<string, Expr> $varExprs
     */
    private function isGuzzleReceiver(Expr $expr, array $guzzleClientVars, string $fileContent, array $varExprs): bool
    {
        if ($expr instanceof New_ && $expr->class instanceof Name) {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return false;
            }
            $args = $expr->getArgs();
            $optsArr = isset($args[0]) ? $this->resolveArrayExpr($args[0]->value, $varExprs) : null;

            return $this->isGuzzleClientClass($expr->class, $fileContent, $optsArr);
        }
        if ($expr instanceof Variable && is_string($expr->name)) {
            return isset($guzzleClientVars[$expr->name]);
        }

        return false;
    }

    /**
     * @param array<string, bool> $guzzleClientVars
     * @param array<string, Expr> $varExprs
     */
    private function isGuzzleRequestCall(MethodCall $call, array $guzzleClientVars, string $fileContent, array $varExprs): bool
    {
        if ($this->isGuzzleReceiver($call->var, $guzzleClientVars, $fileContent, $varExprs)) {
            return true;
        }
        if (method_exists($call, 'isFirstClassCallable') && $call->isFirstClassCallable()) {
            return false;
        }
        $args = $call->getArgs();
        if (isset($args[0]) && $args[0]->value instanceof String_ && in_array(strtolower($args[0]->value->value), self::HTTP_VERBS, true)) {
            return true;
        }
        if (preg_match('/GuzzleHttp|HttpClientInterface/i', $fileContent) === 1) {
            return true;
        }

        return false;
    }

    private function isHttpFacadeChain(Expr $expr, int $depth = 0): bool
    {
        if ($depth > 10) {
            return false;
        }
        if ($expr instanceof StaticCall && $expr->class instanceof Name) {
            return strtolower($expr->class->getLast()) === 'http';
        }
        if ($expr instanceof MethodCall) {
            return $this->isHttpFacadeChain($expr->var, $depth + 1);
        }

        return false;
    }

    /**
     * Evaluates SSRF taint while exempting URLs whose scheme+host origin is hardcoded
     * (`https://api.stripe.com/v1/accounts/{$accountId}`), where user input only affects path/query segments.
     *
     * @param array<string, mixed> $scope
     */
    private function ssrfTaintSource(Expr $expr, array $scope, ScanContext $context): ?string
    {
        /** @var array<string, Expr> $varExprs */
        $varExprs = $scope['varExprs'] ?? [];
        if ($this->hasHardcodedOriginPrefix($expr, $varExprs)) {
            return null;
        }

        return $context->taintAnalyzer->taintSourceForScope($expr, $scope, TaintState::SSRF);
    }

    /**
     * Returns true if $expr is tainted OR is a dynamic (non-hardcoded) URL expression
     * such as a function parameter or interpolated/concatenated variable.
     * Returns false for hardcoded literals or URLs with a hardcoded `https?://host/` origin prefix.
     *
     * @param array<string, mixed> $scope
     * @param array<string, bool> $visitedVars
     */
    private function isDynamicOrTaintedUrl(Expr $expr, array $scope, ScanContext $context, int $depth = 0, array $visitedVars = []): bool
    {
        if ($depth > 5) {
            return false;
        }
        if ($expr instanceof String_) {
            return false;
        }
        /** @var array<string, Expr> $varExprs */
        $varExprs = $scope['varExprs'] ?? [];
        if ($this->hasHardcodedOriginPrefix($expr, $varExprs)) {
            return false;
        }
        if ($context->taintAnalyzer->taintSourceForScope($expr, $scope, TaintState::SSRF) !== null) {
            return true;
        }
        if ($expr instanceof Variable && is_string($expr->name)) {
            if (isset($varExprs[$expr->name]) && !isset($visitedVars[$expr->name])) {
                $visitedVars[$expr->name] = true;

                return $this->isDynamicOrTaintedUrl($varExprs[$expr->name], $scope, $context, $depth + 1, $visitedVars);
            }
            /** @var list<string> $params */
            $params = $scope['params'] ?? [];

            return in_array($expr->name, $params, true);
        }
        if ($expr instanceof Concat) {
            return $this->isDynamicOrTaintedUrl($expr->left, $scope, $context, $depth + 1, $visitedVars)
                || $this->isDynamicOrTaintedUrl($expr->right, $scope, $context, $depth + 1, $visitedVars);
        }
        if ($expr instanceof InterpolatedString) {
            foreach ($expr->parts as $part) {
                if (!$part instanceof Node\InterpolatedStringPart && $this->isDynamicOrTaintedUrl($part, $scope, $context, $depth + 1, $visitedVars)) {
                    return true;
                }
            }

            return false;
        }

        return false;
    }

    /**
     * Returns true when a URL expression begins with a hardcoded `https?://[a-z0-9.-]+/` origin prefix
     * (so interpolated/concatenated variables can only affect path/query segments, never the target host).
     *
     * @param array<string, Expr> $varExprs
     */
    private function hasHardcodedOriginPrefix(Expr $expr, array $varExprs, int $depth = 0): bool
    {
        if ($depth > 5) {
            return false;
        }

        $prefix = $this->leadingStaticStringPrefix($expr, $varExprs, $depth);
        if ($prefix === null) {
            return false;
        }

        return preg_match('/^https?:\/\/[a-z0-9.-]+(?::\d+)?\/[^\r\n]*$/i', $prefix) === 1;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function leadingStaticStringPrefix(Expr $expr, array $varExprs, int $depth = 0, array $visitedVars = []): ?string
    {
        if ($depth > 5) {
            return null;
        }
        if ($expr instanceof String_) {
            return $expr->value;
        }
        if ($expr instanceof InterpolatedString) {
            $first = $expr->parts[0] ?? null;
            if ($first instanceof Node\InterpolatedStringPart) {
                return $first->value;
            }

            return null;
        }
        if ($expr instanceof Concat) {
            $left = $this->leadingStaticStringPrefix($expr->left, $varExprs, $depth + 1, $visitedVars);
            if ($left === null) {
                return null;
            }
            // If left is purely static, include any leading static prefix from right too
            if ($this->isHardcodedStringExpr($expr->left, $varExprs, $depth + 1, $visitedVars)) {
                $right = $this->leadingStaticStringPrefix($expr->right, $varExprs, $depth + 1, $visitedVars);
                if ($right !== null) {
                    return $left . $right;
                }
            }

            return $left;
        }
        if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'sprintf') {
            if (method_exists($expr, 'isFirstClassCallable') && $expr->isFirstClassCallable()) {
                return null;
            }
            $args = $expr->getArgs();
            if (isset($args[0]) && $args[0]->value instanceof String_) {
                $fmt = $args[0]->value->value;
                $pos = strpos($fmt, '%');

                return $pos === false ? $fmt : substr($fmt, 0, $pos);
            }
        }
        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name]) && !isset($visitedVars[$expr->name])) {
            $visitedVars[$expr->name] = true;

            return $this->leadingStaticStringPrefix($varExprs[$expr->name], $varExprs, $depth + 1, $visitedVars);
        }

        return null;
    }

    /**
     * Flow-sensitively identifies `file_get_contents()` calls whose path argument targets a local
     * filesystem path (matching PhpPathTraversalAndLfiRule's partition, including self-reassigned
     * path variables like `$path = storage_path('uploads'); $path = $path . '/' . $_GET['file'];`).
     *
     * @param list<Node> $stmts
     * @return array<int, bool>
     */
    private function collectLocalFileGetContentsCallIds(array $stmts): array
    {
        $state = [
            'varExprs' => [],
            'localPathVars' => [],
            'nonLocalPathVars' => [],
            'urlSchemeVars' => [],
        ];
        $localCallIds = [];
        $this->walkLocalPathStatements($stmts, $state, $localCallIds);

        return $localCallIds;
    }

    /**
     * @param list<Node> $stmts
     * @param array<string, mixed> $state
     * @param array<int, bool> $localCallIds
     */
    private function walkLocalPathStatements(array $stmts, array &$state, array &$localCallIds): void
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Expression) {
                $this->walkLocalPathExpr($stmt->expr, $state, $localCallIds);
                continue;
            }
            if ($stmt instanceof Return_) {
                if ($stmt->expr !== null) {
                    $this->walkLocalPathExpr($stmt->expr, $state, $localCallIds);
                }
                continue;
            }
            if ($stmt instanceof Echo_) {
                foreach ($stmt->exprs as $echoExpr) {
                    $this->walkLocalPathExpr($echoExpr, $state, $localCallIds);
                }
                continue;
            }
            if ($stmt instanceof If_) {
                $this->walkLocalPathExpr($stmt->cond, $state, $localCallIds);
                $baseState = $state;
                $liveStates = [];

                $ifState = $baseState;
                $this->walkLocalPathStatements($stmt->stmts, $ifState, $localCallIds);
                if (!$this->branchAlwaysTerminates($stmt->stmts)) {
                    $liveStates[] = $ifState;
                }

                $condState = $baseState;
                foreach ($stmt->elseifs as $elseif) {
                    if (!$elseif instanceof ElseIf_) {
                        continue;
                    }
                    $this->walkLocalPathExpr($elseif->cond, $condState, $localCallIds);
                    $eiState = $condState;
                    $this->walkLocalPathStatements($elseif->stmts, $eiState, $localCallIds);
                    if (!$this->branchAlwaysTerminates($elseif->stmts)) {
                        $liveStates[] = $eiState;
                    }
                }

                if ($stmt->else instanceof Else_) {
                    $elseState = $condState;
                    $this->walkLocalPathStatements($stmt->else->stmts, $elseState, $localCallIds);
                    if (!$this->branchAlwaysTerminates($stmt->else->stmts)) {
                        $liveStates[] = $elseState;
                    }
                } else {
                    $liveStates[] = $condState;
                }

                if ($liveStates !== []) {
                    $state = $this->joinLocalPathStates($liveStates, $baseState);
                }
                continue;
            }
            if ($stmt instanceof While_) {
                $this->walkLocalPathExpr($stmt->cond, $state, $localCallIds);
                $loopState = $state;
                $this->walkLocalPathStatements($stmt->stmts, $loopState, $localCallIds);
                $state = $this->joinLocalPathStates([$state, $loopState], $state);
                continue;
            }
            if ($stmt instanceof Do_) {
                $loopState = $state;
                $this->walkLocalPathStatements($stmt->stmts, $loopState, $localCallIds);
                $this->walkLocalPathExpr($stmt->cond, $loopState, $localCallIds);
                $state = $this->joinLocalPathStates([$state, $loopState], $state);
                continue;
            }
            if ($stmt instanceof For_) {
                foreach ($stmt->init as $e) {
                    $this->walkLocalPathExpr($e, $state, $localCallIds);
                }
                foreach ($stmt->cond as $e) {
                    $this->walkLocalPathExpr($e, $state, $localCallIds);
                }
                $loopState = $state;
                $this->walkLocalPathStatements($stmt->stmts, $loopState, $localCallIds);
                foreach ($stmt->loop as $e) {
                    $this->walkLocalPathExpr($e, $loopState, $localCallIds);
                }
                $state = $this->joinLocalPathStates([$state, $loopState], $state);
                continue;
            }
            if ($stmt instanceof Foreach_) {
                $this->walkLocalPathExpr($stmt->expr, $state, $localCallIds);
                $loopState = $state;
                $this->walkLocalPathStatements($stmt->stmts, $loopState, $localCallIds);
                $state = $this->joinLocalPathStates([$state, $loopState], $state);
                continue;
            }
            if ($stmt instanceof Switch_) {
                $this->walkLocalPathExpr($stmt->cond, $state, $localCallIds);
                $baseState = $state;
                $liveStates = [];
                $hasDefault = false;
                foreach ($stmt->cases as $case) {
                    if ($case->cond === null) {
                        $hasDefault = true;
                    } else {
                        $this->walkLocalPathExpr($case->cond, $baseState, $localCallIds);
                    }
                    $caseState = $baseState;
                    $this->walkLocalPathStatements($case->stmts, $caseState, $localCallIds);
                    if (!$this->branchAlwaysTerminates($case->stmts)) {
                        $liveStates[] = $caseState;
                    }
                }
                if (!$hasDefault) {
                    $liveStates[] = $baseState;
                }
                if ($liveStates !== []) {
                    $state = $this->joinLocalPathStates($liveStates, $baseState);
                }
                continue;
            }
            if ($stmt instanceof TryCatch) {
                $baseState = $state;
                $tryState = $baseState;
                $this->walkLocalPathStatements($stmt->stmts, $tryState, $localCallIds);
                $liveStates = [];
                if (!$this->branchAlwaysTerminates($stmt->stmts)) {
                    $liveStates[] = $tryState;
                }
                foreach ($stmt->catches as $catch) {
                    $catchState = $baseState;
                    $this->walkLocalPathStatements($catch->stmts, $catchState, $localCallIds);
                    if (!$this->branchAlwaysTerminates($catch->stmts)) {
                        $liveStates[] = $catchState;
                    }
                }
                if ($liveStates !== []) {
                    $state = $this->joinLocalPathStates($liveStates, $baseState);
                }
                if ($stmt->finally !== null) {
                    $this->walkLocalPathStatements($stmt->finally->stmts, $state, $localCallIds);
                }
                continue;
            }
            if ($stmt instanceof Declare_ && $stmt->stmts !== null) {
                $this->walkLocalPathStatements($stmt->stmts, $state, $localCallIds);
                continue;
            }
            if ($stmt instanceof Closure) {
                $closureState = $state;
                $this->walkLocalPathStatements($stmt->stmts, $closureState, $localCallIds);
                continue;
            }
            if ($stmt instanceof ArrowFunction) {
                $closureState = $state;
                $this->walkLocalPathExpr($stmt->expr, $closureState, $localCallIds);
                continue;
            }
            if ($stmt instanceof ClassLike || $stmt instanceof Function_) {
                continue;
            }

            $this->walkLocalPathSubNodes($stmt, $state, $localCallIds);
        }
    }

    /**
     * @param array<string, mixed> $state
     * @param array<int, bool> $localCallIds
     */
    private function walkLocalPathExpr(Node $node, array &$state, array &$localCallIds): void
    {
        if ($node instanceof Closure) {
            $closureState = $state;
            $this->walkLocalPathStatements($node->stmts, $closureState, $localCallIds);

            return;
        }
        if ($node instanceof ArrowFunction) {
            $closureState = $state;
            $this->walkLocalPathExpr($node->expr, $closureState, $localCallIds);

            return;
        }
        if ($node instanceof ClassLike || $node instanceof Function_) {
            return;
        }

        if ($node instanceof Assign) {
            $this->walkLocalPathExpr($node->expr, $state, $localCallIds);
            if ($node->var instanceof Variable && is_string($node->var->name)) {
                $vName = $node->var->name;
                $rhs = $node->expr;
                $isUrlScheme = $this->hasExplicitUrlScheme($rhs, $state['varExprs'], $state['urlSchemeVars']);
                $isLocalPath = !$isUrlScheme && $this->looksLikeLocalFilePath(
                    $rhs,
                    $state['varExprs'],
                    $state['localPathVars'],
                    $state['urlSchemeVars']
                );
                $state['varExprs'][$vName] = $rhs;
                if ($isUrlScheme) {
                    $state['urlSchemeVars'][$vName] = true;
                } else {
                    unset($state['urlSchemeVars'][$vName]);
                }
                if ($isLocalPath) {
                    $state['localPathVars'][$vName] = true;
                    unset($state['nonLocalPathVars'][$vName]);
                } else {
                    unset($state['localPathVars'][$vName]);
                    $state['nonLocalPathVars'][$vName] = true;
                }
            }

            return;
        }

        if ($node instanceof AssignConcat || $node instanceof AssignCoalesce) {
            $this->walkLocalPathExpr($node->expr, $state, $localCallIds);
            if ($node->var instanceof Variable && is_string($node->var->name)) {
                $vName = $node->var->name;
                if ($node instanceof AssignConcat) {
                    if (empty($state['urlSchemeVars'][$vName]) && $this->containsDirectorySeparatorConst($node->expr)) {
                        $state['localPathVars'][$vName] = true;
                        unset($state['nonLocalPathVars'][$vName]);
                    }
                } elseif (
                    empty($state['nonLocalPathVars'][$vName])
                    && $this->looksLikeLocalFilePath($node->expr, $state['varExprs'], $state['localPathVars'], $state['urlSchemeVars'])
                ) {
                    $state['localPathVars'][$vName] = true;
                }
            }

            return;
        }

        if ($node instanceof FuncCall && (!method_exists($node, 'isFirstClassCallable') || !$node->isFirstClassCallable())) {
            $args = $node->getArgs();
            foreach ($args as $arg) {
                $this->walkLocalPathExpr($arg->value, $state, $localCallIds);
            }
            if (
                $node->name instanceof Name
                && strtolower($node->name->toString()) === 'file_get_contents'
                && isset($args[0])
                && $this->looksLikeLocalFilePath($args[0]->value, $state['varExprs'], $state['localPathVars'], $state['urlSchemeVars'])
            ) {
                $localCallIds[spl_object_id($node)] = true;
            }

            return;
        }

        $this->walkLocalPathSubNodes($node, $state, $localCallIds);
    }

    /**
     * @param array<string, mixed> $state
     * @param array<int, bool> $localCallIds
     */
    private function walkLocalPathSubNodes(Node $node, array &$state, array &$localCallIds): void
    {
        foreach ($node->getSubNodeNames() as $subName) {
            $sub = $node->$subName;
            if ($sub instanceof Node) {
                $this->walkLocalPathExpr($sub, $state, $localCallIds);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->walkLocalPathExpr($item, $state, $localCallIds);
                    }
                }
            }
        }
    }

    /**
     * @param list<Node> $stmts
     */
    private function branchAlwaysTerminates(array $stmts): bool
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Return_) {
                return true;
            }
            if ($stmt instanceof Expression) {
                $expr = $this->unwrapTrivial($stmt->expr);
                if ($expr instanceof Exit_ || $expr instanceof ThrowExpr) {
                    return true;
                }
                if ($expr instanceof FuncCall && $expr->name instanceof Name && strtolower($expr->name->toString()) === 'abort') {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param list<array<string, mixed>> $liveStates
     * @param array<string, mixed> $baseState
     * @return array<string, mixed>
     */
    private function joinLocalPathStates(array $liveStates, array $baseState): array
    {
        if (count($liveStates) === 1) {
            return $liveStates[0];
        }

        $urlSchemeVars = $liveStates[0]['urlSchemeVars'];
        $localPathVars = [];
        $nonLocalPathVars = [];
        $varExprs = $baseState['varExprs'];

        foreach ($liveStates as $idx => $s) {
            if ($idx > 0) {
                $urlSchemeVars = array_intersect_key($urlSchemeVars, $s['urlSchemeVars']);
            }
            foreach ($s['localPathVars'] as $k => $v) {
                $localPathVars[$k] = $v;
            }
            foreach ($s['nonLocalPathVars'] as $k => $v) {
                $nonLocalPathVars[$k] = $v;
            }
            foreach ($s['varExprs'] as $k => $v) {
                $varExprs[$k] = $v;
            }
        }

        $localPathVars = array_diff_key($localPathVars, $nonLocalPathVars);

        return [
            'varExprs' => $varExprs,
            'localPathVars' => $localPathVars,
            'nonLocalPathVars' => $nonLocalPathVars,
            'urlSchemeVars' => $urlSchemeVars,
        ];
    }

    /**
     * Returns true when a file_get_contents() argument clearly targets a local filesystem path
     * (e.g. `__DIR__ . '/spf.json'`, `storage_path(...)`, `realpath(...)`, `'uploads/' . $x`)
     * rather than an outbound URL, matching PhpPathTraversalAndLfiRule's partition cleanly.
     *
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $localPathVars
     * @param array<string, bool> $urlSchemeVars
     * @param array<string, bool> $visitedVars
     */
    private function looksLikeLocalFilePath(
        Expr $expr,
        array $varExprs,
        array $localPathVars = [],
        array $urlSchemeVars = [],
        int $depth = 0,
        array $visitedVars = []
    ): bool {
        if ($depth > 6) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);

        if ($this->hasExplicitUrlScheme($unwrapped, $varExprs, $urlSchemeVars)) {
            return false;
        }

        if ($unwrapped instanceof Node\Scalar\MagicConst\Dir || $unwrapped instanceof Node\Scalar\MagicConst\File) {
            return true;
        }
        if ($unwrapped instanceof ConstFetch && strtoupper($unwrapped->name->toString()) === 'DIRECTORY_SEPARATOR') {
            return true;
        }
        if ($unwrapped instanceof String_) {
            return $this->stringPrefixLooksLikeLocalPath($unwrapped->value);
        }
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name) {
            if (method_exists($unwrapped, 'isFirstClassCallable') && $unwrapped->isFirstClassCallable()) {
                return false;
            }
            $fn = strtolower($unwrapped->name->toString());
            if (in_array($fn, self::LOCAL_PATH_HELPERS, true)) {
                return true;
            }
            $args = $unwrapped->getArgs();
            if ($fn === 'sprintf' && isset($args[0]) && $args[0]->value instanceof String_) {
                $fmt = $args[0]->value->value;
                $pos = strpos($fmt, '%');
                $prefix = $pos === false ? $fmt : substr($fmt, 0, $pos);

                return $this->stringPrefixLooksLikeLocalPath($prefix);
            }
            if (in_array($fn, ['implode', 'join'], true) && isset($args[0])) {
                if ($args[0]->value instanceof ConstFetch && strtoupper($args[0]->value->name->toString()) === 'DIRECTORY_SEPARATOR') {
                    return true;
                }
            }
            if (in_array($fn, ['rtrim', 'ltrim', 'trim'], true) && isset($args[0])) {
                return $this->looksLikeLocalFilePath($args[0]->value, $varExprs, $localPathVars, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }
        if ($unwrapped instanceof Concat) {
            if ($this->looksLikeLocalFilePath($unwrapped->left, $varExprs, $localPathVars, $urlSchemeVars, $depth + 1, $visitedVars)) {
                return true;
            }
            if ($this->containsDirectorySeparatorConst($unwrapped->right)) {
                return true;
            }

            return false;
        }
        if ($unwrapped instanceof InterpolatedString && $unwrapped->parts !== []) {
            $first = $unwrapped->parts[0];
            if ($first instanceof InterpolatedStringPart) {
                return $this->stringPrefixLooksLikeLocalPath($first->value);
            }
            if ($first instanceof Expr) {
                return $this->looksLikeLocalFilePath($first, $varExprs, $localPathVars, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            if (!empty($localPathVars[$unwrapped->name])) {
                return true;
            }
            if (isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
                $visitedVars[$unwrapped->name] = true;

                return $this->looksLikeLocalFilePath($varExprs[$unwrapped->name], $varExprs, $localPathVars, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }

        return false;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $urlSchemeVars
     * @param array<string, bool> $visitedVars
     */
    private function hasExplicitUrlScheme(
        Expr $expr,
        array $varExprs,
        array $urlSchemeVars = [],
        int $depth = 0,
        array $visitedVars = []
    ): bool {
        if ($depth > 5) {
            return false;
        }
        $unwrapped = $this->unwrapTrivial($expr);

        if ($unwrapped instanceof String_) {
            return preg_match('/^(?:[a-z][a-z0-9+.\-]*:\/\/|\/\/)/i', ltrim($unwrapped->value)) === 1;
        }
        if ($unwrapped instanceof Concat) {
            return $this->hasExplicitUrlScheme($unwrapped->left, $varExprs, $urlSchemeVars, $depth + 1, $visitedVars);
        }
        if ($unwrapped instanceof InterpolatedString && $unwrapped->parts !== []) {
            $first = $unwrapped->parts[0];
            if ($first instanceof InterpolatedStringPart) {
                return preg_match('/^(?:[a-z][a-z0-9+.\-]*:\/\/|\/\/)/i', ltrim($first->value)) === 1;
            }
            if ($first instanceof Expr) {
                return $this->hasExplicitUrlScheme($first, $varExprs, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }
        if ($unwrapped instanceof FuncCall && $unwrapped->name instanceof Name && strtolower($unwrapped->name->toString()) === 'sprintf') {
            if (!method_exists($unwrapped, 'isFirstClassCallable') || !$unwrapped->isFirstClassCallable()) {
                $args = $unwrapped->getArgs();
                if (isset($args[0]) && $args[0]->value instanceof String_) {
                    return preg_match('/^(?:[a-z][a-z0-9+.\-]*:\/\/|\/\/)/i', ltrim($args[0]->value->value)) === 1;
                }
            }
        }
        if ($unwrapped instanceof Variable && is_string($unwrapped->name)) {
            if (!empty($urlSchemeVars[$unwrapped->name])) {
                return true;
            }
            if (isset($varExprs[$unwrapped->name]) && !isset($visitedVars[$unwrapped->name])) {
                $visitedVars[$unwrapped->name] = true;

                return $this->hasExplicitUrlScheme($varExprs[$unwrapped->name], $varExprs, $urlSchemeVars, $depth + 1, $visitedVars);
            }
        }

        return false;
    }

    private function stringPrefixLooksLikeLocalPath(string $raw): bool
    {
        $v = trim($raw);
        if ($v === '') {
            return false;
        }
        if (preg_match('/^(?:[a-z][a-z0-9+.\-]*:\/\/|\/\/)/i', $v) === 1) {
            return false;
        }
        if (preg_match('/^[A-Za-z]:[\/\\\\]/', $v) === 1) {
            return true;
        }
        if (
            str_starts_with($v, '/')
            || str_starts_with($v, './')
            || str_starts_with($v, '../')
            || str_starts_with($v, '.\\')
            || str_starts_with($v, '..\\')
        ) {
            return true;
        }

        // Relative local directory prefix like 'uploads/' or 'storage/docs/'
        return preg_match('/^[A-Za-z0-9._-]+(?:[\/\\\\][A-Za-z0-9._-]*)*[\/\\\\]/', $v) === 1;
    }

    private function containsDirectorySeparatorConst(Expr $expr, int $depth = 0): bool
    {
        if ($depth > 4) {
            return false;
        }
        if ($expr instanceof ConstFetch && strtoupper($expr->name->toString()) === 'DIRECTORY_SEPARATOR') {
            return true;
        }
        if ($expr instanceof Concat) {
            return $this->containsDirectorySeparatorConst($expr->left, $depth + 1)
                || $this->containsDirectorySeparatorConst($expr->right, $depth + 1);
        }

        return false;
    }

    private function unwrapTrivial(Expr $expr): Expr
    {
        while ($expr instanceof ErrorSuppress || $expr instanceof Cast\String_) {
            $expr = $expr->expr;
        }

        return $expr;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function resolveArrayExpr(Expr $expr, array $varExprs, int $depth = 0, array $visitedVars = []): ?Array_
    {
        if ($depth > 5) {
            return null;
        }
        if ($expr instanceof Array_) {
            return $expr;
        }
        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name]) && !isset($visitedVars[$expr->name])) {
            $visitedVars[$expr->name] = true;

            return $this->resolveArrayExpr($varExprs[$expr->name], $varExprs, $depth + 1, $visitedVars);
        }

        return null;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function isHardcodedStringExpr(Expr $expr, array $varExprs, int $depth = 0, array $visitedVars = []): bool
    {
        if ($depth > 5) {
            return false;
        }
        if ($expr instanceof String_) {
            return true;
        }
        if ($expr instanceof Concat) {
            return $this->isHardcodedStringExpr($expr->left, $varExprs, $depth + 1, $visitedVars)
                && $this->isHardcodedStringExpr($expr->right, $varExprs, $depth + 1, $visitedVars);
        }
        if ($expr instanceof Variable && is_string($expr->name) && isset($varExprs[$expr->name]) && !isset($visitedVars[$expr->name])) {
            $visitedVars[$expr->name] = true;

            return $this->isHardcodedStringExpr($varExprs[$expr->name], $varExprs, $depth + 1, $visitedVars);
        }

        return false;
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function isFalsyExpr(Expr $val, array $varExprs = [], int $depth = 0, array $visitedVars = []): bool
    {
        if ($depth > 4) {
            return false;
        }
        if ($val instanceof Variable && is_string($val->name) && isset($varExprs[$val->name]) && !isset($visitedVars[$val->name])) {
            $visitedVars[$val->name] = true;

            return $this->isFalsyExpr($varExprs[$val->name], $varExprs, $depth + 1, $visitedVars);
        }

        return ($val instanceof ConstFetch && strtolower($val->name->toString()) === 'false')
            || ($val instanceof Int_ && $val->value === 0);
    }

    /**
     * @param array<string, Expr> $varExprs
     * @param array<string, bool> $visitedVars
     */
    private function isTruthyExpr(Expr $val, array $varExprs = [], int $depth = 0, array $visitedVars = []): bool
    {
        if ($depth > 4) {
            return false;
        }
        if ($val instanceof Variable && is_string($val->name) && isset($varExprs[$val->name]) && !isset($visitedVars[$val->name])) {
            $visitedVars[$val->name] = true;

            return $this->isTruthyExpr($varExprs[$val->name], $varExprs, $depth + 1, $visitedVars);
        }

        return ($val instanceof ConstFetch && strtolower($val->name->toString()) === 'true')
            || ($val instanceof Int_ && $val->value > 0);
    }

    private function scopeSlice(ScanTarget $target, ?Node $node): string
    {
        if ($node === null) {
            return $target->content;
        }

        return $target->sliceLines($node->getStartLine(), $node->getEndLine());
    }
}
