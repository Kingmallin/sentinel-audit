<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\PhpLaravel;

use PhpParser\Node\Expr\ConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\Int_;
use PhpParser\NodeFinder;
use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class PhpSsrfAndTlsRule extends AbstractRule
{
    private const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'send'];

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
        return Category::PhpLaravel;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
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

        foreach ($context->taintAnalyzer->analyzeScopes($ast) as $scope) {
            $stmts = $scope['stmts'];
            $tainted = $scope['taintedVars'];

            // 1. file_get_contents($taintedUrl), curl_init($taintedUrl), curl_setopt(..., CURLOPT_SSL_VERIFYPEER, false)
            foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                if (!$call->name instanceof Name) {
                    continue;
                }
                $fn = strtolower($call->name->toString());
                $args = $call->getArgs();

                if (in_array($fn, ['file_get_contents', 'curl_init'], true) && $args !== []) {
                    $src = $context->taintAnalyzer->taintSource($args[0]->value, $tainted);
                    if ($src !== null) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('%s() fetches a URL/resource derived from untrusted input (%s), enabling Server-Side Request Forgery (SSRF) against internal services and cloud metadata endpoints.', $fn, $src),
                            remediation: 'Restrict outbound requests to an explicit host/scheme allowlist, resolve DNS and block all private/loopback/link-local IP ranges (including IPv6 & 169.254.169.254), and disable untrusted redirects.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::High,
                        );
                    }
                    continue;
                }

                if ($fn === 'curl_setopt' && count($args) >= 3 && $args[1]->value instanceof ConstFetch) {
                    $opt = strtoupper($args[1]->value->name->toString());
                    $val = $args[2]->value;
                    $isDisabled = ($val instanceof ConstFetch && strtolower($val->name->toString()) === 'false')
                        || ($val instanceof Int_ && $val->value === 0);

                    if ($isDisabled && in_array($opt, ['CURLOPT_SSL_VERIFYPEER', 'CURLOPT_SSL_VERIFYHOST'], true)) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('cURL disables TLS certificate validation via %s = false/0, exposing outbound traffic to MITM interception (CWE-295).', $opt),
                            remediation: 'Keep CURLOPT_SSL_VERIFYPEER = true and CURLOPT_SSL_VERIFYHOST = 2 with an up-to-date CA bundle.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::Medium,
                        );
                    }
                }
            }

            // 2. Laravel Http::withoutVerifying() & Http::get($taintedUrl)
            foreach ($finder->findInstanceOf($stmts, StaticCall::class) as $call) {
                if (!$call->class instanceof Name || !$call->name instanceof Identifier) {
                    continue;
                }
                if (strtolower($call->class->getLast()) !== 'http') {
                    continue;
                }
                $method = strtolower($call->name->toString());
                $line = $call->getStartLine();

                if ($method === 'withoutverifying') {
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'Laravel Http::withoutVerifying() disables TLS certificate verification, exposing requests to MITM attacks (CWE-295).',
                        remediation: 'Remove withoutVerifying() and configure a valid CA certificate bundle instead.',
                        line: $line,
                        snippet: $target->lineAt($line),
                        severity: Severity::Medium,
                    );
                    continue;
                }

                if (in_array($method, self::HTTP_METHODS, true)) {
                    $args = $call->getArgs();
                    if ($args !== [] && $context->taintAnalyzer->taintSource($args[0]->value, $tainted) !== null) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Http::%s() issues an outbound HTTP request to a user-controlled URL (SSRF risk; basic host denylists can be bypassed via IPv6, DNS rebinding, or redirects).', $call->name->toString()),
                            remediation: 'Validate target URLs against an explicit domain allowlist, block all private/link-local/loopback resolved IPs, and disable redirects.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::High,
                        );
                    }
                }
            }

            // 3. Chained Http::withoutVerifying()->get($taintedUrl) / $client->get($taintedUrl)
            foreach ($finder->findInstanceOf($stmts, MethodCall::class) as $call) {
                if (!$call->name instanceof Identifier) {
                    continue;
                }
                $method = strtolower($call->name->toString());
                $line = $call->name->getStartLine();
                $lineText = (string) $target->lineAt($line);

                if ($method === 'withoutverifying') {
                    $findings[] = $this->finding(
                        target: $target,
                        description: 'HTTP client disables TLS verification via ->withoutVerifying() (CWE-295).',
                        remediation: 'Enable full TLS certificate verification in all production HTTP requests.',
                        line: $line,
                        snippet: $lineText,
                        severity: Severity::Medium,
                    );
                    continue;
                }

                if (in_array($method, self::HTTP_METHODS, true) && preg_match('/\bHttp::|->withoutVerifying|->withHeaders|->timeout/i', $lineText) === 1) {
                    $args = $call->getArgs();
                    if ($args !== [] && $context->taintAnalyzer->taintSource($args[0]->value, $tainted) !== null) {
                        $findings[] = $this->finding(
                            target: $target,
                            description: sprintf('Outbound HTTP client ->%s() requests a user-controlled URL (SSRF risk).', $call->name->toString()),
                            remediation: 'Enforce a strict URL allowlist and block private/internal IP ranges and untrusted redirects.',
                            line: $line,
                            snippet: $lineText,
                            severity: Severity::High,
                        );
                    }
                }
            }
            // 4. DNS-rebinding SSRF (TOCTOU, CWE-367): checks gethostbyname()/dns_get_record() then requests original URL without CURLOPT_RESOLVE pinning
            $scopeText = $this->scopeSlice($target, $scope['node']);
            if (
                preg_match('/\b(?:gethostbyname|gethostbynamel|dns_get_record)\s*\(/i', $scopeText) === 1
                && preg_match('/\b(?:Http::|curl_init|file_get_contents|->get\s*\(|->post\s*\()/i', $scopeText) === 1
                && stripos($scopeText, 'CURLOPT_RESOLVE') === false
            ) {
                foreach ($finder->findInstanceOf($stmts, FuncCall::class) as $call) {
                    if ($call->name instanceof Name && in_array(strtolower($call->name->toString()), ['gethostbyname', 'gethostbynamel', 'dns_get_record'], true)) {
                        $line = $call->getStartLine();
                        $findings[] = $this->finding(
                            target: $target,
                            description: 'SSRF protection resolves DNS via gethostbyname()/dns_get_record() and then makes an outbound request using the original URL without IP pinning (CURLOPT_RESOLVE), leaving it vulnerable to DNS rebinding TOCTOU (CWE-367).',
                            remediation: 'Pin the validated IP address with cURL CURLOPT_RESOLVE (or connect directly to the validated IP while setting Host/SNI) and disable redirects.',
                            line: $line,
                            snippet: $target->lineAt($line),
                            severity: Severity::High,
                        );
                        break;
                    }
                }
            }
        }

        return $findings;
    }

    private function scopeSlice(ScanTarget $target, ?\PhpParser\Node $node): string
    {
        if ($node === null) {
            return $target->content;
        }
        $lines = $target->lines();
        $start = max(0, $node->getStartLine() - 1);
        $end = max($start, $node->getEndLine() - 1);

        return implode("\n", array_slice($lines, $start, $end - $start + 1));
    }
}
