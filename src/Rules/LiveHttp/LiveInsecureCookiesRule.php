<?php

declare(strict_types=1);

namespace SentinelAudit\Rules\LiveHttp;

use SentinelAudit\Core\AbstractRule;
use SentinelAudit\Core\Category;
use SentinelAudit\Core\ScanContext;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;

final class LiveInsecureCookiesRule extends AbstractRule
{
    public function id(): string
    {
        return 'LIVE_INSECURE_COOKIES';
    }

    public function title(): string
    {
        return 'Live HTTP cookie missing HttpOnly, Secure, or SameSite attributes';
    }

    public function description(): string
    {
        return 'Inspects Set-Cookie response headers on live targets to verify session and authentication cookies enforce HttpOnly, Secure (on HTTPS), and SameSite.';
    }

    public function category(): Category
    {
        return Category::LiveHttp;
    }

    public function defaultSeverity(): Severity
    {
        return Severity::High;
    }

    public function cwe(): ?string
    {
        return 'CWE-614';
    }

    public function owasp(): ?string
    {
        return 'A05:2021';
    }

    public function supports(ScanTarget $target): bool
    {
        return $target->isLive() && ($target->metadata['probe_kind'] ?? 'page') === 'page';
    }

    public function analyze(ScanTarget $target, ScanContext $context): array
    {
        $setCookies = $target->metadata['set_cookies'] ?? [];
        if (!is_array($setCookies) || $setCookies === []) {
            return [];
        }

        $url = (string) ($target->metadata['url'] ?? $target->identifier);
        $isHttps = str_starts_with(strtolower($url), 'https://');
        $findings = [];

        foreach ($setCookies as $rawCookie) {
            if (!is_string($rawCookie) || trim($rawCookie) === '') {
                continue;
            }

            $parts = array_map('trim', explode(';', $rawCookie));
            $nameValue = $parts[0] ?? '';
            $cookieName = explode('=', $nameValue, 2)[0] ?? 'unknown';
            $lowerAttrs = array_map('strtolower', array_slice($parts, 1));

            $isXsrfJsCookie = strtoupper($cookieName) === 'XSRF-TOKEN';
            $hasHttpOnly = in_array('httponly', $lowerAttrs, true);
            $hasSecure = in_array('secure', $lowerAttrs, true);
            $hasSameSite = false;
            $sameSiteNone = false;
            foreach ($lowerAttrs as $attr) {
                if (str_starts_with($attr, 'samesite=')) {
                    $hasSameSite = true;
                    if (trim(substr($attr, 9)) === 'none') {
                        $sameSiteNone = true;
                    }
                }
            }

            $missing = [];
            // Laravel intentionally leaves XSRF-TOKEN non-HttpOnly so Axios can read it
            if (!$hasHttpOnly && !$isXsrfJsCookie) {
                $missing[] = 'HttpOnly';
            }
            if ($isHttps && !$hasSecure) {
                $missing[] = 'Secure';
            }
            if (!$hasSameSite) {
                $missing[] = 'SameSite';
            }

            if ($missing !== []) {
                $isSessionLike = preg_match('/sess|auth|token|jwt|sid|laravel/i', $cookieName) === 1;
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf(
                        'Cookie "%s" set by %s is missing security flag(s): %s.',
                        $cookieName,
                        $url,
                        implode(', ', $missing)
                    ),
                    remediation: 'Enable HttpOnly, Secure, and SameSite=Lax (or Strict) on all session and authentication cookies.',
                    snippet: sprintf('Set-Cookie: %s=***; %s', $cookieName, implode('; ', array_slice($parts, 1))),
                    severity: $isSessionLike ? Severity::High : Severity::Medium,
                    metadata: ['cookie' => $cookieName, 'missing' => $missing],
                );
            } elseif ($sameSiteNone && !$hasSecure) {
                $findings[] = $this->finding(
                    target: $target,
                    description: sprintf('Cookie "%s" uses SameSite=None without the Secure attribute.', $cookieName),
                    remediation: 'Add the Secure attribute whenever SameSite=None is used, or change to SameSite=Lax.',
                    snippet: sprintf('Set-Cookie: %s=***', $cookieName),
                    severity: Severity::Medium,
                );
            }
        }

        return $findings;
    }
}
