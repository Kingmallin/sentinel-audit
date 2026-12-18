<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Config\Config;
use SentinelAudit\Core\Finding;
use SentinelAudit\Core\ScannerEngine;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\Severity;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Rules\DefaultRuleSet;

final class FrontendJqueryAndSriTest extends TestCase
{
    public function testDetectsJqueryTemplateLiteralHtmlInjectionAcrossAllMethodsAndLanguages(): void
    {
        $targets = [
            new ScanTarget(
                'resources/js/search.js',
                'resources/js/search.js',
                TargetType::sourceFile(),
                'javascript',
                <<<'JS'
const suggestions = $('#suggestions');
function renderProducts(products) {
  products.forEach((product) => {
    suggestions.append(`<a href="/product/${product.slug}"><span>${product.name}</span></a>`);
  });
}
$('#box').html(`<div>${msg}</div>`);
list.prepend(`<li class="item">${item.label}</li>`);
$row.after(`<tr><td>${row.id}</td></tr>`);
header.before(`<div class="alert">${err}</div>`);
$('#status').replaceWith(`<span class="badge">${status}</span>`);
JS
            ),
            new ScanTarget(
                'resources/js/widget.ts',
                'resources/js/widget.ts',
                TargetType::sourceFile(),
                'typescript',
                <<<'TS'
export function renderList(items: Array<{ name: string }>): void {
  $('#list').html(items.map((item) => `<li>${item.name}</li>`).join(''));
}
TS
            ),
            new ScanTarget(
                'resources/js/LegacyPanel.vue',
                'resources/js/LegacyPanel.vue',
                TargetType::sourceFile(),
                'vue',
                <<<'VUE'
<template>
  <div id="legacy-box"></div>
</template>
<script>
export default {
  mounted() {
    $('#legacy-box').append(`<p>${this.userBio}</p>`);
  },
};
</script>
VUE
            ),
            new ScanTarget(
                'public/legacy.html',
                'public/legacy.html',
                TargetType::sourceFile(),
                'html',
                <<<'HTML'
<!doctype html>
<html>
<body>
<div id="out"></div>
<script>
$('#out').html(`
  <div class="card">
    <h3>${cardTitle}</h3>
  </div>
`);
</script>
</body>
</html>
HTML
            ),
            new ScanTarget(
                'resources/views/search.blade.php',
                'resources/views/search.blade.php',
                TargetType::sourceFile(),
                'blade',
                <<<'BLADE'
@extends('layouts.app')
@section('content')
<div id="suggestions"></div>
<script>
$(function () {
  $.get("{{ route('products.search') }}", { q: $('#q').val() }, function (products) {
    const suggestions = $('#suggestions');
    products.forEach(function (product) {
      suggestions.append(`<a href="/product/${product.slug}"><span>${product.name}</span></a>`);
    });
  });
});
</script>
@endsection
BLADE
            ),
        ];

        $findings = $this->scanTargets($targets, ['JS_DANGEROUS_DOM_SINK']);

        // 6 calls in search.js + 1 in widget.ts + 1 in LegacyPanel.vue + 1 in legacy.html + 1 in search.blade.php = 10
        $this->assertCount(10, $findings, $this->formatFindings($findings));

        foreach ($findings as $finding) {
            $this->assertSame('JS_DANGEROUS_DOM_SINK', $finding->ruleId);
            $this->assertSame(Severity::HIGH, $finding->severity->value);
            $this->assertSame('CWE-79', $finding->cwe);
            $this->assertStringContainsString('.text()', $finding->remediation);
            $this->assertStringContainsString('DOMPurify.sanitize()', $finding->remediation);
        }

        // Verify accurate line number in Blade inline <script>
        $bladeFindings = array_values(array_filter(
            $findings,
            static function (Finding $f): bool {
                return $f->target === 'resources/views/search.blade.php';
            }
        ));
        $this->assertCount(1, $bladeFindings);
        $this->assertSame(9, $bladeFindings[0]->line);
    }

    public function testDetectsJqueryHtmlStringConcatenationAndPartialEscaping(): void
    {
        $js = <<<'JS'
$('#list').append('<li>' + item.title + '</li>');
$('#box').html("<div class='msg'>" + message + "</div>");
el.prepend('<span>' + tagName + '</span>');
$tr.after('<tr><td>' + cell + '</td></tr>');
$tr.before('<tr><th>' + heading + '</th></tr>');
$('#card').replaceWith('<p>' + bio + '</p>');
// Only one of two interpolations is escaped -> MUST still flag!
suggestions.append(`<a href="/product/${encodeURIComponent(product.slug)}"><span>${product.name}</span></a>`);
// Partial DOMPurify followed by unsanitized concatenation -> MUST still flag!
$('#box').html(DOMPurify.sanitize(a) + '<b>' + b + '</b>');
JS;

        $target = new ScanTarget('resources/js/concat.js', 'resources/js/concat.js', TargetType::sourceFile(), 'javascript', $js);
        $findings = $this->scanTargets([$target], ['JS_DANGEROUS_DOM_SINK']);

        $this->assertCount(8, $findings, $this->formatFindings($findings));
        foreach ($findings as $finding) {
            $this->assertSame(Severity::HIGH, $finding->severity->value);
            $this->assertSame('CWE-79', $finding->cwe);
        }
    }

    public function testDetectsUntrustedClientAndAjaxVariablesIntoJquerySinks(): void
    {
        $js = <<<'JS'
const params = new URLSearchParams(window.location.search);
const queryMsg = params.get('msg');
$('#alert').html(queryMsg);

window.addEventListener('message', function (event) {
  $feed.append(event.data);
});

$('#banner').html(window.name);

$.ajax({
  url: '/api/notice',
  success: function (response) {
    $el.append(response);
  }
});

$.get('/api/profile', function (data) {
  $('#profile').html(data);
});

fetch('/api/fragment')
  .then((r) => r.text())
  .then((snippet) => {
    $('#fragment').html(snippet);
  });

let rows = '';
rows += `<tr><td>${user.name}</td></tr>`;
$('#tbody').html(rows);
JS;

        $target = new ScanTarget('resources/js/ajax.js', 'resources/js/ajax.js', TargetType::sourceFile(), 'javascript', $js);
        $findings = $this->scanTargets([$target], ['JS_DANGEROUS_DOM_SINK']);

        $this->assertCount(7, $findings, $this->formatFindings($findings));
        foreach ($findings as $finding) {
            $this->assertSame('JS_DANGEROUS_DOM_SINK', $finding->ruleId);
            $this->assertSame(Severity::HIGH, $finding->severity->value);
            $this->assertSame('CWE-79', $finding->cwe);
        }

        // Also catches direct standalone $(...).html(data) and $el.append(response)
        $standalone = new ScanTarget(
            'resources/js/standalone.js',
            'resources/js/standalone.js',
            TargetType::sourceFile(),
            'javascript',
            "$('#box').html(data);\n\$el.append(response);\n"
        );
        $standaloneFindings = $this->scanTargets([$standalone], ['JS_DANGEROUS_DOM_SINK']);
        $this->assertCount(2, $standaloneFindings, $this->formatFindings($standaloneFindings));
    }

    public function testDoesNotFalsePositiveOnSafeAppendFormDataUrlSearchParamsDomNodesStaticHtmlOrSanitizers(): void
    {
        $safeJs = <<<'JS'
// 1. FormData / URLSearchParams / Headers .append() MUST NEVER trigger
const fd = new FormData();
fd.append('username', userInput);
fd.append('bio', `<p>${userInput}</p>`);
formData.append('key', val);
new FormData().append('field', value);

const sp = new URLSearchParams();
sp.append('q', searchTerm);
params.append('k', v);
url.searchParams.append('page', pageNum);

const headers = new Headers();
headers.append('X-Custom', token);

// 2. Native DOM ParentNode.append / prepend / after / before / replaceWith with nodes MUST NEVER trigger
const node = document.createElement('li');
node.textContent = item.title;
element.append(node);
document.getElementById('list').append(node);
container.prepend(headerNode);
row.after(nextRow);
row.before(prevRow);
oldEl.replaceWith(newEl);
$el.append(childNode);
$el.append($child);

// 3. Safe jQuery node construction & .text() MUST NEVER trigger
$('#list').append($('<li>').text(item.title));
$('#list').append($('<a>').attr('href', '/product/' + encodeURIComponent(product.slug)).text(product.name));
$('#box').text(msg);
const currentHtml = $('#box').html();

// 4. Static HTML strings (single, double, template without ${...}, static concat) MUST NEVER trigger
list.append('<li class="empty">None</li>');
$('#box').html(`<div class="empty">No results</div>`);
$('#list').append('<li class="empty">' + 'None' + '</li>');
$('#empty').html('');

// 5. DOMPurify.sanitize / sanitizeHtml / escapeHtml on ALL interpolations MUST NEVER trigger
$('#box').html(DOMPurify.sanitize(`<div>${msg}</div>`));
$('#box').html(DOMPurify.sanitize(data));
$el.append(sanitizeHtml(`<p>${response}</p>`));
const clean = DOMPurify.sanitize(data);
$('#safe-box').html(clean);
const html = `<div>${escapeHtml(msg)}</div>`;
$('#safe-escaped-var').html(html);
suggestions.append(`<a href="/product/${encodeURIComponent(product.slug)}" class="${isActive ? 'active' : ''}"><span>${escapeHtml(product.name)}</span></a>`);
$('#list').append('<li>' + escapeHtml(item.title) + '</li>');
$('#list').html(items.map((p) => `<li>${escapeHtml(p.name)}</li>`).join(''));
$('#price').html(`<span>${Number(product.price).toFixed(2)}</span>`);

// 6. Commented-out code and string literals containing jQuery examples MUST NEVER trigger
// $('#box').html(`<div>${msg}</div>`);
/* $('#list').append('<li>' + item.title + '</li>'); */
const docExample = "Avoid calling $('#box').html(`<div>${msg}</div>`) directly";
JS;

        $target = new ScanTarget('resources/js/safe.js', 'resources/js/safe.js', TargetType::sourceFile(), 'javascript', $safeJs);
        $findings = $this->scanTargets([$target], ['JS_DANGEROUS_DOM_SINK']);

        $this->assertSame([], $findings, 'Safe jQuery / DOM / FormData / URLSearchParams code produced FPs: ' . $this->formatFindings($findings));
    }

    public function testDetectsExternalCdnStylesheetsMissingSriInHtmlBladePhpAndLive(): void
    {
        $html = <<<'HTML'
<!doctype html>
<html>
<head>
  <link rel="stylesheet" href="https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css">
  <link href='https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css' rel='stylesheet'>
  <link
    crossorigin="anonymous"
    href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css"
    rel="stylesheet"
  />
  <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css" integrity="">
  <link rel="stylesheet" href="https://stackpath.bootstrapcdn.com/bootstrap/4.5.2/css/bootstrap.min.css">
  <link rel="stylesheet" href="https://code.jquery.com/ui/1.13.2/themes/base/jquery-ui.css">
  <link rel="stylesheet" href="https://ajax.googleapis.com/ajax/libs/jqueryui/1.13.2/themes/smoothness/jquery-ui.css">
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/animate.css@4.1.1/animate.min.css" data-integrity="sha384-fake">
</head>
</html>
HTML;

        $htmlTarget = new ScanTarget('resources/views/layouts/app.blade.php', 'resources/views/layouts/app.blade.php', TargetType::sourceFile(), 'blade', $html);
        $findings = $this->scanTargets([$htmlTarget], ['JS_INSECURE_TRANSPORT']);

        $this->assertCount(8, $findings, $this->formatFindings($findings));

        foreach ($findings as $finding) {
            $this->assertSame('JS_INSECURE_TRANSPORT', $finding->ruleId);
            $this->assertSame(Severity::LOW, $finding->severity->value);
            $this->assertSame('CWE-353', $finding->cwe);
            $this->assertStringContainsString('Subresource Integrity', $finding->description);
            $this->assertStringContainsString('integrity="sha384-..."', $finding->remediation);
        }

        // Verify multiline <link> reports the opening tag line (line 6)
        $multilineFindings = array_values(array_filter(
            $findings,
            static function (Finding $f): bool {
                return str_contains($f->description, 'cdnjs.cloudflare.com');
            }
        ));
        $this->assertCount(1, $multilineFindings);
        $this->assertSame(6, $multilineFindings[0]->line);

        // Cleartext HTTP stylesheet gets Medium severity + CWE-353
        $httpTarget = new ScanTarget(
            'public/legacy.php',
            'public/legacy.php',
            TargetType::sourceFile(),
            'php',
            '<link rel="stylesheet" href="http://cdn.jsdelivr.net/npm/bulma@0.9.4/css/bulma.min.css">'
        );
        $httpFindings = $this->scanTargets([$httpTarget], ['JS_INSECURE_TRANSPORT']);
        $this->assertCount(1, $httpFindings, $this->formatFindings($httpFindings));
        $this->assertSame(Severity::MEDIUM, $httpFindings[0]->severity->value);
        $this->assertSame('CWE-353', $httpFindings[0]->cwe);

        // Live HTTP target with third-party CDN stylesheet missing SRI
        $liveTarget = new ScanTarget(
            'https://shop.example.com/',
            'https://shop.example.com/',
            TargetType::livePage(),
            'html',
            '<html><head><link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/select2@4.1.0/dist/css/select2.min.css"></head></html>'
        );
        $liveFindings = $this->scanTargets([$liveTarget], ['JS_INSECURE_TRANSPORT']);
        $this->assertCount(1, $liveFindings, $this->formatFindings($liveFindings));
        $this->assertSame(Severity::LOW, $liveFindings[0]->severity->value);
        $this->assertSame('CWE-353', $liveFindings[0]->cwe);
    }

    public function testDoesNotFalsePositiveOnFontCssNonStylesheetLinksLocalPathsOrValidSri(): void
    {
        $safeBlade = <<<'BLADE'
<!doctype html>
<html>
<head>
  {{-- Dynamic browser-sniffed font CSS providers intentionally cannot use static SRI --}}
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600&display=swap">
  <link rel="stylesheet" href="https://use.typekit.net/abc1234.css">
  <link rel="stylesheet" href="https://fonts.bunny.net/css?family=figtree:400,500,600&display=swap">

  {{-- Non-stylesheet link relations --}}
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://cdn.jsdelivr.net" crossorigin>
  <link rel="dns-prefetch" href="https://cdnjs.cloudflare.com">
  <link rel="icon" href="https://cdn.jsdelivr.net/gh/example/favicon.ico">
  <link rel="canonical" href="https://example.com/catalog">

  {{-- Local relative paths & Blade asset helpers --}}
  <link rel="stylesheet" href="/css/app.css">
  <link rel="stylesheet" data-href="https://cdn.jsdelivr.net/npm/fake/style.css" href="/css/local.css">
  <link rel="stylesheet" href="assets/theme.css">
  <link rel="stylesheet" href="{{ asset('css/app.css') }}">
  <link rel="stylesheet" href="{{ mix('/css/dashboard.css') }}">
  <link rel="stylesheet" href="https://localhost:5173/resources/css/app.css">
  <link rel="stylesheet" href="http://127.0.0.1:8000/css/dev.css">

  {{-- Valid SRI attributes (single/double quotes, any order, multiline) --}}
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" integrity="sha384-T3c6CoIi6uLrA9TneNEoa7RxnatzjcDSCmG1MXxSR1GAsXEV/Dwwykc2MPK8M2HN" crossorigin="anonymous">
  <link integrity='sha512-abcdef1234567890' href='https://cdnjs.cloudflare.com/ajax/libs/normalize/8.0.1/normalize.min.css' rel='stylesheet' crossorigin='anonymous'>
  <link
    href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"
    integrity="sha256-p4NxAoJBhIIN+hmNHrzRCf9tD/miZyoHS5obTRR9BMY="
    rel="stylesheet"
    crossorigin="anonymous"
  >

  {{-- Commented-out external stylesheets --}}
  <!-- <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/old-lib/style.css"> -->
  {{-- <link rel="stylesheet" href="https://unpkg.com/old-pkg/style.css"> --}}
</head>
</html>
BLADE;

        $bladeTarget = new ScanTarget('resources/views/layouts/safe.blade.php', 'resources/views/layouts/safe.blade.php', TargetType::sourceFile(), 'blade', $safeBlade);

        // Same-origin absolute HTTPS stylesheet on a live page is first-party, not a third-party CDN
        $liveSameOrigin = new ScanTarget(
            'https://shop.example.com/products',
            'https://shop.example.com/products',
            TargetType::livePage(),
            'html',
            '<html><head><link rel="stylesheet" href="https://shop.example.com/build/assets/app.css"></head></html>'
        );

        $findings = $this->scanTargets([$bladeTarget, $liveSameOrigin], ['JS_INSECURE_TRANSPORT']);

        $this->assertSame([], $findings, 'Safe stylesheet / font / non-stylesheet links produced FPs: ' . $this->formatFindings($findings));
    }

    public function testJsDangerousDomSinkEliminatesRedosAndPcreJitStackExhaustion(): void
    {
        // 1. Optional const|let|var + TS type annotation backtracking (was >1,070ms)
        $redosTypeAnnotation = str_repeat('a: b, ', 5000) . "z = 1;\n\$('#x').append('');\n";
        $t0 = microtime(true);
        $f1 = $this->scanTargets([
            new ScanTarget('resources/js/redos-type.js', 'resources/js/redos-type.js', TargetType::sourceFile(), 'javascript', $redosTypeAnnotation),
        ], ['JS_DANGEROUS_DOM_SINK']);
        $elapsed1 = microtime(true) - $t0;
        $this->assertLessThan(0.25, $elapsed1, sprintf('Type-annotation ReDoS payload took %.3fs', $elapsed1));
        $this->assertSame([], $f1, $this->formatFindings($f1));

        // 2. collectAjaxVars() success callback backtracking (was 693ms)
        $redosSuccess = str_repeat('success: (a: ', 4000) . "1;\n\$('#x').append('');\n";
        $t0 = microtime(true);
        $f2 = $this->scanTargets([
            new ScanTarget('resources/js/redos-ajax.js', 'resources/js/redos-ajax.js', TargetType::sourceFile(), 'javascript', $redosSuccess),
        ], ['JS_DANGEROUS_DOM_SINK']);
        $elapsed2 = microtime(true) - $t0;
        $this->assertLessThan(0.25, $elapsed2, sprintf('collectAjaxVars ReDoS payload took %.3fs', $elapsed2));
        $this->assertSame([], $f2, $this->formatFindings($f2));

        // 3. 20KB+ static SVG/HTML string literals must never hit PREG_JIT_STACKLIMIT_ERROR or FP
        $svg20kSingle = '<svg viewBox="0 0 100 100">' . str_repeat('<path d="M0 0 L10 10"/>', 1000) . '</svg>';
        $svg20kDouble = str_replace('"', '\\"', $svg20kSingle);
        $this->assertGreaterThan(20000, strlen($svg20kSingle));

        $largeStaticJs = "el.innerHTML = '" . $svg20kSingle . "';\n"
            . 'el2.innerHTML = "' . $svg20kDouble . "\";\n"
            . 'el3.innerHTML = `' . $svg20kSingle . "`;\n"
            . "document.write('" . $svg20kSingle . "');\n"
            . "\$('#icon').html('" . $svg20kSingle . "');\n";

        $t0 = microtime(true);
        $f3 = $this->scanTargets([
            new ScanTarget('resources/js/large-svg.js', 'resources/js/large-svg.js', TargetType::sourceFile(), 'javascript', $largeStaticJs),
        ], ['JS_DANGEROUS_DOM_SINK']);
        $elapsed3 = microtime(true) - $t0;
        $this->assertLessThan(0.25, $elapsed3, sprintf('20KB+ static SVG payload took %.3fs', $elapsed3));
        $this->assertSame([], $f3, '20KB+ static SVG/HTML literals produced FPs: ' . $this->formatFindings($f3));
    }

    public function testDoesNotFalsePositiveOnNativeDomAppendToastSuccessOrSafeJqueryBuilderVars(): void
    {
        $safeJs = <<<'JS'
// FP #1: Native DOM Element.prototype.append/prepend/after/before/replaceWith insert Text nodes (zero HTML parsing)
document.getElementById('log').append(`<div>${userInput}</div>`);
document.querySelector('#list').prepend('<li>' + item.name + '</li>');
document.createElement('div').after(`<span>${label}</span>`);
document.body.before(`<p>${notice}</p>`);
document.head.append(`<title>${pageTitle}</title>`);
document.documentElement.replaceWith(`<div>${msg}</div>`);
const nativeEl = document.getElementById('out');
nativeEl.append(`<b>${userInput}</b>`);
const createdEl = document.createElement('section');
createdEl.prepend('<p>' + bodyText + '</p>');

// FP #2: Method calls like toast.success(childNode) / promise.then(handler) must NOT pollute $ajaxVars
toast.success(childNode);
toastr.success(noticeEl);
$el.append(childNode);
$el.append(noticeEl);
fetch('/api/ping').then(renderStatus);
$el.append(renderStatus);

// FP #3: Safe jQuery node builders stored in variables must be recognized as safe
const content = $('<div>').text(userInput);
$('#modal').html(content);
const row = $('<tr>').append($('<td>').text(name));
$('#modal').html(row);
const safeItem = $('<li>', { text: userInput, class: 'item' });
$('#list').append(safeItem);
$('#list').append($('<li>', { text: userInput, class: 'item' }));
$('#list').append($('<li>', { html: DOMPurify.sanitize(userInput) }));
$('#list').html(items.map(p => { if (!p.visible) return ''; return `<li>${escapeHtml(p.name)}</li>`; }).join(''));
JS;

        $target = new ScanTarget('resources/js/safe-round2.js', 'resources/js/safe-round2.js', TargetType::sourceFile(), 'javascript', $safeJs);
        $findings = $this->scanTargets([$target], ['JS_DANGEROUS_DOM_SINK']);
        $this->assertSame([], $findings, 'Round 2 FP regressions triggered: ' . $this->formatFindings($findings));

        // Verify native .innerHTML, wrapped $(document.getElementById(...)).append(), and getter .val() STILL flag!
        $stillDangerousJs = <<<'JS'
document.getElementById('log').innerHTML = `<div>${userInput}</div>`;
$(document.getElementById('log')).append(`<div>${userInput}</div>`);
const content = $('#input').val();
$('#modal').html(content);
$.ajax({
  url: '/api/notice',
  success(resp) {
    $el.append(resp);
  }
});
JS;
        $dangerTarget = new ScanTarget('resources/js/danger-round2.js', 'resources/js/danger-round2.js', TargetType::sourceFile(), 'javascript', $stillDangerousJs);
        $dangerFindings = $this->scanTargets([$dangerTarget], ['JS_DANGEROUS_DOM_SINK']);
        $this->assertCount(4, $dangerFindings, $this->formatFindings($dangerFindings));
    }

    public function testDetectsJqueryXssBypassesWrappedConstructorHtmlPropAndCallbackGuardClauses(): void
    {
        $bypassJs = <<<'JS'
// FN #1: Tainted client source wrapped in $(...)
window.addEventListener('message', function (event) {
  $('#box').append($(event.data));
});

// FN #2: Standalone & AJAX data wrapped in $(...)
$('#box').append($(data));
$.get('/api/card', function (cardHtml) {
  $('#cards').append($(cardHtml));
});

// FN #3: Dynamic HTML variable wrapped in $(...)
let rows = '';
rows += `<tr><td>${user.name}</td></tr>`;
$('#tbody').append($(rows));

// FN #4: jQuery element builder with unsafe html: property (inline and via variable)
$('#list').append($('<li>', { html: userInput }));
const badItem = $('<li>', { class: 'row', html: item.title });
$('#list').append(badItem);

// FN #5: Callback guard clause (`if (...) return '';`) before HTML template return
$('#list').html(items.map(p => { if (!p.visible) return ''; return `<li>${p.name}</li>`; }).join(''));
$('#list2').html(items.map(function (p) { if (!p.visible) return ''; return '<li>' + p.name + '</li>'; }).join(''));
$('#list3').html(`<ul>${items.map(p => { if (!p.visible) return ''; return `<li>${p.name}</li>`; }).join('')}</ul>`);
JS;

        $target = new ScanTarget('resources/js/bypasses.js', 'resources/js/bypasses.js', TargetType::sourceFile(), 'javascript', $bypassJs);
        $findings = $this->scanTargets([$target], ['JS_DANGEROUS_DOM_SINK']);

        // FN #1 (1) + FN #2 (2) + FN #3 (1) + FN #4 (2) + FN #5 (3) = 9
        $this->assertCount(9, $findings, $this->formatFindings($findings));
        foreach ($findings as $finding) {
            $this->assertSame('JS_DANGEROUS_DOM_SINK', $finding->ruleId);
            $this->assertSame(Severity::HIGH, $finding->severity->value);
            $this->assertSame('CWE-79', $finding->cwe);
        }
    }

    public function testDoesNotFalsePositiveOnPhpAndBladeCommentsContainingExternalLinkTags(): void
    {
        $phpOnlyComments = <<<'PHP'
<?php

declare(strict_types=1);

/**
 * Example layout stylesheet:
 * <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css">
 */
class AssetDoc
{
    public function describe(): string
    {
        // <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
        # <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/animate.css/4.1.1/animate.min.css">
        /* <link rel="stylesheet" href="https://stackpath.bootstrapcdn.com/bootstrap/4.5.2/css/bootstrap.min.css"> */
        return 'ok';
    }
}
PHP;

        $bladeWithPhpComments = <<<'BLADE'
@php
    // <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/commented-line/style.css">
    # <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/commented-hash/style.css">
    /* <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/commented-block/style.css"> */
@endphp
<?php
    /** <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/commented-doc/style.css"> */
    // <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/commented-inline/style.css">
?>
<!doctype html>
<html>
<head>
  <link rel="stylesheet" href="/css/local.css">
</head>
</html>
BLADE;

        $commentTargets = [
            new ScanTarget('app/Support/AssetDoc.php', 'app/Support/AssetDoc.php', TargetType::sourceFile(), 'php', $phpOnlyComments),
            new ScanTarget('resources/views/comments.blade.php', 'resources/views/comments.blade.php', TargetType::sourceFile(), 'blade', $bladeWithPhpComments),
        ];

        $commentFindings = $this->scanTargets($commentTargets, ['JS_INSECURE_TRANSPORT']);
        $this->assertSame([], $commentFindings, 'PHP/Blade comments containing <link> tags produced FPs: ' . $this->formatFindings($commentFindings));

        // Verify real <link> tags in PHP strings and outside PHP tags are STILL detected with exact lines (https:// not corrupted)
        $phpMixed = <<<'PHP'
<?php
// <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/ignored-comment/a.css">
$tag = '<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/active-string/b.css">';
?>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/active-html/c.css">
PHP;

        $mixedFindings = $this->scanTargets([
            new ScanTarget('resources/views/mixed.php', 'resources/views/mixed.php', TargetType::sourceFile(), 'php', $phpMixed),
        ], ['JS_INSECURE_TRANSPORT']);

        $this->assertCount(2, $mixedFindings, $this->formatFindings($mixedFindings));
        $this->assertSame(3, $mixedFindings[0]->line);
        $this->assertSame('CWE-353', $mixedFindings[0]->cwe);
        $this->assertStringContainsString('active-string/b.css', $mixedFindings[0]->description);
        $this->assertSame(5, $mixedFindings[1]->line);
        $this->assertSame('CWE-353', $mixedFindings[1]->cwe);
        $this->assertStringContainsString('active-html/c.css', $mixedFindings[1]->description);
    }

    /**
     * @param list<ScanTarget> $targets
     * @param list<string> $ruleIds
     * @return list<Finding>
     */
    private function scanTargets(array $targets, array $ruleIds): array
    {
        $config = new Config();
        $registry = DefaultRuleSet::createRegistry($config);
        $result = (new ScannerEngine($registry))->scan($targets, $config);

        return array_values(array_filter(
            $result->findings,
            static function (Finding $f) use ($ruleIds): bool {
                return in_array($f->ruleId, $ruleIds, true);
            }
        ));
    }

    /**
     * @param list<Finding> $findings
     */
    private function formatFindings(array $findings): string
    {
        return implode("\n", array_map(
            static function (Finding $f): string {
                return sprintf('%s @ %s:%s [%s %s] %s', $f->ruleId, $f->target, (string) ($f->line ?? '-'), $f->severity->value, (string) ($f->cwe ?? '-'), $f->description);
            },
            $findings
        ));
    }
}
