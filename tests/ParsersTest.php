<?php

declare(strict_types=1);

namespace SentinelAudit\Tests;

use PHPUnit\Framework\TestCase;
use SentinelAudit\Core\InlineSuppressionParser;
use SentinelAudit\Core\ScanTarget;
use SentinelAudit\Core\TargetType;
use SentinelAudit\Parsers\EnvParser;
use SentinelAudit\Parsers\HtmlFormParser;
use SentinelAudit\Parsers\LanguageDetector;
use SentinelAudit\Parsers\SchemaExtractor;
use SentinelAudit\Parsers\VueSfcParser;

final class ParsersTest extends TestCase
{
    public function testHtmlFormParserExtractsFormsInputsAndStandaloneInputs(): void
    {
        $html = <<<'HTML'
<form method="POST" action="/run">
  @csrf
  <input type="hidden" name="delete" value="users" />
  <input type="text" name="email" />
</form>
<div class="ajax-only">
  <input type="hidden" name="table" value="orders" />
</div>
HTML;

        $forms = (new HtmlFormParser())->parse($html);
        $this->assertCount(2, $forms);

        $explicit = $forms[0];
        $this->assertFalse($explicit->isImplicit);
        $this->assertTrue($explicit->hasCsrfToken);
        $this->assertSame('POST', $explicit->normalizedMethod());
        $this->assertCount(2, $explicit->inputs);
        $this->assertSame('delete', $explicit->inputs[0]->name);
        $this->assertSame('users', $explicit->inputs[0]->value);
        $this->assertSame(3, $explicit->inputs[0]->line);

        $implicit = $forms[1];
        $this->assertTrue($implicit->isImplicit);
        $this->assertCount(1, $implicit->inputs);
        $this->assertSame('table', $implicit->inputs[0]->name);
        $this->assertSame('orders', $implicit->inputs[0]->value);
    }

    public function testVueSfcParserPreservesLineOffsets(): void
    {
        $vue = <<<'VUE'
<template>
  <div>
    <span v-html="raw"></span>
  </div>
</template>

<script setup lang="ts">
const x = 1;
</script>
VUE;

        $doc = (new VueSfcParser())->parse($vue);
        $this->assertNotNull($doc->template);
        $this->assertNotNull($doc->script);
        $this->assertSame('ts', $doc->scriptLang);
        $this->assertSame(1, $doc->templateStartLine);
        $this->assertSame(7, $doc->scriptStartLine);
    }

    public function testEnvParserHandlesQuotesAndComments(): void
    {
        $env = <<<'ENV'
# Comment
APP_NAME="My App"
export JWT_SECRET='short'
DB_PASSWORD=plain_val # inline comment
ENV;

        $entries = (new EnvParser())->parse($env);
        $this->assertCount(3, $entries);
        $this->assertSame('APP_NAME', $entries[0]->key);
        $this->assertSame('My App', $entries[0]->value);
        $this->assertSame('JWT_SECRET', $entries[1]->key);
        $this->assertSame('short', $entries[1]->value);
        $this->assertSame('DB_PASSWORD', $entries[2]->key);
        $this->assertSame('plain_val', $entries[2]->value);
    }

    public function testSchemaExtractorDiscoversTablesAndColumnsFromMigrationsAndSql(): void
    {
        $migration = new ScanTarget(
            identifier: 'm.php',
            relativePath: 'database/migrations/create_users.php',
            type: TargetType::SourceFile,
            language: 'php',
            content: "<?php Schema::create('customers', function (\$table) { \$table->string('tax_id'); \$table->boolean('is_vip'); });"
        );
        $sql = new ScanTarget(
            identifier: 's.sql',
            relativePath: 'schema.sql',
            type: TargetType::SourceFile,
            language: 'sql',
            content: "CREATE TABLE invoices (id INT PRIMARY KEY, amount DECIMAL(10,2), status VARCHAR(20));"
        );

        $schema = (new SchemaExtractor())->extract([$migration, $sql]);
        $this->assertTrue($schema->hasTable('customers'));
        $this->assertTrue($schema->hasTable('invoices'));
        $this->assertTrue($schema->hasColumn('tax_id'));
        $this->assertTrue($schema->hasColumn('is_vip'));
        $this->assertTrue($schema->hasColumn('amount'));
    }

    public function testLanguageDetectorDistinguishesSourceConfigAndCompiledAssets(): void
    {
        $detector = new LanguageDetector();

        $blade = $detector->detect('resources/views/home.blade.php');
        $this->assertSame('blade', $blade['language'] ?? null);
        $this->assertSame(TargetType::SourceFile, $blade['targetType'] ?? null);

        $compiledJs = $detector->detect('dist/assets/app.js');
        $this->assertSame('javascript', $compiledJs['language'] ?? null);
        $this->assertSame(TargetType::CompiledAsset, $compiledJs['targetType'] ?? null);

        $sourcemap = $detector->detect('public/build/app.js.map');
        $this->assertSame('sourcemap', $sourcemap['language'] ?? null);
        $this->assertSame(TargetType::CompiledAsset, $sourcemap['targetType'] ?? null);

        $env = $detector->detect('.env.production');
        $this->assertSame('env', $env['language'] ?? null);
        $this->assertSame(TargetType::ConfigFile, $env['targetType'] ?? null);
    }

    public function testInlineSuppressionParserHandlesSameLineNextLineAndFileWide(): void
    {
        $code = <<<'PHP'
<?php
// sentinel-ignore-next-line: PHP_RAW_SQL, PHP_MASS_ASSIGNMENT
$x = 1;
$y = 2; // sentinel-ignore: PHP_WEAK_CRYPTO_HASH
PHP;

        $parser = new InlineSuppressionParser();
        $parsed = $parser->parse($code);

        $this->assertTrue($parser->isSuppressed($parsed, 'PHP_RAW_SQL', 3));
        $this->assertTrue($parser->isSuppressed($parsed, 'PHP_MASS_ASSIGNMENT', 3));
        $this->assertFalse($parser->isSuppressed($parsed, 'OTHER_RULE', 3));
        $this->assertTrue($parser->isSuppressed($parsed, 'PHP_WEAK_CRYPTO_HASH', 4));
    }
}
