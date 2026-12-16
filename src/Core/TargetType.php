<?php

declare(strict_types=1);

namespace SentinelAudit\Core;

enum TargetType: string
{
    case SourceFile = 'source-file';
    case CompiledAsset = 'compiled-asset';
    case ConfigFile = 'config-file';
    case LivePage = 'live-page';
    case LaravelRuntime = 'laravel-runtime';
    case PhpRuntime = 'php-runtime';
}
