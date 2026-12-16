<?php

namespace App\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Symfony\Component\Process\Process;

class ExtractImport implements ShouldQueue
{
    use Queueable;

    public function __construct(private string $archive)
    {
    }

    public function handle(): void
    {
        Process::fromShellCommandline("unzip -o {$this->archive} -d /srv/imports")->run();
    }
}
