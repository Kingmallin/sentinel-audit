<?php

declare(strict_types=1);

namespace SentinelAudit\Cli;

use SentinelAudit\Config\Config;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

final class InitCommand extends Command
{
    protected function configure(): void
    {
        $this
            ->setName('init')
            ->setDescription('Generate a starter sentinel.json (or sentinel.php) configuration file')
            ->addOption('php', null, InputOption::VALUE_NONE, 'Generate sentinel.php instead of sentinel.json')
            ->addOption('output', 'o', InputOption::VALUE_REQUIRED, 'Destination path for generated config file')
            ->addOption('force', null, InputOption::VALUE_NONE, 'Overwrite existing config file');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $asPhp = (bool) $input->getOption('php');
        $explicit = $input->getOption('output');
        $dest = is_string($explicit) && $explicit !== ''
            ? $explicit
            : ($asPhp ? 'sentinel.php' : 'sentinel.json');

        if (is_file($dest) && !(bool) $input->getOption('force')) {
            $output->writeln(sprintf('<error>Config file already exists at %s. Use --force to overwrite.</error>', $dest));

            return Command::FAILURE;
        }

        $template = Config::starterTemplate();

        if ($asPhp || str_ends_with(strtolower($dest), '.php')) {
            $content = "<?php\n\ndeclare(strict_types=1);\n\nreturn " . var_export($template, true) . ";\n";
        } else {
            $content = json_encode($template, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
        }

        $dir = dirname($dest);
        if ($dir !== '.' && !is_dir($dir)) {
            mkdir($dir, 0775, true);
        }

        file_put_contents($dest, $content);
        $output->writeln(sprintf('<info>Created Sentinel Audit configuration at %s</info>', $dest));

        return Command::SUCCESS;
    }
}
