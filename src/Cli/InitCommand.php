<?php

declare(strict_types=1);

namespace SentinelAudit\Cli;

use SentinelAudit\Config\Config;
use SentinelAudit\Config\ProjectDetector;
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
            ->setDescription('Generate a tailored sentinel.json (or sentinel.php) configuration file')
            ->addOption('path', null, InputOption::VALUE_REQUIRED, 'Project directory to inspect for smart configuration detection')
            ->addOption('no-detect', null, InputOption::VALUE_NONE, 'Skip project auto-detection and use the static starter template')
            ->addOption('dry-run', null, InputOption::VALUE_NONE, 'Preview generated configuration without writing to disk')
            ->addOption('php', null, InputOption::VALUE_NONE, 'Generate sentinel.php instead of sentinel.json')
            ->addOption('output', 'o', InputOption::VALUE_REQUIRED, 'Destination path for generated config file')
            ->addOption('force', null, InputOption::VALUE_NONE, 'Overwrite existing config file');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $asPhp = (bool) $input->getOption('php');
        $noDetect = (bool) $input->getOption('no-detect');
        $dryRun = (bool) $input->getOption('dry-run');
        $explicit = $input->getOption('output');
        $pathOpt = $input->getOption('path');

        $hasExplicitPath = is_string($pathOpt) && trim($pathOpt) !== '';
        $projectDir = $hasExplicitPath
            ? trim($pathOpt)
            : (getcwd() ?: '.');

        $defaultFilename = $asPhp ? 'sentinel.php' : 'sentinel.json';
        if (is_string($explicit) && $explicit !== '') {
            $dest = $explicit;
        } elseif ($hasExplicitPath) {
            $dest = rtrim($projectDir, "/\\") . DIRECTORY_SEPARATOR . $defaultFilename;
        } else {
            $dest = $defaultFilename;
        }

        if (!$dryRun && is_file($dest) && !(bool) $input->getOption('force')) {
            $output->writeln(sprintf('<error>Config file already exists at %s. Use --force to overwrite.</error>', $dest));

            return Command::FAILURE;
        }

        if ($noDetect) {
            $template = Config::starterTemplate();
        } else {
            $detected = (new ProjectDetector())->detect($projectDir);
            $profile = $detected['profile'];
            $template = $detected['config'];

            $this->printProfileSummary($output, $profile);
        }

        if ($asPhp || str_ends_with(strtolower($dest), '.php')) {
            $content = "<?php\n\ndeclare(strict_types=1);\n\nreturn " . var_export($template, true) . ";\n";
        } else {
            $content = json_encode($template, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR) . "\n";
        }

        if ($dryRun) {
            $output->writeln(sprintf('<comment>Dry run — configuration preview for %s (not written):</comment>', $dest));
            $output->write($content);

            return Command::SUCCESS;
        }

        $dir = dirname($dest);
        if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
            if (!@mkdir($dir, 0775, true) && !is_dir($dir)) {
                throw new \RuntimeException(sprintf('Unable to create configuration directory: %s', $dir));
            }
        }

        if (@file_put_contents($dest, $content) === false) {
            throw new \RuntimeException(sprintf('Unable to write configuration file: %s', $dest));
        }
        $output->writeln(sprintf('<info>Created Sentinel Audit configuration at %s</info>', $dest));
        if ($asPhp || str_ends_with(strtolower($dest), '.php')) {
            $output->writeln('<comment>Note: PHP config files are not auto-discovered by the standalone CLI; pass --config=' . $dest . ' explicitly.</comment>');
        }

        return Command::SUCCESS;
    }

    /**
     * @param array{
     *   frameworks: list<string>,
     *   php_constraint: ?string,
     *   legacy_php: bool,
     *   has_frontend: bool,
     *   public_routes: list<string>,
     *   baseline_exists: bool
     * } $profile
     */
    private function printProfileSummary(OutputInterface $output, array $profile): void
    {
        $frameworksLabel = $profile['frameworks'] !== []
            ? implode(', ', $profile['frameworks'])
            : 'Plain PHP';

        $phpLabel = $profile['php_constraint'] ?? 'not declared';
        if ($profile['legacy_php']) {
            $phpLabel .= ' (legacy PHP detected)';
        }

        $frontendLabel = $profile['has_frontend']
            ? 'detected (vue-frontend pack enabled)'
            : 'none detected (vue-frontend pack & compiled scan disabled)';

        $routesLabel = $profile['public_routes'] !== []
            ? implode(', ', $profile['public_routes'])
            : 'none discovered (using safe defaults)';

        $baselineLabel = $profile['baseline_exists']
            ? 'sentinel-baseline.json (linked)'
            : 'not found';

        $output->writeln('<info>Detected project profile:</info>');
        $output->writeln('  Frameworks:     ' . $frameworksLabel);
        $output->writeln('  PHP constraint: ' . $phpLabel);
        $output->writeln('  Frontend:       ' . $frontendLabel);
        $output->writeln('  Public routes:  ' . $routesLabel);
        $output->writeln('  Baseline:       ' . $baselineLabel);
    }
}
