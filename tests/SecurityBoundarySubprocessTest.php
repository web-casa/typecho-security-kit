<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Tests;

use PHPUnit\Framework\TestCase;
use TypechoPlugin\SecurityKit\Service\Support;

final class SecurityBoundarySubprocessTest extends TestCase
{
    public function testBootstrapPrependBlocksProbeEnforcesBypassAndRateLimits(): void
    {
        $tmp = sys_get_temp_dir() . '/te-sk-sub-' . bin2hex(random_bytes(5));
        @mkdir($tmp, 0700, true);
        @chmod($tmp, 0700);
        clearstatcache(true, $tmp);

        $bootstrap = dirname(__DIR__) . '/bootstrap.php';
        $support = dirname(__DIR__) . '/Service/Support.php';
        $snapshot = [
            'version' => 1,
            'enabled' => true,
            'generatedAt' => time(),
            'expiresAt' => time() + 3600,
            'wafMode' => 'balanced',
            'rulesets' => ['probe'],
            'allowRules' => [],
            'allowPaths' => [],
            'trustCloudflare' => false,
            'trustedProxies' => [],
            'globalRateLimit' => 10,
            'globalRateWindow' => 60,
            'activeBans' => ['198.51.100.9'],
            'activeAllows' => []
        ];
        file_put_contents($tmp . '/prepend-snapshot.json', (string) json_encode($snapshot));

        try {
            $probe = $this->runPhpSnippet(
                "define('__SECURITYKIT_PREPEND__', false);" . "\n" . 'return;',
                $bootstrap,
                $support,
                $tmp,
                ['REQUEST_URI' => '/.env', 'REMOTE_ADDR' => '203.0.113.10']
            );
            // Actually test direct require of bootstrap with env overrides.
            $probeOut = $this->runBootstrap($bootstrap, $support, $tmp, [
                'REQUEST_URI' => '/.env',
                'REMOTE_ADDR' => '203.0.113.10'
            ]);
            $this->assertStringContainsString('HTTP 403', $probeOut);
            $this->assertStringContainsString('PROBE-001', $probeOut);

            $banOut = $this->runBootstrap($bootstrap, $support, $tmp, [
                'REQUEST_URI' => '/',
                'REMOTE_ADDR' => '198.51.100.9'
            ]);
            $this->assertStringContainsString('HTTP 403', $banOut);

            // Global rate limit: 1..10 pass, 11 hits 429 (bootstrap enforces min globalRateLimit=10).
            for ($i = 0; $i < 10; $i++) {
                $this->assertStringContainsString('STAGE_OK', $this->runBootstrap($bootstrap, $support, $tmp, [
                    'REQUEST_URI' => '/',
                    'REMOTE_ADDR' => '203.0.113.20'
                ]));
            }
            $this->assertStringContainsString('HTTP 429', $this->runBootstrap($bootstrap, $support, $tmp, [
                'REQUEST_URI' => '/',
                'REMOTE_ADDR' => '203.0.113.20'
            ]));

            // Expired activeBanEntries item MUST automatically stop blocking in bootstrap.php.
            $snapshot['activeBans'] = [];
            $snapshot['activeBanEntries'] = [['cidr' => '198.51.100.88', 'exp' => time() - 5]];
            file_put_contents($tmp . '/prepend-snapshot.json', (string) json_encode($snapshot));
            $expiredOut = $this->runBootstrap($bootstrap, $support, $tmp, [
                'REQUEST_URI' => '/',
                'REMOTE_ADDR' => '198.51.100.88'
            ]);
            $this->assertStringContainsString('STAGE_OK', $expiredOut);

            // Bypass marker file immediately lets banned IP through without stage completion.
            $snapshot['activeBanEntries'] = [['cidr' => '198.51.100.9', 'exp' => 0]];
            file_put_contents($tmp . '/prepend-snapshot.json', (string) json_encode($snapshot));
            file_put_contents($tmp . '/.bypass', '1');
            $bypassOut = $this->runBootstrap($bootstrap, $support, $tmp, [
                'REQUEST_URI' => '/.env',
                'REMOTE_ADDR' => '198.51.100.9'
            ]);
            $this->assertStringContainsString('STAGE_BYPASSED', $bypassOut);
            $this->assertNotNull($probe);
        } finally {
            $this->removeDir($tmp);
        }
    }

    public function testPrivateDirMatchesAcrossPrependAndCmsContext(): void
    {
        $pluginRoot = dirname(__DIR__);
        $support = $pluginRoot . '/Service/Support.php';
        $p1 = $this->execPhp([
            '-r',
            'define("__SECURITYKIT_PREPEND__", true); require '
                . var_export($support, true)
                . '; echo \TypechoPlugin\SecurityKit\Service\Support::privateDir();'
        ]);
        $p2 = $this->execPhp([
            '-r',
            'define("__TYPECHO_ROOT_DIR__", "/nonexistent/other/root"); require '
                . var_export($support, true)
                . '; echo \TypechoPlugin\SecurityKit\Service\Support::privateDir();'
        ]);
        $this->assertNotSame('', $p1);
        $this->assertSame($p1, $p2);
    }

    public function testLoginQueryParamConflictIsBlockedBeforeWidgetLogin(): void
    {
        $coreRef = getenv('TYPECHO_CORE_REF') ?: 'v1.3.0';
        $coreRoot = getenv('TYPECHO_ROOT') ?: dirname(__DIR__) . '/.cache/typecho-cores/' . $coreRef;
        $pluginRoot = dirname(__DIR__);
        $dbFile = (string) tempnam(sys_get_temp_dir(), 'te-sk-lg-') . '.db';
        $privDir = sys_get_temp_dir() . '/te-sk-lgfs-' . bin2hex(random_bytes(5));
        @mkdir($privDir, 0700, true);

        $script = <<<'PHP'
            <?php
            declare(strict_types=1);
            $coreRoot = $argv[1];
            $pluginRoot = $argv[2];
            $dbFile = $argv[3];
            $privDir = $argv[4];
            define('__TYPECHO_ROOT_DIR__', $coreRoot);
            define('__TYPECHO_ROOT_URL__', 'https://example.com');
            define('__TYPECHO_PLUGIN_DIR__', '/usr/plugins');
            define('__TYPECHO_THEME_DIR__', '/usr/themes');
            define('__TYPECHO_ADMIN_DIR__', '/admin/');
            require_once $coreRoot . '/var/Typecho/Common.php';
            require_once $pluginRoot . '/vendor/autoload.php';
            \TypechoPlugin\SecurityKit\Service\Support::setBaseDirOverride($privDir);
            $db = new \Typecho\Db('Pdo_SQLite', 'typecho_');
            $db->addServer(['file' => $dbFile], \Typecho\Db::READ | \Typecho\Db::WRITE);
            \Typecho\Db::set($db);
            foreach (explode(';', (string) file_get_contents($coreRoot . '/install/SQLite.sql')) as $stmt) {
                $stmt = trim($stmt, " \f\n\r\t\v\x00");
                if ($stmt !== '') {
                    $db->query($stmt, \Typecho\Db::WRITE);
                }
            }
            $encode = static function (array $v): string {
                return version_compare(\Typecho\Common::VERSION, '1.3.0', '>=') ? (string) json_encode($v) : serialize($v);
            };
            $routing = ['do' => ['url' => '/action/[action:alpha]', 'widget' => '\Widget\Action', 'action' => 'action']];
            foreach ([
                'title' => 'T', 'siteUrl' => 'https://example.com', 'theme' => 'default', 'timezone' => '0', 'lang' => 'zh_CN',
                'charset' => 'UTF-8', 'contentType' => 'text/html', 'secret' => 'sec-123456',
                'routingTable' => $encode($routing),
                'actionTable' => $encode([]), 'panelTable' => $encode([]),
                'plugins' => $encode(['activated' => [], 'handles' => []]), 'version' => \Typecho\Common::VERSION
            ] as $k => $v) {
                $db->query($db->insert('table.options')->rows(['name' => $k, 'user' => 0, 'value' => $v]));
            }
            \TypechoPlugin\SecurityKit\Service\Migration::migrate($db);
            \Typecho\Router::setRoutes($routing);
            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_SERVER['REQUEST_URI'] = '/action/login?name=victim2fa&password=pw';
            $_SERVER['PATH_INFO'] = '/action/login';
            $_SERVER['REMOTE_ADDR'] = '203.0.113.77';
            $_GET['name'] = 'victim2fa';
            $_GET['password'] = 'pw';
            $_POST['name'] = 'decoy';
            $_POST['password'] = 'wrong';
            \TypechoPlugin\SecurityKit\Plugin::onFrontendBegin();
            echo 'ALLOWED_BUG';
            PHP;
        $scriptFile = $privDir . '/login_conflict.php';
        file_put_contents($scriptFile, $script);

        try {
            $out = $this->execPhp([$scriptFile, $coreRoot, $pluginRoot, $dbFile, $privDir]);
            $this->assertStringContainsString('HTTP 400', $out);
            $this->assertStringContainsString('LOGIN-PARAM-CONFLICT', $out);
            $this->assertStringNotContainsString('ALLOWED_BUG', $out);
        } finally {
            @unlink($dbFile);
            $this->removeDir($privDir);
        }
    }

    public function testAdminActionRejectsUnauthenticatedGetAndMissingCsrf(): void
    {
        $coreRef = getenv('TYPECHO_CORE_REF') ?: 'v1.3.0';
        $coreRoot = getenv('TYPECHO_ROOT') ?: dirname(__DIR__) . '/.cache/typecho-cores/' . $coreRef;
        $pluginRoot = dirname(__DIR__);
        $dbFile = (string) tempnam(sys_get_temp_dir(), 'te-sk-act-') . '.db';
        $privDir = sys_get_temp_dir() . '/te-sk-actfs-' . bin2hex(random_bytes(5));
        @mkdir($privDir, 0700, true);

        $script = <<<'PHP'
            <?php
            declare(strict_types=1);
            $coreRoot = $argv[1];
            $pluginRoot = $argv[2];
            $dbFile = $argv[3];
            $privDir = $argv[4];
            $mode = $argv[5];

            define('__TYPECHO_ROOT_DIR__', $coreRoot);
            define('__TYPECHO_ROOT_URL__', 'https://example.com');
            define('__TYPECHO_PLUGIN_DIR__', '/usr/plugins');
            define('__TYPECHO_THEME_DIR__', '/usr/themes');
            define('__TYPECHO_ADMIN_DIR__', '/admin/');

            require_once $coreRoot . '/var/Typecho/Common.php';
            require_once $pluginRoot . '/vendor/autoload.php';

            \TypechoPlugin\SecurityKit\Service\Support::setBaseDirOverride($privDir);

            $db = new \Typecho\Db('Pdo_SQLite', 'typecho_');
            $db->addServer(['file' => $dbFile], \Typecho\Db::READ | \Typecho\Db::WRITE);
            \Typecho\Db::set($db);
            foreach (explode(';', (string) file_get_contents($coreRoot . '/install/SQLite.sql')) as $stmt) {
                $stmt = trim($stmt, " \f\n\r\t\v\x00");
                if ($stmt !== '') {
                    $db->query($stmt, \Typecho\Db::WRITE);
                }
            }
            $encode = static function (array $v): string {
                return version_compare(\Typecho\Common::VERSION, '1.3.0', '>=') ? (string) json_encode($v) : serialize($v);
            };
            foreach ([
                'title' => 'T', 'siteUrl' => 'https://example.com', 'theme' => 'default', 'timezone' => '0', 'lang' => 'zh_CN',
                'charset' => 'UTF-8', 'contentType' => 'text/html', 'secret' => 'sec-123456',
                'routingTable' => $encode(['do' => ['url' => '/action/[action:alpha]', 'widget' => '\Widget\Action', 'action' => 'action']]),
                'actionTable' => $encode([]), 'panelTable' => $encode([]),
                'plugins' => $encode(['activated' => [], 'handles' => []]), 'version' => \Typecho\Common::VERSION
            ] as $k => $v) {
                $db->query($db->insert('table.options')->rows(['name' => $k, 'user' => 0, 'value' => $v]));
            }
            \TypechoPlugin\SecurityKit\Service\Migration::migrate($db);

            $uid = (int) $db->query($db->insert('table.users')->rows([
                'name' => 'admin', 'password' => \Typecho\Common::hash('Secret123!'),
                'mail' => 'a@example.com', 'url' => '', 'screenName' => 'admin',
                'created' => time(), 'activated' => time(), 'logged' => time(),
                'group' => 'administrator', 'authCode' => 'tok-abc'
            ]));

            $_SERVER['REQUEST_METHOD'] = ($mode === 'get') ? 'GET' : 'POST';
            $_SERVER['HTTP_REFERER'] = 'https://example.com/admin/extending.php?panel=SecurityKit%2Fpanel%2Fconsole.php';
            if ($mode === 'get' || $mode === 'bad_csrf') {
                $_COOKIE['__typecho_uid'] = (string) $uid;
                $_COOKIE['__typecho_authCode'] = \Typecho\Common::hash('tok-abc');
            }
            if ($mode === 'bad_csrf') {
                $_GET['_'] = 'invalid-csrf-token';
            }

            register_shutdown_function(static function (): void {
                $prop = new \ReflectionProperty(\Typecho\Response::class, 'status');
                if (PHP_VERSION_ID < 80100) {
                    $prop->setAccessible(true);
                }
                $status = $prop->getValue(\Typecho\Response::getInstance());
                echo "\nSTATUS=" . $status;
            });
            ob_start();
            $action = \TypechoPlugin\SecurityKit\AdminAction::alloc();
            try {
                $action->action();
            } catch (\Throwable $e) {
                echo 'EX:' . $e->getMessage();
            }
            PHP;

        $scriptFile = $privDir . '/runner.php';
        file_put_contents($scriptFile, $script);

        try {
            $unauthDb = $privDir . '/unauth.db';
            $getDb = $privDir . '/get.db';
            $csrfDb = $privDir . '/csrf.db';

            $unauth = $this->execPhp([$scriptFile, $coreRoot, $pluginRoot, $unauthDb, $privDir, 'unauth']);
            $this->assertStringContainsString('STATUS=403', $unauth);

            $get = $this->execPhp([$scriptFile, $coreRoot, $pluginRoot, $getDb, $privDir, 'get']);
            $this->assertStringContainsString('STATUS=405', $get);

            $badCsrf = $this->execPhp([$scriptFile, $coreRoot, $pluginRoot, $csrfDb, $privDir, 'bad_csrf']);
            $this->assertStringContainsString('STATUS=403', $badCsrf);
        } finally {
            @unlink($dbFile);
            $this->removeDir($privDir);
        }
    }

    /**
     * @param array<string, string> $serverVars
     */
    private function runBootstrap(string $bootstrap, string $support, string $privDir, array $serverVars): string
    {
        $code =
            '<?php'
            . "\n"
            . 'require_once '
            . var_export($support, true)
            . ';'
            . "\n"
            . '\TypechoPlugin\SecurityKit\Service\Support::setBaseDirOverride('
            . var_export($privDir, true)
            . ');'
            . "\n"
            . '$_SERVER = array_merge($_SERVER, '
            . var_export($serverVars, true)
            . ');'
            . "\n"
            . 'require '
            . var_export($bootstrap, true)
            . ';'
            . "\n"
            . '$st = $GLOBALS["__SECURITYKIT_STAGE__"] ?? [];'
            . "\n"
            . 'echo (!empty($st["global_rate_checked"]) ? "STAGE_OK" : "STAGE_BYPASSED");';

        $file = $privDir . '/b-' . bin2hex(random_bytes(4)) . '.php';
        // Support.php checks __SECURITYKIT_PREPEND__ or __TYPECHO_ROOT_DIR__.
        $wrapped = str_replace('<?php', "<?php\ndefine('__TYPECHO_ROOT_DIR__', '/tmp');", $code);
        file_put_contents($file, $wrapped);
        $out = $this->execPhp([$file]);
        @unlink($file);

        return $out;
    }

    /**
     * @param array<string, string> $serverVars
     */
    private function runPhpSnippet(
        string $snippet,
        string $bootstrap,
        string $support,
        string $privDir,
        array $serverVars
    ): string {
        unset($bootstrap, $support, $privDir, $serverVars);

        return Support::trim($snippet);
    }

    /**
     * @param array<int, string> $args
     */
    private function execPhp(array $args): string
    {
        $cmd = array_merge([PHP_BINARY, '-d', 'display_errors=1'], $args);
        $escaped = implode(' ', array_map('escapeshellarg', $cmd));
        $output = [];
        $code = 0;
        exec($escaped . ' 2>&1', $output, $code);

        return implode("\n", $output);
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir) || is_link($dir)) {
            return;
        }
        $items = @scandir($dir);
        if (!is_array($items)) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $full = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_dir($full) && !is_link($full)) {
                $this->removeDir($full);
            } else {
                @unlink($full);
            }
        }
        @rmdir($dir);
    }
}
