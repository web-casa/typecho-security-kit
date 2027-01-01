<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Tests\TestCase;

use PHPUnit\Framework\TestCase;
use Typecho\Common;
use Typecho\Db;
use Typecho\Request;
use Typecho\Response;
use Typecho\Router;
use Typecho\Widget;
use TypechoPlugin\SecurityKit\Service\LoginGuard;
use TypechoPlugin\SecurityKit\Service\Migration;
use TypechoPlugin\SecurityKit\Service\RateLimiter;
use TypechoPlugin\SecurityKit\Service\Support;
use Widget\Options;

abstract class TypechoSqliteTestCase extends TestCase
{
    /** @var Db */
    protected Db $db;

    /** @var string */
    private string $baseTmp = '';

    /** @var string */
    private string $dbFile = '';

    /** @var string */
    protected string $sandboxDir = '';

    /** @var string */
    protected string $privateDir = '';

    /** @var string */
    protected string $webRootDir = '';

    protected function setUp(): void
    {
        parent::setUp();

        Widget::destroy();
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REMOTE_ADDR'] = '203.0.113.10';
        $_SERVER['REQUEST_URI'] = '/';
        $_SERVER['HTTP_USER_AGENT'] = 'PHPUnit-TestAgent';
        $_SERVER['HTTP_REFERER'] = '';
        $_SERVER['HTTPS'] = 'on';
        $_SERVER['SERVER_PORT'] = '443';
        $_GET = [];
        $_POST = [];
        $_COOKIE = [];
        $_FILES = [];
        $_REQUEST = [];

        Response::getInstance()->endSandbox();
        Response::getInstance()->clean();
        Request::getInstance()->endSandbox();

        $this->baseTmp = (string) tempnam(sys_get_temp_dir(), 'te-sk-db-');
        $this->dbFile = $this->baseTmp . '.db';
        $this->sandboxDir = sys_get_temp_dir() . '/te-sk-fs-' . bin2hex(random_bytes(6));
        $this->privateDir = $this->sandboxDir . '/private';
        $this->webRootDir = $this->sandboxDir . '/webroot';
        @mkdir($this->privateDir, 0700, true);
        @chmod($this->privateDir, 0700);
        clearstatcache(true, $this->privateDir);
        @mkdir($this->webRootDir, 0755, true);

        Support::setBaseDirOverride($this->privateDir);
        Support::setRootDirOverride($this->webRootDir);
        LoginGuard::resetRequestFlag();

        $this->db = new Db('Pdo_SQLite', 'typecho_');
        $this->db->addServer(['file' => $this->dbFile], Db::READ | Db::WRITE);
        Db::set($this->db);

        $schemaSql = (string) file_get_contents(__TYPECHO_ROOT_DIR__ . '/install/SQLite.sql');
        foreach (explode(';', $schemaSql) as $statement) {
            $statement = trim($statement, " \f\n\r\t\v\x00");
            if ($statement !== '') {
                $this->db->query($statement, Db::WRITE);
            }
        }

        $this->seedDefaultOptions();
        Migration::migrate($this->db);
        RateLimiter::clearAll();
    }

    protected function tearDown(): void
    {
        Support::setBaseDirOverride(null);
        Support::setRootDirOverride(null);
        Widget::destroy();
        Response::getInstance()->endSandbox();
        Response::getInstance()->clean();
        Request::getInstance()->endSandbox();
        $this->db->flushPool();

        @unlink($this->dbFile);
        @unlink($this->baseTmp);
        $this->removeDir($this->sandboxDir);

        parent::tearDown();
    }

    protected function getDbFilePath(): string
    {
        return $this->dbFile;
    }

    /**
     * @param array<string, string> $overrides
     */
    protected function seedDefaultOptions(array $overrides = []): Options
    {
        $routing = [
            'index' => ['url' => '/', 'widget' => '\Widget\Archive', 'action' => 'render'],
            'archive' => ['url' => '/blog/', 'widget' => '\Widget\Archive', 'action' => 'render'],
            'do' => ['url' => '/action/[action:alpha]', 'widget' => '\Widget\Action', 'action' => 'action'],
            'post' => ['url' => '/archives/[cid:digital]/', 'widget' => '\Widget\Archive', 'action' => 'render'],
            'feedback' => [
                'url' => '/[permalink:string]/[type:alpha]',
                'widget' => '\Widget\Feedback',
                'action' => 'action'
            ],
            'page' => ['url' => '/[slug].html', 'widget' => '\Widget\Archive', 'action' => 'render']
        ];

        $encode = static function (array $value): string {
            return version_compare(Common::VERSION, '1.3.0', '>=')
                ? (string) json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
                : serialize($value);
        };

        $defaults = [
            'title' => 'Test Blog',
            'siteUrl' => 'https://example.com',
            'theme' => 'default',
            'timezone' => '0',
            'lang' => 'zh_CN',
            'charset' => 'UTF-8',
            'contentType' => 'text/html',
            'secret' => 'unit-test-site-secret-1234567890',
            'rewrite' => '1',
            'routingTable' => $encode($routing),
            'actionTable' => $encode([]),
            'panelTable' => $encode([]),
            'plugins' => $encode(['activated' => [], 'handles' => []]),
            'version' => Common::VERSION
        ];

        foreach (array_merge($defaults, $overrides) as $name => $val) {
            $this->db->query($this->db->insert('table.options')->rows(['name' => $name, 'user' => 0, 'value' => $val]));
        }

        $options = Options::alloc();
        $this->db->query(
            $this->db->select('value')->from('table.options')->where('name = ?', 'routingTable')->limit(1)
        );
        Router::setRoutes($routing);

        return $options;
    }

    protected function seedUser(string $name, string $password, string $group = 'administrator', string $mail = ''): int
    {
        $email = $mail !== '' ? $mail : $name . '@example.com';
        $hash = Common::hash($password);
        $uid = $this->db->query($this->db
            ->insert('table.users')
            ->rows([
                'name' => $name,
                'password' => $hash,
                'mail' => $email,
                'url' => 'https://example.com',
                'screenName' => $name,
                'created' => time(),
                'activated' => time(),
                'logged' => time(),
                'group' => $group,
                'authCode' => 'initial-auth-code-' . $name
            ]));

        return (int) $uid;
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
