<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Tests;

use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\ConsoleQueryService;
use TypechoPlugin\SecurityKit\Service\DiagnosticsService;
use TypechoPlugin\SecurityKit\Service\IpListService;
use TypechoPlugin\SecurityKit\Service\LoginGuard;
use TypechoPlugin\SecurityKit\Service\Support;
use TypechoPlugin\SecurityKit\Service\TotpService;
use TypechoPlugin\SecurityKit\Service\WafEngine;
use TypechoPlugin\SecurityKit\Tests\TestCase\TypechoSqliteTestCase;

final class AdminActionAndMigrationTest extends TypechoSqliteTestCase
{
    /** @var string */
    private string $sandbox;

    protected function setUp(): void
    {
        parent::setUp();
        $this->sandbox = sys_get_temp_dir() . '/sk-adm-mig-' . bin2hex(random_bytes(6));
        mkdir($this->sandbox . '/usr', 0700, true);
        file_put_contents($this->sandbox . '/config.inc.php', "<?php\n\$db = 'v100';\n");
        Support::setRootDirOverride($this->sandbox);
        Support::setPersistentDirOverride($this->sandbox . '/usr/securitykit-persist');
        Support::setBaseDirOverride($this->sandbox . '/tmp');
        TotpService::resetMigrationFlag();
    }

    protected function tearDown(): void
    {
        Support::setRootDirOverride(null);
        Support::setPersistentDirOverride(null);
        Support::setBaseDirOverride(null);
        TotpService::resetMigrationFlag();
        $this->removeDir($this->sandbox);
        parent::tearDown();
    }

    public function testProactiveLegacyTotpMigrationAndRecoveryCodeRegeneration(): void
    {
        $uid = $this->seedUser('migrator', 'StrongPass#123');
        $secret = TotpService::generateSecret(20);
        $siteSecret = 'unit-test-site-secret-1234567890';
        $cfgHashBin = hash_file('sha256', $this->sandbox . '/config.inc.php', true);
        $this->assertIsString($cfgHashBin);
        $legacyKey = hash_hmac('sha256', 'securitykit|totp_enc|' . $siteSecret, $cfgHashBin, true);
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($secret, 'aes-256-gcm', $legacyKey, OPENSSL_RAW_DATA, $iv, $tag);
        $this->assertIsString($cipher);
        $legacyBlob = base64_encode($iv . $tag . $cipher);

        $this->db->query($this->db
            ->insert('table.securitykit_states')
            ->rows([
                'state_key' => 'totp_cfg:' . $uid,
                'category' => 'totp_cfg',
                'owner_uid' => $uid,
                'step_counter' => 0,
                'payload' => $legacyBlob,
                'expires_at' => 0,
                'created_at' => time()
            ]));
        $this->db->query($this->db
            ->insert('table.securitykit_states')
            ->rows([
                'state_key' => 'recovery:' . $uid . ':' . str_repeat('a', 48),
                'category' => 'totp_recovery',
                'owner_uid' => $uid,
                'step_counter' => 0,
                'payload' => 'unused',
                'expires_at' => 0,
                'created_at' => time()
            ]));
        $devToken = TotpService::issueTrustedDevice($uid, $this->db, time(), '203.0.113.5', 'Chrome/130 Linux');
        $this->assertTrue(TotpService::isTrustedDeviceValid($uid, $devToken, $this->db));

        // Diagnostics flags legacy secret before migration.
        $diagBefore = DiagnosticsService::inspect(ConfigManager::defaults(), $this->db);
        $this->assertSame('error', $this->findDiagStatus($diagBefore['items'], 'totp_migration'));

        // Proactively migrate while config.inc.php is still intact.
        $migrated = TotpService::migrateLegacySecrets($this->db);
        $this->assertSame(1, $migrated);

        // Now modify config.inc.php — migrated v2 TOTP secret MUST still verify.
        file_put_contents($this->sandbox . '/config.inc.php', "<?php\n\$db = 'v100';\ndefine('EXTRA', 1);\n");
        $rowAfter = $this->db->fetchRow(
            $this->db
                ->select('payload')
                ->from('table.securitykit_states')
                ->where('state_key = ?', 'totp_cfg:' . $uid)
        );
        $this->assertIsArray($rowAfter);
        $this->assertStringStartsWith('v2:', (string) $rowAfter['payload']);
        $code = TotpService::computeCode($secret, 1700000000);
        $this->assertTrue(TotpService::verifyAndConsume($uid, $code, $this->db, null, 1700000000)['ok']);

        // Diagnostics now warns about legacy v1.0.0 recovery code.
        $this->assertTrue(TotpService::hasLegacyRecoveryCodes($uid, $this->db));
        $diagWarn = DiagnosticsService::inspect(ConfigManager::defaults(), $this->db);
        $this->assertSame('warn', $this->findDiagStatus($diagWarn['items'], 'totp_migration'));

        // Regenerate recovery codes -> v2, revokes old trusted devices, survives config.inc.php edit.
        $regen = TotpService::regenerateRecoveryCodes($uid, $this->db);
        $this->assertTrue($regen['ok']);
        $this->assertCount(8, $regen['recoveryCodes']);
        $this->assertFalse(TotpService::hasLegacyRecoveryCodes($uid, $this->db));
        $this->assertFalse(TotpService::isTrustedDeviceValid($uid, $devToken, $this->db));

        file_put_contents($this->sandbox . '/config.inc.php', "<?php\n\$db = 'changed-again';\n");
        $rcCheck = TotpService::verifyAndConsume($uid, $regen['recoveryCodes'][0], $this->db);
        $this->assertTrue($rcCheck['ok']);
        $this->assertTrue($rcCheck['usedRecovery']);

        $diagOk = DiagnosticsService::inspect(ConfigManager::defaults(), $this->db);
        $this->assertSame('ok', $this->findDiagStatus($diagOk['items'], 'totp_migration'));
    }

    public function testUnreadableLegacyTotpSecretIsNeverOverwritten(): void
    {
        $uid = $this->seedUser('broken', 'StrongPass#123');
        $corrupt = base64_encode(random_bytes(48));
        $this->db->query($this->db
            ->insert('table.securitykit_states')
            ->rows([
                'state_key' => 'totp_cfg:' . $uid,
                'category' => 'totp_cfg',
                'owner_uid' => $uid,
                'step_counter' => 0,
                'payload' => $corrupt,
                'expires_at' => 0,
                'created_at' => time()
            ]));

        $this->assertSame(0, TotpService::migrateLegacySecrets($this->db));
        $row = $this->db->fetchRow(
            $this->db
                ->select('payload')
                ->from('table.securitykit_states')
                ->where('state_key = ?', 'totp_cfg:' . $uid)
        );
        $this->assertIsArray($row);
        $this->assertSame($corrupt, $row['payload']);
    }

    public function testConsoleQueryServiceFiltersEscapesLikeAndPaginates(): void
    {
        $now = time();
        $this->db->query($this->db
            ->insert('table.securitykit_bans')
            ->rows([
                'ip_cidr' => '198.51.100.1',
                'list_type' => 'block',
                'source' => 'manual',
                'reason' => '100%_match!test',
                'hit_count' => 2,
                'expires_at' => 0,
                'created_at' => $now
            ]));
        $this->db->query($this->db
            ->insert('table.securitykit_bans')
            ->rows([
                'ip_cidr' => '198.51.100.2',
                'list_type' => 'allow',
                'source' => 'manual',
                'reason' => '1000XmatchXtest',
                'hit_count' => 0,
                'expires_at' => 0,
                'created_at' => $now
            ]));

        $banRes = ConsoleQueryService::queryBansPage($this->db, '', '100%_match!test', 99, 1);
        $this->assertSame(1, $banRes['total']);
        $this->assertSame(1, $banRes['page']);
        $this->assertSame('198.51.100.1', $banRes['rows'][0]['ip_cidr']);

        AuditLogger::log(
            'waf',
            'critical',
            'blocked',
            '=cmd|sql_probe',
            '203.0.113.9',
            'SQLI-001',
            'GET',
            '/?a=1',
            '',
            [],
            ConfigManager::defaults(),
            $this->db
        );
        AuditLogger::log(
            'audit',
            'info',
            'logged',
            'normal admin op',
            '203.0.113.10',
            'BAN-ADD',
            'POST',
            '',
            'admin',
            [],
            ConfigManager::defaults(),
            $this->db
        );

        $evRes = ConsoleQueryService::queryAuditEventsPage(
            $this->db,
            [
                'category' => 'waf',
                'severity' => 'critical',
                'action_taken' => 'blocked',
                'q' => 'SQLI-001',
                'date_from' => (string) gmdate('Y-m-d', $now),
                'date_to' => (string) gmdate('Y-m-d', $now)
            ],
            1,
            50
        );
        $this->assertSame(1, $evRes['total']);
        $this->assertSame('=cmd|sql_probe', $evRes['rows'][0]['summary']);

        // Invalid filter values safely normalize to empty string without SQL errors.
        $evAll = ConsoleQueryService::queryAuditEventsPage(
            $this->db,
            [
                'category' => 'drop;table',
                'severity' => 'bad',
                'action_taken' => 'bad',
                'date_from' => 'not-a-date',
                'date_to' => '2026-99'
            ],
            1,
            50
        );
        $this->assertSame(2, $evAll['total']);
    }

    public function testAdminActionHandlersEndToEndViaSubprocess(): void
    {
        $coreRef = getenv('TYPECHO_CORE_REF') ?: 'v1.3.0';
        $coreRoot = getenv('TYPECHO_ROOT') ?: dirname(__DIR__) . '/.cache/typecho-cores/' . $coreRef;
        $pluginRoot = dirname(__DIR__);
        $runner = $this->sandbox . '/action_runner.php';

        $script = <<<'PHP'
            <?php
            declare(strict_types=1);
            $coreRoot = $argv[1];
            $pluginRoot = $argv[2];
            $sandbox = $argv[3];
            $op = $argv[4];
            $role = $argv[5];

            define('__TYPECHO_ROOT_DIR__', $coreRoot);
            define('__TYPECHO_ROOT_URL__', 'https://example.com');
            define('__TYPECHO_PLUGIN_DIR__', '/usr/plugins');
            define('__TYPECHO_THEME_DIR__', '/usr/themes');
            define('__TYPECHO_ADMIN_DIR__', '/admin/');

            @mkdir($sandbox . '/root/usr', 0700, true);
            @file_put_contents($sandbox . '/root/config.inc.php', "<?php\n\$x=1;\n");

            require_once $coreRoot . '/var/Typecho/Common.php';
            require_once $pluginRoot . '/vendor/autoload.php';

            \TypechoPlugin\SecurityKit\Service\Support::setRootDirOverride($sandbox . '/root');
            \TypechoPlugin\SecurityKit\Service\Support::setPersistentDirOverride($sandbox . '/persist');
            \TypechoPlugin\SecurityKit\Service\Support::setBaseDirOverride($sandbox . '/tmp');

            $dbFile = $sandbox . '/db-' . preg_replace('/[^a-z0-9_]/i', '_', $op . '_' . $role) . '.sqlite';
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

            $cfg = \TypechoPlugin\SecurityKit\Service\ConfigManager::defaults();
            $cfg['smtpPass'] = 'keep-my-smtp-secret';
            $cfg['webhookSecret'] = 'keep-my-wh-secret';
            \TypechoPlugin\SecurityKit\Service\ConfigManager::save($cfg, $db);

            $uid = (int) $db->query($db->insert('table.users')->rows([
                'name' => 'admin', 'password' => \Typecho\Common::hash('Secret123!'),
                'mail' => 'a@example.com', 'url' => '', 'screenName' => 'admin',
                'created' => time(), 'activated' => time(), 'logged' => time(),
                'group' => $role, 'authCode' => 'tok-xyz'
            ]));

            // Seed data for export & device & regen tests
            $db->query($db->insert('table.securitykit_events')->rows([
                'category' => 'waf', 'severity' => 'critical', 'action_taken' => 'blocked',
                'rule_id' => 'SQLI-001', 'ip' => '203.0.113.8', 'method' => 'GET',
                'request_uri' => '/?x=1', 'target_account' => '', 'summary' => '=CMD|calc',
                'context_json' => '{}', 'created_at' => time()
            ]));
            $db->query($db->insert('table.securitykit_bans')->rows([
                'ip_cidr' => '198.51.100.77', 'list_type' => 'block', 'source' => 'manual',
                'reason' => '+FORMULA', 'hit_count' => 1, 'expires_at' => 0, 'created_at' => time()
            ]));
            $devToken = \TypechoPlugin\SecurityKit\Service\TotpService::issueTrustedDevice($uid, $db, time(), '203.0.113.2', 'Safari/17 macOS');
            $devKey = 'device:' . hash('sha256', $devToken);
            \TypechoPlugin\SecurityKit\Service\TotpService::enableForUser($uid, \TypechoPlugin\SecurityKit\Service\TotpService::generateSecret(20), $db);

            $referer = 'https://example.com/admin/extending.php?panel=SecurityKit%2Fpanel%2Fconsole.php';
            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_SERVER['HTTP_REFERER'] = $referer;
            $_COOKIE['__typecho_uid'] = (string) $uid;
            $_COOKIE['__typecho_authCode'] = \Typecho\Common::hash('tok-xyz');

            $sec = \Widget\Security::alloc();
            $csrf = $sec->getToken($referer);
            $_GET['do'] = $op;
            $_GET['_'] = $csrf;
            $_POST['_'] = $csrf;

            if ($op === 'export_config_full') {
                $_GET['do'] = 'export_config';
                $_POST['include_secrets'] = '1';
                $_GET['include_secrets'] = '1';
            } elseif ($op === 'export_events_csv') {
                $_GET['do'] = 'export_events';
                $_POST['format'] = 'csv';
                $_GET['format'] = 'csv';
            } elseif ($op === 'export_bans_csv') {
                $_GET['do'] = 'export_bans';
                $_POST['format'] = 'csv';
                $_GET['format'] = 'csv';
            } elseif ($op === 'import_config_ok') {
                $_GET['do'] = 'import_config';
                $payload = json_encode(['config' => ['wafMode' => 'strict', 'smtpPass' => '', 'rogueKey' => 'evil']]);
                $_POST['config_json'] = $payload;
                $_REQUEST['config_json'] = $payload;
            } elseif ($op === 'import_config_bad') {
                $_GET['do'] = 'import_config';
                $payload = json_encode(['config' => ['hideAdminEnabled' => '1', 'hideAdminSecret' => '123']]);
                $_POST['config_json'] = $payload;
                $_REQUEST['config_json'] = $payload;
            } elseif ($op === 'rollback_config_ok') {
                $prev = $cfg;
                $prev['wafMode'] = 'observe';
                \TypechoPlugin\SecurityKit\Service\ConfigManager::savePreviousBackup($prev, $db);
                $_GET['do'] = 'rollback_config';
            } elseif ($op === 'totp_revoke_device') {
                $_POST['state_key'] = $devKey;
                $_REQUEST['state_key'] = $devKey;
            }

            register_shutdown_function(static function () use ($db, $uid, $devKey): void {
                $prop = new \ReflectionProperty(\Typecho\Response::class, 'status');
                if (PHP_VERSION_ID < 80100) {
                    $prop->setAccessible(true);
                }
                $status = $prop->getValue(\Typecho\Response::getInstance());
                $opts = \Widget\Options::alloc();
                \Typecho\Widget::destroy(\Widget\Options::class);
                $cfgRow = $db->fetchRow($db->select('value')->from('table.options')->where('name = ?', 'plugin:SecurityKit')->where('user = ?', 0));
                $rawCfg = is_array($cfgRow) ? (string) ($cfgRow['value'] ?? '') : '';
                $devRow = $db->fetchRow($db->select('state_key')->from('table.securitykit_states')->where('state_key = ?', $devKey));
                $rcOnce = $db->fetchRow($db->select('payload')->from('table.securitykit_states')->where('state_key = ?', 'totp_show_rc:' . $uid));
                echo "\n__META__=" . json_encode([
                    'status' => $status,
                    'hasDev' => is_array($devRow),
                    'hasOnceRc' => is_array($rcOnce),
                    'cfgRaw' => $rawCfg
                ]);
            });

            // Inject computed CSRF token and op params cleanly into Request singleton (v1.2.1/v1.3.0/master safe).
            $req = \Typecho\Request::getInstance();
            $req->beginSandbox(new \Typecho\Config(array_merge($_GET, $_POST)));
            $act = \TypechoPlugin\SecurityKit\AdminAction::alloc();
            try {
                $act->action();
            } catch (\Throwable $e) {
                echo "\n__EX__=" . $e->getMessage();
            }
            PHP;
        file_put_contents($runner, $script);

        // Non-admin editor MUST be rejected with 403.
        $nonAdmin = $this->runRunner($runner, $coreRoot, $pluginRoot, 'export_config', 'editor');
        $this->assertSame(403, $this->parseMeta($nonAdmin)['status']);

        // Default export_config redacts secrets (assert strictly against body before __META__ trailer).
        $expRedacted = $this->runRunner($runner, $coreRoot, $pluginRoot, 'export_config', 'administrator');
        $expRedactedBody = explode('__META__=', $expRedacted)[0];
        $this->assertStringNotContainsString('keep-my-smtp-secret', $expRedactedBody);
        $this->assertStringContainsString('"includesSecrets": false', $expRedactedBody);

        // include_secrets=1 includes secrets.
        $expFull = $this->runRunner($runner, $coreRoot, $pluginRoot, 'export_config_full', 'administrator');
        $this->assertStringContainsString('keep-my-smtp-secret', explode('__META__=', $expFull)[0]);

        // CSV exports neutralize formula injection (=, +).
        $evCsv = $this->runRunner($runner, $coreRoot, $pluginRoot, 'export_events_csv', 'administrator');
        $this->assertStringContainsString('"\'=CMD|calc"', $evCsv);
        $banCsv = $this->runRunner($runner, $coreRoot, $pluginRoot, 'export_bans_csv', 'administrator');
        $this->assertStringContainsString('"\'+FORMULA"', $banCsv);

        // import_config filters unknown keys, preserves existing secret when blank, and updates wafMode.
        $impOk = $this->runRunner($runner, $coreRoot, $pluginRoot, 'import_config_ok', 'administrator');
        $impMeta = $this->parseMeta($impOk);
        $this->assertStringContainsString('strict', $impMeta['cfgRaw']);
        $this->assertStringContainsString('keep-my-smtp-secret', $impMeta['cfgRaw']);
        $this->assertStringNotContainsString('rogueKey', $impMeta['cfgRaw']);

        // import_config rejects invalid config without overwriting existing settings.
        $impBad = $this->runRunner($runner, $coreRoot, $pluginRoot, 'import_config_bad', 'administrator');
        $badMeta = $this->parseMeta($impBad);
        $this->assertStringNotContainsString('strict', $badMeta['cfgRaw']);
        $this->assertStringContainsString('keep-my-smtp-secret', $badMeta['cfgRaw']);

        // rollback_config restores previous backup.
        $rb = $this->runRunner($runner, $coreRoot, $pluginRoot, 'rollback_config_ok', 'administrator');
        $rbMeta = $this->parseMeta($rb);
        $this->assertStringContainsString('observe', $rbMeta['cfgRaw']);

        // totp_revoke_device deletes targeted device.
        $rev = $this->runRunner($runner, $coreRoot, $pluginRoot, 'totp_revoke_device', 'administrator');
        $this->assertFalse($this->parseMeta($rev)['hasDev']);

        // totp_regen_recovery stores 8 fresh codes in one-time display state.
        $rc = $this->runRunner($runner, $coreRoot, $pluginRoot, 'totp_regen_recovery', 'administrator');
        $this->assertTrue($this->parseMeta($rc)['hasOnceRc']);

        // self_heal runs cleanly (302 redirect back to diagnostics).
        $heal = $this->runRunner($runner, $coreRoot, $pluginRoot, 'self_heal', 'administrator');
        $this->assertSame(302, $this->parseMeta($heal)['status']);
    }

    public function testCrossReviewHardeningRegressions(): void
    {
        // 1. hasActiveBypassDefine ignores conditional/function blocks & member calls, supports \define & const.
        $this->assertFalse(Support::hasActiveBypassDefine(
            "<?php\nif (false) { define('__SECURITYKIT_BYPASS__', true); }\n"
        ));
        $this->assertFalse(Support::hasActiveBypassDefine(
            "<?php\nfunction f() { define('__SECURITYKIT_BYPASS__', true); }\n"
        ));
        $this->assertFalse(Support::hasActiveBypassDefine("<?php\n\$o->define('__SECURITYKIT_BYPASS__', true);\n"));
        $this->assertTrue(Support::hasActiveBypassDefine("<?php\n\\define('__SECURITYKIT_BYPASS__', (true),);\n"));
        $this->assertTrue(Support::hasActiveBypassDefine("<?php\nconst __SECURITYKIT_BYPASS__ = true;\n"));

        // 2. isSafeRedirect rejects userinfo @evil.com & suffix domain .evil.com, allows safe relative & exact origin.
        $this->assertFalse(LoginGuard::isSafeRedirect(
            'https://example.com@evil.com/admin/',
            'https://example.com',
            'https://example.com/admin/'
        ));
        $this->assertFalse(LoginGuard::isSafeRedirect(
            'https://example.com.evil.com/admin/',
            'https://example.com',
            'https://example.com/admin/'
        ));
        $this->assertFalse(LoginGuard::isSafeRedirect(
            '//evil.com/phish',
            'https://example.com',
            'https://example.com/admin/'
        ));
        $this->assertTrue(LoginGuard::isSafeRedirect(
            '/admin/extending.php',
            'https://example.com',
            'https://example.com/admin/'
        ));
        $this->assertTrue(LoginGuard::isSafeRedirect(
            'https://example.com/admin/options-general.php',
            'https://example.com',
            'https://example.com/admin/'
        ));

        // 3. isPathAllowlisted ignores bare '/' and enforces segment boundary.
        $this->assertFalse(WafEngine::isPathAllowlisted('/archives/1/', ['/']));
        $this->assertFalse(WafEngine::isPathAllowlisted('/foobar', ['/foo']));
        $this->assertTrue(WafEngine::isPathAllowlisted('/foo/bar', ['/foo']));
        $this->assertTrue(WafEngine::isPathAllowlisted('/foo', ['/foo']));

        // 4. ConfigManager validates wafAllowPaths, customPrivateDir, and redacts webhookUrl on default export.
        $badCfg = ConfigManager::defaults();
        $badCfg['wafAllowPaths'] = "/\n/ok/../bad";
        $badCfg['customPrivateDir'] = 'relative/dir';
        $badCfg['webhookUrl'] = 'https://hooks.example.com/bot?access_token=tok123';
        $errs = ConfigManager::validate($badCfg);
        $this->assertGreaterThanOrEqual(3, count($errs));
        $redacted = ConfigManager::exportConfig($badCfg, false);
        $this->assertIsArray($redacted['config']);
        $this->assertSame('', $redacted['config']['webhookUrl']);

        // 5. Keyring persists legacy v1 config.inc.php hash so pre-upgrade recovery codes survive config.inc.php edit.
        $uid = $this->seedUser('rclegacy', 'StrongPass#123');
        $siteSecret = 'unit-test-site-secret-1234567890';
        $cfgHashBin = hash_file('sha256', $this->sandbox . '/config.inc.php', true);
        $this->assertIsString($cfgHashBin);
        $rawRc = 'AABBCCDDEE';
        $legacyMacKey = hash_hmac('sha256', 'securitykit|totp_recovery|' . $siteSecret, $cfgHashBin, true);
        $rcDigest = hash_hmac('sha256', $uid . '|' . $rawRc, $legacyMacKey);
        $this->db->query($this->db
            ->insert('table.securitykit_states')
            ->rows([
                'state_key' => 'totp_cfg:' . $uid,
                'category' => 'totp_cfg',
                'owner_uid' => $uid,
                'step_counter' => 0,
                'payload' => TotpService::encryptSecret(TotpService::generateSecret(20)),
                'expires_at' => 0,
                'created_at' => time()
            ]));
        $this->db->query($this->db
            ->insert('table.securitykit_states')
            ->rows([
                'state_key' => 'recovery:' . $uid . ':' . substr($rcDigest, 0, 48),
                'category' => 'totp_recovery',
                'owner_uid' => $uid,
                'step_counter' => 0,
                'payload' => 'unused',
                'expires_at' => 0,
                'created_at' => time()
            ]));
        // Trigger keyring persistence BEFORE modifying config.inc.php.
        Support::masterKeyRing();
        file_put_contents($this->sandbox . '/config.inc.php', "<?php\n\$db = 'modified-after-upgrade';\n");
        $rcCheck = TotpService::verifyAndConsume($uid, 'AABBC-CDDEE', $this->db);
        $this->assertTrue($rcCheck['ok']);
        $this->assertTrue($rcCheck['usedRecovery']);

        // 6. switchCustomPrivateDir migrates master-key.php & keyring.php seamlessly so v2 TOTP remains readable.
        $secret = TotpService::generateSecret(20);
        $uid2 = $this->seedUser('dirswitch', 'StrongPass#123');
        $this->assertTrue(TotpService::enableForUser($uid2, $secret, $this->db)['ok']);
        $oldPriv = $this->sandbox . '/usr/securitykit-persist';
        $newPriv = $this->sandbox . '/custom-priv-new';
        Support::setPersistentDirOverride(null);
        Support::setBaseDirOverride(null);
        $sw = Support::switchCustomPrivateDir($oldPriv, $newPriv);
        $this->assertTrue($sw['ok']);
        $this->assertFileExists($newPriv . '/master-key.php');
        Support::setPersistentDirOverride($newPriv);
        $verify = TotpService::verifyAndConsume(
            $uid2,
            TotpService::computeCode($secret, 1700000100),
            $this->db,
            null,
            1700000100
        );
        $this->assertTrue($verify['ok']);

        // 7. DB failure during syncPrependSnapshot never overwrites an existing valid snapshot.
        $cfgSnap = ConfigManager::defaults();
        $cfgSnap['prependMode'] = '1';
        $this->db->query($this->db
            ->insert('table.securitykit_bans')
            ->rows([
                'ip_cidr' => '198.51.100.222',
                'list_type' => 'block',
                'source' => 'manual',
                'reason' => 'keep me',
                'hit_count' => 0,
                'expires_at' => 0,
                'created_at' => time()
            ]));
        $this->assertTrue(ConfigManager::syncPrependSnapshot($cfgSnap, $this->db));
        $this->db->query('DROP TABLE typecho_securitykit_bans');
        $this->assertFalse(ConfigManager::syncPrependSnapshot($cfgSnap, $this->db));
        $snapAfter = ConfigManager::readPrependSnapshot();
        $this->assertIsArray($snapAfter);
        $this->assertSame(
            'block',
            IpListService::evaluateCompiled('198.51.100.222', IpListService::fromSnapshot($snapAfter))['decision']
        );

        // 8. redactSecretText strips ANSI escape sequences.
        $this->assertStringNotContainsString("\x1b", Support::redactSecretText("err \x1b[31mboom\x1b[0m password=xyz"));
        $this->assertStringContainsString(
            '[REDACTED]',
            Support::redactSecretText("err \x1b[31mboom\x1b[0m password=xyz")
        );
    }

    public function testCorruptOrUnreadableAnchorNeverOverwritesOrSplitsDir(): void
    {
        $anchorSandbox = $this->sandbox . '/anchor-fail-closed';
        mkdir($anchorSandbox . '/usr', 0755, true);
        $anchorPath = $anchorSandbox . '/usr/.securitykit-anchor.php';
        $sentinel = "<?php http_response_code(403); exit; ?>\n{corrupt-anchor";
        file_put_contents($anchorPath, $sentinel);

        $origTemp = $this->sandbox . '/anchor-fallback-tmp';
        mkdir($origTemp, 0700, true);
        Support::setRootDirOverride($anchorSandbox);
        Support::setPersistentDirOverride(null);
        Support::setBaseDirOverride(null);

        try {
            $resolved = Support::persistentPrivateDir();
            $this->assertTrue(Support::isPersistentDirDegraded());
            $this->assertNotSame('', $resolved);
            $this->assertSame($sentinel, file_get_contents($anchorPath));
            $this->assertSame([], glob($anchorSandbox . '/usr/securitykit-*') ?: []);
        } finally {
            Support::setRootDirOverride($this->sandbox);
            Support::setPersistentDirOverride($this->sandbox . '/usr/securitykit-persist');
            Support::setBaseDirOverride($this->sandbox . '/priv');
        }
    }

    /**
     * @param array<int, array{key: string, label: string, status: string, detail: string}> $items
     */
    private function findDiagStatus(array $items, string $key): string
    {
        foreach ($items as $it) {
            if ($it['key'] === $key) {
                return $it['status'];
            }
        }

        return '';
    }

    private function runRunner(string $runner, string $coreRoot, string $pluginRoot, string $op, string $role): string
    {
        $cmd = implode(' ', [
            escapeshellarg(PHP_BINARY),
            escapeshellarg($runner),
            escapeshellarg($coreRoot),
            escapeshellarg($pluginRoot),
            escapeshellarg($this->sandbox),
            escapeshellarg($op),
            escapeshellarg($role)
        ]);
        $out = shell_exec($cmd . ' 2>&1');

        return is_string($out) ? $out : '';
    }

    /**
     * @return array{status: int, hasDev: bool, hasOnceRc: bool, cfgRaw: string}
     */
    private function parseMeta(string $output): array
    {
        $pos = strrpos($output, '__META__=');
        $this->assertNotFalse($pos, 'Missing __META__ marker in output: ' . $output);
        $json = substr($output, $pos + 9);
        $decoded = json_decode(trim($json), true);
        $this->assertIsArray($decoded, 'Invalid __META__ JSON: ' . $json);

        return [
            'status' => (int) ($decoded['status'] ?? 0),
            'hasDev' => (bool) ($decoded['hasDev'] ?? false),
            'hasOnceRc' => (bool) ($decoded['hasOnceRc'] ?? false),
            'cfgRaw' => (string) ($decoded['cfgRaw'] ?? '')
        ];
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
            $path = $dir . '/' . $item;
            if (is_dir($path) && !is_link($path)) {
                $this->removeDir($path);
            } else {
                @unlink($path);
            }
        }
        @rmdir($dir);
    }
}
