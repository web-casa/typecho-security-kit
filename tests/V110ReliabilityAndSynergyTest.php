<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Tests;

use TypechoPlugin\SecurityKit\Service\AlertNotifier;
use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\CacheKitBridge;
use TypechoPlugin\SecurityKit\Service\ChallengeService;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\DiagnosticsService;
use TypechoPlugin\SecurityKit\Service\IntegrityScanner;
use TypechoPlugin\SecurityKit\Service\IpListService;
use TypechoPlugin\SecurityKit\Service\OfficialCoreManifest;
use TypechoPlugin\SecurityKit\Service\RateLimiter;
use TypechoPlugin\SecurityKit\Service\Support;
use TypechoPlugin\SecurityKit\Service\TotpService;
use TypechoPlugin\SecurityKit\Tests\TestCase\TypechoSqliteTestCase;

final class V110ReliabilityAndSynergyTest extends TypechoSqliteTestCase
{
    /** @var string */
    private string $sandbox;

    protected function setUp(): void
    {
        parent::setUp();
        $this->sandbox = sys_get_temp_dir() . '/sk-v110-' . bin2hex(random_bytes(6));
        mkdir($this->sandbox . '/usr', 0700, true);
        mkdir($this->sandbox . '/var', 0700, true);
        mkdir($this->sandbox . '/admin', 0700, true);
        mkdir($this->sandbox . '/usr/uploads', 0700, true);
        file_put_contents($this->sandbox . '/index.php', "<?php echo 'ok';\n");
        file_put_contents($this->sandbox . '/config.inc.php', "<?php\n\$db = 'orig';\n");

        Support::setRootDirOverride($this->sandbox);
        Support::setPersistentDirOverride($this->sandbox . '/usr/securitykit-persist');
        Support::setBaseDirOverride($this->sandbox . '/tmp');
        IpListService::resetRequestCache();
        CacheKitBridge::setForcedUnavailable(null);
    }

    protected function tearDown(): void
    {
        Support::setRootDirOverride(null);
        Support::setPersistentDirOverride(null);
        Support::setBaseDirOverride(null);
        IpListService::resetRequestCache();
        CacheKitBridge::setForcedUnavailable(null);
        $this->removeDir($this->sandbox);
        parent::tearDown();
    }

    public function testConfigIncChangeDoesNotBreakV2TotpAndLegacyCipherMigrates(): void
    {
        $secret = TotpService::generateSecret(20);
        $res = TotpService::enableForUser(1, $secret, $this->db, null, 0);
        $this->assertTrue($res['ok']);
        $recovery = $res['recoveryCodes'][0];

        $rowBefore = $this->db->fetchRow(
            $this->db->select('payload')->from('table.securitykit_states')->where('state_key = ?', 'totp_cfg:1')
        );
        $this->assertIsArray($rowBefore);
        $this->assertStringStartsWith('v2:', (string) $rowBefore['payload']);

        // Append comment to config.inc.php — v2 TOTP and recovery code MUST still verify.
        file_put_contents($this->sandbox . '/config.inc.php', "<?php\n\$db = 'orig';\n// harmless comment\n");
        $code = TotpService::computeCode($secret, 1700000000);
        $verify = TotpService::verifyAndConsume(1, $code, $this->db, null, 1700000000);
        $this->assertTrue($verify['ok']);
        $recVerify = TotpService::verifyAndConsume(1, $recovery, $this->db, null, 1700000030);
        $this->assertTrue($recVerify['ok']);
        $this->assertTrue($recVerify['usedRecovery']);

        // Simulate legacy v1 ciphertext encrypted strictly with config.inc.php raw SHA-256 hash.
        $cfgHashBin = hash_file('sha256', $this->sandbox . '/config.inc.php', true);
        $this->assertIsString($cfgHashBin);
        $secRow = $this->db->fetchRow(
            $this->db->select('value')->from('table.options')->where('name = ?', 'secret')->where('user = ?', 0)
        );
        $siteSecret = is_array($secRow) && isset($secRow['value']) ? (string) $secRow['value'] : '';
        $legacyKey = hash_hmac('sha256', 'securitykit|totp_enc|' . $siteSecret, $cfgHashBin, true);
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($secret, 'aes-256-gcm', $legacyKey, OPENSSL_RAW_DATA, $iv, $tag);
        $this->assertIsString($cipher);
        $legacyBlob = base64_encode($iv . $tag . $cipher);

        $this->db->query(
            $this->db
                ->update('table.securitykit_states')
                ->rows(['payload' => $legacyBlob, 'step_counter' => 0])
                ->where('state_key = ?', 'totp_cfg:1')
        );

        $legacyCode = TotpService::computeCode($secret, 1700000060);
        $migVerify = TotpService::verifyAndConsume(1, $legacyCode, $this->db, null, 1700000060);
        $this->assertTrue($migVerify['ok']);

        $rowAfter = $this->db->fetchRow(
            $this->db->select('payload')->from('table.securitykit_states')->where('state_key = ?', 'totp_cfg:1')
        );
        $this->assertIsArray($rowAfter);
        $this->assertStringStartsWith('v2:', (string) $rowAfter['payload']);
    }

    public function testTrustedDeviceListSingleRevokeAndPhysicalReset(): void
    {
        $secret = TotpService::generateSecret(20);
        TotpService::enableForUser(1, $secret, $this->db, null, 0);
        $t1 = TotpService::issueTrustedDevice(1, $this->db, time(), '203.0.113.10', 'Mozilla/5.0 Chrome/130 Linux');
        $t2 = TotpService::issueTrustedDevice(1, $this->db, time(), '203.0.113.11', 'Mozilla/5.0 Safari/17 Macintosh');
        $this->assertNotSame($t1, $t2);

        $list = TotpService::listTrustedDevices(1, $this->db);
        $this->assertCount(2, $list);
        $this->assertTrue(TotpService::revokeDevice(1, $list[0]['stateKey'], $this->db));
        $this->assertCount(1, TotpService::listTrustedDevices(1, $this->db));

        // Ensure 'admin' user exists in SQLite fixture before physical reset.
        $existingAdmin = $this->db->fetchRow($this->db->select('uid')->from('table.users')->where('name = ?', 'admin'));
        if (!is_array($existingAdmin)) {
            $this->db->query($this->db
                ->insert('table.users')
                ->rows([
                    'uid' => 1,
                    'name' => 'admin',
                    'password' => 'hash',
                    'mail' => 'admin@example.com',
                    'screenName' => 'Admin',
                    'group' => 'administrator',
                    'created' => time(),
                    'activated' => time(),
                    'logged' => time()
                ]));
        }

        // Physical reset file (15-min window, single-use unlink).
        $resetFile = $this->sandbox . '/.securitykit-reset-2fa';
        file_put_contents($resetFile, "admin\n");
        $resetTarget = TotpService::consumePhysicalResetIfPresent($this->db);
        $this->assertSame('admin', $resetTarget);
        $this->assertFileDoesNotExist($resetFile);
        $this->assertFalse(TotpService::isEnabledForUser(1, $this->db));
    }

    public function testBypassDetectionIgnoresCommentsAndHonorsRescueFileExpiry(): void
    {
        $this->assertFalse(Support::hasActiveBypassDefine("<?php\n// define('__SECURITYKIT_BYPASS__', true);\n"));
        $this->assertFalse(Support::hasActiveBypassDefine("<?php\n/* define('__SECURITYKIT_BYPASS__', true); */\n"));
        $this->assertTrue(Support::hasActiveBypassDefine("<?php\ndefine('__SECURITYKIT_BYPASS__', true);\n"));
        $this->assertFalse(Support::hasActiveBypassDefine("<?php\ndefine('__SECURITYKIT_BYPASS__', false);\n"));

        $rescue = $this->sandbox . '/.securitykit-bypass';
        file_put_contents($rescue, (string) (time() + 300));
        $this->assertStringContainsString('rescue_file', Support::bypassReason());
        file_put_contents($rescue, (string) (time() - 10));
        $this->assertSame('', Support::bypassReason());
        $this->assertFileDoesNotExist($rescue);
    }

    public function testPrependSnapshotAutoRenewsAndUsesCompiledIpList(): void
    {
        $cfg = ConfigManager::defaults();
        $cfg['prependMode'] = '1';
        $cfg['enabled'] = '1';
        $now = time();

        $this->db->query($this->db
            ->insert('table.securitykit_bans')
            ->rows([
                'ip_cidr' => '198.51.100.5',
                'list_type' => 'block',
                'source' => 'manual',
                'reason' => 'block test',
                'hit_count' => 0,
                'expires_at' => $now + 3600,
                'created_at' => $now
            ]));
        $this->db->query($this->db
            ->insert('table.securitykit_bans')
            ->rows([
                'ip_cidr' => '198.51.100.5',
                'list_type' => 'allow',
                'source' => 'manual',
                'reason' => 'allow override',
                'hit_count' => 0,
                'expires_at' => $now + 10,
                'created_at' => $now
            ]));

        $this->assertTrue(ConfigManager::syncPrependSnapshot($cfg, $this->db, false, $now));
        $snap = ConfigManager::readPrependSnapshot();
        $this->assertIsArray($snap);
        $this->assertSame(3, $snap['version']);
        $compiled = IpListService::fromSnapshot($snap);

        // Allow strictly wins before expiry, block takes effect right after allow expires.
        $this->assertSame('allow', IpListService::evaluateCompiled('198.51.100.5', $compiled, $now + 5)['decision']);
        $this->assertSame('block', IpListService::evaluateCompiled('198.51.100.5', $compiled, $now + 20)['decision']);
        $this->assertSame('none', IpListService::evaluateCompiled('198.51.100.5', $compiled, $now + 4000)['decision']);

        // Auto-renewal skips when fresh (<24h old), renews when >24h old.
        $this->assertFalse(ConfigManager::maybeRenewPrependSnapshot($cfg, $this->db, $now + 3600));
        $this->assertTrue(ConfigManager::maybeRenewPrependSnapshot($cfg, $this->db, $now + 90000));
    }

    public function testAuditLoggerRetentionPrunesScansAndExpiredBans(): void
    {
        $now = time();
        for ($i = 0; $i < 24; $i++) {
            $this->db->query($this->db
                ->insert('table.securitykit_scans')
                ->rows([
                    'scan_type' => 'report',
                    'core_version' => '1.3.0',
                    'status' => 'ok',
                    'issue_count' => 0,
                    'summary' => 'r' . $i,
                    'payload_json' => '{}',
                    'created_at' => $now
                ]));
        }
        for ($i = 0; $i < 5; $i++) {
            $this->db->query($this->db
                ->insert('table.securitykit_scans')
                ->rows([
                    'scan_type' => 'baseline',
                    'core_version' => '1.3.0',
                    'status' => 'ok',
                    'issue_count' => 0,
                    'summary' => 'b' . $i,
                    'payload_json' => '{}',
                    'created_at' => $now
                ]));
        }
        $this->db->query($this->db
            ->insert('table.securitykit_bans')
            ->rows([
                'ip_cidr' => '203.0.113.9',
                'list_type' => 'block',
                'source' => 'auto_waf',
                'reason' => 'old auto',
                'hit_count' => 1,
                'expires_at' => $now - (8 * 86400),
                'created_at' => $now - (9 * 86400)
            ]));
        $this->db->query($this->db
            ->insert('table.securitykit_bans')
            ->rows([
                'ip_cidr' => '203.0.113.10',
                'list_type' => 'block',
                'source' => 'manual',
                'reason' => 'recent expired manual',
                'hit_count' => 1,
                'expires_at' => $now - (8 * 86400),
                'created_at' => $now - (9 * 86400)
            ]));

        AuditLogger::prune(30, 5000, $this->db, $now);

        $reports = $this->db->fetchObject(
            $this->db->select(['COUNT(*)' => 'cnt'])->from('table.securitykit_scans')->where('scan_type = ?', 'report')
        );
        $bases = $this->db->fetchObject(
            $this->db
                ->select(['COUNT(*)' => 'cnt'])
                ->from('table.securitykit_scans')
                ->where('scan_type = ?', 'baseline')
        );
        $bans = $this->db->fetchAll($this->db->select('ip_cidr')->from('table.securitykit_bans'));

        $this->assertSame(20, is_object($reports) ? (int) $reports->cnt : 0);
        $this->assertSame(3, is_object($bases) ? (int) $bases->cnt : 0);
        $this->assertCount(1, $bans);
        $this->assertSame('203.0.113.10', $bans[0]['ip_cidr']);
    }

    public function testOfficialManifestAndDiagnosticsAndSpeedKitCompatibility(): void
    {
        $m130 = OfficialCoreManifest::forVersion('1.3.0');
        $m121 = OfficialCoreManifest::forVersion('1.2.1');
        $this->assertIsArray($m130);
        $this->assertIsArray($m121);
        $this->assertGreaterThan(250, count($m130));
        $this->assertGreaterThan(250, count($m121));

        $report = IntegrityScanner::runScan($this->db, $this->sandbox);
        $this->assertTrue($report['complete']);
        $this->assertArrayHasKey('uploadsFilesScanned', $report);
        $this->assertArrayHasKey('uploadsTruncated', $report);
        $this->assertArrayHasKey('durationMs', $report);

        // Passive sk_ts token issued 6 days ago MUST pass (8-day window for SpeedKit 7d TTL).
        $sixDaysAgo = time() - (6 * 86400);
        $tok = ChallengeService::createPassiveToken('comment', $sixDaysAgo);
        $eval = ChallengeService::evaluatePassive([ChallengeService::TS_FIELD => $tok], 'comment', 2, time());
        $this->assertSame(0, $eval['riskScore']);
        $this->assertSame([], $eval['reasons']);

        // Alert history + diagnostics + self-heal.
        AlertNotifier::recordHistory(
            ['topic' => 'test', 'title' => 'T'],
            ConfigManager::defaults(),
            ['webhookOk' => false, 'webhookMsg' => 'secret=abc123 failed', 'emailOk' => true, 'emailMsg' => 'ok'],
            $this->db
        );
        $diag = DiagnosticsService::inspect(ConfigManager::defaults(), $this->db);
        $this->assertNotEmpty($diag['items']);
        $this->assertStringNotContainsString('abc123', $diag['alertHistory'][0]['webhookMsg']);
        $this->assertStringContainsString('已', DiagnosticsService::selfHeal(ConfigManager::defaults(), $this->db));

        // CacheKit forced unavailable gracefully falls back to local RateLimiter shards.
        CacheKitBridge::setForcedUnavailable(true);
        $rl = RateLimiter::checkAndHit('v110-test', '127.0.0.1', 2, 60);
        $this->assertTrue($rl['allowed']);
    }

    public function testConfigExportBackupAndRollback(): void
    {
        $cfg = ConfigManager::defaults();
        $cfg['smtpPass'] = 'super-secret-pass';
        $exportedRedacted = ConfigManager::exportConfig($cfg, false);
        $this->assertIsArray($exportedRedacted['config']);
        $this->assertSame('', $exportedRedacted['config']['smtpPass']);

        $exportedFull = ConfigManager::exportConfig($cfg, true);
        $this->assertIsArray($exportedFull['config']);
        $this->assertSame('super-secret-pass', $exportedFull['config']['smtpPass']);

        ConfigManager::savePreviousBackup($cfg, $this->db);
        $restored = ConfigManager::readPreviousBackup($this->db);
        $this->assertIsArray($restored);
        $this->assertSame('super-secret-pass', $restored['smtpPass']);
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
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
