<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Tests;

use Typecho\Widget\Exception as WidgetException;
use TypechoPlugin\SecurityKit\Plugin;
use TypechoPlugin\SecurityKit\Service\AlertNotifier;
use TypechoPlugin\SecurityKit\Service\ChallengeService;
use TypechoPlugin\SecurityKit\Service\CommentGuard;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\HardeningService;
use TypechoPlugin\SecurityKit\Service\IntegrityScanner;
use TypechoPlugin\SecurityKit\Service\ScoreEvaluator;
use TypechoPlugin\SecurityKit\Tests\TestCase\TypechoSqliteTestCase;

final class HardeningUploadAndCommentTest extends TypechoSqliteTestCase
{
    public function testXmlRpcPreFilterBlocksPingbackMulticallAndXxe(): void
    {
        $this->assertTrue(HardeningService::evaluateXmlRpc('disable_all', '')['blocked']);
        $this->assertFalse(
            HardeningService::evaluateXmlRpc('allow', '<methodName>pingback.ping</methodName>')['blocked']
        );

        $pb = '<methodCall><methodName>pingback.ping</methodName></methodCall>';
        $this->assertTrue(HardeningService::evaluateXmlRpc('disable_pingback', $pb)['blocked']);

        // Numeric character entity & CDATA obfuscation MUST be decoded and blocked.
        $pbEntity = '<methodCall><methodName>&#112;ingback.ping</methodName></methodCall>';
        $this->assertTrue(HardeningService::evaluateXmlRpc('disable_pingback', $pbEntity)['blocked']);

        $mcCdata = '<methodCall><methodName><![CDATA[system.multicall]]></methodName></methodCall>';
        $this->assertTrue(HardeningService::evaluateXmlRpc('disable_pingback', $mcCdata)['blocked']);

        $mc = '<methodCall><methodName>system.multicall</methodName></methodCall>';
        $this->assertTrue(HardeningService::evaluateXmlRpc('disable_pingback', $mc)['blocked']);

        $malformed = '<methodCall><methodName>pingback';
        $this->assertTrue(HardeningService::evaluateXmlRpc('disable_pingback', $malformed)['blocked']);

        $xxe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><methodCall/>';
        $this->assertTrue(HardeningService::evaluateXmlRpc('disable_pingback', $xxe)['blocked']);

        $normal = '<methodCall><methodName>wp.getUsersBlogs</methodName></methodCall>';
        $this->assertFalse(HardeningService::evaluateXmlRpc('disable_pingback', $normal)['blocked']);
    }

    public function testUploadPreCheckBlocksExecutablesDoubleExtAndPolyglots(): void
    {
        $this->assertTrue(HardeningService::inspectSingleUpload('evil.php', '')['blocked']);
        $this->assertTrue(HardeningService::inspectSingleUpload('.user.ini', '')['blocked']);
        $this->assertTrue(HardeningService::inspectSingleUpload('shell.php.jpg', '')['blocked']);

        $fakePng = $this->sandboxDir . '/fake.png';
        file_put_contents($fakePng, '<?php echo 1; ?>');
        $this->assertTrue(HardeningService::inspectSingleUpload('fake.png', $fakePng)['blocked']);

        $polyPng = $this->sandboxDir . '/poly.png';
        file_put_contents($polyPng, "\x89PNG\r\n\x1A\n" . 'junk<?php system($_GET["c"]); ?>');
        $this->assertTrue(HardeningService::inspectSingleUpload('poly.png', $polyPng)['blocked']);

        $badSvg = $this->sandboxDir . '/xss.svg';
        file_put_contents($badSvg, '<svg><script>alert(1)</script></svg>');
        $this->assertTrue(HardeningService::inspectSingleUpload('xss.svg', $badSvg)['blocked']);

        $goodPng = $this->sandboxDir . '/good.png';
        file_put_contents($goodPng, "\x89PNG\r\n\x1A\n\x00\x00\x00\x0DIHDRclean");
        $this->assertFalse(HardeningService::inspectSingleUpload('good.png', $goodPng)['blocked']);
    }

    public function testCommentGuardModeratesSuspiciousAndRespectsFilterChaining(): void
    {
        $cfg = ConfigManager::defaults();
        $cfg['commentGuardMode'] = 'passive';
        $tsToken = ChallengeService::createPassiveToken('comment', time() - 10);

        $good = CommentGuard::evaluateComment(
            ['text' => '写得非常清晰，感谢分享！', 'author' => 'Alice', 'url' => ''],
            $cfg,
            '203.0.113.10',
            [ChallengeService::TS_FIELD => $tsToken, ChallengeService::HP_FIELD => ''],
            false,
            $this->db
        );
        $this->assertSame('allow', $good['action']);

        // Honeypot moves borderline comment to waiting rather than silently losing genuine text.
        $hp = CommentGuard::evaluateComment(
            ['text' => '普通测试评论', 'author' => 'Bob', 'url' => ''],
            $cfg,
            '203.0.113.11',
            [ChallengeService::TS_FIELD => $tsToken, ChallengeService::HP_FIELD => 'http://spam.invalid'],
            false,
            $this->db
        );
        $this->assertSame('moderated', $hp['action']);
        $this->assertSame('waiting', $hp['comment']['status']);

        // Cross-version filter chaining honors trailing $lastResult!
        $chained = Plugin::onCommentFilter(['text' => 'orig'], null, ['text' => 'modified-by-prev-plugin']);
        $this->assertSame('modified-by-prev-plugin', $chained['text']);

        // Turnstile outage fails safe to waiting; invalid token throws 403!
        $cfg['commentGuardMode'] = 'turnstile';
        $cfg['turnstileSecretKey'] = 'secret';
        $cfg['turnstileFailSafe'] = '1';
        $outage = CommentGuard::evaluateComment(
            ['text' => '云端故障时的正常评论', 'author' => 'Carol', 'url' => ''],
            $cfg,
            '203.0.113.12',
            [ChallengeService::TURNSTILE_FIELD => 'tok'],
            false,
            $this->db,
            null,
            static function (): array {
                return ['ok' => false, 'status' => 0, 'body' => ''];
            }
        );
        $this->assertSame('waiting', $outage['comment']['status']);

        $this->expectException(WidgetException::class);
        CommentGuard::evaluateComment(
            ['text' => 'missing token', 'author' => 'Dave', 'url' => ''],
            $cfg,
            '203.0.113.13',
            [],
            false,
            $this->db
        );
    }

    public function testIntegrityScannerAndScoreEvaluator(): void
    {
        @mkdir($this->webRootDir . '/var', 0755, true);
        @mkdir($this->webRootDir . '/usr/uploads', 0755, true);
        file_put_contents($this->webRootDir . '/index.php', '<?php echo "ok";');
        file_put_contents($this->webRootDir . '/var/Core.php', '<?php // v1');

        $base = IntegrityScanner::buildBaseline($this->db, $this->webRootDir);
        $this->assertSame(2, $base['fileCount']);

        // Modify core file, plant upload script & sensitive .env
        file_put_contents($this->webRootDir . '/var/Core.php', '<?php // modified');
        file_put_contents($this->webRootDir . '/usr/uploads/backdoor.php', '<?php ?>');
        file_put_contents($this->webRootDir . '/.env', 'SECRET=1');

        $report = IntegrityScanner::runScan($this->db, $this->webRootDir);
        $this->assertSame('critical', $report['status']);
        $cats = array_column($report['issues'], 'category');
        $this->assertContains('core_modified', $cats);
        $this->assertContains('upload_script', $cats);
        $this->assertContains('sensitive_file', $cats);

        $score = ScoreEvaluator::evaluate(ConfigManager::defaults(), 0, $this->db, $report, true);
        $this->assertGreaterThan(50, $score['score']);
        $this->assertLessThanOrEqual(100, $score['score']);

        $snippets = IntegrityScanner::generateHardeningSnippets();
        $this->assertStringContainsString('usr/uploads', $snippets['nginx']);
        $this->assertStringContainsString('RewriteRule', $snippets['apache']);
        $this->assertStringContainsString('path_regexp', $snippets['caddy']);
        $this->assertStringContainsString('allowOverride 255', $snippets['litehttpd']);
    }

    public function testAlertNotifierSsrfAndMimeHygiene(): void
    {
        $privateBlocked = AlertNotifier::validateOutboundUrl('http://127.0.0.1/hook', false, static function (): array {
            return ['127.0.0.1'];
        });
        $this->assertFalse($privateBlocked['ok']);

        $metaBlocked = AlertNotifier::validateOutboundUrl(
            'https://hook.example/alert',
            false,
            static function (): array {
                return ['169.254.169.254'];
            }
        );
        $this->assertFalse($metaBlocked['ok']);

        $ok = AlertNotifier::validateOutboundUrl('https://hook.example/alert', false, static function (): array {
            return ['93.184.216.34'];
        });
        $this->assertTrue($ok['ok']);
        $this->assertSame('93.184.216.34', $ok['pinnedIp']);

        $feishu = AlertNotifier::formatWebhookPayload('feishu', 'Alert', 'Body');
        $this->assertSame('text', $feishu['msg_type']);

        $mime = AlertNotifier::buildMimeMessage(
            "a@example.com\r\nBcc: evil@example.com",
            'b@example.com',
            'Subj',
            "line1\n.dotline"
        );
        $this->assertStringNotContainsString("\r\nBcc:", $mime);
        $this->assertStringContainsString("\r\n..dotline", $mime);
    }
}
