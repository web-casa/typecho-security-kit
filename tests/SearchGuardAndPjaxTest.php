<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Tests;

use Typecho\Config;
use Typecho\Request;
use Typecho\Router;
use Typecho\Router\Parser;
use Typecho\Widget;
use Typecho\Widget\Helper\Form;
use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\ChallengeService;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\LoginGuard;
use TypechoPlugin\SecurityKit\Service\RequestPipeline;
use TypechoPlugin\SecurityKit\Service\RouteInspector;
use TypechoPlugin\SecurityKit\Service\SearchGuard;
use TypechoPlugin\SecurityKit\Service\SettingsFormRenderer;
use TypechoPlugin\SecurityKit\Service\Support;
use TypechoPlugin\SecurityKit\Service\TotpService;
use TypechoPlugin\SecurityKit\Service\WafEngine;
use TypechoPlugin\SecurityKit\Tests\TestCase\TypechoSqliteTestCase;
use Widget\User;

final class SearchGuardAndPjaxTest extends TypechoSqliteTestCase
{
    public function testRouteInspectorDetectsAllSearchEntryPointsAndExcludesActions(): void
    {
        $rawRoutes = [
            'index' => ['url' => '/', 'widget' => '\Widget\Archive', 'action' => 'render'],
            'archive' => ['url' => '/blog/', 'widget' => '\Widget\Archive', 'action' => 'render'],
            'do' => ['url' => '/action/[action:alpha]', 'widget' => '\Widget\Action', 'action' => 'action'],
            'post' => ['url' => '/archives/[cid:digital]/', 'widget' => '\Widget\Archive', 'action' => 'render'],
            'category' => ['url' => '/category/[slug]/', 'widget' => '\Widget\Archive', 'action' => 'render'],
            'tag' => ['url' => '/tag/[slug]/', 'widget' => '\Widget\Archive', 'action' => 'render'],
            'search' => ['url' => '/search/[keywords]/', 'widget' => '\Widget\Archive', 'action' => 'render'],
            'search_page' => [
                'url' => '/search/[keywords]/[page:digital]/',
                'widget' => '\Widget\Archive',
                'action' => 'render'
            ],
            'feed' => ['url' => '/feed[feed:string:0]', 'widget' => '\Widget\Feed', 'action' => 'render'],
            'feedback' => [
                'url' => '[permalink:string]/[type:alpha]',
                'widget' => '\Widget\Feedback',
                'action' => 'action'
            ]
        ];
        $parsedRoutes = (new Parser($rawRoutes))->parse();
        Router::setRoutes($parsedRoutes);

        $savedServer = $_SERVER;
        try {
            $_GET = ['s' => 'Typecho 安全'];
            $_POST = [];
            $r1 = RouteInspector::inspectSearch($this->makeRequestForPath('/'));
            $this->assertTrue($r1['isSearch']);
            $this->assertFalse($r1['isFeedSearch']);
            $this->assertSame('param_s', $r1['source']);
            $this->assertSame('Typecho 安全', $r1['keywords']);

            $_GET = [];
            $_POST = ['s' => 'docker'];
            $r2 = RouteInspector::inspectSearch($this->makeRequestForPath('/'));
            $this->assertTrue($r2['isSearch']);
            $this->assertSame('param_s', $r2['source']);
            $this->assertSame('docker', $r2['keywords']);

            $_GET = ['s' => ['a']];
            $_POST = [];
            $rArr = RouteInspector::inspectSearch($this->makeRequestForPath('/'));
            $this->assertTrue($rArr['isSearch']);
            $this->assertFalse(SearchGuard::validateKeywords($rArr['keywords'], ConfigManager::defaults())['ok']);
            $_GET = [];

            foreach ([
                '/search/Typecho/',
                '/search/comment/',
                '/search/typecho/2/',
                '/index.php/search/%E5%AE%89%E5%85%A8/'
            ] as $p) {
                $req = $this->makeRequestForPath($p);
                $info = RouteInspector::inspect($req);
                $this->assertSame('search', $info['routeKey'], 'Misclassified route for: ' . $p);
                $res = RouteInspector::inspectSearch($req);
                $this->assertTrue($res['isSearch'], 'Failed to detect search route: ' . $p);
                $this->assertFalse($res['isFeedSearch']);
                $this->assertSame('route', $res['source']);
            }

            foreach (['/feed/search/php/', '/feed/rss/search/php/', '/feed/atom/search/php/2/'] as $fp) {
                $req = $this->makeRequestForPath($fp);
                $info = RouteInspector::inspect($req);
                $this->assertSame('feed', $info['routeKey'], 'Misclassified feed route for: ' . $fp);
                $res = RouteInspector::inspectSearch($req);
                $this->assertTrue($res['isSearch'], 'Failed to detect feed search: ' . $fp);
                $this->assertTrue($res['isFeedSearch']);
                $this->assertSame('feed_search', $res['source']);
            }

            $loginReq = $this->makeRequestForPath('/action/login');
            $this->assertSame('do', RouteInspector::inspect($loginReq)['routeKey']);
            $this->assertFalse(RouteInspector::inspectSearch($loginReq)['isSearch']);

            foreach (['/archives/1/comment', '/archives/1/trackback', '/archives/1/pingback'] as $fbPath) {
                $fbReq = $this->makeRequestForPath($fbPath);
                $this->assertSame(
                    'feedback',
                    RouteInspector::inspect($fbReq)['routeKey'],
                    'Expected feedback for: ' . $fbPath
                );
                $this->assertFalse(RouteInspector::inspectSearch($fbReq)['isSearch']);
            }

            $catReq = $this->makeRequestForPath('/category/news/');
            $this->assertSame('', RouteInspector::inspect($catReq)['routeKey']);
            $this->assertFalse(RouteInspector::inspectSearch($catReq)['isSearch']);

            $feedReq = $this->makeRequestForPath('/feed/');
            $this->assertSame('feed', RouteInspector::inspect($feedReq)['routeKey']);
            $this->assertFalse(RouteInspector::inspectSearch($feedReq)['isSearch']);
        } finally {
            $_SERVER = $savedServer;
            $_GET = [];
            $_POST = [];
        }
    }

    private function makeRequestForPath(string $pathInfo): Request
    {
        $_SERVER['REQUEST_URI'] = $pathInfo;
        $_SERVER['SCRIPT_NAME'] = '/index.php';
        unset($_SERVER['PATH_INFO']);

        return new Request();
    }

    public function testSearchKeywordValidationPassCookieFallbackAndScopeIsolation(): void
    {
        $cfg = ConfigManager::defaults();
        $this->assertTrue(SearchGuard::validateKeywords('Typecho 安全插件 2027', $cfg)['ok']);
        $this->assertFalse(SearchGuard::validateKeywords("abc\0def", $cfg)['ok']);
        $this->assertFalse(SearchGuard::validateKeywords(str_repeat('中', 65), $cfg)['ok']);
        $this->assertFalse(SearchGuard::validateKeywords('a b c d e f g h i', $cfg)['ok']);
        $this->assertFalse(SearchGuard::validateKeywords('a%b%c%d%e%f', $cfg)['ok']);

        $ip = '198.51.100.25';
        $ua = 'Mozilla/5.0 UnitTest';
        $passTok = SearchGuard::issuePassToken($ip, $ua, 1800, 1700000000);
        $this->assertTrue(SearchGuard::hasValidPassCookie(
            [Support::COOKIE_SEARCH_PASS => $passTok],
            $ip,
            $ua,
            1700000100
        ));
        $this->assertFalse(SearchGuard::hasValidPassCookie(
            [Support::COOKIE_SEARCH_PASS => $passTok],
            '203.0.113.9',
            $ua,
            1700000100
        ));
        $this->assertFalse(SearchGuard::hasValidPassCookie(
            [Support::COOKIE_SEARCH_PASS => $passTok],
            $ip,
            'OtherAgent',
            1700000100
        ));
        $this->assertFalse(SearchGuard::hasValidPassCookie(
            [Support::COOKIE_SEARCH_PASS => $passTok],
            $ip,
            $ua,
            1700002000
        ));

        $fb = SearchGuard::issuePowFallbackToken($ip, 1700000000);
        $this->assertTrue(SearchGuard::verifyPowFallbackToken($fb, $ip, 1700000100));
        $this->assertFalse(SearchGuard::verifyPowFallbackToken($fb, '203.0.113.99', 1700000100));
        $this->assertFalse(SearchGuard::verifyPowFallbackToken('1700000600.' . str_repeat('a', 32), $ip, 1700000100));

        // Cross-scope PoW replay rejected.
        $chal = ChallengeService::issuePowChallenge('comment', 5000, 300, 1700000000, null, 1234);
        $payload = base64_encode((string) json_encode([
            'algorithm' => $chal['algorithm'],
            'challenge' => $chal['challenge'],
            'number' => 1234,
            'salt' => $chal['salt'],
            'signature' => $chal['signature']
        ]));
        $cross = ChallengeService::verifyPowPayload($payload, 'search', $this->db, 1700000010);
        $this->assertFalse($cross['ok']);
        $this->assertSame('scope_mismatch', $cross['code']);

        $sChal = ChallengeService::issuePowChallenge('search', 5000, 300, 1700000000, null, 2345);
        $sPayload = base64_encode((string) json_encode([
            'algorithm' => $sChal['algorithm'],
            'challenge' => $sChal['challenge'],
            'number' => 2345,
            'salt' => $sChal['salt'],
            'signature' => $sChal['signature']
        ]));
        $this->assertTrue(ChallengeService::verifyPowPayload($sPayload, 'search', $this->db, 1700000010)['ok']);
        $this->assertFalse(ChallengeService::verifyPowPayload($sPayload, 'search', $this->db, 1700000011)['ok']);
    }

    public function testSearchGateAdaptiveGlobalPassRateAndWafNoAutoBanOverRealHttp(): void
    {
        $cfg = ConfigManager::defaults();
        $cfg['trustedProxies'] = '127.0.0.1';
        $cfg['wafMode'] = 'balanced';
        $cfg['autoBanHits'] = '6';
        $cfg['autoBanMinutes'] = '30';
        $cfg['searchGuardMode'] = 'adaptive';
        $cfg['searchAdaptiveFreeLimit'] = '3';
        $cfg['searchAdaptiveGlobalLimit'] = '20';
        $cfg['searchRateLimit'] = '15';
        $cfg['searchRateWindow'] = '60';
        ConfigManager::save($cfg, $this->db);

        $coreRef = getenv('TYPECHO_CORE_REF') ?: 'v1.3.0';
        $coreRoot = getenv('TYPECHO_ROOT') ?: dirname(__DIR__) . '/.cache/typecho-cores/' . $coreRef;
        $pluginRoot = dirname(__DIR__);
        $router = $this->createHttpRouterScript($coreRoot, $pluginRoot);

        $sock = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        $this->assertIsResource($sock, 'Failed to pick free port: ' . $errstr);
        $addr = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        $port = (int) substr($addr, strrpos($addr, ':') + 1);

        $desc = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w']
        ];
        $proc = proc_open([PHP_BINARY, '-S', '127.0.0.1:' . $port, $router], $desc, $pipes);
        $this->assertIsResource($proc);
        $base = 'http://127.0.0.1:' . $port;

        try {
            $ready = false;
            for ($i = 0; $i < 40; $i++) {
                $conn = @fsockopen('127.0.0.1', $port, $ce, $cs, 0.1);
                if (is_resource($conn)) {
                    fclose($conn);
                    $ready = true;
                    break;
                }
                usleep(50000);
            }
            $this->assertTrue($ready, 'Built-in HTTP server failed to start');

            // 1) Adaptive single-IP free quota: 1-3 allowed, 4th challenged (403 + noindex + no-store).
            foreach ([1 => '/search/Typecho/', 2 => '/search/php/', 3 => '/search/php/'] as $i => $path) {
                $r = $this->httpGet($base . $path, '198.51.100.10');
                $this->assertSame(200, $r['status'], "Free hit {$i} should return 200");
                $this->assertSame('ALLOWED', trim($r['body']));
            }
            $r4 = $this->httpGet($base . '/search/Typecho/', '198.51.100.10');
            $this->assertSame(403, $r4['status']);
            $this->assertSame('noindex, nofollow, noarchive', $r4['headers']['x-robots-tag'] ?? '');
            $this->assertStringContainsString('no-store', $r4['headers']['cache-control'] ?? '');
            $this->assertStringContainsString('sk-pow-search', $r4['body']);

            // 2) Valid pass cookie bypasses challenge, yet still enforces searchRateLimit (15/60s -> 429).
            $passTok = SearchGuard::issuePassToken('198.51.100.10', 'UA-Test', 1800);
            for ($i = 1; $i <= 12; $i++) {
                $rp = $this->httpGet($base . '/search/security/', '198.51.100.10', $passTok);
                $this->assertSame(200, $rp['status'], "Pass holder hit {$i} should return 200");
            }
            $rl = $this->httpGet($base . '/search/security/', '198.51.100.10', $passTok);
            $this->assertSame(429, $rl['status']);
            $this->assertSame('noindex, nofollow, noarchive', $rl['headers']['x-robots-tag'] ?? '');

            // 3) Global adaptive free quota (20/60s): 3 used + 17 distinct IPs = 20 -> 21st challenged!
            for ($i = 1; $i <= 17; $i++) {
                $rg = $this->httpGet($base . '/search/go/', '203.0.113.' . (10 + $i));
                $this->assertSame(200, $rg['status'], "Global free hit {$i} should return 200");
            }
            $rg21 = $this->httpGet($base . '/search/go/', '203.0.113.200');
            $this->assertSame(403, $rg21['status']);
            $this->assertStringContainsString('sk-pow-search', $rg21['body']);

            // 4) Feed search also goes through WAF & guard, and search WAF hits NEVER auto-ban.
            for ($i = 1; $i <= 8; $i++) {
                $rw = $this->httpGet($base . '/?s=1%20UNION%20SELECT%201', '192.0.2.50');
                $this->assertSame(403, $rw['status']);
                $this->assertStringContainsString('SQLI-001', $rw['body']);
            }
            $searchBans = $this->db->fetchAll(
                $this->db->select('ip_cidr')->from('table.securitykit_bans')->where('ip_cidr = ?', '192.0.2.50')
            );
            $this->assertSame([], $searchBans);

            // Feed search WAF hit blocked (403) without auto-ban (XSS-001 inspects URI).
            $rfw = $this->httpGet($base . '/feed/search/%3Cscript%3Ealert(1)%3C%2Fscript%3E/', '192.0.2.51');
            $this->assertSame(403, $rfw['status']);
            $this->assertStringContainsString('XSS-001', $rfw['body']);

            // Non-search path auto-bans after 6 WAF hits.
            for ($i = 1; $i <= 6; $i++) {
                $rn = $this->httpGet($base . '/?q=1%20UNION%20SELECT%201', '192.0.2.60');
                $this->assertSame(403, $rn['status']);
            }
            $normalBans = $this->db->fetchAll(
                $this->db->select('ip_cidr')->from('table.securitykit_bans')->where('ip_cidr = ?', '192.0.2.60')
            );
            $this->assertCount(1, $normalBans);
        } finally {
            proc_terminate($proc);
            foreach ($pipes as $p) {
                if (is_resource($p)) {
                    fclose($p);
                }
            }
            proc_close($proc);
        }
    }

    public function testArchiveFooterEmitsIdempotentPjaxLoaderOnListingAndSinglePages(): void
    {
        $fakeListing = new \stdClass();
        RequestPipeline::onArchiveBeforeRender($fakeListing);
        ob_start();
        RequestPipeline::onArchiveFooter($fakeListing);
        $html = (string) ob_get_clean();

        $this->assertStringContainsString('data-no-delay="1"', $html);
        $this->assertStringContainsString('pjax:complete', $html);
        $this->assertStringContainsString('swup:contentReplaced', $html);
        $this->assertStringContainsString('astro:page-load', $html);
        $this->assertStringContainsString('MutationObserver', $html);
        $this->assertStringContainsString('window.__skBindPow', $html);
        $this->assertStringContainsString('window.jQuery', $html);
        $this->assertStringContainsString('data-sk-mounted', $html);

        $req = Request::getInstance();
        $req->beginSandbox(new Config(['s' => 'test']));
        $req->endSandbox();
    }

    public function testPauseAndBypassNeverLockOut2faAndAllowPhysicalReset(): void
    {
        $uid = $this->seedUser('admin2fa', 'Pass!123456');
        $secret = TotpService::generateSecret();
        $enabled = TotpService::enableForUser($uid, $secret, $this->db);
        $this->assertTrue($enabled['ok']);
        $this->assertTrue(TotpService::isEnabledForUser($uid, $this->db));

        $user = User::alloc();
        $user->simpleLogin($uid, false, 0);

        // 1) Plugin paused (enabled=0): onUserLoginSucceed must NOT throw 403 self-lockout.
        $cfg = ConfigManager::defaults();
        $cfg['enabled'] = '0';
        ConfigManager::save($cfg, $this->db);
        Widget::destroy();
        RequestPipeline::onUserLoginSucceed($user, 'admin2fa');

        // 2) Physical 2FA reset file must still be consumed in onAdminBegin even when enabled=0.
        $resetFile = $this->webRootDir . '/.securitykit-reset-2fa';
        file_put_contents($resetFile, 'admin2fa');
        RequestPipeline::onAdminBegin();
        $this->assertFalse(file_exists($resetFile));
        $this->assertFalse(TotpService::isEnabledForUser($uid, $this->db));

        // 3) Re-enable 2FA and enable rescue bypass file: onUserLoginSucceed must NOT throw 403.
        $this->assertTrue(TotpService::enableForUser($uid, $secret, $this->db)['ok']);
        $cfg['enabled'] = '1';
        ConfigManager::save($cfg, $this->db);
        Widget::destroy();
        $bypassFile = $this->webRootDir . '/.securitykit-bypass';
        file_put_contents($bypassFile, (string) (time() + 600));
        try {
            $this->assertTrue(Support::isBypassed());
            RequestPipeline::onUserLoginSucceed($user, 'admin2fa');
        } finally {
            @unlink($bypassFile);
        }
    }

    public function testWafSlidingWindowBlocksPaddingOversizedAndRedactsSensitiveSnippets(): void
    {
        $cfg = ConfigManager::defaults();
        $cfg['wafMode'] = 'balanced';

        // 20KB leading padding (past old 16KB cap) and 70KB (past 64KB single window).
        $hit20 = WafEngine::inspectRequest(
            $cfg,
            '/',
            [],
            ['text' => str_repeat('A', 20000) . '<script>alert(1)</script>']
        );
        $this->assertIsArray($hit20);
        $this->assertSame('XSS-001', $hit20['ruleId']);

        $hit70 = WafEngine::inspectRequest(
            $cfg,
            '/',
            [],
            ['text' => str_repeat('B', 70000) . '<script>alert(1)</script>']
        );
        $this->assertIsArray($hit70);
        $this->assertSame('XSS-001', $hit70['ruleId']);

        // > 1MB field triggers PROTO-001.
        $hitHuge = WafEngine::inspectRequest($cfg, '/', [], ['blob' => str_repeat('C', 1100000)]);
        $this->assertIsArray($hitHuge);
        $this->assertSame('PROTO-001', $hitHuge['ruleId']);

        // > 256 fields triggers PROTO-001.
        $many = [];
        for ($i = 0; $i < 260; $i++) {
            $many['k' . $i] = 'ok';
        }
        $hitMany = WafEngine::inspectRequest($cfg, '/', [], $many);
        $this->assertIsArray($hitMany);
        $this->assertSame('PROTO-001', $hitMany['ruleId']);

        // Sensitive parameter snippet must be redacted both in WafEngine and AuditLogger.
        $pwHit = WafEngine::inspectRequest($cfg, '/action/login', [], ['password' => "' UNION SELECT 1 --"]);
        $this->assertIsArray($pwHit);
        $this->assertSame('[REDACTED]', $pwHit['snippet']);
        AuditLogger::log(
            'waf',
            'warning',
            'blocked',
            'test',
            '198.51.100.1',
            $pwHit['ruleId'],
            'POST',
            '/action/login',
            '',
            ['target' => 'body.password', 'snippet' => "' UNION SELECT 1 --"],
            $cfg,
            $this->db
        );
        $row = $this->db->fetchRow(
            $this->db
                ->select('context_json')
                ->from('table.securitykit_events')
                ->where('rule_id = ?', $pwHit['ruleId'])
                ->limit(1)
        );
        $this->assertIsArray($row);
        $this->assertStringNotContainsString('UNION', (string) ($row['context_json'] ?? ''));
        $this->assertStringContainsString('[REDACTED]', (string) ($row['context_json'] ?? ''));
    }

    public function testReviewHardeningSettingsUrlsGateFailClosedLoginDedupRedactAndPrivateDir(): void
    {
        // P2-1: SettingsFormRenderer top tabs must emit valid absolute URLs (never href="#").
        $form = new Form('/action/plugins-edit', Form::POST_METHOD);
        SettingsFormRenderer::render($form);
        ob_start();
        $form->render();
        $formHtml = (string) ob_get_clean();
        $this->assertStringNotContainsString('href="#"', $formHtml);
        $this->assertStringContainsString('options-plugin.php?config=SecurityKit', $formHtml);

        // P2-3: Duplicate login failure hook within the same request only logs once.
        $cfg = ConfigManager::defaults();
        $cfg['enabled'] = '1';
        $cfg['loginProtection'] = '1';
        ConfigManager::save($cfg, $this->db);
        Widget::destroy();
        LoginGuard::resetRequestFlag();
        RequestPipeline::onUserLoginFail(null, 'ghostuser');
        RequestPipeline::onUserLoginFail(null, 'ghostuser');
        $failRows = $this->db->fetchAll(
            $this->db->select('id')->from('table.securitykit_events')->where('rule_id = ?', 'LOGIN-FAIL')
        );
        $this->assertCount(1, $failRows);

        // P2-6: Empty hideAdminSecret fails closed when hideAdminEnabled=1.
        $gateCfg = ConfigManager::defaults();
        $gateCfg['hideAdminEnabled'] = '1';
        $gateCfg['hideAdminSecret'] = '';
        $this->assertFalse(LoginGuard::hasValidGateCookie($gateCfg));

        // P2-7: System directory rejected by ConfigManager::validate().
        $dirCfg = ConfigManager::defaults();
        $dirCfg['customPrivateDir'] = '/tmp';
        $dirErrors = ConfigManager::validate($dirCfg);
        $this->assertNotEmpty($dirErrors);

        // P2-8: redactSecretText handles JSON quoted secrets and common API key prefixes.
        $redJson = Support::redactSecretText('{"smtpPass":"SuperSecret99","turnstileSecretKey":"0x4AAAA"}');
        $this->assertStringNotContainsString('SuperSecret99', $redJson);
        $this->assertStringNotContainsString('0x4AAAA', $redJson);
        $redTok = Support::redactSecretText('err sk-1234567890abcdefghijklmnop AKIAIOSFODNN7EXAMPLE');
        $this->assertStringNotContainsString('sk-1234567890abcdefghijklmnop', $redTok);
        $this->assertStringNotContainsString('AKIAIOSFODNN7EXAMPLE', $redTok);

        // P2-4: Pending 2FA token from a different IP is rejected & invalidated via PublicAction.
        $uid = $this->seedUser('ipcheck', 'Pass!123456');
        $pendingTok = LoginGuard::createPending2fa(
            $uid,
            false,
            'https://example.com/admin/',
            '198.51.100.1',
            $this->db
        );
        $cfg['trustedProxies'] = '127.0.0.1';
        ConfigManager::save($cfg, $this->db);
        $coreRef = getenv('TYPECHO_CORE_REF') ?: 'v1.3.0';
        $coreRoot = getenv('TYPECHO_ROOT') ?: dirname(__DIR__) . '/.cache/typecho-cores/' . $coreRef;
        $pluginRoot = dirname(__DIR__);
        $router = $this->createHttpRouterScript($coreRoot, $pluginRoot, true);
        $sock = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        $this->assertIsResource($sock);
        $addr = (string) stream_socket_get_name($sock, false);
        fclose($sock);
        $port = (int) substr($addr, strrpos($addr, ':') + 1);
        $desc = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = proc_open([PHP_BINARY, '-S', '127.0.0.1:' . $port, $router], $desc, $pipes);
        $this->assertIsResource($proc);
        try {
            for ($i = 0; $i < 40; $i++) {
                $conn = @fsockopen('127.0.0.1', $port, $ce, $cs, 0.1);
                if (is_resource($conn)) {
                    fclose($conn);
                    break;
                }
                usleep(50000);
            }
            $ctx = stream_context_create([
                'http' => [
                    'method' => 'GET',
                    'header' =>
                        "X-Forwarded-For: 203.0.113.88\r\n"
                            . 'Cookie: '
                            . Support::COOKIE_PENDING_2FA
                            . '='
                            . $pendingTok
                            . "\r\n"
                            . "Connection: close\r\n",
                    'ignore_errors' => true,
                    'follow_location' => 0,
                    'timeout' => 5
                ]
            ]);
            $body = (string) @file_get_contents(
                'http://127.0.0.1:' . $port . '/action/securitykit-public?do=2fa',
                false,
                $ctx
            );
            $this->assertStringContainsString('网络环境发生变化', $body);
            $this->assertNull(LoginGuard::getPending2fa($pendingTok, $this->db));
        } finally {
            proc_terminate($proc);
            foreach ($pipes as $p) {
                if (is_resource($p)) {
                    fclose($p);
                }
            }
            proc_close($proc);
        }
    }

    /**
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    private function httpGet(string $url, string $clientIp, string $passCookie = ''): array
    {
        $headers = [
            'X-Forwarded-For: ' . $clientIp,
            'User-Agent: UA-Test',
            'Connection: close'
        ];
        if ($passCookie !== '') {
            $headers[] = 'Cookie: ' . Support::COOKIE_SEARCH_PASS . '=' . $passCookie;
        }
        $ctx = stream_context_create([
            'http' => [
                'method' => 'GET',
                'header' => implode("\r\n", $headers) . "\r\n",
                'ignore_errors' => true,
                'follow_location' => 0,
                'timeout' => 5
            ]
        ]);
        $body = (string) @file_get_contents($url, false, $ctx);
        $respHeaders = [];
        $status = 0;
        $rawHdrs = $http_response_header ?? [];
        foreach ($rawHdrs as $line) {
            if (preg_match('/^HTTP\/\S+\s+(\d{3})/', $line, $m) === 1) {
                $status = (int) $m[1];
                continue;
            }
            $pos = strpos($line, ':');
            if ($pos !== false) {
                $respHeaders[strtolower(trim(substr($line, 0, $pos)))] = trim(substr($line, $pos + 1));
            }
        }

        return ['status' => $status, 'headers' => $respHeaders, 'body' => $body];
    }

    private function createHttpRouterScript(
        string $coreRoot,
        string $pluginRoot,
        bool $dispatchPublicAction = false
    ): string {
        $path = $this->sandboxDir . ($dispatchPublicAction ? '/http-public-router.php' : '/http-search-router.php');
        $dbPath = $this->getDbFilePath();
        $tail = $dispatchPublicAction
            ? "\\TypechoPlugin\\SecurityKit\\PublicAction::alloc()->action();\n"
            : "\\TypechoPlugin\\SecurityKit\\Service\\RequestPipeline::onFrontendBegin();\n"
            . "http_response_code(200);\n"
            . "header('Content-Type: text/plain; charset=UTF-8');\n"
            . "echo 'ALLOWED';\n";
        $code =
            "<?php\n"
            . "declare(strict_types=1);\n"
            . 'define(\'__TYPECHO_ROOT_DIR__\', '
            . var_export($coreRoot, true)
            . ");\n"
            . "define('__TYPECHO_PLUGIN_DIR__', '/usr/plugins');\n"
            . "define('__TYPECHO_THEME_DIR__', '/usr/themes');\n"
            . "define('__TYPECHO_ADMIN_DIR__', '/admin/');\n"
            . 'require '
            . var_export($coreRoot . '/var/Typecho/Common.php', true)
            . ";\n"
            . 'spl_autoload_register(static function (string $class): void {'
            . ' $prefix = \'TypechoPlugin\\\\SecurityKit\\\\\';'
            . ' if (strpos($class, $prefix) === 0) {'
            . ' $f = '
            . var_export($pluginRoot . '/', true)
            . ' . str_replace(\'\\\\\', \'/\', substr($class, strlen($prefix))) . \'.php\';'
            . ' if (is_file($f)) { require $f; } return;'
            . ' }'
            . ' $f = '
            . var_export($coreRoot . '/var/', true)
            . ' . str_replace([\'\\\\\', \'_\'], \'/\', ltrim($class, \'\\\\\')) . \'.php\';'
            . ' if (is_file($f)) { require $f; }'
            . "});\n"
            . "\\Typecho\\Common::init();\n"
            . "\$db = new \\Typecho\\Db('Pdo_SQLite', 'typecho_');\n"
            . '$db->addServer([\'file\' => '
            . var_export($dbPath, true)
            . "], \\Typecho\\Db::READ | \\Typecho\\Db::WRITE);\n"
            . "\\Typecho\\Db::set(\$db);\n"
            . "\\Typecho\\Widget::destroy();\n"
            . "\\Widget\\Options::alloc();\n"
            . "\\Typecho\\Router::setRoutes((new \\Typecho\\Router\\Parser([\n"
            . " 'index' => ['url' => '/', 'widget' => '\\Widget\\Archive', 'action' => 'render'],\n"
            . " 'do' => ['url' => '/action/[action:alpha]', 'widget' => '\\Widget\\Action', 'action' => 'action'],\n"
            . " 'search' => ['url' => '/search/[keywords]/', 'widget' => '\\Widget\\Archive', 'action' => 'render'],\n"
            . " 'search_page' => ['url' => '/search/[keywords]/[page:digital]/', 'widget' => '\\Widget\\Archive', 'action' => 'render'],\n"
            . " 'feed' => ['url' => '/feed[feed:string:0]', 'widget' => '\\Widget\\Feed', 'action' => 'render'],\n"
            . " 'feedback' => ['url' => '[permalink:string]/[type:alpha]', 'widget' => '\\Widget\\Feedback', 'action' => 'action']\n"
            . "]))->parse());\n"
            . '\\TypechoPlugin\\SecurityKit\\Service\\Support::setRootDirOverride('
            . var_export($this->webRootDir, true)
            . ");\n"
            . '\\TypechoPlugin\\SecurityKit\\Service\\Support::setBaseDirOverride('
            . var_export($this->privateDir, true)
            . ");\n"
            . "\$uri = isset(\$_SERVER['REQUEST_URI']) && is_string(\$_SERVER['REQUEST_URI']) ? \$_SERVER['REQUEST_URI'] : '/';\n"
            . "\$qPos = strpos(\$uri, '?');\n"
            . "\$_SERVER['PATH_INFO'] = \$qPos !== false ? substr(\$uri, 0, \$qPos) : \$uri;\n"
            . $tail;
        file_put_contents($path, $code);

        return $path;
    }
}
