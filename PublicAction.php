<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit;

use Typecho\Common;
use TypechoPlugin\SecurityKit\Service\AlertNotifier;
use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\ChallengeService;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\IpResolver;
use TypechoPlugin\SecurityKit\Service\LoginGuard;
use TypechoPlugin\SecurityKit\Service\RateLimiter;
use TypechoPlugin\SecurityKit\Service\SearchGuard;
use TypechoPlugin\SecurityKit\Service\Support;
use TypechoPlugin\SecurityKit\Service\TotpService;
use Widget\ActionInterface;
use Widget\Base;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Public unprivileged endpoints:
 *  - GET  ?do=challenge&scope=login|comment : ALTCHA v1 local SHA-256 PoW challenge issuance (rate-limited, no-store)
 *  - GET  ?do=2fa                           : Standalone TOTP/recovery verification screen
 *  - POST ?do=2fa                           : Atomic TOTP/recovery verification & final Typecho session commit
 */
final class PublicAction extends Base implements ActionInterface
{
    public function execute(): void
    {
        // ActionInterface dispatches via action().
    }

    public function action(): void
    {
        $rawOp = $this->request->get('do');
        $op = is_string($rawOp) ? $rawOp : '';

        switch ($op) {
            case 'challenge':
                $this->handleChallenge();
                break;
            case 'search_verify':
                $this->handleSearchVerify();
                break;
            case '2fa':
                $this->handleTwoFactor();
                break;
            default:
                Support::emitStatusAndExit(
                    404,
                    Support::renderBlockPage(404, '接口不存在', '请求的公开端点不存在。'),
                    'text/html',
                    ['Cache-Control' => 'no-store']
                );
                break;
        }
    }

    private function handleChallenge(): void
    {
        $cfg = ConfigManager::load($this->options);
        $ip = IpResolver::resolve($cfg)['ip'];
        $limit = max(5, (int) ($cfg['challengeRateLimit'] ?? 30));
        $window = max(10, (int) ($cfg['challengeRateWindow'] ?? 60));
        $rate = RateLimiter::checkAndHit('challenge', $ip, $limit, $window);
        if (!$rate['degraded'] && !$rate['allowed']) {
            Support::emitStatusAndExit(
                429,
                Support::jsonEncode(['error' => 'rate_limited', 'retryAfter' => $rate['retryAfter']]),
                'application/json',
                [
                    'Retry-After' => (string) max(1, $rate['retryAfter']),
                    'Cache-Control' => 'no-store, no-cache, must-revalidate'
                ]
            );
        }

        $rawScope = $this->request->get('scope');
        if ($rawScope === 'login') {
            $scope = 'login';
            $maxKey = 'loginPowMaxNumber';
            $defaultMax = 35000;
        } elseif ($rawScope === 'search') {
            $scope = 'search';
            $maxKey = 'searchPowMaxNumber';
            $defaultMax = 25000;
        } else {
            $scope = 'comment';
            $maxKey = 'commentPowMaxNumber';
            $defaultMax = 25000;
        }
        $maxNumber = (int) ($cfg[$maxKey] ?? $defaultMax);

        // Adaptive difficulty bump for IPs that already hit recent failures on login.
        if ($scope === 'login') {
            $lock = LoginGuard::checkLockout($ip, '', $this->db);
            if ($lock['locked']) {
                $maxNumber = min(300000, $maxNumber * 3);
            }
        }

        $challenge = ChallengeService::issuePowChallenge($scope, $maxNumber, 300, null, $this->options);
        $json = Support::jsonEncode($challenge);

        if (PHP_SAPI !== 'cli') {
            if (ob_get_level() > 0) {
                @ob_clean();
            }
            if (!headers_sent()) {
                header('Content-Type: application/json; charset=UTF-8', true);
                header('Cache-Control: no-store, no-cache, must-revalidate', true);
                header('Pragma: no-cache', true);
            }
        }
        $this->response->setStatus(200)->setCharset('UTF-8')->throwContent($json, 'application/json');
    }

    private function handleTwoFactor(): void
    {
        $cfg = ConfigManager::load($this->options);
        $ip = IpResolver::resolve($cfg)['ip'];
        $method = strtoupper(
            isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
                ? $_SERVER['REQUEST_METHOD']
                : 'GET'
        );
        $cookiePath = Support::cookiePath($this->options, $this->db);
        $isHttps = Support::isHttps(null, $cfg);
        $trustedSite = Support::trustedSiteUrl($this->options, $this->db);
        $siteBase = $trustedSite !== '' ? $trustedSite : (string) $this->options->siteUrl;
        $adminDir =
            '/'
            . trim(defined('__TYPECHO_ADMIN_DIR__') ? (string) constant('__TYPECHO_ADMIN_DIR__') : '/admin/', '/')
            . '/';
        $trustedAdmin = $trustedSite !== '' ? $trustedSite . $adminDir : (string) $this->options->adminUrl;
        $loginUrl = Common::url('login.php', $trustedAdmin);

        $pendingToken = isset($_COOKIE[Support::COOKIE_PENDING_2FA]) && is_string($_COOKIE[Support::COOKIE_PENDING_2FA])
            ? $_COOKIE[Support::COOKIE_PENDING_2FA]
            : '';
        $pending = $pendingToken !== '' ? LoginGuard::getPending2fa($pendingToken, $this->db) : null;
        if (!is_array($pending)) {
            Support::deleteCookie(Support::COOKIE_PENDING_2FA, $cookiePath, $isHttps);
            Support::emitStatusAndExit(
                403,
                self::render2faPage(
                    '两步验证会话已过期，请返回登录页重新输入账号和密码。',
                    $loginUrl,
                    '',
                    false,
                    $isHttps
                ),
                'text/html',
                ['Cache-Control' => 'no-store', 'Referrer-Policy' => 'no-referrer']
            );

            return;
        }

        if ($pending['ip'] !== '' && $pending['ip'] !== $ip) {
            LoginGuard::consumePending2fa($pendingToken, $this->db);
            Support::deleteCookie(Support::COOKIE_PENDING_2FA, $cookiePath, $isHttps);
            AuditLogger::log(
                'login',
                'warning',
                'blocked',
                '两步验证期间来源 IP 发生变化，会话已作废',
                $ip,
                '2FA-IP-MISMATCH',
                $method,
                '/action/' . Plugin::ACTION_PUBLIC,
                'uid:' . $pending['uid'],
                ['expectedIp' => $pending['ip']],
                $cfg,
                $this->db
            );
            Support::emitStatusAndExit(
                403,
                self::render2faPage(
                    '检测到登录网络环境发生变化，两步验证会话已作废，请重新登录。',
                    $loginUrl,
                    '',
                    false,
                    $isHttps
                ),
                'text/html',
                ['Cache-Control' => 'no-store', 'Referrer-Policy' => 'no-referrer']
            );

            return;
        }

        if ($method !== 'POST') {
            $csrf = hash_hmac('sha256', '2fa_csrf|' . $pendingToken, Support::deriveKey('2fa_form', $this->options));
            Support::emitStatusAndExit(200, self::render2faPage('', $loginUrl, $csrf, true, $isHttps), 'text/html', [
                'Cache-Control' => 'no-store, no-cache, must-revalidate',
                'Referrer-Policy' => 'no-referrer'
            ]);
        }

        // Strict rate limit for 6-digit TOTP attempts (per IP+UID and account-wide UID cap).
        $rate = RateLimiter::checkAndHit('2fa', $ip . '|' . $pending['uid'], 8, 300);
        $uidRate = RateLimiter::checkAndHit('2fa_uid', 'uid:' . $pending['uid'], 15, 300);
        if (!$rate['degraded'] && !$rate['allowed'] || !$uidRate['degraded'] && !$uidRate['allowed']) {
            $retryAfter = max(
                1,
                !$rate['degraded'] && !$rate['allowed'] ? $rate['retryAfter'] : $uidRate['retryAfter']
            );
            Support::emitStatusAndExit(
                429,
                Support::renderBlockPage(
                    429,
                    '两步验证尝试过于频繁',
                    '请等待 ' . $retryAfter . ' 秒后再试。',
                    '2FA-RATE'
                ),
                'text/html',
                ['Retry-After' => (string) $retryAfter, 'Cache-Control' => 'no-store']
            );
        }

        $expectedCsrf = hash_hmac(
            'sha256',
            '2fa_csrf|' . $pendingToken,
            Support::deriveKey('2fa_form', $this->options)
        );
        $gotCsrf = isset($_POST['sk_csrf']) && is_string($_POST['sk_csrf']) ? $_POST['sk_csrf'] : '';
        if ($gotCsrf === '' || !hash_equals($expectedCsrf, $gotCsrf)) {
            Support::emitStatusAndExit(
                403,
                self::render2faPage('表单安全校验失败，请重新提交。', $loginUrl, $expectedCsrf, true, $isHttps),
                'text/html',
                ['Cache-Control' => 'no-store', 'Referrer-Policy' => 'no-referrer']
            );
        }

        $code = isset($_POST['totp_code']) && is_string($_POST['totp_code']) ? $_POST['totp_code'] : '';
        $verify = TotpService::verifyAndConsume($pending['uid'], $code, $this->db, $this->options);
        if (!$verify['ok']) {
            AuditLogger::log(
                'login',
                'warning',
                'blocked',
                '2FA 动态码校验失败：' . $verify['message'],
                $ip,
                '2FA-FAIL',
                'POST',
                '',
                'uid:' . $pending['uid'],
                [],
                $cfg,
                $this->db
            );
            Support::emitStatusAndExit(
                403,
                self::render2faPage($verify['message'], $loginUrl, $expectedCsrf, true, $isHttps),
                'text/html',
                ['Cache-Control' => 'no-store', 'Referrer-Policy' => 'no-referrer']
            );
        }

        // Atomically consume pending token so concurrent requests cannot double-login.
        if (!LoginGuard::consumePending2fa($pendingToken, $this->db)) {
            Support::deleteCookie(Support::COOKIE_PENDING_2FA, $cookiePath, $isHttps);
            Support::emitStatusAndExit(
                403,
                self::render2faPage('验证会话已被使用，请重新登录。', $loginUrl, '', false, $isHttps),
                'text/html',
                ['Cache-Control' => 'no-store']
            );
        }

        Support::deleteCookie(Support::COOKIE_PENDING_2FA, $cookiePath, $isHttps);

        // Issue 30-day trusted device cookie strictly over HTTPS when opted in.
        $trustDevice = isset($_POST['trust_device']) && (string) $_POST['trust_device'] === '1';
        if ($trustDevice && $isHttps && !$verify['usedRecovery']) {
            $ua = isset($_SERVER['HTTP_USER_AGENT']) && is_string($_SERVER['HTTP_USER_AGENT'])
                ? $_SERVER['HTTP_USER_AGENT']
                : '';
            $deviceToken = TotpService::issueTrustedDevice($pending['uid'], $this->db, null, $ip, $ua);
            Support::setCookie(
                Support::COOKIE_TRUSTED_DEVICE,
                $deviceToken,
                time() + 2592000,
                $cookiePath,
                true,
                'Lax',
                true
            );
        }

        if ($verify['usedRecovery']) {
            AlertNotifier::notifyIfEligible(
                'totp',
                '使用了两步验证恢复码登录',
                'UID: ' . $pending['uid'] . '，来源 IP: ' . $ip,
                $cfg,
                [],
                $this->db
            );
        }
        AuditLogger::log(
            'login',
            'info',
            'logged',
            $verify['usedRecovery'] ? '通过恢复码完成 2FA 登录' : '通过 TOTP 完成 2FA 登录',
            $ip,
            '2FA-OK',
            'POST',
            '',
            'uid:' . $pending['uid'],
            [],
            $cfg,
            $this->db
        );

        // Commit the REAL Typecho session strictly AFTER both factors succeeded!
        Plugin::mark2faVerifiedForRequest($pending['uid']);
        $expire = $pending['remember'] ? 30 * 24 * 3600 : 0;
        $this->user->simpleLogin($pending['uid'], false, $expire);

        $target = LoginGuard::isSafeRedirect($pending['referer'], $siteBase, $trustedAdmin)
            ? $pending['referer']
            : $trustedAdmin;
        $this->response->redirect($target);
    }

    private function handleSearchVerify(): void
    {
        $cfg = ConfigManager::load($this->options);
        $ip = IpResolver::resolve($cfg)['ip'];
        $ua = isset($_SERVER['HTTP_USER_AGENT']) && is_string($_SERVER['HTTP_USER_AGENT'])
            ? $_SERVER['HTTP_USER_AGENT']
            : '';
        $method = strtoupper(
            isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
                ? $_SERVER['REQUEST_METHOD']
                : 'GET'
        );

        $trustedSite = Support::trustedSiteUrl($this->options, $this->db);
        $siteBase = $trustedSite !== '' ? $trustedSite : (string) $this->options->siteUrl;
        $adminDir =
            '/'
            . trim(defined('__TYPECHO_ADMIN_DIR__') ? (string) constant('__TYPECHO_ADMIN_DIR__') : '/admin/', '/')
            . '/';
        $trustedAdmin = $trustedSite !== '' ? $trustedSite . $adminDir : (string) $this->options->adminUrl;
        $trustedIndex = $trustedSite !== ''
            ? $trustedSite . ((int) $this->options->rewrite === 1 ? '/' : '/index.php/')
            : (string) $this->options->index;

        if ($method !== 'POST') {
            Support::emitRedirectAndExit($siteBase !== '' ? $siteBase : '/', 302);
        }

        $rate = RateLimiter::checkAndHit('search_verify', $ip, 20, 60);
        if (!$rate['degraded'] && !$rate['allowed']) {
            Support::emitStatusAndExit(
                429,
                Support::renderBlockPage(
                    429,
                    '搜索校验过于频繁',
                    '请等待 ' . max(1, $rate['retryAfter']) . ' 秒后再试。',
                    'SEARCH-VERIFY-RATE'
                ),
                'text/html',
                SearchGuard::noindexHeaders(max(1, $rate['retryAfter']))
            );
        }

        $rawReturnTo = isset($_POST[SearchGuard::RETURN_TO_FIELD]) && is_string($_POST[SearchGuard::RETURN_TO_FIELD])
            ? Support::trim($_POST[SearchGuard::RETURN_TO_FIELD])
            : '';
        $safeTarget = LoginGuard::isSafeRedirect($rawReturnTo, $siteBase, $trustedAdmin)
            ? $rawReturnTo
            : ($siteBase !== '' ? $siteBase : '/');

        $verifyUrl = Common::url('action/' . Plugin::ACTION_PUBLIC . '?do=search_verify', $trustedIndex);
        $chalUrl = Common::url('action/' . Plugin::ACTION_PUBLIC . '?do=challenge&scope=search', $trustedIndex);

        $passive = ChallengeService::evaluatePassive($_POST, 'search', 0, null, $this->options);
        if (in_array('honeypot_filled', $passive['reasons'], true)) {
            $html = SearchGuard::renderChallengePage(
                $safeTarget,
                '',
                $cfg,
                $verifyUrl,
                $chalUrl,
                '安全校验未通过，请刷新后重试。',
                '',
                $this->options
            );
            Support::emitStatusAndExit(403, $html, 'text/html', SearchGuard::noindexHeaders());
        }

        $mode = (string) ($cfg['searchGuardMode'] ?? 'adaptive');
        $siteKey = Support::trim((string) ($cfg['turnstileSiteKey'] ?? ''));
        $secretKey = Support::trim((string) ($cfg['turnstileSecretKey'] ?? ''));
        $fallbackTok = isset($_POST[SearchGuard::FALLBACK_FIELD]) && is_string($_POST[SearchGuard::FALLBACK_FIELD])
            ? $_POST[SearchGuard::FALLBACK_FIELD]
            : '';
        $hasValidFallback =
            $fallbackTok !== '' && SearchGuard::verifyPowFallbackToken($fallbackTok, $ip, null, $this->options);

        $useTurnstile = $mode === 'turnstile' && $siteKey !== '' && $secretKey !== '' && !$hasValidFallback;
        if ($useTurnstile) {
            $token = isset($_POST[ChallengeService::TURNSTILE_FIELD])
            && is_string($_POST[ChallengeService::TURNSTILE_FIELD])
                ? $_POST[ChallengeService::TURNSTILE_FIELD]
                : '';
            $expectedHost = strtolower((string) parse_url($siteBase, PHP_URL_HOST));
            $tsRes = ChallengeService::verifyTurnstile($token, $secretKey, $ip, $expectedHost);
            if ($tsRes['state'] === 'unavailable' && (string) ($cfg['turnstileFailSafe'] ?? '1') === '1') {
                $signedFallback = SearchGuard::issuePowFallbackToken($ip, null, $this->options);
                $html = SearchGuard::renderChallengePage(
                    $safeTarget,
                    '',
                    $cfg,
                    $verifyUrl,
                    $chalUrl,
                    '',
                    $signedFallback,
                    $this->options,
                    'Cloudflare Turnstile 验证服务暂时不可达，已切换为本地快速安全校验。'
                );
                Support::emitStatusAndExit(403, $html, 'text/html', SearchGuard::noindexHeaders());
            }
            if ($tsRes['state'] !== 'pass') {
                $html = SearchGuard::renderChallengePage(
                    $safeTarget,
                    '',
                    $cfg,
                    $verifyUrl,
                    $chalUrl,
                    $tsRes['message'],
                    '',
                    $this->options
                );
                Support::emitStatusAndExit(403, $html, 'text/html', SearchGuard::noindexHeaders());
            }
        } else {
            $payload = isset($_POST[ChallengeService::POW_FIELD]) && is_string($_POST[ChallengeService::POW_FIELD])
                ? $_POST[ChallengeService::POW_FIELD]
                : '';
            $powRes = ChallengeService::verifyPowPayload($payload, 'search', $this->db, null, $this->options);
            if (!$powRes['ok']) {
                $html = SearchGuard::renderChallengePage(
                    $safeTarget,
                    '',
                    $cfg,
                    $verifyUrl,
                    $chalUrl,
                    $powRes['message'],
                    $hasValidFallback ? $fallbackTok : '',
                    $this->options
                );
                Support::emitStatusAndExit(403, $html, 'text/html', SearchGuard::noindexHeaders());
            }
        }

        $ttlSeconds = max(300, (int) ($cfg['searchPassTtlMinutes'] ?? 30) * 60);
        $passToken = SearchGuard::issuePassToken($ip, $ua, $ttlSeconds, null, $this->options);
        if ($passToken !== '') {
            Support::setCookie(
                Support::COOKIE_SEARCH_PASS,
                $passToken,
                time() + $ttlSeconds,
                Support::cookiePath($this->options, $this->db),
                true,
                'Lax',
                Support::isHttps(null, $cfg)
            );
        }

        AuditLogger::log(
            'audit',
            'info',
            'logged',
            '访客通过全站搜索安全校验',
            $ip,
            'SEARCH-PASS',
            'POST',
            '/action/' . Plugin::ACTION_PUBLIC,
            '',
            [],
            $cfg,
            $this->db
        );

        Support::emitRedirectAndExit($safeTarget, 302);
    }

    private static function render2faPage(
        string $error,
        string $loginUrl,
        string $csrf,
        bool $showForm,
        bool $isHttps
    ): string {
        $errHtml = $error !== '' ? '<div class="sk-err">' . Support::escHtml($error) . '</div>' : '';
        $formHtml = '';
        if ($showForm) {
            $trustHtml = $isHttps
                ? '<label class="sk-trust"><input type="checkbox" name="trust_device" value="1"> 信任此设备 30 天（免再次输入动态码）</label>'
                : '<p class="sk-note">提示：当前为非 HTTPS 连接，出于安全考量不签发 30 天信任设备令牌。</p>';
            $formHtml =
                '<form method="post" autocomplete="off">'
                . '<input type="hidden" name="sk_csrf" value="'
                . Support::escHtml($csrf)
                . '">'
                . '<label for="totp_code" class="sk-lbl">请输入 6 位动态验证码或 10 位恢复码</label>'
                . '<input id="totp_code" name="totp_code" type="text" inputmode="numeric" placeholder="123456 或 A1B2C-D3E4F" autofocus required>'
                . $trustHtml
                . '<button type="submit" class="sk-btn">验证并登录</button>'
                . '</form>';
        }

        return (
            '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<title>两步验证 - Typecho安全卫士</title>'
            . '<style>'
            . '*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:#f3f4f6;color:#111827;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}'
            . '.box{width:100%;max-width:380px;background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:28px;box-shadow:0 8px 24px rgba(15,23,42,.06)}'
            . 'h1{margin:0 0 6px;font-size:20px}.sub{margin:0 0 18px;font-size:13px;color:#6b7280}'
            . '.sk-err{background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:6px;padding:10px 12px;font-size:13px;margin-bottom:14px}'
            . '.sk-lbl{display:block;font-size:13px;font-weight:600;margin-bottom:6px}'
            . 'input[type="text"]{width:100%;padding:10px 12px;font-size:16px;border:1px solid #cbd5e1;border-radius:6px;letter-spacing:.08em;text-align:center}'
            . '.sk-trust{display:flex;align-items:center;gap:6px;font-size:12px;color:#4b5563;margin:12px 0}'
            . '.sk-note{font-size:12px;color:#92400e;background:#fffbeb;padding:8px 10px;border-radius:6px;margin:12px 0}'
            . '.sk-btn{width:100%;padding:10px 14px;border:0;border-radius:6px;background:#467b96;color:#fff;font-size:14px;font-weight:600;cursor:pointer;margin-top:6px}'
            . '.back{display:block;text-align:center;margin-top:16px;font-size:13px;color:#467b96;text-decoration:none}'
            . '</style></head><body><main class="box">'
            . '<h1>两步验证 (2FA)</h1>'
            . '<p class="sub">Typecho 安全卫士已拦截本次登录，完成第二因素校验后才会签发正式会话。</p>'
            . $errHtml
            . $formHtml
            . '<a class="back" href="'
            . Support::escUrl($loginUrl)
            . '">返回登录页</a>'
            . '</main></body></html>'
        );
    }
}
