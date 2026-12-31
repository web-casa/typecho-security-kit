<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit;

use TypechoPlugin\SecurityKit\Service\AlertNotifier;
use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\ChallengeService;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\IpResolver;
use TypechoPlugin\SecurityKit\Service\LoginGuard;
use TypechoPlugin\SecurityKit\Service\RateLimiter;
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
        $scope = $rawScope === 'login' ? 'login' : 'comment';
        $maxKey = $scope === 'login' ? 'loginPowMaxNumber' : 'commentPowMaxNumber';
        $maxNumber = (int) ($cfg[$maxKey] ?? ($scope === 'login' ? 35000 : 25000));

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

        $pendingToken = isset($_COOKIE[Support::COOKIE_PENDING_2FA]) && is_string($_COOKIE[Support::COOKIE_PENDING_2FA])
            ? $_COOKIE[Support::COOKIE_PENDING_2FA]
            : '';
        $pending = $pendingToken !== '' ? LoginGuard::getPending2fa($pendingToken, $this->db) : null;
        if (!is_array($pending)) {
            Support::deleteCookie(Support::COOKIE_PENDING_2FA, $cookiePath, $isHttps);
            $loginUrl = (string) $this->options->loginUrl;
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

        if ($method !== 'POST') {
            $csrf = hash_hmac('sha256', '2fa_csrf|' . $pendingToken, Support::deriveKey('2fa_form', $this->options));
            Support::emitStatusAndExit(
                200,
                self::render2faPage('', (string) $this->options->loginUrl, $csrf, true, $isHttps),
                'text/html',
                ['Cache-Control' => 'no-store, no-cache, must-revalidate', 'Referrer-Policy' => 'no-referrer']
            );
        }

        // Strict rate limit for 6-digit TOTP attempts.
        $rate = RateLimiter::checkAndHit('2fa', $ip . '|' . $pending['uid'], 8, 300);
        if (!$rate['degraded'] && !$rate['allowed']) {
            Support::emitStatusAndExit(
                429,
                Support::renderBlockPage(
                    429,
                    '两步验证尝试过于频繁',
                    '请等待 ' . max(1, $rate['retryAfter']) . ' 秒后再试。',
                    '2FA-RATE'
                ),
                'text/html',
                ['Retry-After' => (string) max(1, $rate['retryAfter']), 'Cache-Control' => 'no-store']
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
                self::render2faPage(
                    '表单安全校验失败，请重新提交。',
                    (string) $this->options->loginUrl,
                    $expectedCsrf,
                    true,
                    $isHttps
                ),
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
                self::render2faPage(
                    $verify['message'],
                    (string) $this->options->loginUrl,
                    $expectedCsrf,
                    true,
                    $isHttps
                ),
                'text/html',
                ['Cache-Control' => 'no-store', 'Referrer-Policy' => 'no-referrer']
            );
        }

        // Atomically consume pending token so concurrent requests cannot double-login.
        if (!LoginGuard::consumePending2fa($pendingToken, $this->db)) {
            Support::deleteCookie(Support::COOKIE_PENDING_2FA, $cookiePath, $isHttps);
            Support::emitStatusAndExit(
                403,
                self::render2faPage(
                    '验证会话已被使用，请重新登录。',
                    (string) $this->options->loginUrl,
                    '',
                    false,
                    $isHttps
                ),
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

        $target = LoginGuard::isSafeRedirect(
            $pending['referer'],
            (string) $this->options->siteUrl,
            (string) $this->options->adminUrl
        )
            ? $pending['referer']
            : (string) $this->options->adminUrl;
        $this->response->redirect($target);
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
