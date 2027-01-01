<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Common;
use Typecho\Cookie;
use Typecho\Db;
use Typecho\Request;
use Typecho\Response;
use Typecho\Router;
use Typecho\Widget\Exception as WidgetException;
use Typecho\Widget\Response as WidgetResponse;
use TypechoPlugin\SecurityKit\Plugin;
use Widget\Notice;
use Widget\Options;
use Widget\Security;
use Widget\User;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Runtime request guards & hook handlers extracted from Plugin.php:
 * - Zero-DB-read compiled IP list matching (memo + CacheKit + snapshot)
 * - Automatic daily prepend snapshot renewal
 * - Unified emergency bypass & one-time physical 2FA reset handling
 * - Pre-auth login protection, WAF, upload guard, comment guard & SpeedKit-safe JS injection
 */
final class RequestPipeline
{
    /** @var bool */
    private static bool $needCommentAssets = false;

    /** @var int */
    private static int $verified2faUid = 0;

    public static function mark2faVerifiedForRequest(int $uid): void
    {
        self::$verified2faUid = $uid;
    }

    public static function onFrontendBegin(): void
    {
        try {
            $reqMethod = strtoupper(
                isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
                    ? $_SERVER['REQUEST_METHOD']
                    : 'GET'
            );
            $reqUri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI'])
                ? $_SERVER['REQUEST_URI']
                : '/';
            self::consumePhysicalResetAndAudit($reqMethod, $reqUri);
            if (Support::isBypassed()) {
                return;
            }
            LoginGuard::resetRequestFlag();
            self::$verified2faUid = 0;
            $cfg = ConfigManager::load();
            if ((string) ($cfg['enabled'] ?? '1') !== '1') {
                return;
            }
            ConfigManager::maybeRenewPrependSnapshot($cfg);

            if ((string) ($cfg['securityHeaders'] ?? '1') === '1') {
                HardeningService::emitSecurityHeaders();
            }

            $request = Request::getInstance();
            $ipInfo = IpResolver::resolve($cfg);
            $ip = $ipInfo['ip'];
            $route = RouteInspector::inspect($request);
            $uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI'])
                ? $_SERVER['REQUEST_URI']
                : $route['pathInfo'];
            $method = strtoupper(
                isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
                    ? $_SERVER['REQUEST_METHOD']
                    : 'GET'
            );
            $ua = isset($_SERVER['HTTP_USER_AGENT']) && is_string($_SERVER['HTTP_USER_AGENT'])
                ? $_SERVER['HTTP_USER_AGENT']
                : '';

            // 1. Unified compiled allow/block check (0 DB reads when cached via CacheKit / request memo).
            $stage = is_array($GLOBALS['__SECURITYKIT_STAGE__'] ?? null) ? $GLOBALS['__SECURITYKIT_STAGE__'] : [];
            $isAllowlisted = false;
            $listEval = IpListService::evaluateCompiled($ip, IpListService::loadCompiled());
            if ($listEval['decision'] === 'allow') {
                $isAllowlisted = true;
            } elseif (($stage['ip_ban_checked'] ?? false) !== true && $listEval['decision'] === 'block') {
                IpListService::incrementHitCount($listEval['matchedId']);
                self::blockWithEvent(
                    403,
                    '访问已被安全策略拦截',
                    '当前来源 IP 暂时处于安全封禁名单中。',
                    'waf',
                    'IP-BAN',
                    $ip,
                    $method,
                    $uri,
                    $cfg
                );
            }

            if ($route['action'] === Plugin::ACTION_PUBLIC) {
                return;
            }

            // 2. Global rate limit (exempt cached verified search bots and allowlisted IPs).
            $isVerifiedBot =
                (string) ($cfg['verifySearchBots'] ?? '1') === '1' && IpResolver::isCachedVerifiedBot($ip, $ua);
            if (
                (string) ($cfg['verifySearchBots'] ?? '1') === '1'
                && !$isVerifiedBot
                && PHP_SAPI !== 'cli'
                && IpResolver::detectClaimedBot($ua) !== null
                && !IpResolver::hasCachedBotStatus($ip, $ua)
                && RateLimiter::checkAndHit('bot_dns_probe', 'global', 10, 60)['allowed']
            ) {
                register_shutdown_function(static function () use ($ip, $ua): void {
                    if (function_exists('fastcgi_finish_request')) {
                        @fastcgi_finish_request();
                    } elseif (function_exists('litespeed_finish_request')) {
                        @litespeed_finish_request();
                    }
                    try {
                        IpResolver::verifyAndCacheBot($ip, $ua);
                    } catch (\Throwable $e) {
                        Support::recordDegradation('bot_verify', $e->getMessage());
                    }
                });
            }
            if (!$isAllowlisted && ($stage['global_rate_checked'] ?? false) !== true) {
                $limit = (int) ($cfg['globalRateLimit'] ?? 120);
                if ($isVerifiedBot) {
                    $limit = $limit * 3;
                }
                $window = (int) ($cfg['globalRateWindow'] ?? 60);
                $rate = RateLimiter::checkAndHit('global', $ip, $limit, $window);
                if (!$rate['degraded'] && !$rate['allowed']) {
                    self::blockRateLimit($rate['retryAfter'], '全局访问频率过快', $ip, $method, $uri, $cfg);
                }
            }

            // 3. Hardening: XML-RPC pre-dispatch blocking.
            if ($route['action'] === 'xmlrpc' || $route['widget'] === '\Widget\XmlRpc') {
                $rawBody = (string) @file_get_contents('php://input');
                $xmlRes = HardeningService::evaluateXmlRpc((string) ($cfg['xmlrpcMode'] ?? 'disable_all'), $rawBody);
                if ($xmlRes['blocked']) {
                    self::blockWithEvent(
                        403,
                        'XML-RPC 请求已被拦截',
                        $xmlRes['reason'],
                        'xmlrpc',
                        $xmlRes['code'],
                        $ip,
                        $method,
                        $uri,
                        $cfg
                    );
                }
            }

            // 4. Hardening: Dual-end theme editor write block.
            if (
                (string) ($cfg['disableThemeEditor'] ?? '1') === '1'
                && $route['action'] === 'themes-edit'
                && ($request->is('edit&theme') || isset($_POST['edit']) || isset($_GET['edit']))
            ) {
                self::blockWithEvent(
                    403,
                    '主题源码在线编辑已禁用',
                    '安全策略已禁止通过后台接口修改主题源码。',
                    'audit',
                    'THEME-EDIT-BLOCKED',
                    $ip,
                    $method,
                    $uri,
                    $cfg
                );
            }

            // 5. Hidden admin gate for direct login/register action calls.
            if (
                in_array($route['action'], ['login', 'register'], true)
                && (string) ($cfg['hideAdminEnabled'] ?? '0') === '1'
            ) {
                $user = User::alloc();
                if ($user->hasLogin() !== true && !LoginGuard::hasValidGateCookie($cfg)) {
                    $html = Support::renderBlockPage(404, '页面未找到', '您访问的地址不存在。');
                    Support::emitStatusAndExit(404, $html, 'text/html', ['Cache-Control' => 'no-store']);
                }
            }

            // 6. Pre-auth login rate limit, lockout check, challenge & zero-leak pre-commit 2FA interception.
            if ($route['action'] === 'login' && $method === 'POST') {
                self::handlePreAuthLogin($cfg, $ip, $method, $uri);
            }

            // 7. Non-intrusive $_FILES upload pre-check.
            if ((string) ($cfg['uploadGuard'] ?? '1') === '1' && count($_FILES) > 0) {
                $uploadRes = HardeningService::inspectUploadedFiles($_FILES);
                if ($uploadRes['blocked']) {
                    AuditLogger::log(
                        'upload',
                        'critical',
                        'blocked',
                        $uploadRes['reason'] . ' (' . $uploadRes['filename'] . ')',
                        $ip,
                        $uploadRes['code'],
                        $method,
                        $uri,
                        '',
                        ['file' => $uploadRes['filename']],
                        $cfg
                    );
                    AlertNotifier::notifyIfEligible(
                        'upload',
                        '拦截到高危文件上传',
                        '来源 IP: ' . $ip . '，文件: ' . $uploadRes['filename'] . '，原因: ' . $uploadRes['reason'],
                        $cfg
                    );
                    self::emitOrThrowBlock(403, '上传文件未通过安全检测', $uploadRes['reason'], $uploadRes['code']);
                }
            }

            // 8. Full WAF inspection with exact role+CSRF field-level exemptions.
            $searchInfo = RouteInspector::inspectSearch($request, $route);
            if (
                !$isAllowlisted
                && (string) ($cfg['wafMode'] ?? 'balanced') !== 'off'
                && (!RouteInspector::isFeedPath($route['pathInfo']) || $searchInfo['isFeedSearch'])
            ) {
                $exemptFields = self::computeAuthorizedExemptBodyFields($cfg, $route['action'], $method);
                $hit = WafEngine::inspectRequest($cfg, $uri, $_GET, $_POST, $_COOKIE, $_SERVER, $exemptFields);
                if ($hit !== null) {
                    $mode = (string) ($cfg['wafMode'] ?? 'balanced');
                    $actionTaken = $mode === 'observe' ? 'observed' : 'blocked';
                    AuditLogger::log(
                        'waf',
                        $hit['severity'],
                        $actionTaken,
                        $hit['label'],
                        $ip,
                        $hit['ruleId'],
                        $method,
                        $uri,
                        '',
                        ['target' => $hit['target'], 'snippet' => $hit['snippet'], 'family' => $hit['family']],
                        $cfg
                    );
                    if ($mode !== 'observe') {
                        // Do not auto-ban readers who accidentally type attack syntax into site search.
                        if (!$searchInfo['isSearch']) {
                            self::maybeAutoBanForWaf($ip, $hit['ruleId'], $cfg);
                        }
                        self::emitOrThrowBlock(
                            403,
                            '请求已被安全防火墙拦截',
                            '当前请求触发安全规则，已被 Typecho安全卫士 阻断。如属误报，请联系管理员在控制台一键加白。',
                            $hit['ruleId']
                        );
                    }
                }
            }

            // 9. Full-site search anti-abuse & Turnstile-like gate (runs strictly before Archive LIKE SQL).
            if ($searchInfo['isSearch'] && !$isAllowlisted) {
                self::guardSearchRequest($cfg, $searchInfo, $ip, $ua, $method, $uri);
            }
        } catch (WidgetException $e) {
            throw $e;
        } catch (\Throwable $e) {
            Support::recordDegradation('frontend_begin', $e->getMessage());
            error_log('[SecurityKit frontend] ' . $e->getMessage());
        }
    }

    public static function onAdminBegin(): void
    {
        try {
            $reqMethod = strtoupper(
                isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
                    ? $_SERVER['REQUEST_METHOD']
                    : 'GET'
            );
            $reqUri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI'])
                ? $_SERVER['REQUEST_URI']
                : '/admin/';
            self::consumePhysicalResetAndAudit($reqMethod, $reqUri);
            $bypassReason = Support::bypassReason();
            if ($bypassReason !== '') {
                try {
                    $user = User::alloc();
                    if ($user->hasLogin() === true && $user->pass('administrator', true) === true) {
                        Notice::alloc()->set(
                            '警告：Typecho安全卫士 处于紧急旁路模式（' . $bypassReason . '），排障后请立即移除！',
                            'notice'
                        );
                    }
                } catch (\Throwable $e) {
                    // Ignore notice failure.
                }

                return;
            }

            $cfg = ConfigManager::load();
            if ((string) ($cfg['enabled'] ?? '1') !== '1') {
                return;
            }
            ConfigManager::maybeRenewPrependSnapshot($cfg);

            // Proactively upgrade legacy v1 TOTP secrets to persistent v2 key while config.inc.php is intact.
            TotpService::migrateLegacySecrets();

            if ((string) ($cfg['securityHeaders'] ?? '1') === '1') {
                HardeningService::emitSecurityHeaders();
            }

            $ip = IpResolver::resolve($cfg)['ip'];
            $script = RouteInspector::currentAdminScript();
            $uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI'])
                ? $_SERVER['REQUEST_URI']
                : '/admin/' . $script;
            $method = strtoupper(
                isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
                    ? $_SERVER['REQUEST_METHOD']
                    : 'GET'
            );

            $listEval = IpListService::evaluateCompiled($ip, IpListService::loadCompiled());
            if ($listEval['decision'] === 'block') {
                IpListService::incrementHitCount($listEval['matchedId']);
                self::blockWithEvent(
                    403,
                    '访问已被安全策略拦截',
                    '当前来源 IP 处于安全封禁名单中。',
                    'waf',
                    'IP-BAN',
                    $ip,
                    $method,
                    $uri,
                    $cfg
                );
            }

            if ((string) ($cfg['hideAdminEnabled'] ?? '0') === '1') {
                $user = User::alloc();
                if ($user->hasLogin() !== true && !LoginGuard::hasValidGateCookie($cfg)) {
                    $submittedSk = isset($_GET['sk']) && is_string($_GET['sk']) ? $_GET['sk'] : '';
                    if ($submittedSk !== '' && LoginGuard::matchesGateSecret($cfg, $submittedSk)) {
                        $options = Options::alloc();
                        $cookieVal = LoginGuard::buildGateCookieValue($cfg, $options);
                        Support::setCookie(
                            Support::COOKIE_GATE,
                            $cookieVal,
                            time() + 7200,
                            Support::cookiePath($options),
                            true,
                            'Lax',
                            Support::isHttps(null, $cfg)
                        );
                        $trustedSite = Support::trustedSiteUrl($options);
                        $adminDir =
                            '/'
                            . trim(
                                defined('__TYPECHO_ADMIN_DIR__')
                                    ? (string) constant('__TYPECHO_ADMIN_DIR__')
                                    : '/admin/',
                                '/'
                            )
                            . '/';
                        $adminBase = $trustedSite !== '' ? $trustedSite . $adminDir : (string) $options->adminUrl;
                        $cleanTarget = Common::url($script !== '' ? $script : 'login.php', $adminBase);
                        if (PHP_SAPI !== 'cli' && !headers_sent()) {
                            Support::emitRedirectAndExit($cleanTarget, 302);
                        }
                    }
                    $html = Support::renderBlockPage(404, '页面未找到', '您访问的地址不存在。');
                    Support::emitStatusAndExit(404, $html, 'text/html', ['Cache-Control' => 'no-store']);
                }
            }

            if ((string) ($cfg['disableThemeEditor'] ?? '1') === '1' && $script === 'theme-editor.php') {
                $html = Support::renderBlockPage(
                    403,
                    '主题源码编辑已禁用',
                    'Typecho安全卫士已禁用后台在线编辑主题 PHP 文件。如需编辑请使用 SFTP 或在插件设置中调整。',
                    'THEME-EDITOR'
                );
                Support::emitStatusAndExit(403, $html, 'text/html', ['Cache-Control' => 'no-store']);
            }

            // Non-intrusive $_FILES upload pre-check for direct /admin/*.php uploads.
            if ((string) ($cfg['uploadGuard'] ?? '1') === '1' && count($_FILES) > 0) {
                $uploadRes = HardeningService::inspectUploadedFiles($_FILES);
                if ($uploadRes['blocked']) {
                    AuditLogger::log(
                        'upload',
                        'critical',
                        'blocked',
                        $uploadRes['reason'] . ' (' . $uploadRes['filename'] . ')',
                        $ip,
                        $uploadRes['code'],
                        $method,
                        $uri,
                        '',
                        ['file' => $uploadRes['filename']],
                        $cfg
                    );
                    AlertNotifier::notifyIfEligible(
                        'upload',
                        '拦截到高危文件上传',
                        '来源 IP: ' . $ip . '，文件: ' . $uploadRes['filename'] . '，原因: ' . $uploadRes['reason'],
                        $cfg
                    );
                    $html = Support::renderBlockPage(
                        403,
                        '上传文件未通过安全检测',
                        $uploadRes['reason'],
                        $uploadRes['code']
                    );
                    Support::emitStatusAndExit(403, $html, 'text/html', ['Cache-Control' => 'no-store']);
                }
            }
        } catch (\Throwable $e) {
            Support::recordDegradation('admin_begin', $e->getMessage());
            error_log('[SecurityKit admin] ' . $e->getMessage());
        }
    }

    /**
     * @param mixed $user
     */
    public static function onUserLoginFail(
        $user,
        string $name = '',
        string $password = '',
        bool $temporarily = false,
        int $expire = 0
    ): void {
        try {
            if (Support::isBypassed() || LoginGuard::hasRecordedFailureThisRequest()) {
                return;
            }
            $cfg = ConfigManager::load();
            if ((string) ($cfg['enabled'] ?? '1') !== '1' || (string) ($cfg['loginProtection'] ?? '1') !== '1') {
                return;
            }
            $ip = IpResolver::resolve($cfg)['ip'];
            $locked = LoginGuard::recordFailure($ip, $name, $cfg);
            AuditLogger::log(
                'login',
                $locked ? 'critical' : 'warning',
                $locked ? 'blocked' : 'logged',
                $locked ? '连续登录失败触发锁定' : '登录密码校验失败',
                $ip,
                'LOGIN-FAIL',
                'POST',
                '',
                Support::truncateBytes($name, 64),
                [],
                $cfg
            );
            if ($locked) {
                AlertNotifier::notifyIfEligible(
                    'login_lock',
                    '登录爆破触发锁定',
                    '来源 IP: ' . $ip . '，目标账号: ' . $name,
                    $cfg
                );
            }
        } catch (\Throwable $e) {
            Support::recordDegradation('login_fail', $e->getMessage());
        }
    }

    /**
     * @param mixed $user
     */
    public static function onUserLoginSucceed(
        $user,
        string $name = '',
        string $password = '',
        bool $temporarily = false,
        int $expire = 0
    ): void {
        try {
            if (Support::isBypassed()) {
                return;
            }
            $cfg = ConfigManager::load();
            if ((string) ($cfg['enabled'] ?? '1') !== '1') {
                return;
            }
            $uid = $user instanceof User && $user->hasLogin() === true ? (int) $user->uid : 0;

            if (
                $temporarily
                && $uid > 0
                && (string) ($cfg['blockXmlrpcWith2fa'] ?? '1') === '1'
                && TotpService::isEnabledForUser($uid)
            ) {
                AuditLogger::log(
                    'login',
                    'warning',
                    'blocked',
                    '已拦截启用 2FA 账号的 XML-RPC 密码直连',
                    IpResolver::resolve($cfg)['ip'],
                    'XMLRPC-2FA',
                    'POST',
                    '',
                    Support::truncateBytes($name, 64),
                    [],
                    $cfg
                );

                throw new WidgetException('该账号已启用两步验证，已禁止通过 XML-RPC 密码直连。', 403);
            }

            if (!$temporarily && $uid > 0 && TotpService::isEnabledForUser($uid) && self::$verified2faUid !== $uid) {
                try {
                    Cookie::delete('__typecho_uid');
                    Cookie::delete('__typecho_authCode');
                    if (PHP_SAPI !== 'cli') {
                        Response::getInstance()->clean();
                    }
                } catch (\Throwable $e) {
                    // Best-effort clear of Typecho prefixed session cookies.
                }
                $cookiePath = Support::cookiePath(Options::alloc());
                $isHttps = Support::isHttps(null, $cfg);
                Support::deleteCookie('__typecho_uid', $cookiePath, $isHttps);
                Support::deleteCookie('__typecho_authCode', $cookiePath, $isHttps);
                AuditLogger::log(
                    'login',
                    'critical',
                    'blocked',
                    '纵深拦截未完成 2FA 的会话提交尝试',
                    IpResolver::resolve($cfg)['ip'],
                    '2FA-BYPASS-BLOCK',
                    'POST',
                    '',
                    Support::truncateBytes($name, 64),
                    [],
                    $cfg
                );

                throw new WidgetException('未完成两步验证，会话已被拒绝。', 403);
            }

            $ip = IpResolver::resolve($cfg)['ip'];
            LoginGuard::clearFailures($ip, $name);
            AuditLogger::log(
                'login',
                'info',
                'logged',
                $temporarily ? 'XML-RPC 临时登录成功' : '后台用户登录成功',
                $ip,
                'LOGIN-OK',
                'POST',
                '',
                Support::truncateBytes($name, 64),
                [],
                $cfg
            );
        } catch (WidgetException $e) {
            throw $e;
        } catch (\Throwable $e) {
            Support::recordDegradation('login_succeed', $e->getMessage());
        }
    }

    /**
     * @param array<string, mixed> $comment
     * @param mixed $content
     * @param mixed $lastResult
     * @return array<string, mixed>
     * @throws WidgetException
     */
    public static function onCommentFilter(array $comment, $content, $lastResult = null): array
    {
        /** @var array<string, mixed> $input */
        $input = is_array($lastResult) ? $lastResult : $comment;
        if (Support::isBypassed()) {
            return $input;
        }
        $cfg = ConfigManager::load();
        if ((string) ($cfg['enabled'] ?? '1') !== '1') {
            return $input;
        }
        $ip = IpResolver::resolve($cfg)['ip'];
        $user = User::alloc();
        $isLoggedIn = $user->hasLogin() === true;

        try {
            $res = CommentGuard::evaluateComment($input, $cfg, $ip, $_POST, $isLoggedIn);
        } catch (WidgetException $e) {
            AuditLogger::log(
                'spam',
                'warning',
                'blocked',
                $e->getMessage(),
                $ip,
                'COMMENT-BLOCK',
                'POST',
                '',
                '',
                [],
                $cfg
            );

            throw $e;
        }

        if ($res['action'] === 'moderated') {
            AuditLogger::log(
                'spam',
                'info',
                'moderated',
                '可疑评论已转待审：' . $res['reason'],
                $ip,
                'COMMENT-MOD',
                'POST',
                '',
                '',
                ['risk' => $res['riskScore']],
                $cfg
            );
        }

        return $res['comment'];
    }

    public static function onAdminFooterEnd(): void
    {
        try {
            if (Support::isBypassed() || RouteInspector::currentAdminScript() !== 'login.php') {
                return;
            }
            $cfg = ConfigManager::load();
            if ((string) ($cfg['enabled'] ?? '1') !== '1') {
                return;
            }
            $options = Options::alloc();
            $chalUrl = Common::url(
                '/action/' . Plugin::ACTION_PUBLIC . '?do=challenge&scope=login',
                (string) $options->index
            );
            $markup = ChallengeService::renderFormMarkup('login', $cfg, $chalUrl, $options);
            if ($markup === '') {
                return;
            }
            $jsonMarkup = Support::jsonEncode($markup);
            echo
                '<script data-no-delay="1">(function(){var f=document.querySelector(\'form[name="login"]\');if(!f)return;var s=f.querySelector(\'p.submit\');var w=document.createElement("div");w.innerHTML='
                    . $jsonMarkup
                    . ';var scripts=w.querySelectorAll("script");var nodes=[];Array.prototype.forEach.call(w.childNodes,function(n){if(n.tagName!=="SCRIPT")nodes.push(n);});nodes.forEach(function(n){if(s)f.insertBefore(n,s);else f.appendChild(n);});scripts.forEach(function(sc){var ns=document.createElement("script");ns.setAttribute("data-no-delay","1");if(sc.src){ns.src=sc.src;ns.async=true;ns.defer=true;}else{ns.textContent=sc.textContent;}document.body.appendChild(ns);});})();</script>';
        } catch (\Throwable $e) {
            Support::recordDegradation('admin_footer', $e->getMessage());
        }
    }

    /**
     * Enable idempotent comment guard loader on all frontend Archive views so PJAX
     * navigation from listing pages into article pages still attaches protection.
     *
     * @param mixed $archive
     */
    public static function onArchiveBeforeRender($archive): void
    {
        try {
            if (Support::isBypassed()) {
                return;
            }
            $cfg = ConfigManager::load();
            if (
                (string) ($cfg['enabled'] ?? '1') !== '1'
                || (string) ($cfg['commentGuardMode'] ?? 'passive') === 'off'
            ) {
                return;
            }
            if (is_object($archive)) {
                self::$needCommentAssets = true;
            }
        } catch (\Throwable $e) {
            self::$needCommentAssets = false;
        }
    }

    /**
     * @param mixed $archive
     */
    public static function onArchiveFooter($archive): void
    {
        if (!self::$needCommentAssets || Support::isBypassed()) {
            return;
        }
        try {
            $cfg = ConfigManager::load();
            if (
                (string) ($cfg['enabled'] ?? '1') !== '1'
                || (string) ($cfg['commentGuardMode'] ?? 'passive') === 'off'
            ) {
                return;
            }
            $user = User::alloc();
            if ($user->hasLogin() === true) {
                return;
            }
            $options = Options::alloc();
            $chalUrl = Common::url(
                '/action/' . Plugin::ACTION_PUBLIC . '?do=challenge&scope=comment',
                (string) $options->index
            );
            $markup = ChallengeService::renderFormMarkup('comment', $cfg, $chalUrl, $options);
            $jsonMarkup = Support::jsonEncode($markup);
            echo
                '<script data-no-delay="1">(function(){var markup='
                    . $jsonMarkup
                    . ';function mountCommentGuard(){var f=document.getElementById("comment-form")||document.querySelector(\'form[action*="comment"]\');if(!f)return;if(f.getAttribute("data-sk-mounted")==="1"){if(window.__skBindPow)window.__skBindPow(f);return;}f.setAttribute("data-sk-mounted","1");var btn=f.querySelector(\'button[type="submit"],input[type="submit"]\');var anchor=btn?(btn.closest("p")||btn):null;var w=document.createElement("div");w.innerHTML=markup;var scripts=w.querySelectorAll("script");var nodes=[];Array.prototype.forEach.call(w.childNodes,function(n){if(n.tagName!=="SCRIPT")nodes.push(n);});nodes.forEach(function(n){if(anchor&&anchor.parentNode===f)f.insertBefore(n,anchor);else f.appendChild(n);});scripts.forEach(function(sc){if(sc.src){var exists=document.querySelector(\'script[src="\'+sc.src.replace(/"/g,"\\\\\"")+\'"]\');if(exists)return;var ns=document.createElement("script");ns.setAttribute("data-no-delay","1");ns.src=sc.src;ns.async=true;ns.defer=true;document.body.appendChild(ns);}else{var is=document.createElement("script");is.setAttribute("data-no-delay","1");is.textContent=sc.textContent;document.body.appendChild(is);}});if(window.__skBindPow)window.__skBindPow(f);if(window.turnstile&&typeof window.turnstile.render==="function"){f.querySelectorAll(".cf-turnstile").forEach(function(el){if(!el.querySelector("iframe")){try{window.turnstile.render(el);}catch(e){}}});}}window.__skMountCommentGuard=mountCommentGuard;if(document.readyState==="loading"){document.addEventListener("DOMContentLoaded",mountCommentGuard);}else{mountCommentGuard();}if(!window.__skCmtPjaxBound){window.__skCmtPjaxBound=true;["pjax:complete","pjax:end","swup:contentReplaced","astro:page-load"].forEach(function(ev){document.addEventListener(ev,function(){setTimeout(mountCommentGuard,30);});});window.addEventListener("popstate",function(){setTimeout(mountCommentGuard,30);});if(window.jQuery&&typeof window.jQuery==="function"){try{window.jQuery(document).on("pjax:complete pjax:end",function(){setTimeout(mountCommentGuard,30);});}catch(e){}}if(typeof MutationObserver!=="undefined"){var timer=null;var obs=new MutationObserver(function(){if(timer)return;timer=setTimeout(function(){timer=null;mountCommentGuard();},120);});if(document.body){obs.observe(document.body,{childList:true,subtree:true});}}}})();</script>';
        } catch (\Throwable $e) {
            Support::recordDegradation('archive_footer', $e->getMessage());
        }
    }

    /**
     * @param array<string, mixed> $contents
     */
    public static function logContentAudit(string $verb, array $contents): void
    {
        try {
            $user = User::alloc();
            $cfg = ConfigManager::load();
            $title = Support::truncateBytes((string) ($contents['title'] ?? ''), 120);
            AuditLogger::log(
                'audit',
                'info',
                'logged',
                $verb . ($title !== '' ? '：' . $title : ''),
                IpResolver::resolve($cfg)['ip'],
                'CONTENT-AUDIT',
                'POST',
                '',
                $user->hasLogin() === true ? (string) $user->name : '',
                [],
                $cfg
            );
        } catch (\Throwable $e) {
            // Silent audit hook.
        }
    }

    public static function notifySpeedKitPurgeAll(): void
    {
        if (!Support::isPluginActive('SpeedKit')) {
            return;
        }
        if (class_exists('\TypechoPlugin\SpeedKit\SpeedKit')) {
            try {
                \TypechoPlugin\SpeedKit\SpeedKit::purgeAll();
            } catch (\Throwable $e) {
                Support::recordDegradation('speedkit_purge', $e->getMessage());
            }
        }
    }

    /**
     * @param array<string, mixed> $cfg
     */
    private static function handlePreAuthLogin(array $cfg, string $ip, string $method, string $uri): void
    {
        if (isset($_GET['name']) || isset($_GET['password']) || isset($_GET['remember'])) {
            self::blockWithEvent(
                400,
                '登录请求参数异常',
                '禁止通过 URL 查询参数传递登录凭据。',
                'login',
                'LOGIN-PARAM-CONFLICT',
                $ip,
                $method,
                $uri,
                $cfg
            );
        }

        $req = Request::getInstance();
        $rawName = $req->get('name');
        $rawPass = $req->get('password');
        $rawRem = $req->get('remember');
        $rawRef = $req->get('referer');

        $name = is_string($rawName) ? Support::trim($rawName) : '';
        $password = is_string($rawPass) ? $rawPass : '';
        $remember = is_scalar($rawRem) && (string) $rawRem === '1';
        $referer = is_string($rawRef) ? $rawRef : '';

        if ((string) ($cfg['loginProtection'] ?? '1') === '1') {
            $lock = LoginGuard::checkLockout($ip, $name);
            if ($lock['locked']) {
                self::blockRateLimit(
                    $lock['retryAfter'],
                    '登录失败次数过多，账号或来源 IP 处于冷却期',
                    $ip,
                    $method,
                    $uri,
                    $cfg,
                    $name
                );
            }
            $limit = (int) ($cfg['loginRateLimit'] ?? 10);
            $window = (int) ($cfg['loginRateWindow'] ?? 300);
            $rate = RateLimiter::checkAndHit('login', $ip, $limit, $window);
            if (!$rate['degraded'] && !$rate['allowed']) {
                self::blockRateLimit($rate['retryAfter'], '登录请求过于频繁', $ip, $method, $uri, $cfg, $name);
            }
        }

        $chalMode = (string) ($cfg['loginChallengeMode'] ?? 'passive');
        if ($chalMode === 'passive') {
            $passive = ChallengeService::evaluatePassive($_POST, 'login', 1);
            if (in_array('honeypot_filled', $passive['reasons'], true)) {
                AuditLogger::log(
                    'login',
                    'warning',
                    'blocked',
                    '登录页蜜罐字段被异常填充',
                    $ip,
                    'LOGIN-HONEYPOT',
                    $method,
                    $uri,
                    Support::truncateBytes($name, 64),
                    [],
                    $cfg
                );
                Notice::alloc()->set(_t('安全校验未通过，请刷新登录页后重试。'), 'error');
                (new WidgetResponse(Request::getInstance(), Response::getInstance()))->goBack();
                exit;
            }
        } elseif ($chalMode === 'pow') {
            $payload = isset($_POST[ChallengeService::POW_FIELD]) && is_string($_POST[ChallengeService::POW_FIELD])
                ? $_POST[ChallengeService::POW_FIELD]
                : '';
            $powRes = ChallengeService::verifyPowPayload($payload, 'login');
            if (!$powRes['ok']) {
                Notice::alloc()->set($powRes['message'], 'error');
                (new WidgetResponse(Request::getInstance(), Response::getInstance()))->goBack();
                exit;
            }
        } elseif ($chalMode === 'turnstile') {
            $token = isset($_POST[ChallengeService::TURNSTILE_FIELD])
            && is_string($_POST[ChallengeService::TURNSTILE_FIELD])
                ? $_POST[ChallengeService::TURNSTILE_FIELD]
                : '';
            $secret = (string) ($cfg['turnstileSecretKey'] ?? '');
            $host = strtolower((string) parse_url(Support::trustedSiteUrl(), PHP_URL_HOST));
            $tsRes = ChallengeService::verifyTurnstile($token, $secret, $ip, $host);
            if ($tsRes['state'] !== 'pass') {
                $msg =
                    $tsRes['state'] === 'unavailable' && (string) ($cfg['turnstileFailSafe'] ?? '1') === '1'
                        ? 'Cloudflare Turnstile 验证服务暂时不可达，请稍后重试或联系站长启用本地 PoW 模式。'
                        : $tsRes['message'];
                Notice::alloc()->set($msg, 'error');
                (new WidgetResponse(Request::getInstance(), Response::getInstance()))->goBack();
                exit;
            }
        }

        $targetUser = LoginGuard::findUserByLogin($name);
        if (is_array($targetUser)) {
            $uid = (int) ($targetUser['uid'] ?? 0);
            if ($uid > 0 && TotpService::isEnabledForUser($uid)) {
                $isHttps = Support::isHttps(null, $cfg);
                $trustedCookie = isset($_COOKIE[Support::COOKIE_TRUSTED_DEVICE])
                && is_string($_COOKIE[Support::COOKIE_TRUSTED_DEVICE])
                    ? $_COOKIE[Support::COOKIE_TRUSTED_DEVICE]
                    : '';
                if ($isHttps && $trustedCookie !== '' && TotpService::isTrustedDeviceValid($uid, $trustedCookie)) {
                    self::mark2faVerifiedForRequest($uid);

                    return;
                }

                $verifiedUser = LoginGuard::verifyCredentialsReadOnly($name, $password);
                if (!is_array($verifiedUser)) {
                    $locked = LoginGuard::recordFailure($ip, $name, $cfg);
                    AuditLogger::log(
                        'login',
                        $locked ? 'critical' : 'warning',
                        $locked ? 'blocked' : 'logged',
                        $locked ? '2FA 账号连续失败触发锁定' : '2FA 账号密码校验失败',
                        $ip,
                        'LOGIN-FAIL',
                        $method,
                        $uri,
                        Support::truncateBytes($name, 64),
                        [],
                        $cfg
                    );
                    if ($locked) {
                        AlertNotifier::notifyIfEligible(
                            'login_lock',
                            '登录爆破触发锁定',
                            '来源 IP: ' . $ip . '，目标账号: ' . $name,
                            $cfg
                        );
                    }
                    Notice::alloc()->set(_t('用户名或密码无效'), 'error');
                    (new WidgetResponse(Request::getInstance(), Response::getInstance()))->goBack();
                    exit;
                }

                $options = Options::alloc();
                $trustedSite = Support::trustedSiteUrl($options);
                $adminDir =
                    '/'
                    . trim(
                        defined('__TYPECHO_ADMIN_DIR__') ? (string) constant('__TYPECHO_ADMIN_DIR__') : '/admin/',
                        '/'
                    )
                    . '/';
                $trustedAdmin = $trustedSite !== '' ? $trustedSite . $adminDir : (string) $options->adminUrl;
                $trustedIndex = $trustedSite !== ''
                    ? $trustedSite . ((int) $options->rewrite === 1 ? '/' : '/index.php/')
                    : (string) $options->index;
                $safeRef = LoginGuard::isSafeRedirect(
                    $referer,
                    $trustedSite !== '' ? $trustedSite : (string) $options->siteUrl,
                    $trustedAdmin
                )
                    ? $referer
                    : $trustedAdmin;
                $pendingToken = LoginGuard::createPending2fa($uid, $remember, $safeRef, $ip);
                Support::setCookie(
                    Support::COOKIE_PENDING_2FA,
                    $pendingToken,
                    time() + 300,
                    Support::cookiePath($options),
                    true,
                    'Lax',
                    $isHttps
                );
                $twoFaUrl = Common::url('action/' . Plugin::ACTION_PUBLIC . '?do=2fa', $trustedIndex);
                if (PHP_SAPI !== 'cli' && !headers_sent()) {
                    Support::emitRedirectAndExit($twoFaUrl, 302);
                }
            }
        }
    }

    /**
     * @param array<string, mixed> $cfg
     * @return array<int, string>
     */
    private static function computeAuthorizedExemptBodyFields(array $cfg, string $action, string $method): array
    {
        if ((string) ($cfg['adminExemption'] ?? '1') !== '1' || $method !== 'POST') {
            return [];
        }
        $user = User::alloc();
        if ($user->hasLogin() !== true) {
            return [];
        }
        $request = Request::getInstance();
        $security = Security::alloc();
        $referer = (string) $request->getReferer();
        $submitted = $request->get('_');
        if ($referer === '' || !is_string($submitted) || !hash_equals($security->getToken($referer), $submitted)) {
            return [];
        }

        if ($action === 'contents-post-edit' && $user->pass('contributor', true) === true) {
            return ['title', 'text', 'fields', 'slug'];
        }
        if ($action === 'contents-page-edit' && $user->pass('editor', true) === true) {
            return ['title', 'text', 'fields', 'slug'];
        }
        if ($action === 'themes-edit' && $user->pass('administrator', true) === true) {
            return ['content', 'customCss', 'customJs', 'headerCode', 'footerCode'];
        }
        if ($action === Plugin::ACTION_ADMIN && $user->pass('administrator', true) === true) {
            return ['ip_cidr', 'reason', 'wafAllowPaths', 'wafAllowRules', 'config_json'];
        }
        if (Support::startsWith($action, 'options-') && $user->pass('administrator', true) === true) {
            return [
                'description',
                'headerCode',
                'footerCode',
                'wafAllowPaths',
                'wafAllowRules',
                'trustedProxies',
                'customPrivateDir'
            ];
        }

        return [];
    }

    /**
     * @param array<string, mixed> $cfg
     */
    private static function maybeAutoBanForWaf(string $ip, string $ruleId, array $cfg): void
    {
        $threshold = (int) ($cfg['autoBanHits'] ?? 6);
        if ($threshold <= 0) {
            return;
        }
        $rate = RateLimiter::checkAndHit('waf_hit', $ip, max(1, $threshold - 1), 600);
        if (!$rate['degraded'] && !$rate['allowed']) {
            $minutes = max(1, (int) ($cfg['autoBanMinutes'] ?? 30));
            try {
                $db = Db::get();
                $now = time();
                $exists = $db->fetchRow(
                    $db
                        ->select('id')
                        ->from('table.securitykit_bans')
                        ->where('ip_cidr = ?', $ip)
                        ->where('list_type = ?', 'block')
                        ->limit(1)
                );
                if (!is_array($exists)) {
                    $db->query($db->insert('table.securitykit_bans')->rows([
                        'ip_cidr' => $ip,
                        'list_type' => 'block',
                        'source' => 'waf',
                        'reason' => 'WAF 连续触发规则：' . $ruleId,
                        'hit_count' => 1,
                        'expires_at' => $now + ($minutes * 60),
                        'created_at' => $now
                    ]));
                }
                IpListService::invalidateAndSync($cfg, $db);
                AlertNotifier::notifyIfEligible(
                    'waf_ban',
                    'WAF 连续命中自动封禁',
                    '已临时封禁 IP ' . $ip . '（' . $minutes . ' 分钟），规则：' . $ruleId,
                    $cfg
                );
            } catch (\Throwable $e) {
                Support::recordDegradation('auto_ban', $e->getMessage());
            }
        }
    }

    /**
     * @param array<string, mixed> $cfg
     */
    private static function blockWithEvent(
        int $status,
        string $title,
        string $msg,
        string $category,
        string $ruleId,
        string $ip,
        string $method,
        string $uri,
        array $cfg
    ): void {
        AuditLogger::log($category, 'warning', 'blocked', $msg, $ip, $ruleId, $method, $uri, '', [], $cfg);
        self::emitOrThrowBlock($status, $title, $msg, $ruleId);
    }

    /**
     * @param array<string, mixed> $cfg
     */
    private static function blockRateLimit(
        int $retryAfter,
        string $msg,
        string $ip,
        string $method,
        string $uri,
        array $cfg,
        string $account = ''
    ): void {
        $wait = max(1, $retryAfter);
        AuditLogger::log(
            'waf',
            'warning',
            'blocked',
            $msg . ' (Retry-After: ' . $wait . 's)',
            $ip,
            'RATE-LIMIT',
            $method,
            $uri,
            $account,
            [],
            $cfg
        );
        $html = Support::renderBlockPage(429, '访问频率过快', $msg . '，请在 ' . $wait . ' 秒后重试。', 'RATE-LIMIT');
        Support::emitStatusAndExit(429, $html, 'text/html', [
            'Retry-After' => (string) $wait,
            'Cache-Control' => 'no-store'
        ]);
    }

    private static function emitOrThrowBlock(int $status, string $title, string $message, string $ruleId): void
    {
        $html = Support::renderBlockPage($status, $title, $message, $ruleId);
        Support::emitStatusAndExit($status, $html, 'text/html', ['Cache-Control' => 'no-store']);
    }

    private static function consumePhysicalResetAndAudit(string $method = 'GET', string $uri = '/admin/'): void
    {
        try {
            $resetUser = TotpService::consumePhysicalResetIfPresent();
            if ($resetUser !== null) {
                $cfg = ConfigManager::load();
                AuditLogger::log(
                    'audit',
                    'critical',
                    'logged',
                    '通过服务器物理救援文件重置了 2FA：' . $resetUser,
                    IpResolver::resolve($cfg)['ip'],
                    'TOTP-PHYSICAL-RESET',
                    $method,
                    $uri,
                    $resetUser,
                    [],
                    $cfg
                );
            }
        } catch (\Throwable $e) {
            Support::recordDegradation('totp_reset', $e->getMessage());
        }
    }

    /**
     * Guards full-site search entry points before Widget\Archive executes unindexed LIKE scans.
     *
     * @param array<string, mixed> $cfg
     * @param array{isSearch: bool, isFeedSearch: bool, source: string, keywords: string} $searchInfo
     */
    private static function guardSearchRequest(
        array $cfg,
        array $searchInfo,
        string $ip,
        string $ua,
        string $method,
        string $uri
    ): void {
        try {
            $user = User::alloc();
            if ($user->hasLogin() === true) {
                return;
            }
        } catch (\Throwable $e) {
            // Continue guarding as anonymous when User cannot initialize.
        }

        $kwCheck = SearchGuard::validateKeywords($searchInfo['keywords'], $cfg);
        if (!$kwCheck['ok']) {
            AuditLogger::log(
                'waf',
                'info',
                'blocked',
                $kwCheck['message'],
                $ip,
                'SEARCH-KW-' . strtoupper($kwCheck['code']),
                $method,
                $uri,
                '',
                [],
                $cfg
            );
            $html = Support::renderBlockPage(400, '搜索关键词无效', $kwCheck['message'], 'SEARCH-KEYWORD');
            Support::emitStatusAndExit(400, $html, 'text/html', SearchGuard::noindexHeaders());
        }

        $options = Options::alloc();
        $trustedSite = Support::trustedSiteUrl($options);
        $siteBase = $trustedSite !== '' ? $trustedSite : (string) $options->siteUrl;
        $trustedIndex = $trustedSite !== ''
            ? $trustedSite . ((int) $options->rewrite === 1 ? '/' : '/index.php/')
            : (string) $options->index;

        $execLimit = max(2, (int) ($cfg['searchRateLimit'] ?? 15));
        $execWindow = max(10, (int) ($cfg['searchRateWindow'] ?? 60));

        // Canonicalize ?s= / POST s= directly to /search/<kw>/ to avoid form resubmission and double quota hits.
        if ($searchInfo['source'] === 'param_s') {
            $entryRate = RateLimiter::checkAndHit('search_entry', $ip, max(30, $execLimit * 2), $execWindow);
            if (!$entryRate['degraded'] && !$entryRate['allowed']) {
                $wait = max(1, $entryRate['retryAfter']);
                $html = Support::renderBlockPage(
                    429,
                    '搜索请求过于频繁',
                    '请等待 ' . $wait . ' 秒后再试。',
                    'SEARCH-RATE'
                );
                Support::emitStatusAndExit(429, $html, 'text/html', SearchGuard::noindexHeaders($wait));
            }
            $filtered = Common::filterSearchQuery($searchInfo['keywords']);
            if ($filtered === '') {
                return;
            }
            if (is_array(Router::get('search'))) {
                $canonicalUrl = Router::url('search', ['keywords' => urlencode($filtered)], $trustedIndex);
                if (PHP_SAPI !== 'cli' && !headers_sent()) {
                    Support::emitRedirectAndExit($canonicalUrl, 302);
                }

                return;
            }
        }

        $mode = (string) ($cfg['searchGuardMode'] ?? 'adaptive');
        if ($mode !== 'off') {
            $hasPass = SearchGuard::hasValidPassCookie($_COOKIE, $ip, $ua, null, $options);
            if (!$hasPass) {
                $requireChallenge = $mode === 'pow' || $mode === 'turnstile';
                if ($mode === 'adaptive') {
                    $freeIpLimit = max(1, (int) ($cfg['searchAdaptiveFreeLimit'] ?? 3));
                    $freeAllLimit = max(3, (int) ($cfg['searchAdaptiveGlobalLimit'] ?? 20));
                    $ipFree = RateLimiter::checkAndHit('search_free_ip', $ip, $freeIpLimit, 60);
                    if (!$ipFree['degraded'] && !$ipFree['allowed']) {
                        $requireChallenge = true;
                    } else {
                        // Only consume the global free bucket when this IP is still within its own free quota.
                        $allFree = RateLimiter::checkAndHit('search_free_all', 'global', $freeAllLimit, 60);
                        if (!$allFree['degraded'] && !$allFree['allowed']) {
                            $requireChallenge = true;
                        }
                    }
                }
                if ($requireChallenge) {
                    $safePath = $uri !== '' && $uri[0] === '/' && (!isset($uri[1]) || $uri[1] !== '/') ? $uri : '/';
                    $returnTo = $siteBase !== '' ? rtrim($siteBase, '/') . $safePath : $safePath;
                    $verifyUrl = Common::url('action/' . Plugin::ACTION_PUBLIC . '?do=search_verify', $trustedIndex);
                    $chalUrl = Common::url(
                        'action/' . Plugin::ACTION_PUBLIC . '?do=challenge&scope=search',
                        $trustedIndex
                    );
                    AuditLogger::log(
                        'waf',
                        'info',
                        'challenged',
                        '全站搜索触发前置人机校验（模式：' . $mode . '）',
                        $ip,
                        'SEARCH-CHALLENGE',
                        $method,
                        $uri,
                        '',
                        ['keywords' => Support::truncateBytes($searchInfo['keywords'], 48)],
                        $cfg
                    );
                    $html = SearchGuard::renderChallengePage(
                        $returnTo,
                        $searchInfo['keywords'],
                        $cfg,
                        $verifyUrl,
                        $chalUrl,
                        '',
                        '',
                        $options
                    );
                    Support::emitStatusAndExit(403, $html, 'text/html', SearchGuard::noindexHeaders());
                }
            }
        }

        // Enforce execution rate limit even for pass holders / adaptive free quota.
        $execRate = RateLimiter::checkAndHit('search_exec', $ip, $execLimit, $execWindow);
        if (!$execRate['degraded'] && !$execRate['allowed']) {
            $wait = max(1, $execRate['retryAfter']);
            AuditLogger::log(
                'waf',
                'warning',
                'blocked',
                '全站搜索执行速率超限 (Retry-After: ' . $wait . 's)',
                $ip,
                'SEARCH-RATE',
                $method,
                $uri,
                '',
                [],
                $cfg
            );
            $html = Support::renderBlockPage(
                429,
                '搜索请求过于频繁',
                '当前来源搜索频率过高，请在 ' . $wait . ' 秒后重试。',
                'SEARCH-RATE'
            );
            Support::emitStatusAndExit(429, $html, 'text/html', SearchGuard::noindexHeaders($wait));
        }
    }
}
