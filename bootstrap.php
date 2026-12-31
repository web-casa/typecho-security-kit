<?php

declare(strict_types=1);

// Optional early auto_prepend_file bootstrap for Typecho SecurityKit.
// Runs strictly before DB/CMS initialization with zero DB queries, stage-level
// completion flags, and silent fail-open error isolation.

if (!defined('__TYPECHO_ROOT_DIR__') && isset($_SERVER['SCRIPT_FILENAME']) && is_string($_SERVER['SCRIPT_FILENAME']) && realpath($_SERVER['SCRIPT_FILENAME']) === __FILE__) {
    exit;
}

if (defined('__SECURITYKIT_PREPEND__')) {
    return;
}
define('__SECURITYKIT_PREPEND__', true);

$GLOBALS['__SECURITYKIT_STAGE__'] = [
    'attempted' => true,
    'ip_ban_checked' => false,
    'early_probe_checked' => false,
    'global_rate_checked' => false
];

try {
    if (defined('__SECURITYKIT_BYPASS__') && constant('__SECURITYKIT_BYPASS__') === true) {
        return;
    }

    $skServiceDir = __DIR__ . DIRECTORY_SEPARATOR . 'Service';
    foreach (['Support.php', 'IpResolver.php', 'RateLimiter.php', 'WafEngine.php'] as $skFile) {
        $skPath = $skServiceDir . DIRECTORY_SEPARATOR . $skFile;
        if (!is_file($skPath)) {
            return;
        }
        require_once $skPath;
    }

    if (\TypechoPlugin\SecurityKit\Service\Support::isBypassed()) {
        return;
    }

    $skPrivateDir = \TypechoPlugin\SecurityKit\Service\Support::privateDir();
    if ($skPrivateDir === '') {
        return;
    }

    $skSnapshot = \TypechoPlugin\SecurityKit\Service\Support::readJsonFile(
        $skPrivateDir . DIRECTORY_SEPARATOR . 'prepend-snapshot.json'
    );
    if (
        !is_array($skSnapshot)
        || ($skSnapshot['enabled'] ?? false) !== true
        || (int) ($skSnapshot['expiresAt'] ?? 0) < time()
    ) {
        return;
    }

    $skIpInfo = \TypechoPlugin\SecurityKit\Service\IpResolver::resolve($skSnapshot);
    $skIp = $skIpInfo['ip'];

    $skNow = time();
    $skAllows = is_array($skSnapshot['activeAllows'] ?? null) ? $skSnapshot['activeAllows'] : [];
    $skBans = [];
    if (is_array($skSnapshot['activeBanEntries'] ?? null)) {
        foreach ($skSnapshot['activeBanEntries'] as $skEntry) {
            if (!is_array($skEntry) || !isset($skEntry['cidr']) || !is_string($skEntry['cidr'])) {
                continue;
            }
            $skExp = (int) ($skEntry['exp'] ?? 0);
            if ($skExp === 0 || $skExp > $skNow) {
                $skBans[] = $skEntry['cidr'];
            }
        }
    } elseif (is_array($skSnapshot['activeBans'] ?? null)) {
        $skBans = $skSnapshot['activeBans'];
    }
    $skListResult = \TypechoPlugin\SecurityKit\Service\WafEngine::evaluateIpLists($skIp, $skAllows, $skBans);
    if ($skListResult === 'allow') {
        $GLOBALS['__SECURITYKIT_STAGE__']['ip_ban_checked'] = true;
        $GLOBALS['__SECURITYKIT_STAGE__']['early_probe_checked'] = true;
        $GLOBALS['__SECURITYKIT_STAGE__']['global_rate_checked'] = true;

        return;
    }
    if ($skListResult === 'block') {
        $skHtml = \TypechoPlugin\SecurityKit\Service\Support::renderBlockPage(
            403,
            '访问已被安全策略拦截',
            '当前来源 IP 暂时处于安全封禁名单中。如您为正常访客，请稍后重试或联系站长核实。'
        );
        \TypechoPlugin\SecurityKit\Service\Support::emitStatusAndExit(
            403,
            $skHtml,
            'text/html',
            ['Cache-Control' => 'no-store']
        );
    }
    $GLOBALS['__SECURITYKIT_STAGE__']['ip_ban_checked'] = true;

    $skUri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '/';
    $skWafMode = (string) ($skSnapshot['wafMode'] ?? 'balanced');
    $skRulesets = is_array($skSnapshot['rulesets'] ?? null) ? $skSnapshot['rulesets'] : [];
    $skAllowRules = is_array($skSnapshot['allowRules'] ?? null) ? $skSnapshot['allowRules'] : [];
    $skAllowPaths = is_array($skSnapshot['allowPaths'] ?? null) ? $skSnapshot['allowPaths'] : [];

    // Pre-CMS runs only identity-independent URI probe checks; body rules run inside CMS with auth+CSRF context.
    if ($skWafMode === 'balanced' || $skWafMode === 'strict') {
        $skProbeHit = \TypechoPlugin\SecurityKit\Service\WafEngine::inspectProbeUri(
            $skUri,
            $skWafMode,
            $skRulesets,
            $skAllowRules,
            $skAllowPaths
        );
        if ($skProbeHit !== null) {
            $skHtml = \TypechoPlugin\SecurityKit\Service\Support::renderBlockPage(
                403,
                '请求已被防火墙拦截',
                '检测到对敏感路径的异常探测行为，本次请求已被安全策略阻断。',
                $skProbeHit['ruleId']
            );
            \TypechoPlugin\SecurityKit\Service\Support::emitStatusAndExit(
                403,
                $skHtml,
                'text/html',
                ['Cache-Control' => 'no-store']
            );
        }
        $GLOBALS['__SECURITYKIT_STAGE__']['early_probe_checked'] = true;
    }

    $skLimit = max(10, (int) ($skSnapshot['globalRateLimit'] ?? 120));
    $skWindow = max(10, (int) ($skSnapshot['globalRateWindow'] ?? 60));
    $skRate = \TypechoPlugin\SecurityKit\Service\RateLimiter::checkAndHit('global', $skIp, $skLimit, $skWindow);
    if (!$skRate['degraded']) {
        $GLOBALS['__SECURITYKIT_STAGE__']['global_rate_checked'] = true;
        if (!$skRate['allowed']) {
            $skHtml = \TypechoPlugin\SecurityKit\Service\Support::renderBlockPage(
                429,
                '访问频率过快',
                '您的请求过于频繁，请稍作等待后再试。'
            );
            \TypechoPlugin\SecurityKit\Service\Support::emitStatusAndExit(
                429,
                $skHtml,
                'text/html',
                [
                    'Retry-After' => (string) max(1, $skRate['retryAfter']),
                    'Cache-Control' => 'no-store'
                ]
            );
        }
    }
} catch (\Throwable $e) {
    // Fail open without setting stage completion flags so CMS hooks handle checks cleanly.
    error_log('[SecurityKit prepend] ' . $e->getMessage());
}
