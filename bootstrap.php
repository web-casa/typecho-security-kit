<?php

declare(strict_types=1);

// Optional early auto_prepend_file bootstrap for Typecho SecurityKit.
// Runs strictly before DB/CMS initialization with zero DB queries, stage-level
// completion flags, and silent fail-open error isolation.

if (
    !defined('__TYPECHO_ROOT_DIR__')
    && isset($_SERVER['SCRIPT_FILENAME'])
    && is_string($_SERVER['SCRIPT_FILENAME'])
    && realpath($_SERVER['SCRIPT_FILENAME']) === __FILE__
) {
    exit;
}

if (defined('__SECURITYKIT_PREPEND__')) {
    return;
}
define('__SECURITYKIT_PREPEND__', true);

$skStage = [
    'attempted' => true,
    'ip_ban_checked' => false,
    'early_probe_checked' => false,
    'global_rate_checked' => false
];
$GLOBALS['__SECURITYKIT_STAGE__'] = $skStage;

try {
    if (defined('__SECURITYKIT_BYPASS__') && constant('__SECURITYKIT_BYPASS__') === true) {
        return;
    }

    $skServiceDir = __DIR__ . DIRECTORY_SEPARATOR . 'Service';
    foreach ([
        'Support.php',
        'CacheKitBridge.php',
        'IpResolver.php',
        'IpListService.php',
        'RateLimiter.php',
        'WafEngine.php'
    ] as $skFile) {
        $skPath = $skServiceDir . DIRECTORY_SEPARATOR . $skFile;
        if (!is_file($skPath)) {
            return;
        }
        require_once $skPath;
    }

    if (\TypechoPlugin\SecurityKit\Service\Support::isBypassed()) {
        return;
    }

    // Softly bootstrap sibling CacheKit in Pre-CMS mode (zero DB queries).
    \TypechoPlugin\SecurityKit\Service\CacheKitBridge::tryBootstrapPreCms();

    $skSnapshot = null;
    $skPersistentDir = \TypechoPlugin\SecurityKit\Service\Support::persistentPrivateDir();
    if ($skPersistentDir !== '') {
        $skSnapshot = \TypechoPlugin\SecurityKit\Service\Support::readProtectedJsonFile(
            $skPersistentDir . DIRECTORY_SEPARATOR . 'prepend-snapshot.php'
        );
    }
    if (!is_array($skSnapshot)) {
        $skPrivateDir = \TypechoPlugin\SecurityKit\Service\Support::privateDir();
        if ($skPrivateDir !== '') {
            $skSnapshot = \TypechoPlugin\SecurityKit\Service\Support::readProtectedJsonFile(
                $skPrivateDir . DIRECTORY_SEPARATOR . 'prepend-snapshot.json'
            );
        }
    }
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
    $skCompiled = \TypechoPlugin\SecurityKit\Service\IpListService::fromSnapshot($skSnapshot);
    $skListEval = \TypechoPlugin\SecurityKit\Service\IpListService::evaluateCompiled($skIp, $skCompiled, $skNow);
    $skListResult = $skListEval['decision'];
    if ($skListResult === 'allow') {
        $skStage['ip_ban_checked'] = true;
        $skStage['early_probe_checked'] = true;
        $skStage['global_rate_checked'] = true;
        $GLOBALS['__SECURITYKIT_STAGE__'] = $skStage;

        return;
    }
    if ($skListResult === 'block') {
        $skHtml = \TypechoPlugin\SecurityKit\Service\Support::renderBlockPage(
            403,
            '访问已被安全策略拦截',
            '当前来源 IP 暂时处于安全封禁名单中。如您为正常访客，请稍后重试或联系站长核实。'
        );
        \TypechoPlugin\SecurityKit\Service\Support::emitStatusAndExit(403, $skHtml, 'text/html', [
            'Cache-Control' => 'no-store'
        ]);
    }
    $skStage['ip_ban_checked'] = true;
    $GLOBALS['__SECURITYKIT_STAGE__'] = $skStage;

    $skUri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '/';
    $skWafMode = (string) ($skSnapshot['wafMode'] ?? 'balanced');
    $skRulesets = is_array($skSnapshot['rulesets'] ?? null)
        ? array_values(array_filter($skSnapshot['rulesets'], 'is_string'))
        : [];
    $skAllowRules = is_array($skSnapshot['allowRules'] ?? null)
        ? array_values(array_filter($skSnapshot['allowRules'], 'is_string'))
        : [];
    $skAllowPaths = is_array($skSnapshot['allowPaths'] ?? null)
        ? array_values(array_filter($skSnapshot['allowPaths'], 'is_string'))
        : [];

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
            \TypechoPlugin\SecurityKit\Service\Support::emitStatusAndExit(403, $skHtml, 'text/html', [
                'Cache-Control' => 'no-store'
            ]);
        }
        $skStage['early_probe_checked'] = true;
        $GLOBALS['__SECURITYKIT_STAGE__'] = $skStage;
    }

    $skLimit = max(10, (int) ($skSnapshot['globalRateLimit'] ?? 120));
    $skWindow = max(10, (int) ($skSnapshot['globalRateWindow'] ?? 60));
    $skRate = \TypechoPlugin\SecurityKit\Service\RateLimiter::checkAndHit('global', $skIp, $skLimit, $skWindow);
    if (!$skRate['degraded']) {
        $skStage['global_rate_checked'] = true;
        $GLOBALS['__SECURITYKIT_STAGE__'] = $skStage;
        if (!$skRate['allowed']) {
            $skHtml = \TypechoPlugin\SecurityKit\Service\Support::renderBlockPage(
                429,
                '访问频率过快',
                '您的请求过于频繁，请稍作等待后再试。'
            );
            \TypechoPlugin\SecurityKit\Service\Support::emitStatusAndExit(429, $skHtml, 'text/html', [
                'Retry-After' => (string) max(1, $skRate['retryAfter']),
                'Cache-Control' => 'no-store'
            ]);
        }
    }
} catch (\Throwable $e) {
    // Fail open without setting stage completion flags so CMS hooks handle checks cleanly.
    error_log('[SecurityKit prepend] ' . $e->getMessage());
}
