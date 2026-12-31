<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Transparent AIOS-inspired 0-100 configuration posture score (explicitly
 * framed as a configuration checklist summary, not a security certification).
 */
final class ScoreEvaluator
{
    /**
     * @param array<string, mixed> $config
     * @param array<string, mixed>|null $latestScan
     * @return array{score: int, grade: string, label: string, checks: array<int, array{key: string, title: string, points: int, maxPoints: int, status: string, tip: string, tier: string}>}
     */
    public static function evaluate(
        array $config,
        int $adminUid = 0,
        ?Db $db = null,
        ?array $latestScan = null,
        ?bool $isHttpsOverride = null
    ): array {
        $isHttps = $isHttpsOverride ?? Support::isHttps(null, $config);
        $hasTotp = $adminUid > 0 && TotpService::isEnabledForUser($adminUid, $db);
        $baselineMeta = IntegrityScanner::getBaselineMeta($db);

        $checks = [];

        $checks[] = self::item(
            'waf',
            '应用层防火墙 (WAF)',
            18,
            (string) ($config['enabled'] ?? '1') === '1'
            && in_array((string) ($config['wafMode'] ?? 'balanced'), ['balanced', 'strict'], true)
                ? 18
                : ((string) ($config['wafMode'] ?? '') === 'observe' ? 10 : 0),
            (string) ($config['wafMode'] ?? '') === 'observe'
                ? '当前为观察模式，确认无误报后可切换为均衡拦截。'
                : '均衡拦截常见 SQLi/XSS/LFI/RCE/敏感探测载荷，并自动豁免已授权编辑器正文。',
            'basic'
        );

        $checks[] = self::item(
            'login_protect',
            '登录防爆破与入口限流',
            15,
            (string) ($config['loginProtection'] ?? '1') === '1' ? 15 : 0,
            '在进入 Typecho 内核前实施 IP×账号阶梯锁定，避免 sleep(3) 耗尽 PHP-FPM。',
            'basic'
        );

        $checks[] = self::item(
            'xmlrpc',
            'XML-RPC / Pingback 收敛',
            12,
            (string) ($config['xmlrpcMode'] ?? 'disable_all') === 'disable_all'
                ? 12
                : ((string) ($config['xmlrpcMode'] ?? '') === 'disable_pingback' ? 9 : 0),
            '关闭未使用的 XML-RPC 或前置拦截 Pingback / multicall 可大幅降低爆破与 SSRF 风险。',
            'basic'
        );

        $checks[] = self::item(
            'upload_guard',
            '上传安全预检',
            10,
            (string) ($config['uploadGuard'] ?? '1') === '1' ? 10 : 0,
            '建议同时在 Nginx/Apache 配置中禁止 usr/uploads 执行 PHP 脚本。',
            'basic'
        );

        $checks[] = self::item(
            'comment_guard',
            '评论无感防刷',
            10,
            (string) ($config['commentGuardMode'] ?? 'passive') !== 'off' ? 10 : 0,
            '默认采用被动时间窗与蜜罐，边缘可疑评论自动转待审，零打扰真实访客。',
            'basic'
        );

        $checks[] = self::item(
            'headers',
            '基线安全响应头',
            5,
            (string) ($config['securityHeaders'] ?? '1') === '1' ? 5 : 0,
            '自动补充 nosniff / SAMEORIGIN / strict-origin-when-cross-origin（不覆盖既有严格头）。',
            'basic'
        );

        $checks[] = self::item(
            'theme_editor',
            '双端禁用主题源码在线编辑',
            5,
            (string) ($config['disableThemeEditor'] ?? '1') === '1' ? 5 : 0,
            '同时封锁后台编辑器页面与 themes-edit 提交动作，降低后台失陷后的扩权风险。',
            'inter'
        );

        $checks[] = self::item(
            'https',
            'HTTPS 加密传输',
            5,
            $isHttps ? 5 : 0,
            $isHttps
                ? '当前连接已启用 HTTPS，可安全启用 30 天信任设备 Cookie。'
                : '建议全站启用 HTTPS，以保护后台会话、门禁与 2FA 令牌安全。',
            'basic'
        );

        $checks[] = self::item(
            'totp_2fa',
            '管理员 TOTP 两步验证',
            10,
            $hasTotp ? 10 : 0,
            $hasTotp
                ? '当前管理员已启用零泄漏前置两步验证（含离线恢复码）。'
                : '推荐在高级模式绑定纯本地 TOTP 动态验证器，HTTPS 下支持 30 天信任设备。',
            'advanced'
        );

        $checks[] = self::item(
            'baseline',
            '核心文件完整性基线',
            5,
            $baselineMeta['hasBaseline'] ? 5 : 0,
            $baselineMeta['hasBaseline']
                ? '已建立 SHA-256 核心基线，可在体检页随时复查变更。'
                : '建议前往「完整性体检」建立当前站点核心文件基线。',
            'inter'
        );

        $scanIssues = is_array($latestScan) ? (int) ($latestScan['issueCount'] ?? 0) : -1;
        $checks[] = self::item(
            'scan_clean',
            '最近体检状态',
            5,
            $scanIssues === 0 ? 5 : ($scanIssues > 0 ? 2 : 0),
            $scanIssues === 0
                ? '最近一次只读体检未发现异常。'
                : ($scanIssues > 0 ? '存在待核实风险项，请前往「完整性体检」逐项确认。' : '尚未执行过站点完整性体检。'),
            'inter'
        );

        $total = 0;
        $max = 0;
        foreach ($checks as $chk) {
            $total += $chk['points'];
            $max += $chk['maxPoints'];
        }
        $score = $max > 0 ? (int) round(($total / $max) * 100) : 0;

        if ($score >= 85) {
            $grade = 'A';
            $label = '防护良好';
        } elseif ($score >= 70) {
            $grade = 'B';
            $label = '基础达标';
        } elseif ($score >= 50) {
            $grade = 'C';
            $label = '有待加固';
        } else {
            $grade = 'D';
            $label = '存在明显短板';
        }

        return [
            'score' => $score,
            'grade' => $grade,
            'label' => $label,
            'checks' => $checks
        ];
    }

    /**
     * @return array{key: string, title: string, points: int, maxPoints: int, status: string, tip: string, tier: string}
     */
    private static function item(
        string $key,
        string $title,
        int $maxPoints,
        int $points,
        string $tip,
        string $tier
    ): array {
        $status = $points >= $maxPoints ? 'pass' : ($points > 0 ? 'partial' : 'warn');

        return [
            'key' => $key,
            'title' => $title,
            'points' => $points,
            'maxPoints' => $maxPoints,
            'status' => $status,
            'tip' => $tip,
            'tier' => $tier
        ];
    }
}
