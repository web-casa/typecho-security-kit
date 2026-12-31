<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Common;
use Typecho\Db;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Runtime self-diagnostics separating actual operational health from configuration scores.
 * Supports redacted plain-text diagnostic bundle export and safe self-healing actions.
 */
final class DiagnosticsService
{
    /**
     * @param array<string, mixed> $cfg
     * @return array{
     *   items: array<int, array{key: string, label: string, status: string, detail: string}>,
     *   alertHistory: array<int, array{ts: int, topic: string, title: string, webhookOk: bool, webhookMsg: string, emailOk: bool, emailMsg: string, webhookEnabled: bool, emailEnabled: bool}>,
     *   degradations: array<string, array{module: string, count: int, lastAt: int, lastMessage: string}>,
     *   synergy: array<string, array{label: string, active: bool, detail: string}>,
     *   plainReport: string
     * }
     */
    public static function inspect(array $cfg, ?Db $db = null): array
    {
        $items = [];
        $customDir = (string) ($cfg['customPrivateDir'] ?? '');

        // 1. Emergency bypass warning
        $bypassReason = Support::bypassReason();
        $items[] = [
            'key' => 'bypass',
            'label' => '紧急旁路状态',
            'status' => $bypassReason === '' ? 'ok' : 'error',
            'detail' => $bypassReason === ''
                ? '正常防护中（未启用旁路）'
                : '警告：当前处于紧急旁路模式（原因：' . $bypassReason . '），排障完毕后请立即移除！'
        ];

        // 2. Persistent private directory
        $pDir = Support::persistentPrivateDir('', $customDir);
        $degradedDir = Support::isPersistentDirDegraded();
        $items[] = [
            'key' => 'private_dir',
            'label' => '持久化私有目录',
            'status' => $pDir !== '' && !$degradedDir ? 'ok' : ($pDir !== '' ? 'warn' : 'error'),
            'detail' => $pDir === ''
                ? '不可用（无法创建私有目录）'
                : (
                    $degradedDir
                        ? '已降级至系统临时目录（重启/清理 /tmp 可能丢失密钥或快照），请检查 usr/ 权限或配置 customPrivateDir'
                        : '正常可写（独立持久化保护目录，已写入 .htaccess + index.php 阻断）'
                )
        ];

        // 3. Master key ring
        $ring = Support::masterKeyRing($customDir);
        $keyStatus =
            $ring['source'] === 'constant' || $ring['source'] === 'persistent_file'
                ? 'ok'
                : ($ring['source'] === 'temp_file' ? 'warn' : 'error');
        $keyLabelMap = [
            'constant' => 'config.inc.php 独立常量 (__SECURITYKIT_SECRET_KEY__)',
            'persistent_file' => '持久化受保护密钥文件 (master-key.php，修改 config.inc.php 不影响 2FA)',
            'temp_file' => '临时目录密钥（建议迁至持久化目录或配置 __SECURITYKIT_SECRET_KEY__ 常量）',
            'unavailable' => '主密钥不可用'
        ];
        $items[] = [
            'key' => 'master_key',
            'label' => '2FA 与签名主密钥 (v2)',
            'status' => $keyStatus,
            'detail' => $keyLabelMap[$ring['source']] ?? $ring['source']
        ];

        // 3b. Legacy v1.0.0 TOTP secret / recovery code migration state & real decryption probe
        $legacyStats = TotpService::countLegacySecretsOrCodes($db);
        $readCheck = TotpService::verifyConfiguredSecretsReadable($db);
        if ($readCheck['unreadable'] > 0) {
            $items[] = [
                'key' => 'totp_migration',
                'label' => '2FA 密钥可读性校验',
                'status' => 'error',
                'detail' =>
                    '严重警告：检测到 '
                        . $readCheck['unreadable']
                        . ' 个已绑定 2FA 密钥无法用当前密钥环解密（请勿重启登录，先核查私有目录或通过 .securitykit-reset-2fa 重置）'
            ];
        } elseif ($legacyStats['legacySecrets'] > 0) {
            $items[] = [
                'key' => 'totp_migration',
                'label' => '旧版 2FA 密钥迁移',
                'status' => 'error',
                'detail' =>
                    '检测到 '
                        . $legacyStats['legacySecrets']
                        . ' 个旧版 TOTP 密钥尚未迁至 v2（可能因提前修改了 config.inc.php 导致解密失败，请核对或通过物理文件重置）'
            ];
        } elseif ($legacyStats['legacyRecoveryUsers'] > 0) {
            $items[] = [
                'key' => 'totp_migration',
                'label' => '旧版 2FA 恢复码升级',
                'status' => 'warn',
                'detail' =>
                    '检测到 '
                        . $legacyStats['legacyRecoveryUsers']
                        . ' 个账号仍在使用 v1.0.0 恢复码（依赖 config.inc.php 摘要），建议前往「安全概览与 2FA」点击重新生成恢复码'
            ];
        } else {
            $items[] = [
                'key' => 'totp_migration',
                'label' => '2FA 密钥与恢复码版本',
                'status' => 'ok',
                'detail' => '已全部采用持久化 v2 格式（修改 config.inc.php 不受影响）'
            ];
        }

        // 4. Prepend (.user.ini) & snapshot TTL
        $prependInfo = PrependManager::inspect();
        $snapMeta = ConfigManager::getSnapshotMeta($customDir);
        $prependOn = (string) ($cfg['prependMode'] ?? '0') === '1';
        if (!$prependOn) {
            $items[] = [
                'key' => 'prepend',
                'label' => '.user.ini 前置加速',
                'status' => 'ok',
                'detail' =>
                    '未启用（使用默认双钩子防护；'
                        . ($prependInfo['supported'] ? '当前环境支持按需开启' : $prependInfo['message'])
                        . '）'
            ];
        } else {
            $remHours = (int) floor($snapMeta['remainingSeconds'] / 3600);
            $snapOk = $snapMeta['exists'] && $snapMeta['enabled'] && !$snapMeta['expired'];
            $items[] = [
                'key' => 'prepend',
                'label' => '.user.ini 前置加速与快照',
                'status' => $snapOk ? ($remHours < 48 ? 'warn' : 'ok') : 'error',
                'detail' => $snapOk
                    ? '快照正常，剩余有效期约 ' . $remHours . ' 小时（自动每 24h 无感续期）'
                    : '快照缺失或已过期，请点击「一键自愈修复」立即重建'
            ];
        }

        // 5. Real IP resolution
        $ipInfo = IpResolver::resolve($cfg);
        $items[] = [
            'key' => 'real_ip',
            'label' => '真实客户端 IP 识别',
            'status' => $ipInfo['uncertain'] ? 'warn' : 'ok',
            'detail' =>
                '当前识别 IP：'
                    . $ipInfo['ip']
                    . '（来源：'
                    . $ipInfo['source']
                    . ($ipInfo['uncertain'] ? '，代理链异常已回退' : '')
                    . '）'
        ];

        // 6. Integrity scan & official manifest
        $latestScan = IntegrityScanner::getLatestReport($db);
        $coreVer = defined('\Typecho\Common::VERSION') ? Common::VERSION : 'unknown';
        $hasOfficial = OfficialCoreManifest::forVersion($coreVer) !== null;
        if (!is_array($latestScan)) {
            $items[] = [
                'key' => 'scan',
                'label' => '完整性体检状态',
                'status' => 'warn',
                'detail' =>
                    '尚未执行过体检（'
                        . ($hasOfficial ? '支持 Typecho ' . $coreVer . ' 官方哈希核对' : '当前核心版本仅支持本地基线')
                        . '）'
            ];
        } else {
            $complete = (bool) ($latestScan['complete'] ?? true);
            $ageDays = (int) floor((time() - (int) ($latestScan['createdAt'] ?? 0)) / 86400);
            $scanStatus = !$complete || (int) ($latestScan['issueCount'] ?? 0) > 0 || $ageDays > 30 ? 'warn' : 'ok';
            $items[] = [
                'key' => 'scan',
                'label' => '完整性体检状态',
                'status' => $scanStatus,
                'detail' =>
                    (string) ($latestScan['summary'] ?? '')
                        . '（距今 '
                        . max(0, $ageDays)
                        . ' 天'
                        . ($complete ? '，扫描完整' : '，部分完成')
                        . '）'
            ];
        }

        // 7. Alert history
        $alertHistory = AlertNotifier::getHistory($db);
        if (count($alertHistory) > 0) {
            $last = $alertHistory[count($alertHistory) - 1];
            $anyFailed = $last['webhookEnabled'] && !$last['webhookOk'] || $last['emailEnabled'] && !$last['emailOk'];
            $items[] = [
                'key' => 'alert',
                'label' => '最近告警投递结果',
                'status' => $anyFailed ? 'error' : 'ok',
                'detail' =>
                    gmdate('Y-m-d H:i:s', $last['ts'])
                        . ' UTC — '
                        . ($anyFailed ? '存在投递失败，请核查下方记录' : '投递成功')
            ];
        } else {
            $items[] = [
                'key' => 'alert',
                'label' => '最近告警投递结果',
                'status' => 'ok',
                'detail' => '尚无历史投递记录'
            ];
        }

        // 8. Sibling ecosystem synergy
        $ck = CacheKitBridge::status();
        $skSpeedActive = Support::isPluginActive('SpeedKit');
        $seoActive = Support::isPluginActive('SEOKit');
        $smActive = Support::isPluginActive('SitemapExpert');
        $synergy = [
            'CacheKit' => [
                'label' => 'CacheKit（对象缓存）',
                'active' => $ck['available'],
                'detail' => $ck['available']
                    ? '已接入（驱动：'
                    . $ck['activeDriver']
                    . ' / 引擎：'
                    . $ck['transport']
                    . ($ck['prependReady'] ? '，Pre-CMS 就绪' : '')
                    . '）'
                    : (
                        $ck['installed']
                            ? '已安装但未启用/降级（当前使用内置本地分片文件与快照）'
                            : '未安装（使用内置本地分片文件与快照）'
                    )
            ],
            'SpeedKit' => [
                'label' => 'SpeedKit（全页加速）',
                'active' => $skSpeedActive,
                'detail' => $skSpeedActive
                    ? '已协同（延迟缓存命中后置执行 WAF；评论脚本已标记 data-no-delay="1"，sk_ts 窗口兼容 8 天）'
                    : '未启用'
            ],
            'SEOKit' => [
                'label' => 'SEOKit（SEO & GEO）',
                'active' => $seoActive,
                'detail' => $seoActive ? '已协同（零独占 Hook 冲突）' : '未启用'
            ],
            'SitemapExpert' => [
                'label' => 'SitemapExpert（站点地图）',
                'active' => $smActive,
                'detail' => $smActive ? '已协同（零独占 Hook 冲突）' : '未启用'
            ]
        ];

        $degradations = Support::getDegradationLog();

        $lines = [
            '=== SecurityKit v' . Support::PLUGIN_VERSION . ' Diagnostics (Redacted) ===',
            'PHP: ' . PHP_VERSION . ' (' . PHP_SAPI . ') | Typecho: ' . $coreVer,
            'Generated (UTC): ' . gmdate('Y-m-d H:i:s'),
            ''
        ];
        foreach ($items as $it) {
            $lines[] =
                '[' . strtoupper($it['status']) . '] ' . $it['label'] . ': ' . Support::redactSecretText($it['detail']);
        }
        $lines[] = '';
        foreach ($synergy as $syn) {
            $lines[] = '[SYNERGY] ' . $syn['label'] . ': ' . $syn['detail'];
        }
        if (count($degradations) > 0) {
            $lines[] = '';
            $lines[] = '--- Module Degradations ---';
            foreach ($degradations as $deg) {
                $lines[] =
                    $deg['module']
                    . ' x'
                    . $deg['count']
                    . ' @'
                    . gmdate('Y-m-d H:i', $deg['lastAt'])
                    . ': '
                    . $deg['lastMessage'];
            }
        }

        return [
            'items' => $items,
            'alertHistory' => array_reverse($alertHistory),
            'degradations' => $degradations,
            'synergy' => $synergy,
            'plainReport' => implode("\n", $lines)
        ];
    }

    /**
     * Safe one-click self-heal: ensures persistent dir protection, refreshes IP/prepend snapshots, and runs retention prune.
     *
     * @param array<string, mixed> $cfg
     */
    public static function selfHeal(array $cfg, ?Db $db = null): string
    {
        $customDir = (string) ($cfg['customPrivateDir'] ?? '');
        $pDir = Support::persistentPrivateDir('', $customDir);
        TotpService::migrateLegacySecrets($db);
        IpListService::invalidateAndSync($cfg, $db);
        AuditLogger::prune(
            max(1, (int) ($cfg['logRetentionDays'] ?? 30)),
            max(100, (int) ($cfg['maxEvents'] ?? 5000)),
            $db
        );

        return $pDir !== ''
            ? '已完成自愈修复：持久化目录权限已加固、IP 名单缓存与前置快照已重建、过期记录已裁剪。'
            : '已完成缓存重建与过期裁剪，但持久化目录仍不可写，请检查 usr/ 权限或配置自定义目录。';
    }
}
