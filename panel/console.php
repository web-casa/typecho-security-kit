<?php

declare(strict_types=1);

use Typecho\Common;
use Typecho\Db;
use TypechoPlugin\SecurityKit\Plugin;
use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\IntegrityScanner;
use TypechoPlugin\SecurityKit\Service\IpResolver;
use TypechoPlugin\SecurityKit\Service\ScoreEvaluator;
use TypechoPlugin\SecurityKit\Service\Support;
use TypechoPlugin\SecurityKit\Service\TotpService;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

// Mandatory secondary auth check: POST panel=... bypasses Widget\Menu in admin/extending.php.
$user->pass('administrator');
$db = Db::get();
$cfg = ConfigManager::load($options);
$ipInfo = IpResolver::resolve($cfg);

$rawTab = $request->get('tab', 'overview');
$tab = is_string($rawTab) && in_array($rawTab, ['overview', 'firewall', 'scanner', 'audit'], true) ? $rawTab : 'overview';

$panelBaseUrl = Common::url('extending.php?panel=' . rawurlencode(Plugin::PANEL_PATH), (string) $options->adminUrl);
$settingsUrl = Common::url('options-plugin.php?config=' . Support::PLUGIN_NAME, (string) $options->adminUrl);
$actionBase = '/action/' . Plugin::ACTION_ADMIN . '?do=';

$latestReport = IntegrityScanner::getLatestReport($db);
$baselineMeta = IntegrityScanner::getBaselineMeta($db);
$scoreData = ScoreEvaluator::evaluate($cfg, (int) $user->uid, $db, $latestReport);
$trendDays = AuditLogger::dailyCounts(7, $db);

// Prepare 7-day trend SVG coordinates.
$maxTrend = 1;
foreach ($trendDays as $d) {
    if ($d['count'] > $maxTrend) {
        $maxTrend = $d['count'];
    }
}

$score = $scoreData['score'];
$ringCircumference = 2 * M_PI * 44;
$ringOffset = $ringCircumference * (1 - ($score / 100));
$ringColor = $score >= 85 ? '#10b981' : ($score >= 70 ? '#3b82f6' : ($score >= 50 ? '#f59e0b' : '#ef4444'));

// Read one-time recovery codes if just bound.
$onceRecoveryCodes = null;
$rcKey = 'totp_show_rc:' . (int) $user->uid;
$rcRow = $db->fetchRow(
    $db->select('payload')
        ->from('table.securitykit_states')
        ->where('state_key = ?', $rcKey)
        ->where('expires_at > ?', time())
        ->limit(1)
);
if (is_array($rcRow) && isset($rcRow['payload']) && is_string($rcRow['payload'])) {
    $decodedRc = json_decode($rcRow['payload'], true);
    if (is_array($decodedRc)) {
        $onceRecoveryCodes = $decodedRc;
    }
    $db->query($db->delete('table.securitykit_states')->where('state_key = ?', $rcKey));
}

$totpEnabled = TotpService::isEnabledForUser((int) $user->uid, $db);
$newTotpSecret = $totpEnabled ? '' : TotpService::generateSecret(20);
$newTotpUri = $totpEnabled ? '' : TotpService::buildOtpAuthUri((string) $options->title, (string) $user->name, $newTotpSecret);
$newTotpSvg = $totpEnabled ? '' : TotpService::renderQrSvg($newTotpUri, 168);

$blockedCountObj = $db->fetchObject($db->select(['COUNT(*)' => 'cnt'])->from('table.securitykit_events')->where('action_taken = ?', 'blocked'));
$blockedTotal = is_object($blockedCountObj) ? (int) $blockedCountObj->cnt : 0;
$activeBansObj = $db->fetchObject($db->select(['COUNT(*)' => 'cnt'])->from('table.securitykit_bans')->where('list_type = ?', 'block')->where('(expires_at = ? OR expires_at > ?)', 0, time()));
$activeBansTotal = is_object($activeBansObj) ? (int) $activeBansObj->cnt : 0;

$bans = $tab === 'firewall'
    ? $db->fetchAll($db->select()->from('table.securitykit_bans')->order('id', Db::SORT_DESC)->limit(100))
    : [];
$wafEvents = $tab === 'firewall'
    ? $db->fetchAll($db->select()->from('table.securitykit_events')->where('category IN (?, ?, ?)', 'waf', 'spam', 'xmlrpc')->order('id', Db::SORT_DESC)->limit(60))
    : [];
$auditEvents = $tab === 'audit'
    ? $db->fetchAll($db->select()->from('table.securitykit_events')->order('id', Db::SORT_DESC)->limit(100))
    : [];
$snippets = $tab === 'scanner' ? IntegrityScanner::generateHardeningSnippets() : ['nginx' => '', 'apache' => '', 'caddy' => '', 'litehttpd' => ''];

include 'header.php';
include 'menu.php';
?>
<style>
.sk-dash{--sk-bg:#fff;--sk-border:#e2e8f0;--sk-muted:#64748b;--sk-ink:#0f172a;--sk-brand:#467b96;font-size:13px;color:var(--sk-ink)}
.sk-dash .typecho-page-main{min-width:0}
.sk-dash .typecho-page-main>.col-mb-12{min-width:0;max-width:100%;box-sizing:border-box}
.sk-grid-2{display:grid;grid-template-columns:340px 1fr;gap:16px;margin-bottom:16px}
.sk-kpi-row{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-bottom:14px}
.sk-panel{background:var(--sk-bg);border:1px solid var(--sk-border);border-radius:10px;padding:18px;box-shadow:0 1px 4px rgba(15,23,42,.03);margin-bottom:16px;min-width:0;max-width:100%;box-sizing:border-box}
.sk-kpi{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px}
.sk-kpi-label{font-size:12px;color:var(--sk-muted)}.sk-kpi-val{font-size:22px;font-weight:700;margin-top:4px;font-variant-numeric:tabular-nums}
.sk-score-wrap{display:flex;align-items:center;gap:16px}
.sk-score-num{font-size:28px;font-weight:800;font-variant-numeric:tabular-nums}
.sk-pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600}
.sk-pill-pass{background:#dcfce7;color:#166534}.sk-pill-partial{background:#fef3c7;color:#92400e}.sk-pill-warn{background:#fee2e2;color:#991b1b}.sk-pill-info{background:#eff6ff;color:#1e40af}
.sk-checklist{list-style:none;margin:12px 0 0;padding:0}
.sk-checklist li{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;padding:10px 0;border-top:1px solid #f1f5f9}
.sk-checklist li strong{display:block;font-size:13px}.sk-checklist li span.tip{display:block;color:var(--sk-muted);font-size:12px;margin-top:2px}
.sk-code-box{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;max-width:100%;box-sizing:border-box;overflow-x:auto;white-space:pre;line-height:1.55}
.sk-totp-box{display:flex;gap:18px;align-items:flex-start;flex-wrap:wrap;margin-top:12px}
.sk-rc-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-top:10px}
.sk-rc-grid code{background:#f1f5f9;border:1px solid #cbd5e1;border-radius:6px;padding:6px 8px;text-align:center;font-weight:600}
.sk-form-inline{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.sk-form-inline input[type="text"],.sk-form-inline select{height:34px;line-height:1.4;padding:4px 10px;border:1px solid #cbd5e1;border-radius:4px;box-sizing:border-box}
.sk-muted{color:var(--sk-muted);font-size:12px}
@media(max-width:860px){.sk-grid-2{grid-template-columns:1fr}.sk-kpi-row{grid-template-columns:1fr}.sk-rc-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
<div class="main">
    <div class="body container sk-dash">
        <?php include 'page-title.php'; ?>
        <div class="row typecho-page-main" role="main">
            <div class="col-mb-12">
                <ul class="typecho-option-tabs clearfix">
                    <li class="<?php echo $tab === 'overview' ? 'current' : ''; ?>"><a href="<?php echo Support::escUrl($panelBaseUrl . '&tab=overview'); ?>">安全概览与 2FA</a></li>
                    <li class="<?php echo $tab === 'firewall' ? 'current' : ''; ?>"><a href="<?php echo Support::escUrl($panelBaseUrl . '&tab=firewall'); ?>">防火墙与封禁</a></li>
                    <li class="<?php echo $tab === 'scanner' ? 'current' : ''; ?>"><a href="<?php echo Support::escUrl($panelBaseUrl . '&tab=scanner'); ?>">完整性体检</a></li>
                    <li class="<?php echo $tab === 'audit' ? 'current' : ''; ?>"><a href="<?php echo Support::escUrl($panelBaseUrl . '&tab=audit'); ?>">审计日志</a></li>
                    <li><a href="<?php echo Support::escUrl($settingsUrl); ?>">插件设置</a></li>
                </ul>

                <?php if ($tab === 'overview') : ?>
                    <div class="sk-grid-2">
                        <div class="sk-panel">
                            <h3 style="margin:0 0 12px;font-size:15px;">安全配置健康评分</h3>
                            <div class="sk-score-wrap">
                                <svg width="108" height="108" viewBox="0 0 108 108" aria-label="安全评分 <?php echo (int) $score; ?>">
                                    <circle cx="54" cy="54" r="44" fill="none" stroke="#e2e8f0" stroke-width="10"/>
                                    <circle cx="54" cy="54" r="44" fill="none" stroke="<?php echo Support::escHtml($ringColor); ?>" stroke-width="10"
                                            stroke-linecap="round"
                                            stroke-dasharray="<?php echo number_format($ringCircumference, 2, '.', ''); ?>"
                                            stroke-dashoffset="<?php echo number_format($ringOffset, 2, '.', ''); ?>"
                                            transform="rotate(-90 54 54)"/>
                                    <text x="54" y="54" text-anchor="middle" dominant-baseline="central" font-size="24" font-weight="800" fill="#0f172a"><?php echo (int) $score; ?></text>
                                </svg>
                                <div>
                                    <div style="font-size:18px;font-weight:700;">评级 <?php echo Support::escHtml($scoreData['grade']); ?> · <?php echo Support::escHtml($scoreData['label']); ?></div>
                                    <div class="sk-muted" style="margin-top:6px;">当前仅代表透明的配置检查摘要，不构成绝对安全认证。</div>
                                    <div class="sk-muted" style="margin-top:6px;">识别 IP：<code><?php echo Support::escHtml($ipInfo['ip']); ?></code>（<?php echo Support::escHtml($ipInfo['source']); ?>）</div>
                                </div>
                            </div>
                        </div>

                        <div class="sk-panel">
                            <div class="sk-kpi-row">
                                <div class="sk-kpi">
                                    <div class="sk-kpi-label">累计拦截事件</div>
                                    <div class="sk-kpi-val"><?php echo $blockedTotal; ?></div>
                                </div>
                                <div class="sk-kpi">
                                    <div class="sk-kpi-label">当前生效封禁 IP</div>
                                    <div class="sk-kpi-val"><?php echo $activeBansTotal; ?></div>
                                </div>
                                <div class="sk-kpi">
                                    <div class="sk-kpi-label">WAF 模式</div>
                                    <div class="sk-kpi-val" style="font-size:18px;"><?php echo Support::escHtml((string) $cfg['wafMode']); ?></div>
                                </div>
                            </div>
                            <div class="sk-muted" style="margin-bottom:6px;">近 7 天异常拦截/观察/待审趋势（UTC）</div>
                            <svg viewBox="0 0 420 110" width="100%" height="110" role="img" aria-label="近 7 天安全事件趋势">
                                <?php
                                $barW = 36;
                                $gap = 20;
                                foreach ($trendDays as $idx => $day) {
                                    $x = 20 + ($idx * ($barW + $gap));
                                    $h = (int) round(($day['count'] / $maxTrend) * 68);
                                    $y = 82 - $h;
                                    echo '<rect x="' . $x . '" y="' . $y . '" width="' . $barW . '" height="' . max(2, $h) . '" rx="4" fill="#467b96" opacity="' . ($day['count'] > 0 ? '0.9' : '0.2') . '"/>';
                                    echo '<text x="' . ($x + 18) . '" y="' . ($y - 5) . '" text-anchor="middle" font-size="10" fill="#334155">' . (int) $day['count'] . '</text>';
                                    echo '<text x="' . ($x + 18) . '" y="100" text-anchor="middle" font-size="10" fill="#64748b">' . Support::escHtml($day['date']) . '</text>';
                                }
                                ?>
                            </svg>
                        </div>
                    </div>

                    <?php if (is_array($onceRecoveryCodes) && !empty($onceRecoveryCodes)) : ?>
                        <div class="sk-panel" style="border-color:#f59e0b;background:#fffbeb;">
                            <h3 style="margin:0 0 6px;color:#92400e;">请立即保存以下 8 个一次性恢复码（仅展示本次）</h3>
                            <p class="sk-muted" style="color:#92400e;">手机丢失或无法获取动态码时，可凭任意恢复码完成两步验证登录（每个恢复码仅可使用一次，且会撤销旧信任设备）。</p>
                            <div class="sk-rc-grid">
                                <?php foreach ($onceRecoveryCodes as $rc) : ?>
                                    <code><?php echo Support::escHtml((string) $rc); ?></code>
                                <?php endforeach; ?>
                            </div>
                        </div>
                    <?php endif; ?>

                    <div class="sk-panel">
                        <h3 style="margin:0 0 6px;font-size:15px;">管理员纯本地 TOTP 两步验证（零外部 API，防前置 Cookie 泄漏）</h3>
                        <?php if ($totpEnabled) : ?>
                            <p><span class="sk-pill sk-pill-pass">已启用</span> 当前账号剩余恢复码：<strong><?php echo TotpService::countRecoveryCodes((int) $user->uid, $db); ?></strong> 个，活跃信任设备：<strong><?php echo TotpService::countTrustedDevices((int) $user->uid, $db); ?></strong> 台。</p>
                            <div class="sk-form-inline" style="margin-top:10px;">
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'totp_revoke_devices')); ?>">
                                    <button type="submit" class="btn btn-s">撤销所有 30 天信任设备</button>
                                </form>
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'totp_disable')); ?>" onsubmit="return confirm('确认关闭当前账号的 TOTP 两步验证？');">
                                    <button type="submit" class="btn btn-s btn-warn">解绑两步验证</button>
                                </form>
                            </div>
                        <?php elseif (!TotpService::isCryptoAvailable()) : ?>
                            <p class="sk-pill sk-pill-warn">不可用</p> <span class="sk-muted">当前 PHP OpenSSL 不支持 AES-256-GCM 认证加密，已安全禁用 2FA 绑定。</span>
                        <?php else : ?>
                            <p class="sk-muted">使用 Google Authenticator、1Password、Bitwarden 等验证器扫描下方纯本地生成的 SVG 二维码（密钥绝不会发往第三方二维码接口），输入 6 位动态码完成绑定。</p>
                            <div class="sk-totp-box">
                                <div><?php echo $newTotpSvg; ?></div>
                                <div style="flex:1;min-width:240px;">
                                    <p style="margin:0 0 8px;">手动输入密钥：<code><?php echo Support::escHtml($newTotpSecret); ?></code></p>
                                    <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'totp_enable')); ?>" class="sk-form-inline">
                                        <input type="hidden" name="secret" value="<?php echo Support::escHtml($newTotpSecret); ?>">
                                        <input type="text" name="code" placeholder="输入 6 位动态码" maxlength="6" required>
                                        <button type="submit" class="btn primary">验证并开启 2FA</button>
                                    </form>
                                </div>
                            </div>
                        <?php endif; ?>
                    </div>

                    <div class="sk-panel">
                        <h3 style="margin:0;font-size:15px;">分级加固检查清单</h3>
                        <ul class="sk-checklist">
                            <?php foreach ($scoreData['checks'] as $chk) : ?>
                                <?php $pill = $chk['status'] === 'pass' ? 'sk-pill-pass' : ($chk['status'] === 'partial' ? 'sk-pill-partial' : 'sk-pill-warn'); ?>
                                <li>
                                    <div>
                                        <strong><?php echo Support::escHtml($chk['title']); ?></strong>
                                        <span class="tip"><?php echo Support::escHtml($chk['tip']); ?></span>
                                    </div>
                                    <span class="sk-pill <?php echo $pill; ?>"><?php echo (int) $chk['points']; ?> / <?php echo (int) $chk['maxPoints']; ?></span>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    </div>

                <?php elseif ($tab === 'firewall') : ?>
                    <div class="sk-panel">
                        <h3 style="margin:0 0 10px;font-size:15px;">手动添加 IP / CIDR 黑白名单</h3>
                        <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'add_ban')); ?>" class="sk-form-inline">
                            <input type="text" name="ip_cidr" placeholder="例如 203.0.113.5 或 198.51.100.0/24" required style="min-width:240px;">
                            <select name="list_type">
                                <option value="block">拉黑封禁</option>
                                <option value="allow">加入白名单</option>
                            </select>
                            <input type="text" name="minutes" placeholder="时长(分钟，0=永久)" value="60" style="width:140px;">
                            <input type="text" name="reason" placeholder="备注原因" style="min-width:160px;">
                            <button type="submit" class="btn primary">保存条目</button>
                        </form>
                        <p class="sk-muted" style="margin-top:8px;">防自锁保护：系统自动拒绝封禁包含您当前 IP（<code><?php echo Support::escHtml($ipInfo['ip']); ?></code>）的条目。</p>
                    </div>

                    <div class="sk-panel">
                        <h3 style="margin:0 0 10px;font-size:15px;">当前生效黑白名单（最多展示最近 100 条）</h3>
                        <div class="typecho-table-wrap">
                            <table class="typecho-list-table">
                                <thead>
                                    <tr><th>IP / CIDR</th><th>类型</th><th>来源</th><th>命中</th><th>原因</th><th>过期时间</th><th>操作</th></tr>
                                </thead>
                                <tbody>
                                <?php if (!empty($bans)) : foreach ($bans as $b) : ?>
                                    <tr>
                                        <td><code><?php echo Support::escHtml((string) $b['ip_cidr']); ?></code></td>
                                        <td><span class="sk-pill <?php echo ($b['list_type'] ?? '') === 'allow' ? 'sk-pill-pass' : 'sk-pill-warn'; ?>"><?php echo ($b['list_type'] ?? '') === 'allow' ? '白名单' : '封禁'; ?></span></td>
                                        <td><?php echo Support::escHtml((string) $b['source']); ?></td>
                                        <td><?php echo (int) $b['hit_count']; ?></td>
                                        <td><?php echo Support::escHtml((string) $b['reason']); ?></td>
                                        <td><?php echo ((int) $b['expires_at'] === 0) ? '永久' : gmdate('Y-m-d H:i', (int) $b['expires_at']) . ' UTC'; ?></td>
                                        <td>
                                            <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'delete_ban')); ?>" style="display:inline;">
                                                <input type="hidden" name="id" value="<?php echo (int) $b['id']; ?>">
                                                <button type="submit" class="btn btn-xs">移除</button>
                                            </form>
                                        </td>
                                    </tr>
                                <?php endforeach; else : ?>
                                    <tr><td colspan="7" class="sk-muted">暂无黑白名单条目。</td></tr>
                                <?php endif; ?>
                                </tbody>
                            </table>
                        </div>
                    </div>

                    <div class="sk-panel">
                        <h3 style="margin:0 0 10px;font-size:15px;">近期 WAF / 评论 / XML-RPC 命中明细（支持一键误报加白）</h3>
                        <div class="typecho-table-wrap">
                            <table class="typecho-list-table">
                                <thead>
                                    <tr><th>时间 (UTC)</th><th>动作</th><th>规则</th><th>来源 IP</th><th>路径</th><th>摘要</th><th>误报处理</th></tr>
                                </thead>
                                <tbody>
                                <?php if (!empty($wafEvents)) : foreach ($wafEvents as $ev) : ?>
                                    <tr>
                                        <td><?php echo gmdate('m-d H:i:s', (int) $ev['created_at']); ?></td>
                                        <td><span class="sk-pill <?php echo ($ev['action_taken'] ?? '') === 'blocked' ? 'sk-pill-warn' : 'sk-pill-info'; ?>"><?php echo Support::escHtml((string) $ev['action_taken']); ?></span></td>
                                        <td><code><?php echo Support::escHtml((string) $ev['rule_id']); ?></code></td>
                                        <td><?php echo Support::escHtml((string) $ev['ip']); ?></td>
                                        <td><?php echo Support::escHtml((string) $ev['request_uri']); ?></td>
                                        <td><?php echo Support::escHtml((string) $ev['summary']); ?></td>
                                        <td>
                                            <?php if (!empty($ev['rule_id']) && preg_match('/^[A-Z0-9_-]{3,32}$/', (string) $ev['rule_id']) === 1) : ?>
                                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'allow_rule')); ?>" style="display:inline;">
                                                    <input type="hidden" name="rule_id" value="<?php echo Support::escHtml((string) $ev['rule_id']); ?>">
                                                    <button type="submit" class="btn btn-xs">加白规则</button>
                                                </form>
                                            <?php endif; ?>
                                            <?php if (!empty($ev['request_uri']) && Support::startsWith((string) $ev['request_uri'], '/')) : ?>
                                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'allow_path')); ?>" style="display:inline;">
                                                    <input type="hidden" name="path" value="<?php echo Support::escHtml((string) $ev['request_uri']); ?>">
                                                    <button type="submit" class="btn btn-xs">加白路径</button>
                                                </form>
                                            <?php endif; ?>
                                        </td>
                                    </tr>
                                <?php endforeach; else : ?>
                                    <tr><td colspan="7" class="sk-muted">暂无拦截或观察记录。</td></tr>
                                <?php endif; ?>
                                </tbody>
                            </table>
                        </div>
                    </div>

                <?php elseif ($tab === 'scanner') : ?>
                    <div class="sk-panel">
                        <div class="sk-form-inline" style="justify-content:space-between;">
                            <div>
                                <h3 style="margin:0 0 4px;font-size:15px;">只读完整性体检与基线管理</h3>
                                <div class="sk-muted">
                                    <?php if ($baselineMeta['hasBaseline']) : ?>
                                        当前基线：Typecho <?php echo Support::escHtml($baselineMeta['coreVersion']); ?>（建于 <?php echo gmdate('Y-m-d H:i', $baselineMeta['createdAt']); ?> UTC）
                                    <?php else : ?>
                                        尚未建立核心文件基线（首次安装建议先点「建立/更新基线」）。
                                    <?php endif; ?>
                                </div>
                            </div>
                            <div class="sk-form-inline">
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'build_baseline')); ?>">
                                    <button type="submit" class="btn">建立 / 更新核心基线</button>
                                </form>
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'run_scan')); ?>">
                                    <button type="submit" class="btn primary">立即执行只读体检</button>
                                </form>
                            </div>
                        </div>
                    </div>

                    <div class="sk-panel">
                        <h3 style="margin:0 0 10px;font-size:15px;">最近一次体检报告</h3>
                        <?php if (is_array($latestReport)) : ?>
                            <p><strong><?php echo Support::escHtml((string) ($latestReport['summary'] ?? '')); ?></strong> <span class="sk-muted">（已扫 <?php echo (int) ($latestReport['coreFilesScanned'] ?? 0); ?> 个核心文件）</span></p>
                            <?php $issues = is_array($latestReport['issues'] ?? null) ? $latestReport['issues'] : []; ?>
                            <?php if (!empty($issues)) : ?>
                                <div class="typecho-table-wrap">
                                    <table class="typecho-list-table">
                                        <thead><tr><th>级别</th><th>分类</th><th>路径</th><th>说明与建议</th></tr></thead>
                                        <tbody>
                                        <?php foreach ($issues as $it) : ?>
                                            <?php $lvl = (string) ($it['level'] ?? 'info'); ?>
                                            <tr>
                                                <td><span class="sk-pill <?php echo $lvl === 'critical' ? 'sk-pill-warn' : ($lvl === 'warning' ? 'sk-pill-partial' : 'sk-pill-info'); ?>"><?php echo Support::escHtml($lvl); ?></span></td>
                                                <td><?php echo Support::escHtml((string) ($it['category'] ?? '')); ?></td>
                                                <td><code><?php echo Support::escHtml((string) ($it['path'] ?? '')); ?></code></td>
                                                <td><?php echo Support::escHtml((string) ($it['detail'] ?? '')); ?></td>
                                            </tr>
                                        <?php endforeach; ?>
                                        </tbody>
                                    </table>
                                </div>
                            <?php else : ?>
                                <p class="sk-pill sk-pill-pass">未发现待核实异常</p>
                            <?php endif; ?>
                        <?php else : ?>
                            <p class="sk-muted">尚未运行过完整性体检。</p>
                        <?php endif; ?>
                    </div>

                    <div class="sk-panel">
                        <h3 style="margin:0 0 8px;font-size:15px;">服务器层硬化配置参考（推荐配合插件使用）</h3>
                        <p class="sk-muted">插件无法阻止 Web 服务器直接下载静态 .env / .sql 或直接执行 uploads 目录中的 PHP 文件，建议按当前运行环境将对应片段加入 Nginx / Apache / Caddy / LiteHTTPD。</p>
                        <h4 style="margin:12px 0 6px;">Nginx 规则</h4>
                        <div class="sk-code-box"><?php echo Support::escHtml($snippets['nginx']); ?></div>
                        <h4 style="margin:12px 0 6px;">Apache (.htaccess) 规则</h4>
                        <div class="sk-code-box"><?php echo Support::escHtml($snippets['apache']); ?></div>
                        <h4 style="margin:12px 0 6px;">Caddy v2 (Caddyfile) 规则</h4>
                        <div class="sk-code-box"><?php echo Support::escHtml($snippets['caddy']); ?></div>
                        <h4 style="margin:12px 0 6px;">LiteHTTPD / OpenLiteSpeed 规则</h4>
                        <div class="sk-code-box"><?php echo Support::escHtml($snippets['litehttpd']); ?></div>
                    </div>

                <?php else : ?>
                    <div class="sk-panel">
                        <div class="sk-form-inline" style="justify-content:space-between;margin-bottom:10px;">
                            <h3 style="margin:0;font-size:15px;">全站安全事件与管理审计日志（最近 100 条）</h3>
                            <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'clear_events')); ?>" onsubmit="return confirm('确认清空全部历史安全事件与审计日志？');">
                                <button type="submit" class="btn btn-s btn-warn">清空日志</button>
                            </form>
                        </div>
                        <div class="typecho-table-wrap">
                            <table class="typecho-list-table">
                                <thead>
                                    <tr><th>时间 (UTC)</th><th>分类</th><th>级别</th><th>动作</th><th>来源 IP</th><th>账号</th><th>摘要</th></tr>
                                </thead>
                                <tbody>
                                <?php if (!empty($auditEvents)) : foreach ($auditEvents as $ev) : ?>
                                    <tr>
                                        <td><?php echo gmdate('Y-m-d H:i:s', (int) $ev['created_at']); ?></td>
                                        <td><?php echo Support::escHtml((string) $ev['category']); ?></td>
                                        <td><?php echo Support::escHtml((string) $ev['severity']); ?></td>
                                        <td><?php echo Support::escHtml((string) $ev['action_taken']); ?></td>
                                        <td><?php echo Support::escHtml((string) $ev['ip']); ?></td>
                                        <td><?php echo Support::escHtml((string) $ev['target_account']); ?></td>
                                        <td><?php echo Support::escHtml((string) $ev['summary']); ?></td>
                                    </tr>
                                <?php endforeach; else : ?>
                                    <tr><td colspan="7" class="sk-muted">暂无审计记录。</td></tr>
                                <?php endif; ?>
                                </tbody>
                            </table>
                        </div>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    </div>
</div>
<?php
include 'copyright.php';
include 'common-js.php';
include 'table-js.php';
include 'footer.php';
