<?php

declare(strict_types=1);

use Typecho\Common;
use Typecho\Db;
use TypechoPlugin\SecurityKit\Plugin;
use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\DiagnosticsService;
use TypechoPlugin\SecurityKit\Service\IntegrityScanner;
use TypechoPlugin\SecurityKit\Service\IpListService;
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
$bypassReason = Support::bypassReason();

$rawTab = $request->get('tab', 'overview');
$allowedTabs = ['overview', 'firewall', 'scanner', 'audit', 'diagnostics'];
$tab = is_string($rawTab) && in_array($rawTab, $allowedTabs, true) ? $rawTab : 'overview';

$panelBaseUrl = Common::url('extending.php?panel=' . rawurlencode(Plugin::PANEL_PATH), (string) $options->adminUrl);
$settingsUrl = Common::url('options-plugin.php?config=' . Support::PLUGIN_NAME, (string) $options->adminUrl);
$actionBase = '/action/' . Plugin::ACTION_ADMIN . '?do=';

$latestReport = IntegrityScanner::getLatestReport($db);
$baselineMeta = IntegrityScanner::getBaselineMeta($db);
$scoreData = ScoreEvaluator::evaluate($cfg, (int) $user->uid, $db, $latestReport);
$trendDays = AuditLogger::dailyCounts(7, $db);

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
$trustedDevices = $totpEnabled && $tab === 'overview' ? TotpService::listTrustedDevices((int) $user->uid, $db) : [];
$newTotpSecret = $totpEnabled ? '' : TotpService::generateSecret(20);
$newTotpUri = $totpEnabled ? '' : TotpService::buildOtpAuthUri((string) $options->title, (string) $user->name, $newTotpSecret);
$newTotpSvg = $totpEnabled ? '' : TotpService::renderQrSvg($newTotpUri, 168);

$blockedCountObj = $db->fetchObject($db->select(['COUNT(*)' => 'cnt'])->from('table.securitykit_events')->where('action_taken = ?', 'blocked'));
$blockedTotal = is_object($blockedCountObj) ? (int) $blockedCountObj->cnt : 0;
$activeBansObj = $db->fetchObject($db->select(['COUNT(*)' => 'cnt'])->from('table.securitykit_bans')->where('list_type = ?', 'block')->where('(expires_at = ? OR expires_at > ?)', 0, time()));
$activeBansTotal = is_object($activeBansObj) ? (int) $activeBansObj->cnt : 0;

$pageSize = 50;
$page = max(1, (int) ($request->get('page') ?? 1));

// Firewall filters & pagination
$fwQuery = Support::trim((string) ($request->get('q') ?? ''));
$fwType = Support::trim((string) ($request->get('list_type') ?? ''));
if ($fwType !== 'block' && $fwType !== 'allow') {
    $fwType = '';
}
$bans = [];
$bansTotal = 0;
$wafEvents = [];
if ($tab === 'firewall') {
    $bCntQ = $db->select(['COUNT(*)' => 'cnt'])->from('table.securitykit_bans');
    $bListQ = $db->select()->from('table.securitykit_bans');
    if ($fwType !== '') {
        $bCntQ->where('list_type = ?', $fwType);
        $bListQ->where('list_type = ?', $fwType);
    }
    if ($fwQuery !== '') {
        $like = '%' . str_replace(['!', '%', '_'], ['!!', '!%', '!_'], $fwQuery) . '%';
        $bCntQ->where('(ip_cidr LIKE ? ESCAPE \'!\' OR reason LIKE ? ESCAPE \'!\')', $like, $like);
        $bListQ->where('(ip_cidr LIKE ? ESCAPE \'!\' OR reason LIKE ? ESCAPE \'!\')', $like, $like);
    }
    $bCntObj = $db->fetchObject($bCntQ);
    $bansTotal = is_object($bCntObj) ? (int) $bCntObj->cnt : 0;
    $fwPages = max(1, (int) ceil($bansTotal / $pageSize));
    if ($page > $fwPages) {
        $page = $fwPages;
    }
    $bans = $db->fetchAll($bListQ->order('id', Db::SORT_DESC)->offset(($page - 1) * $pageSize)->limit($pageSize));
    $wafEvents = $db->fetchAll($db->select()->from('table.securitykit_events')->where('category IN (?, ?, ?)', 'waf', 'spam', 'xmlrpc')->order('id', Db::SORT_DESC)->limit(60));
}

// Audit filters & pagination
$auQuery = Support::trim((string) ($request->get('q') ?? ''));
$auCat = Support::trim((string) ($request->get('category') ?? ''));
$auSev = Support::trim((string) ($request->get('severity') ?? ''));
$auAct = Support::trim((string) ($request->get('action_taken') ?? ''));
$auFrom = Support::trim((string) ($request->get('date_from') ?? ''));
$auTo = Support::trim((string) ($request->get('date_to') ?? ''));
$auditEvents = [];
$auditTotal = 0;
if ($tab === 'audit') {
    $aCntQ = $db->select(['COUNT(*)' => 'cnt'])->from('table.securitykit_events');
    $aListQ = $db->select()->from('table.securitykit_events');
    if ($auCat !== '' && in_array($auCat, ['waf', 'login', 'spam', 'xmlrpc', 'upload', 'audit'], true)) {
        $aCntQ->where('category = ?', $auCat);
        $aListQ->where('category = ?', $auCat);
    } else {
        $auCat = '';
    }
    if ($auSev !== '' && in_array($auSev, ['info', 'warning', 'critical'], true)) {
        $aCntQ->where('severity = ?', $auSev);
        $aListQ->where('severity = ?', $auSev);
    } else {
        $auSev = '';
    }
    if ($auAct !== '' && in_array($auAct, ['blocked', 'observed', 'moderated', 'logged'], true)) {
        $aCntQ->where('action_taken = ?', $auAct);
        $aListQ->where('action_taken = ?', $auAct);
    } else {
        $auAct = '';
    }
    if ($auFrom !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $auFrom) === 1) {
        $fTs = strtotime($auFrom . ' 00:00:00 UTC');
        if (is_int($fTs)) {
            $aCntQ->where('created_at >= ?', $fTs);
            $aListQ->where('created_at >= ?', $fTs);
        }
    } else {
        $auFrom = '';
    }
    if ($auTo !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $auTo) === 1) {
        $tTs = strtotime($auTo . ' 23:59:59 UTC');
        if (is_int($tTs)) {
            $aCntQ->where('created_at <= ?', $tTs);
            $aListQ->where('created_at <= ?', $tTs);
        }
    } else {
        $auTo = '';
    }
    if ($auQuery !== '') {
        $like = '%' . str_replace(['!', '%', '_'], ['!!', '!%', '!_'], $auQuery) . '%';
        $aCntQ->where('(summary LIKE ? ESCAPE \'!\' OR ip LIKE ? ESCAPE \'!\' OR target_account LIKE ? ESCAPE \'!\' OR rule_id LIKE ? ESCAPE \'!\')', $like, $like, $like, $like);
        $aListQ->where('(summary LIKE ? ESCAPE \'!\' OR ip LIKE ? ESCAPE \'!\' OR target_account LIKE ? ESCAPE \'!\' OR rule_id LIKE ? ESCAPE \'!\')', $like, $like, $like, $like);
    }
    $aCntObj = $db->fetchObject($aCntQ);
    $auditTotal = is_object($aCntObj) ? (int) $aCntObj->cnt : 0;
    $auPages = max(1, (int) ceil($auditTotal / $pageSize));
    if ($page > $auPages) {
        $page = $auPages;
    }
    $auditEvents = $db->fetchAll($aListQ->order('id', Db::SORT_DESC)->offset(($page - 1) * $pageSize)->limit($pageSize));
}

$snippets = $tab === 'scanner' ? IntegrityScanner::generateHardeningSnippets() : ['nginx' => '', 'apache' => '', 'caddy' => '', 'litehttpd' => ''];
$diagnostics = $tab === 'diagnostics' ? DiagnosticsService::inspect($cfg, $db) : null;
$hasPrevBackup = $tab === 'diagnostics' && ConfigManager::readPreviousBackup($db) !== null;

$siblingLinks = [];
if (Support::isPluginActive('CacheKit')) {
    $siblingLinks[] = ['label' => '对象缓存', 'url' => Common::url('extending.php?panel=' . rawurlencode('CacheKit/panel/console.php'), (string) $options->adminUrl)];
}
if (Support::isPluginActive('SpeedKit')) {
    $siblingLinks[] = ['label' => '加速中心', 'url' => Common::url('extending.php?panel=' . rawurlencode('SpeedKit/panel/console.php'), (string) $options->adminUrl)];
}
if (Support::isPluginActive('SEOKit')) {
    $siblingLinks[] = ['label' => 'SEO 工作台', 'url' => Common::url('extending.php?panel=' . rawurlencode('SEOKit/panel.php'), (string) $options->adminUrl)];
}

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
.sk-pill-pass,.sk-pill-ok{background:#dcfce7;color:#166534}.sk-pill-partial,.sk-pill-warn{background:#fef3c7;color:#92400e}.sk-pill-error,.sk-pill-crit{background:#fee2e2;color:#991b1b}.sk-pill-info{background:#eff6ff;color:#1e40af}
.sk-banner-bypass{background:#fef2f2;border:1px solid #fca5a5;color:#991b1b;border-radius:8px;padding:12px 16px;margin-bottom:14px;font-weight:600}
.sk-checklist{list-style:none;margin:12px 0 0;padding:0}
.sk-checklist li{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;padding:10px 0;border-top:1px solid #f1f5f9}
.sk-checklist li strong{display:block;font-size:13px}.sk-checklist li span.tip{display:block;color:var(--sk-muted);font-size:12px;margin-top:2px}
.sk-code-box{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;max-width:100%;box-sizing:border-box;overflow-x:auto;white-space:pre;line-height:1.55}
.sk-totp-box{display:flex;gap:18px;align-items:flex-start;flex-wrap:wrap;margin-top:12px}
.sk-rc-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-top:10px}
.sk-rc-grid code{background:#f1f5f9;border:1px solid #cbd5e1;border-radius:6px;padding:6px 8px;text-align:center;font-weight:600}
.sk-form-inline{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.sk-form-inline input[type="text"],.sk-form-inline input[type="date"],.sk-form-inline select{height:34px;line-height:1.4;padding:4px 10px;border:1px solid #cbd5e1;border-radius:4px;box-sizing:border-box}
.sk-pager{display:flex;gap:8px;align-items:center;margin-top:12px;flex-wrap:wrap}
.sk-pager a,.sk-pager span{padding:4px 10px;border:1px solid #cbd5e1;border-radius:4px;font-size:12px;text-decoration:none;color:#334155}
.sk-pager span.cur{background:#467b96;border-color:#467b96;color:#fff;font-weight:600}
.sk-muted{color:var(--sk-muted);font-size:12px}
@media(max-width:860px){.sk-grid-2{grid-template-columns:1fr}.sk-kpi-row{grid-template-columns:1fr}.sk-rc-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
<div class="main">
    <div class="body container sk-dash">
        <?php include 'page-title.php'; ?>
        <div class="row typecho-page-main" role="main">
            <div class="col-mb-12">
                <?php if ($bypassReason !== '') : ?>
                    <div class="sk-banner-bypass">⚠ 当前站点处于紧急旁路模式（原因：<?php echo Support::escHtml($bypassReason); ?>），全部 WAF 与限流拦截均已临时绕过；排障结束后请立即移除旁路常量或恢复文件！</div>
                <?php endif; ?>

                <ul class="typecho-option-tabs clearfix">
                    <li class="<?php echo $tab === 'overview' ? 'current' : ''; ?>"><a href="<?php echo Support::escUrl($panelBaseUrl . '&tab=overview'); ?>">安全概览与 2FA</a></li>
                    <li class="<?php echo $tab === 'firewall' ? 'current' : ''; ?>"><a href="<?php echo Support::escUrl($panelBaseUrl . '&tab=firewall'); ?>">防火墙与封禁</a></li>
                    <li class="<?php echo $tab === 'scanner' ? 'current' : ''; ?>"><a href="<?php echo Support::escUrl($panelBaseUrl . '&tab=scanner'); ?>">完整性体检</a></li>
                    <li class="<?php echo $tab === 'audit' ? 'current' : ''; ?>"><a href="<?php echo Support::escUrl($panelBaseUrl . '&tab=audit'); ?>">审计日志</a></li>
                    <li class="<?php echo $tab === 'diagnostics' ? 'current' : ''; ?>"><a href="<?php echo Support::escUrl($panelBaseUrl . '&tab=diagnostics'); ?>">运行诊断</a></li>
                    <li><a href="<?php echo Support::escUrl($settingsUrl); ?>">插件设置</a></li>
                    <?php foreach ($siblingLinks as $sl) : ?>
                        <li><a href="<?php echo Support::escUrl($sl['url']); ?>"><?php echo Support::escHtml($sl['label']); ?> ↗</a></li>
                    <?php endforeach; ?>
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
                                    <div class="sk-muted" style="margin-top:6px;">配置健康分与实际运行状态已分离；实际故障排查请前往「运行诊断」。</div>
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

                    <?php if (is_array($onceRecoveryCodes) && count($onceRecoveryCodes) > 0) : ?>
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
                        <h3 style="margin:0 0 6px;font-size:15px;">管理员纯本地 TOTP 两步验证（持久化独立主密钥 v2，修改 config.inc.php 不受影响）</h3>
                        <?php if ($totpEnabled) : ?>
                            <p><span class="sk-pill sk-pill-pass">已启用</span> 当前账号剩余恢复码：<strong><?php echo TotpService::countRecoveryCodes((int) $user->uid, $db); ?></strong> 个，活跃信任设备：<strong><?php echo count($trustedDevices); ?></strong> 台。</p>
                            <div class="sk-form-inline" style="margin-top:10px;margin-bottom:12px;">
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'totp_revoke_devices')); ?>">
                                    <button type="submit" class="btn btn-s">撤销全部信任设备</button>
                                </form>
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'totp_disable')); ?>" onsubmit="return confirm('确认关闭当前账号的 TOTP 两步验证？');">
                                    <button type="submit" class="btn btn-s btn-warn">解绑两步验证</button>
                                </form>
                            </div>
                            <?php if (count($trustedDevices) > 0) : ?>
                                <div class="typecho-table-wrap">
                                    <table class="typecho-list-table">
                                        <thead><tr><th>设备摘要</th><th>签发 IP</th><th>签发时间 (UTC)</th><th>过期时间 (UTC)</th><th>操作</th></tr></thead>
                                        <tbody>
                                        <?php foreach ($trustedDevices as $dev) : ?>
                                            <tr>
                                                <td><?php echo Support::escHtml($dev['ua']); ?></td>
                                                <td><code><?php echo Support::escHtml($dev['ip']); ?></code></td>
                                                <td><?php echo gmdate('Y-m-d H:i', $dev['issued']); ?></td>
                                                <td><?php echo gmdate('Y-m-d H:i', $dev['expiresAt']); ?></td>
                                                <td>
                                                    <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'totp_revoke_device')); ?>" style="display:inline;">
                                                        <input type="hidden" name="state_key" value="<?php echo Support::escHtml($dev['stateKey']); ?>">
                                                        <button type="submit" class="btn btn-xs">撤销</button>
                                                    </form>
                                                </td>
                                            </tr>
                                        <?php endforeach; ?>
                                        </tbody>
                                    </table>
                                </div>
                            <?php endif; ?>
                            <p class="sk-muted" style="margin-top:10px;">物理恢复提示：如丢失手机与恢复码，可通过 SSH/SFTP 在站点根目录创建内容为您的用户名（或 <code>ALL</code>）的 <code>.securitykit-reset-2fa</code> 文件（15 分钟有效，首次访问即自动销毁并解绑 2FA）。</p>
                        <?php elseif (!TotpService::isCryptoAvailable()) : ?>
                            <p class="sk-pill sk-pill-error">不可用</p> <span class="sk-muted">当前 PHP OpenSSL 不支持 AES-256-GCM 认证加密，已安全禁用 2FA 绑定。</span>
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
                                <?php $pill = $chk['status'] === 'pass' ? 'sk-pill-pass' : ($chk['status'] === 'partial' ? 'sk-pill-partial' : 'sk-pill-error'); ?>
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
                        <p class="sk-muted" style="margin-top:8px;">防自锁保护：系统自动拒绝封禁包含您当前 IP（<code><?php echo Support::escHtml($ipInfo['ip']); ?></code>）的条目。黑白名单已统一编译上限（<strong><?php echo IpListService::MAX_ENTRIES; ?></strong> 条，白名单严格优先，双端均强制校验有效期）。</p>
                    </div>

                    <div class="sk-panel">
                        <div class="sk-form-inline" style="justify-content:space-between;margin-bottom:10px;">
                            <h3 style="margin:0;font-size:15px;">生效黑白名单（共 <?php echo $bansTotal; ?> 条，每页 <?php echo $pageSize; ?> 条）</h3>
                            <div class="sk-form-inline">
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'export_bans')); ?>" style="display:inline;">
                                    <input type="hidden" name="format" value="csv">
                                    <input type="hidden" name="list_type" value="<?php echo Support::escHtml($fwType); ?>">
                                    <input type="hidden" name="q" value="<?php echo Support::escHtml($fwQuery); ?>">
                                    <button type="submit" class="btn btn-xs">导出 CSV</button>
                                </form>
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'export_bans')); ?>" style="display:inline;">
                                    <input type="hidden" name="format" value="json">
                                    <input type="hidden" name="list_type" value="<?php echo Support::escHtml($fwType); ?>">
                                    <input type="hidden" name="q" value="<?php echo Support::escHtml($fwQuery); ?>">
                                    <button type="submit" class="btn btn-xs">导出 JSON</button>
                                </form>
                            </div>
                        </div>
                        <form method="get" action="<?php echo Support::escUrl(Common::url('extending.php', (string) $options->adminUrl)); ?>" class="sk-form-inline" style="margin-bottom:10px;">
                            <input type="hidden" name="panel" value="<?php echo Support::escHtml(Plugin::PANEL_PATH); ?>">
                            <input type="hidden" name="tab" value="firewall">
                            <input type="text" name="q" value="<?php echo Support::escHtml($fwQuery); ?>" placeholder="搜索 IP / 原因">
                            <select name="list_type">
                                <option value="">全部类型</option>
                                <option value="block" <?php echo $fwType === 'block' ? 'selected' : ''; ?>>封禁</option>
                                <option value="allow" <?php echo $fwType === 'allow' ? 'selected' : ''; ?>>白名单</option>
                            </select>
                            <button type="submit" class="btn btn-s">筛选</button>
                        </form>
                        <div class="typecho-table-wrap">
                            <table class="typecho-list-table">
                                <thead>
                                    <tr><th>IP / CIDR</th><th>类型</th><th>来源</th><th>命中</th><th>原因</th><th>过期时间</th><th>操作</th></tr>
                                </thead>
                                <tbody>
                                <?php if (count($bans) > 0) : foreach ($bans as $b) : ?>
                                    <tr>
                                        <td><code><?php echo Support::escHtml((string) $b['ip_cidr']); ?></code></td>
                                        <td><span class="sk-pill <?php echo ($b['list_type'] ?? '') === 'allow' ? 'sk-pill-pass' : 'sk-pill-error'; ?>"><?php echo ($b['list_type'] ?? '') === 'allow' ? '白名单' : '封禁'; ?></span></td>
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
                        <?php
                        $fwPages = max(1, (int) ceil($bansTotal / $pageSize));
                        if ($fwPages > 1) :
                            $baseP = $panelBaseUrl . '&tab=firewall&list_type=' . rawurlencode($fwType) . '&q=' . rawurlencode($fwQuery);
                            ?>
                            <div class="sk-pager">
                                <?php if ($page > 1) : ?><a href="<?php echo Support::escUrl($baseP . '&page=' . ($page - 1)); ?>">上一页</a><?php endif; ?>
                                <span class="cur">第 <?php echo $page; ?> / <?php echo $fwPages; ?> 页</span>
                                <?php if ($page < $fwPages) : ?><a href="<?php echo Support::escUrl($baseP . '&page=' . ($page + 1)); ?>">下一页</a><?php endif; ?>
                            </div>
                        <?php endif; ?>
                    </div>

                    <div class="sk-panel">
                        <h3 style="margin:0 0 10px;font-size:15px;">近期 WAF / 评论 / XML-RPC 命中明细（支持一键误报加白）</h3>
                        <div class="typecho-table-wrap">
                            <table class="typecho-list-table">
                                <thead>
                                    <tr><th>时间 (UTC)</th><th>动作</th><th>规则</th><th>来源 IP</th><th>路径</th><th>摘要</th><th>误报处理</th></tr>
                                </thead>
                                <tbody>
                                <?php if (count($wafEvents) > 0) : foreach ($wafEvents as $ev) : ?>
                                    <tr>
                                        <td><?php echo gmdate('m-d H:i:s', (int) $ev['created_at']); ?></td>
                                        <td><span class="sk-pill <?php echo ($ev['action_taken'] ?? '') === 'blocked' ? 'sk-pill-error' : 'sk-pill-info'; ?>"><?php echo Support::escHtml((string) $ev['action_taken']); ?></span></td>
                                        <td><code><?php echo Support::escHtml((string) $ev['rule_id']); ?></code></td>
                                        <td><?php echo Support::escHtml((string) $ev['ip']); ?></td>
                                        <td><?php echo Support::escHtml((string) $ev['request_uri']); ?></td>
                                        <td><?php echo Support::escHtml((string) $ev['summary']); ?></td>
                                        <td>
                                            <?php if (($ev['rule_id'] ?? '') !== '' && preg_match('/^[A-Z0-9_-]{3,32}$/', (string) $ev['rule_id']) === 1) : ?>
                                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'allow_rule')); ?>" style="display:inline;">
                                                    <input type="hidden" name="rule_id" value="<?php echo Support::escHtml((string) $ev['rule_id']); ?>">
                                                    <button type="submit" class="btn btn-xs">加白规则</button>
                                                </form>
                                            <?php endif; ?>
                                            <?php if (($ev['request_uri'] ?? '') !== '' && Support::startsWith((string) $ev['request_uri'], '/')) : ?>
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
                                        当前基线：Typecho <?php echo Support::escHtml($baselineMeta['coreVersion']); ?>（建于 <?php echo gmdate('Y-m-d H:i', $baselineMeta['createdAt']); ?> UTC，自动保留最近 3 份基线与 20 份报告）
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
                            <?php $scanComplete = (bool) ($latestReport['complete'] ?? true); ?>
                            <p>
                                <?php if (!$scanComplete) : ?>
                                    <span class="sk-pill sk-pill-warn">部分完成</span>
                                <?php else : ?>
                                    <span class="sk-pill sk-pill-ok">完整扫描</span>
                                <?php endif; ?>
                                <strong><?php echo Support::escHtml((string) ($latestReport['summary'] ?? '')); ?></strong>
                                <span class="sk-muted">
                                    （核心 <?php echo (int) ($latestReport['coreFilesScanned'] ?? 0); ?> 个、上传 <?php echo (int) ($latestReport['uploadsFilesScanned'] ?? 0); ?> 个、耗时 <?php echo (int) ($latestReport['durationMs'] ?? 0); ?>ms<?php if (isset($latestReport['officialMatched']) && is_bool($latestReport['officialMatched'])) : ?>、官方 <?php echo Support::escHtml((string) ($latestReport['officialVersion'] ?? '')); ?> 核对：<?php echo $latestReport['officialMatched'] ? '一致' : '差异 ' . (int) ($latestReport['officialDiffCount'] ?? 0) . ' 项'; ?><?php endif; ?>）
                                </span>
                            </p>
                            <?php $issues = is_array($latestReport['issues'] ?? null) ? $latestReport['issues'] : []; ?>
                            <?php if (count($issues) > 0) : ?>
                                <div class="typecho-table-wrap">
                                    <table class="typecho-list-table">
                                        <thead><tr><th>级别</th><th>分类</th><th>路径</th><th>说明与建议</th></tr></thead>
                                        <tbody>
                                        <?php foreach ($issues as $it) : ?>
                                            <?php $lvl = (string) ($it['level'] ?? 'info'); ?>
                                            <tr>
                                                <td><span class="sk-pill <?php echo $lvl === 'critical' ? 'sk-pill-error' : ($lvl === 'warning' ? 'sk-pill-partial' : 'sk-pill-info'); ?>"><?php echo Support::escHtml($lvl); ?></span></td>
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

                <?php elseif ($tab === 'audit') : ?>
                    <div class="sk-panel">
                        <div class="sk-form-inline" style="justify-content:space-between;margin-bottom:10px;">
                            <h3 style="margin:0;font-size:15px;">全站安全事件与管理审计日志（共 <?php echo $auditTotal; ?> 条）</h3>
                            <div class="sk-form-inline">
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'export_events')); ?>" style="display:inline;">
                                    <input type="hidden" name="format" value="csv">
                                    <input type="hidden" name="q" value="<?php echo Support::escHtml($auQuery); ?>">
                                    <input type="hidden" name="category" value="<?php echo Support::escHtml($auCat); ?>">
                                    <input type="hidden" name="severity" value="<?php echo Support::escHtml($auSev); ?>">
                                    <input type="hidden" name="action_taken" value="<?php echo Support::escHtml($auAct); ?>">
                                    <input type="hidden" name="date_from" value="<?php echo Support::escHtml($auFrom); ?>">
                                    <input type="hidden" name="date_to" value="<?php echo Support::escHtml($auTo); ?>">
                                    <button type="submit" class="btn btn-xs">导出 CSV</button>
                                </form>
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'export_events')); ?>" style="display:inline;">
                                    <input type="hidden" name="format" value="json">
                                    <input type="hidden" name="q" value="<?php echo Support::escHtml($auQuery); ?>">
                                    <input type="hidden" name="category" value="<?php echo Support::escHtml($auCat); ?>">
                                    <input type="hidden" name="severity" value="<?php echo Support::escHtml($auSev); ?>">
                                    <input type="hidden" name="action_taken" value="<?php echo Support::escHtml($auAct); ?>">
                                    <input type="hidden" name="date_from" value="<?php echo Support::escHtml($auFrom); ?>">
                                    <input type="hidden" name="date_to" value="<?php echo Support::escHtml($auTo); ?>">
                                    <button type="submit" class="btn btn-xs">导出 JSON</button>
                                </form>
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'clear_events')); ?>" onsubmit="return confirm('确认清空全部历史安全事件与审计日志？');" style="display:inline;">
                                    <button type="submit" class="btn btn-s btn-warn">清空日志</button>
                                </form>
                            </div>
                        </div>
                        <form method="get" action="<?php echo Support::escUrl(Common::url('extending.php', (string) $options->adminUrl)); ?>" class="sk-form-inline" style="margin-bottom:10px;">
                            <input type="hidden" name="panel" value="<?php echo Support::escHtml(Plugin::PANEL_PATH); ?>">
                            <input type="hidden" name="tab" value="audit">
                            <input type="text" name="q" value="<?php echo Support::escHtml($auQuery); ?>" placeholder="关键词 / IP / 账号 / 规则">
                            <select name="category">
                                <option value="">全部分类</option>
                                <?php foreach (['waf', 'login', 'spam', 'xmlrpc', 'upload', 'audit'] as $cat) : ?>
                                    <option value="<?php echo $cat; ?>" <?php echo $auCat === $cat ? 'selected' : ''; ?>><?php echo $cat; ?></option>
                                <?php endforeach; ?>
                            </select>
                            <select name="severity">
                                <option value="">全部级别</option>
                                <?php foreach (['info', 'warning', 'critical'] as $sev) : ?>
                                    <option value="<?php echo $sev; ?>" <?php echo $auSev === $sev ? 'selected' : ''; ?>><?php echo $sev; ?></option>
                                <?php endforeach; ?>
                            </select>
                            <select name="action_taken">
                                <option value="">全部动作</option>
                                <?php foreach (['blocked', 'observed', 'moderated', 'logged'] as $act) : ?>
                                    <option value="<?php echo $act; ?>" <?php echo $auAct === $act ? 'selected' : ''; ?>><?php echo $act; ?></option>
                                <?php endforeach; ?>
                            </select>
                            <input type="date" name="date_from" value="<?php echo Support::escHtml($auFrom); ?>" aria-label="开始日期">
                            <input type="date" name="date_to" value="<?php echo Support::escHtml($auTo); ?>" aria-label="结束日期">
                            <button type="submit" class="btn btn-s">筛选</button>
                        </form>
                        <div class="typecho-table-wrap">
                            <table class="typecho-list-table">
                                <thead>
                                    <tr><th>时间 (UTC)</th><th>分类</th><th>级别</th><th>动作</th><th>来源 IP</th><th>账号</th><th>摘要</th></tr>
                                </thead>
                                <tbody>
                                <?php if (count($auditEvents) > 0) : foreach ($auditEvents as $ev) : ?>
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
                                    <tr><td colspan="7" class="sk-muted">暂无匹配的审计记录。</td></tr>
                                <?php endif; ?>
                                </tbody>
                            </table>
                        </div>
                        <?php
                        $auPages = max(1, (int) ceil($auditTotal / $pageSize));
                        if ($auPages > 1) :
                            $baseA = $panelBaseUrl . '&tab=audit&category=' . rawurlencode($auCat) . '&severity=' . rawurlencode($auSev) . '&action_taken=' . rawurlencode($auAct) . '&date_from=' . rawurlencode($auFrom) . '&date_to=' . rawurlencode($auTo) . '&q=' . rawurlencode($auQuery);
                            ?>
                            <div class="sk-pager">
                                <?php if ($page > 1) : ?><a href="<?php echo Support::escUrl($baseA . '&page=' . ($page - 1)); ?>">上一页</a><?php endif; ?>
                                <span class="cur">第 <?php echo $page; ?> / <?php echo $auPages; ?> 页</span>
                                <?php if ($page < $auPages) : ?><a href="<?php echo Support::escUrl($baseA . '&page=' . ($page + 1)); ?>">下一页</a><?php endif; ?>
                            </div>
                        <?php endif; ?>
                    </div>

                <?php else : ?>
                    <?php if (is_array($diagnostics)) : ?>
                        <div class="sk-panel">
                            <div class="sk-form-inline" style="justify-content:space-between;margin-bottom:10px;">
                                <h3 style="margin:0;font-size:15px;">运行状态自检（实际健康度）</h3>
                                <div class="sk-form-inline">
                                    <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'self_heal')); ?>" style="display:inline;">
                                        <button type="submit" class="btn primary">一键自愈修复</button>
                                    </form>
                                    <button type="button" class="btn btn-s" id="sk-copy-diag">复制脱敏诊断报告</button>
                                </div>
                            </div>
                            <ul class="sk-checklist">
                                <?php foreach ($diagnostics['items'] as $it) : ?>
                                    <?php $pillCls = $it['status'] === 'ok' ? 'sk-pill-ok' : ($it['status'] === 'warn' ? 'sk-pill-warn' : 'sk-pill-error'); ?>
                                    <li>
                                        <div>
                                            <strong><?php echo Support::escHtml($it['label']); ?></strong>
                                            <span class="tip"><?php echo Support::escHtml($it['detail']); ?></span>
                                        </div>
                                        <span class="sk-pill <?php echo $pillCls; ?>"><?php echo strtoupper(Support::escHtml($it['status'])); ?></span>
                                    </li>
                                <?php endforeach; ?>
                            </ul>
                        </div>

                        <div class="sk-panel">
                            <h3 style="margin:0 0 8px;font-size:15px;">生态插件协同状态</h3>
                            <ul class="sk-checklist">
                                <?php foreach ($diagnostics['synergy'] as $syn) : ?>
                                    <li>
                                        <div>
                                            <strong><?php echo Support::escHtml($syn['label']); ?></strong>
                                            <span class="tip"><?php echo Support::escHtml($syn['detail']); ?></span>
                                        </div>
                                        <span class="sk-pill <?php echo $syn['active'] ? 'sk-pill-ok' : 'sk-pill-info'; ?>"><?php echo $syn['active'] ? '已协同' : '未启用'; ?></span>
                                    </li>
                                <?php endforeach; ?>
                            </ul>
                        </div>

                        <div class="sk-panel">
                            <h3 style="margin:0 0 8px;font-size:15px;">配置备份、导入与一键回滚</h3>
                            <div class="sk-form-inline" style="margin-bottom:12px;">
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'export_config')); ?>" style="display:inline;">
                                    <button type="submit" class="btn btn-s">导出脱敏配置 JSON</button>
                                </form>
                                <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'export_config')); ?>" style="display:inline;" onsubmit="return confirm('导出的 JSON 将包含 SMTP 密码、Turnstile/Webhook/门禁密钥，请妥善保管！');">
                                    <input type="hidden" name="include_secrets" value="1">
                                    <button type="submit" class="btn btn-s">导出完整配置（含密钥）</button>
                                </form>
                                <?php if ($hasPrevBackup) : ?>
                                    <form method="post" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'rollback_config')); ?>" style="display:inline;" onsubmit="return confirm('确认回滚至上一版已保存的安全配置？');">
                                        <button type="submit" class="btn btn-s btn-warn">一键回滚上一版配置</button>
                                    </form>
                                <?php else : ?>
                                    <span class="sk-muted">暂无可回滚的历史备份</span>
                                <?php endif; ?>
                            </div>
                            <form method="post" enctype="multipart/form-data" action="<?php echo Support::escHtml($security->getIndex($actionBase . 'import_config')); ?>">
                                <p class="sk-muted" style="margin:0 0 6px;">上传导出的 JSON 文件（或粘贴 JSON 内容，留空密钥字段将自动保留现有密钥）：</p>
                                <div class="sk-form-inline" style="margin-bottom:8px;">
                                    <input type="file" name="config_file" accept=".json,application/json">
                                    <button type="submit" class="btn btn-s">校验并导入配置</button>
                                </div>
                                <textarea name="config_json" rows="4" placeholder="或者在此粘贴 SecurityKit 配置 JSON" style="width:100%;max-width:640px;font-family:monospace;font-size:12px;box-sizing:border-box;"></textarea>
                            </form>
                        </div>

                        <?php if (count($diagnostics['degradations']) > 0) : ?>
                            <div class="sk-panel">
                                <h3 style="margin:0 0 8px;font-size:15px;">模块降级诊断记录</h3>
                                <div class="typecho-table-wrap">
                                    <table class="typecho-list-table">
                                        <thead><tr><th>模块</th><th>累计次数</th><th>最近时间 (UTC)</th><th>脱敏摘要</th></tr></thead>
                                        <tbody>
                                        <?php foreach ($diagnostics['degradations'] as $deg) : ?>
                                            <tr>
                                                <td><code><?php echo Support::escHtml($deg['module']); ?></code></td>
                                                <td><?php echo (int) $deg['count']; ?></td>
                                                <td><?php echo gmdate('Y-m-d H:i:s', $deg['lastAt']); ?></td>
                                                <td><?php echo Support::escHtml($deg['lastMessage']); ?></td>
                                            </tr>
                                        <?php endforeach; ?>
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        <?php endif; ?>

                        <div class="sk-panel">
                            <h3 style="margin:0 0 8px;font-size:15px;">最近告警投递历史（最多 20 条）</h3>
                            <div class="typecho-table-wrap">
                                <table class="typecho-list-table">
                                    <thead><tr><th>时间 (UTC)</th><th>主题</th><th>标题</th><th>Webhook</th><th>邮件</th></tr></thead>
                                    <tbody>
                                    <?php if (count($diagnostics['alertHistory']) > 0) : foreach ($diagnostics['alertHistory'] as $ah) : ?>
                                        <tr>
                                            <td><?php echo gmdate('Y-m-d H:i:s', $ah['ts']); ?></td>
                                            <td><code><?php echo Support::escHtml($ah['topic']); ?></code></td>
                                            <td><?php echo Support::escHtml($ah['title']); ?></td>
                                            <td><?php if ($ah['webhookEnabled']) : ?><span class="sk-pill <?php echo $ah['webhookOk'] ? 'sk-pill-ok' : 'sk-pill-error'; ?>"><?php echo Support::escHtml($ah['webhookMsg']); ?></span><?php else : ?>—<?php endif; ?></td>
                                            <td><?php if ($ah['emailEnabled']) : ?><span class="sk-pill <?php echo $ah['emailOk'] ? 'sk-pill-ok' : 'sk-pill-error'; ?>"><?php echo Support::escHtml($ah['emailMsg']); ?></span><?php else : ?>—<?php endif; ?></td>
                                        </tr>
                                    <?php endforeach; else : ?>
                                        <tr><td colspan="5" class="sk-muted">尚无告警投递记录。</td></tr>
                                    <?php endif; ?>
                                    </tbody>
                                </table>
                            </div>
                        </div>

                        <div class="sk-panel">
                            <h3 style="margin:0 0 8px;font-size:15px;">脱敏诊断报告预览</h3>
                            <div class="sk-code-box" id="sk-diag-report"><?php echo Support::escHtml($diagnostics['plainReport']); ?></div>
                        </div>
                        <script>
                        (function () {
                            var btn = document.getElementById('sk-copy-diag');
                            var box = document.getElementById('sk-diag-report');
                            if (!btn || !box) return;
                            btn.addEventListener('click', function () {
                                var txt = box.textContent || '';
                                if (navigator.clipboard && navigator.clipboard.writeText) {
                                    navigator.clipboard.writeText(txt).then(function () { btn.textContent = '已复制'; });
                                }
                            });
                        })();
                        </script>
                    <?php endif; ?>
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
