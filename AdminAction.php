<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit;

use Typecho\Common;
use TypechoPlugin\SecurityKit\Service\AlertNotifier;
use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\IntegrityScanner;
use TypechoPlugin\SecurityKit\Service\IpResolver;
use TypechoPlugin\SecurityKit\Service\PrependManager;
use TypechoPlugin\SecurityKit\Service\Support;
use TypechoPlugin\SecurityKit\Service\TotpService;
use Widget\ActionInterface;
use Widget\Base;
use Widget\Notice;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Administrator-only mutating POST endpoints with strict role, HTTP POST (405),
 * and constant-time CSRF token verification (403).
 */
final class AdminAction extends Base implements ActionInterface
{
    public function execute(): void
    {
        // ActionInterface dispatches via action().
    }

    public function action(): void
    {
        if (!$this->assertAdminPostCsrf()) {
            return;
        }

        $rawOp = $this->request->get('do');
        $op = is_string($rawOp) ? $rawOp : '';

        switch ($op) {
            case 'add_ban':
                $this->handleAddBan();
                break;
            case 'delete_ban':
                $this->handleDeleteBan();
                break;
            case 'allow_rule':
                $this->handleAllowRule();
                break;
            case 'allow_path':
                $this->handleAllowPath();
                break;
            case 'run_scan':
                $this->handleRunScan();
                break;
            case 'build_baseline':
                $this->handleBuildBaseline();
                break;
            case 'clear_events':
                $this->handleClearEvents();
                break;
            case 'prepend_enable':
                $this->handlePrependToggle(true);
                break;
            case 'prepend_disable':
                $this->handlePrependToggle(false);
                break;
            case 'totp_enable':
                $this->handleTotpEnable();
                break;
            case 'totp_disable':
                $this->handleTotpDisable();
                break;
            case 'totp_revoke_devices':
                $this->handleRevokeDevices();
                break;
            case 'test_alert':
                $this->handleTestAlert();
                break;
            default:
                $this->response->setStatus(400);
                $this->response->throwContent('Invalid action', 'text/plain');
                break;
        }
    }

    public function assertAdminPostCsrf(): bool
    {
        if ($this->user->hasLogin() !== true || $this->user->pass('administrator', true) !== true) {
            $this->response->setStatus(403);
            $this->response->throwContent('Forbidden', 'text/plain');

            return false;
        }

        $rawMethod = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
            ? $_SERVER['REQUEST_METHOD']
            : '';
        if (strtoupper($rawMethod) !== 'POST') {
            $this->response->setStatus(405);
            $this->response->setHeader('Allow', 'POST');
            $this->response->throwContent('Method Not Allowed', 'text/plain');

            return false;
        }

        $referer = (string) $this->request->getReferer();
        $expected = $this->security->getToken($referer);
        $rawToken = $this->request->get('_');
        $submitted = is_string($rawToken) ? $rawToken : '';
        if ($referer === '' || $submitted === '' || !hash_equals($expected, $submitted)) {
            $this->response->setStatus(403);
            $this->response->throwContent('Invalid CSRF token', 'text/plain');

            return false;
        }

        return true;
    }

    private function handleAddBan(): void
    {
        $cfg = ConfigManager::load($this->options);
        $ipCidr = Support::trim((string) ($this->request->get('ip_cidr') ?? ''));
        $listType = ((string) ($this->request->get('list_type') ?? 'block')) === 'allow' ? 'allow' : 'block';
        $reason = Support::truncateBytes(Support::trim((string) ($this->request->get('reason') ?? '管理员手动添加')), 200);
        $minutes = max(0, min(525600, (int) ($this->request->get('minutes') ?? 0)));

        if (!IpResolver::isValidIpOrCidr($ipCidr)) {
            $this->redirectPanel('firewall', 'IP 或 CIDR 格式无效。', 'error');

            return;
        }

        $currentIp = IpResolver::resolve($cfg)['ip'];
        if ($listType === 'block' && IpResolver::matchesCidr($currentIp, $ipCidr)) {
            $this->redirectPanel('firewall', '防自锁保护：已拒绝封禁包含您当前 IP（' . $currentIp . '）的条目。', 'error');

            return;
        }

        $now = time();
        $expires = $minutes > 0 ? ($now + ($minutes * 60)) : 0;
        $exists = $this->db->fetchRow(
            $this->db->select('id')
                ->from('table.securitykit_bans')
                ->where('ip_cidr = ?', $ipCidr)
                ->where('list_type = ?', $listType)
                ->limit(1)
        );
        if (is_array($exists)) {
            $this->db->query(
                $this->db->update('table.securitykit_bans')
                    ->rows(['reason' => $reason, 'expires_at' => $expires, 'source' => 'manual'])
                    ->where('id = ?', (int) $exists['id'])
            );
        } else {
            $this->db->query(
                $this->db->insert('table.securitykit_bans')
                    ->rows([
                        'ip_cidr' => $ipCidr,
                        'list_type' => $listType,
                        'source' => 'manual',
                        'reason' => $reason,
                        'hit_count' => 0,
                        'expires_at' => $expires,
                        'created_at' => $now
                    ])
            );
        }

        ConfigManager::syncPrependSnapshot($cfg, $this->db, (string) $cfg['prependMode'] !== '1');
        AuditLogger::log('audit', 'info', 'logged', '管理员添加' . ($listType === 'allow' ? '白名单' : '封禁') . '：' . $ipCidr, $currentIp, 'BAN-ADD', 'POST', '', (string) $this->user->name, [], $cfg, $this->db);
        $this->redirectPanel('firewall', '已添加 ' . $ipCidr . '。', 'success');
    }

    private function handleDeleteBan(): void
    {
        $cfg = ConfigManager::load($this->options);
        $id = max(0, (int) ($this->request->get('id') ?? 0));
        if ($id <= 0) {
            $this->redirectPanel('firewall', '无效记录编号。', 'error');

            return;
        }
        $this->db->query(
            $this->db->delete('table.securitykit_bans')->where('id = ?', $id)
        );
        ConfigManager::syncPrependSnapshot($cfg, $this->db, (string) $cfg['prependMode'] !== '1');
        AuditLogger::log('audit', 'info', 'logged', '管理员移除了名单记录 #' . $id, IpResolver::resolve($cfg)['ip'], 'BAN-DEL', 'POST', '', (string) $this->user->name, [], $cfg, $this->db);
        $this->redirectPanel('firewall', '已移除记录。', 'success');
    }

    private function handleAllowRule(): void
    {
        $cfg = ConfigManager::load($this->options);
        $ruleId = Support::trim((string) ($this->request->get('rule_id') ?? ''));
        if ($ruleId === '' || preg_match('/^[A-Z0-9_-]{3,32}$/', $ruleId) !== 1) {
            $this->redirectPanel('firewall', '规则 ID 格式无效。', 'error');

            return;
        }
        $list = ConfigManager::parseLines((string) ($cfg['wafAllowRules'] ?? ''));
        if (!in_array($ruleId, $list, true)) {
            $list[] = $ruleId;
            $cfg['wafAllowRules'] = implode("\n", $list);
            ConfigManager::save($cfg, $this->db);
            ConfigManager::syncPrependSnapshot($cfg, $this->db, (string) $cfg['prependMode'] !== '1');
        }
        AuditLogger::log('audit', 'info', 'logged', '已将规则 ' . $ruleId . ' 加入白名单', IpResolver::resolve($cfg)['ip'], 'ALLOW-RULE', 'POST', '', (string) $this->user->name, [], $cfg, $this->db);
        $this->redirectPanel('firewall', '已将规则 ' . $ruleId . ' 加入白名单。', 'success');
    }

    private function handleAllowPath(): void
    {
        $cfg = ConfigManager::load($this->options);
        $rawPath = Support::trim((string) ($this->request->get('path') ?? ''));
        $qPos = strpos($rawPath, '?');
        $path = $qPos !== false ? substr($rawPath, 0, $qPos) : $rawPath;
        if ($path === '' || $path[0] !== '/') {
            $this->redirectPanel('firewall', '路径必须以 / 开头。', 'error');

            return;
        }
        $list = ConfigManager::parseLines((string) ($cfg['wafAllowPaths'] ?? ''));
        if (!in_array($path, $list, true)) {
            $list[] = $path;
            $cfg['wafAllowPaths'] = implode("\n", $list);
            ConfigManager::save($cfg, $this->db);
            ConfigManager::syncPrependSnapshot($cfg, $this->db, (string) $cfg['prependMode'] !== '1');
        }
        AuditLogger::log('audit', 'info', 'logged', '已将路径 ' . $path . ' 加入白名单', IpResolver::resolve($cfg)['ip'], 'ALLOW-PATH', 'POST', '', (string) $this->user->name, [], $cfg, $this->db);
        $this->redirectPanel('firewall', '已将路径 ' . $path . ' 加入白名单。', 'success');
    }

    private function handleRunScan(): void
    {
        $report = IntegrityScanner::runScan($this->db);
        $cfg = ConfigManager::load($this->options);
        AuditLogger::log('audit', 'info', 'logged', '执行了站点完整性体检：' . $report['summary'], IpResolver::resolve($cfg)['ip'], 'SCAN-RUN', 'POST', '', (string) $this->user->name, [], $cfg, $this->db);
        $this->redirectPanel('scanner', $report['summary'], $report['issueCount'] > 0 ? 'notice' : 'success');
    }

    private function handleBuildBaseline(): void
    {
        $res = IntegrityScanner::buildBaseline($this->db);
        $cfg = ConfigManager::load($this->options);
        AuditLogger::log('audit', 'info', 'logged', $res['summary'], IpResolver::resolve($cfg)['ip'], 'BASELINE-BUILD', 'POST', '', (string) $this->user->name, [], $cfg, $this->db);
        $this->redirectPanel('scanner', $res['summary'], 'success');
    }

    private function handleClearEvents(): void
    {
        $this->db->query($this->db->delete('table.securitykit_events'));
        $cfg = ConfigManager::load($this->options);
        AuditLogger::log('audit', 'info', 'logged', '管理员清空了历史安全事件日志', IpResolver::resolve($cfg)['ip'], 'LOGS-CLEAR', 'POST', '', (string) $this->user->name, [], $cfg, $this->db);
        $this->redirectPanel('audit', '历史事件日志已清空。', 'success');
    }

    private function handlePrependToggle(bool $enable): void
    {
        $cfg = ConfigManager::load($this->options);
        if ($enable) {
            $res = PrependManager::enable($cfg, $this->db);
            if ($res['ok']) {
                $cfg['prependMode'] = '1';
                ConfigManager::save($cfg, $this->db);
            }
        } else {
            $res = PrependManager::disable($cfg, $this->db);
            $cfg['prependMode'] = '0';
            ConfigManager::save($cfg, $this->db);
        }
        Notice::alloc()->set($res['message'], $res['ok'] ? 'success' : 'error');
        $this->response->redirect(Common::url('options-plugin.php?config=' . Support::PLUGIN_NAME, (string) $this->options->adminUrl));
    }

    private function handleTotpEnable(): void
    {
        $cfg = ConfigManager::load($this->options);
        $secret = strtoupper(Support::trim((string) ($this->request->get('secret') ?? '')));
        $code = Support::trim((string) ($this->request->get('code') ?? ''));

        if (preg_match('/^[A-Z2-7]{16,64}$/', $secret) !== 1) {
            $this->redirectPanel('overview', 'TOTP 密钥格式无效。', 'error');

            return;
        }
        $matchedStep = TotpService::matchStep($secret, $code);
        if ($matchedStep === null) {
            $this->redirectPanel('overview', '6 位动态验证码不匹配，请核对服务器与手机时间后重试。', 'error');

            return;
        }

        $res = TotpService::enableForUser((int) $this->user->uid, $secret, $this->db, $this->options, $matchedStep);
        if ($res['ok']) {
            // Store newly generated recovery codes briefly in a one-time display state for the admin.
            $uid = (int) $this->user->uid;
            $key = 'totp_show_rc:' . $uid;
            $this->db->query($this->db->delete('table.securitykit_states')->where('state_key = ?', $key));
            $this->db->query(
                $this->db->insert('table.securitykit_states')
                    ->rows([
                        'state_key' => $key,
                        'category' => 'totp_once',
                        'owner_uid' => $uid,
                        'step_counter' => 0,
                        'payload' => Support::jsonEncode($res['recoveryCodes']),
                        'expires_at' => time() + 180,
                        'created_at' => time()
                    ])
            );
            AuditLogger::log('audit', 'info', 'logged', '管理员绑定了 TOTP 两步验证', IpResolver::resolve($cfg)['ip'], 'TOTP-ENABLE', 'POST', '', (string) $this->user->name, [], $cfg, $this->db);
            AlertNotifier::notifyIfEligible('totp', '管理员已启用 TOTP 两步验证', '账号：' . (string) $this->user->name, $cfg, [], $this->db);
        }
        $this->redirectPanel('overview', $res['message'], $res['ok'] ? 'success' : 'error');
    }

    private function handleTotpDisable(): void
    {
        $cfg = ConfigManager::load($this->options);
        TotpService::disableForUser((int) $this->user->uid, $this->db);
        Support::deleteCookie(Support::COOKIE_TRUSTED_DEVICE, Support::cookiePath($this->options, $this->db), Support::isHttps(null, $cfg));
        AuditLogger::log('audit', 'warning', 'logged', '管理员解绑了 TOTP 两步验证', IpResolver::resolve($cfg)['ip'], 'TOTP-DISABLE', 'POST', '', (string) $this->user->name, [], $cfg, $this->db);
        AlertNotifier::notifyIfEligible('totp', '管理员已关闭 TOTP 两步验证', '账号：' . (string) $this->user->name, $cfg, [], $this->db);
        $this->redirectPanel('overview', '两步验证已关闭，历史信任设备已全部撤销。', 'success');
    }

    private function handleRevokeDevices(): void
    {
        $cfg = ConfigManager::load($this->options);
        TotpService::revokeAllDevices((int) $this->user->uid, $this->db);
        Support::deleteCookie(Support::COOKIE_TRUSTED_DEVICE, Support::cookiePath($this->options, $this->db), Support::isHttps(null, $cfg));
        $this->redirectPanel('overview', '已撤销该账号下所有 30 天信任设备。', 'success');
    }

    private function handleTestAlert(): void
    {
        $cfg = ConfigManager::load($this->options);
        $res = AlertNotifier::dispatchNow([
            'topic' => 'test',
            'title' => '测试告警通知',
            'message' => '这是一条来自 Typecho安全卫士 的测试消息，说明当前通知链路配置正常。',
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z')
        ], $cfg);
        $parts = [];
        if ((string) $cfg['webhookUrl'] !== '') {
            $parts[] = 'Webhook: ' . $res['webhookMsg'];
        }
        if ((string) $cfg['emailTo'] !== '') {
            $parts[] = '邮件: ' . $res['emailMsg'];
        }
        $msg = count($parts) > 0 ? implode(' ｜ ', $parts) : '未填写 Webhook 地址或收件邮箱。';
        $ok = $res['webhookOk'] || $res['emailOk'];
        Notice::alloc()->set($msg, $ok ? 'success' : 'error');
        $this->response->redirect(Common::url('options-plugin.php?config=' . Support::PLUGIN_NAME, (string) $this->options->adminUrl));
    }

    private function redirectPanel(string $tab, string $msg, string $type): void
    {
        Notice::alloc()->set($msg, $type);
        $url = Common::url('extending.php?panel=' . rawurlencode(Plugin::PANEL_PATH) . '&tab=' . rawurlencode($tab), (string) $this->options->adminUrl);
        $this->response->redirect($url);
    }
}
