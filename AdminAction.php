<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit;

use Typecho\Common;
use TypechoPlugin\SecurityKit\Service\AlertNotifier;
use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\ConsoleQueryService;
use TypechoPlugin\SecurityKit\Service\DiagnosticsService;
use TypechoPlugin\SecurityKit\Service\IntegrityScanner;
use TypechoPlugin\SecurityKit\Service\IpListService;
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
            case 'totp_revoke_device':
                $this->handleRevokeSingleDevice();
                break;
            case 'totp_regen_recovery':
                $this->handleTotpRegenRecovery();
                break;
            case 'self_heal':
                $this->handleSelfHeal();
                break;
            case 'export_events':
                $this->handleExportEvents();
                break;
            case 'export_bans':
                $this->handleExportBans();
                break;
            case 'export_config':
                $this->handleExportConfig();
                break;
            case 'import_config':
                $this->handleImportConfig();
                break;
            case 'rollback_config':
                $this->handleRollbackConfig();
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
        $listType = (string) ($this->request->get('list_type') ?? 'block') === 'allow' ? 'allow' : 'block';
        $reason = Support::truncateBytes(
            Support::trim((string) ($this->request->get('reason') ?? '管理员手动添加')),
            200
        );
        $minutes = max(0, min(525600, (int) ($this->request->get('minutes') ?? 0)));

        if (!IpResolver::isValidIpOrCidr($ipCidr)) {
            $this->redirectPanel('firewall', 'IP 或 CIDR 格式无效。', 'error');

            return;
        }

        $currentIp = IpResolver::resolve($cfg)['ip'];
        if ($listType === 'block' && IpResolver::matchesCidr($currentIp, $ipCidr)) {
            $this->redirectPanel(
                'firewall',
                '防自锁保护：已拒绝封禁包含您当前 IP（' . $currentIp . '）的条目。',
                'error'
            );

            return;
        }

        $now = time();
        $expires = $minutes > 0 ? $now + ($minutes * 60) : 0;
        $exists = $this->db->fetchRow(
            $this->db
                ->select('id')
                ->from('table.securitykit_bans')
                ->where('ip_cidr = ?', $ipCidr)
                ->where('list_type = ?', $listType)
                ->limit(1)
        );
        if (is_array($exists)) {
            $this->db->query(
                $this->db
                    ->update('table.securitykit_bans')
                    ->rows(['reason' => $reason, 'expires_at' => $expires, 'source' => 'manual'])
                    ->where('id = ?', (int) $exists['id'])
            );
        } else {
            $this->db->query($this->db
                ->insert('table.securitykit_bans')
                ->rows([
                    'ip_cidr' => $ipCidr,
                    'list_type' => $listType,
                    'source' => 'manual',
                    'reason' => $reason,
                    'hit_count' => 0,
                    'expires_at' => $expires,
                    'created_at' => $now
                ]));
        }

        IpListService::invalidateAndSync($cfg, $this->db);
        AuditLogger::log(
            'audit',
            'info',
            'logged',
            '管理员添加' . ($listType === 'allow' ? '白名单' : '封禁') . '：' . $ipCidr,
            $currentIp,
            'BAN-ADD',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $cfg,
            $this->db
        );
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
        $this->db->query($this->db->delete('table.securitykit_bans')->where('id = ?', $id));
        IpListService::invalidateAndSync($cfg, $this->db);
        AuditLogger::log(
            'audit',
            'info',
            'logged',
            '管理员移除了名单记录 #' . $id,
            IpResolver::resolve($cfg)['ip'],
            'BAN-DEL',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $cfg,
            $this->db
        );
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
            IpListService::invalidateAndSync($cfg, $this->db);
        }
        AuditLogger::log(
            'audit',
            'info',
            'logged',
            '已将规则 ' . $ruleId . ' 加入白名单',
            IpResolver::resolve($cfg)['ip'],
            'ALLOW-RULE',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $cfg,
            $this->db
        );
        $this->redirectPanel('firewall', '已将规则 ' . $ruleId . ' 加入白名单。', 'success');
    }

    private function handleAllowPath(): void
    {
        $cfg = ConfigManager::load($this->options);
        $rawPath = Support::trim((string) ($this->request->get('path') ?? ''));
        $qPos = strpos($rawPath, '?');
        $path = $qPos !== false ? substr($rawPath, 0, $qPos) : $rawPath;
        if (
            $path === ''
            || $path[0] !== '/'
            || rtrim($path, '/') === ''
            || strpos($path, '..') !== false
            || preg_match('/[\r\n\0]/', $path) === 1
        ) {
            $this->redirectPanel('firewall', '路径无效：不能为根路径 /，必须以 / 开头且不含 ..。', 'error');

            return;
        }
        $list = ConfigManager::parseLines((string) ($cfg['wafAllowPaths'] ?? ''));
        if (!in_array($path, $list, true)) {
            $list[] = $path;
            $cfg['wafAllowPaths'] = implode("\n", $list);
            ConfigManager::save($cfg, $this->db);
            IpListService::invalidateAndSync($cfg, $this->db);
        }
        AuditLogger::log(
            'audit',
            'info',
            'logged',
            '已将路径 ' . $path . ' 加入白名单',
            IpResolver::resolve($cfg)['ip'],
            'ALLOW-PATH',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $cfg,
            $this->db
        );
        $this->redirectPanel('firewall', '已将路径 ' . $path . ' 加入白名单。', 'success');
    }

    private function handleRunScan(): void
    {
        $report = IntegrityScanner::runScan($this->db);
        $cfg = ConfigManager::load($this->options);
        AuditLogger::log(
            'audit',
            'info',
            'logged',
            '执行了站点完整性体检：' . $report['summary'],
            IpResolver::resolve($cfg)['ip'],
            'SCAN-RUN',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $cfg,
            $this->db
        );
        $this->redirectPanel('scanner', $report['summary'], $report['issueCount'] > 0 ? 'notice' : 'success');
    }

    private function handleBuildBaseline(): void
    {
        $res = IntegrityScanner::buildBaseline($this->db);
        $cfg = ConfigManager::load($this->options);
        AuditLogger::log(
            'audit',
            'info',
            'logged',
            $res['summary'],
            IpResolver::resolve($cfg)['ip'],
            'BASELINE-BUILD',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $cfg,
            $this->db
        );
        $this->redirectPanel('scanner', $res['summary'], 'success');
    }

    private function handleClearEvents(): void
    {
        $this->db->query($this->db->delete('table.securitykit_events'));
        $cfg = ConfigManager::load($this->options);
        AuditLogger::log(
            'audit',
            'info',
            'logged',
            '管理员清空了历史安全事件日志',
            IpResolver::resolve($cfg)['ip'],
            'LOGS-CLEAR',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $cfg,
            $this->db
        );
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
        $this->response->redirect(Common::url(
            'options-plugin.php?config=' . Support::PLUGIN_NAME,
            (string) $this->options->adminUrl
        ));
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
            $this->db->query($this->db
                ->insert('table.securitykit_states')
                ->rows([
                    'state_key' => $key,
                    'category' => 'totp_once',
                    'owner_uid' => $uid,
                    'step_counter' => 0,
                    'payload' => Support::jsonEncode($res['recoveryCodes']),
                    'expires_at' => time() + 180,
                    'created_at' => time()
                ]));
            AuditLogger::log(
                'audit',
                'info',
                'logged',
                '管理员绑定了 TOTP 两步验证',
                IpResolver::resolve($cfg)['ip'],
                'TOTP-ENABLE',
                'POST',
                '',
                (string) $this->user->name,
                [],
                $cfg,
                $this->db
            );
            AlertNotifier::notifyIfEligible(
                'totp',
                '管理员已启用 TOTP 两步验证',
                '账号：' . (string) $this->user->name,
                $cfg,
                [],
                $this->db
            );
        }
        $this->redirectPanel('overview', $res['message'], $res['ok'] ? 'success' : 'error');
    }

    private function handleTotpDisable(): void
    {
        $cfg = ConfigManager::load($this->options);
        TotpService::disableForUser((int) $this->user->uid, $this->db);
        Support::deleteCookie(
            Support::COOKIE_TRUSTED_DEVICE,
            Support::cookiePath($this->options, $this->db),
            Support::isHttps(null, $cfg)
        );
        AuditLogger::log(
            'audit',
            'warning',
            'logged',
            '管理员解绑了 TOTP 两步验证',
            IpResolver::resolve($cfg)['ip'],
            'TOTP-DISABLE',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $cfg,
            $this->db
        );
        AlertNotifier::notifyIfEligible(
            'totp',
            '管理员已关闭 TOTP 两步验证',
            '账号：' . (string) $this->user->name,
            $cfg,
            [],
            $this->db
        );
        $this->redirectPanel('overview', '两步验证已关闭，历史信任设备已全部撤销。', 'success');
    }

    private function handleRevokeDevices(): void
    {
        $cfg = ConfigManager::load($this->options);
        TotpService::revokeAllDevices((int) $this->user->uid, $this->db);
        Support::deleteCookie(
            Support::COOKIE_TRUSTED_DEVICE,
            Support::cookiePath($this->options, $this->db),
            Support::isHttps(null, $cfg)
        );
        AuditLogger::log(
            'audit',
            'info',
            'logged',
            '管理员撤销了全部 30 天信任设备',
            IpResolver::resolve($cfg)['ip'],
            'TOTP-REVOKE-ALL',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $cfg,
            $this->db
        );
        $this->redirectPanel('overview', '已撤销该账号下所有 30 天信任设备。', 'success');
    }

    private function handleRevokeSingleDevice(): void
    {
        $cfg = ConfigManager::load($this->options);
        $stateKey = Support::trim((string) ($this->request->get('state_key') ?? ''));
        $ok = TotpService::revokeDevice((int) $this->user->uid, $stateKey, $this->db);
        if ($ok) {
            AuditLogger::log(
                'audit',
                'info',
                'logged',
                '管理员撤销了单台信任设备',
                IpResolver::resolve($cfg)['ip'],
                'TOTP-REVOKE-ONE',
                'POST',
                '',
                (string) $this->user->name,
                [],
                $cfg,
                $this->db
            );
            $this->redirectPanel('overview', '已撤销所选信任设备。', 'success');

            return;
        }
        $this->redirectPanel('overview', '设备记录无效或已过期。', 'error');
    }

    private function handleTotpRegenRecovery(): void
    {
        $cfg = ConfigManager::load($this->options);
        $uid = (int) $this->user->uid;
        $res = TotpService::regenerateRecoveryCodes($uid, $this->db, $this->options);
        if ($res['ok']) {
            $key = 'totp_show_rc:' . $uid;
            $this->db->query($this->db->delete('table.securitykit_states')->where('state_key = ?', $key));
            $this->db->query($this->db
                ->insert('table.securitykit_states')
                ->rows([
                    'state_key' => $key,
                    'category' => 'totp_once',
                    'owner_uid' => $uid,
                    'step_counter' => 0,
                    'payload' => Support::jsonEncode($res['recoveryCodes']),
                    'expires_at' => time() + 180,
                    'created_at' => time()
                ]));
            Support::deleteCookie(
                Support::COOKIE_TRUSTED_DEVICE,
                Support::cookiePath($this->options, $this->db),
                Support::isHttps(null, $cfg)
            );
            AuditLogger::log(
                'audit',
                'info',
                'logged',
                '管理员重新生成了 8 个持久化 v2 恢复码',
                IpResolver::resolve($cfg)['ip'],
                'TOTP-REGEN-RC',
                'POST',
                '',
                (string) $this->user->name,
                [],
                $cfg,
                $this->db
            );
        }
        $this->redirectPanel('overview', $res['message'], $res['ok'] ? 'success' : 'error');
    }

    private function handleSelfHeal(): void
    {
        $cfg = ConfigManager::load($this->options);
        $msg = DiagnosticsService::selfHeal($cfg, $this->db);
        AuditLogger::log(
            'audit',
            'info',
            'logged',
            '管理员执行了运行诊断一键自愈修复',
            IpResolver::resolve($cfg)['ip'],
            'SELF-HEAL',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $cfg,
            $this->db
        );
        $this->redirectPanel('diagnostics', $msg, 'success');
    }

    private function handleExportEvents(): void
    {
        $format = strtolower(Support::trim((string) ($this->request->get('format') ?? 'json'))) === 'csv'
            ? 'csv'
            : 'json';
        $rows = ConsoleQueryService::queryExportEvents($this->db, [
            'q' => (string) ($this->request->get('q') ?? ''),
            'category' => (string) ($this->request->get('category') ?? ''),
            'severity' => (string) ($this->request->get('severity') ?? ''),
            'action_taken' => (string) ($this->request->get('action_taken') ?? ''),
            'date_from' => (string) ($this->request->get('date_from') ?? ''),
            'date_to' => (string) ($this->request->get('date_to') ?? '')
        ]);
        if ($format === 'csv') {
            $lines = ['time_utc,category,severity,action,rule_id,ip,account,method,uri,summary'];
            foreach ($rows as $r) {
                $fields = [
                    gmdate('Y-m-d H:i:s', (int) ($r['created_at'] ?? 0)),
                    (string) ($r['category'] ?? ''),
                    (string) ($r['severity'] ?? ''),
                    (string) ($r['action_taken'] ?? ''),
                    (string) ($r['rule_id'] ?? ''),
                    (string) ($r['ip'] ?? ''),
                    (string) ($r['target_account'] ?? ''),
                    (string) ($r['method'] ?? ''),
                    (string) ($r['request_uri'] ?? ''),
                    (string) ($r['summary'] ?? '')
                ];
                $lines[] = implode(',', array_map([self::class, 'csvCell'], $fields));
            }
            $this->sendDownload('securitykit-events.csv', 'text/csv; charset=UTF-8', implode("\n", $lines) . "\n");

            return;
        }

        $this->sendDownload('securitykit-events.json', 'application/json; charset=UTF-8', Support::jsonEncode([
            'exportedAt' => time(),
            'count' => count($rows),
            'events' => $rows
        ]));
    }

    private function handleExportBans(): void
    {
        $format = strtolower(Support::trim((string) ($this->request->get('format') ?? 'json'))) === 'csv'
            ? 'csv'
            : 'json';
        $rows = ConsoleQueryService::queryExportBans(
            $this->db,
            (string) ($this->request->get('list_type') ?? ''),
            (string) ($this->request->get('q') ?? '')
        );
        if ($format === 'csv') {
            $lines = ['id,ip_cidr,list_type,source,hit_count,reason,expires_at_utc,created_at_utc'];
            foreach ($rows as $r) {
                $exp = (int) ($r['expires_at'] ?? 0);
                $fields = [
                    (string) ($r['id'] ?? ''),
                    (string) ($r['ip_cidr'] ?? ''),
                    (string) ($r['list_type'] ?? ''),
                    (string) ($r['source'] ?? ''),
                    (string) ($r['hit_count'] ?? 0),
                    (string) ($r['reason'] ?? ''),
                    $exp === 0 ? 'permanent' : gmdate('Y-m-d H:i:s', $exp),
                    gmdate('Y-m-d H:i:s', (int) ($r['created_at'] ?? 0))
                ];
                $lines[] = implode(',', array_map([self::class, 'csvCell'], $fields));
            }
            $this->sendDownload('securitykit-bans.csv', 'text/csv; charset=UTF-8', implode("\n", $lines) . "\n");

            return;
        }

        $this->sendDownload('securitykit-bans.json', 'application/json; charset=UTF-8', Support::jsonEncode([
            'exportedAt' => time(),
            'count' => count($rows),
            'bans' => $rows
        ]));
    }

    private function handleExportConfig(): void
    {
        $cfg = ConfigManager::load($this->options);
        $includeSecrets = (string) ($this->request->get('include_secrets') ?? '0') === '1';
        $payload = ConfigManager::exportConfig($cfg, $includeSecrets);
        $encoded = json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $this->sendDownload(
            'securitykit-config.json',
            'application/json; charset=UTF-8',
            is_string($encoded) ? $encoded . "\n" : '{}'
        );
    }

    private function handleImportConfig(): void
    {
        $cfg = ConfigManager::load($this->options);
        $rawJson = '';
        if (isset($_FILES['config_file']) && is_array($_FILES['config_file'])) {
            $err = (int) ($_FILES['config_file']['error'] ?? UPLOAD_ERR_NO_FILE);
            $tmp = isset($_FILES['config_file']['tmp_name']) && is_string($_FILES['config_file']['tmp_name'])
                ? $_FILES['config_file']['tmp_name']
                : '';
            $size = (int) ($_FILES['config_file']['size'] ?? 0);
            if ($err === UPLOAD_ERR_OK && $tmp !== '' && $size > 0 && $size <= 262144 && is_uploaded_file($tmp)) {
                $content = @file_get_contents($tmp, false, null, 0, 262144);
                if (is_string($content)) {
                    $rawJson = $content;
                }
            }
        }
        if ($rawJson === '') {
            $pasted = $this->request->get('config_json');
            if (is_string($pasted) && strlen($pasted) <= 262144) {
                $rawJson = Support::trim($pasted);
            }
        }
        if ($rawJson === '') {
            $this->redirectPanel('diagnostics', '未提供有效的 JSON 配置文件或内容（上限 256KB）。', 'error');

            return;
        }
        $decoded = json_decode($rawJson, true);
        if (!is_array($decoded)) {
            $this->redirectPanel('diagnostics', 'JSON 解析失败，请检查导出文件是否完整。', 'error');

            return;
        }
        $incoming = isset($decoded['config']) && is_array($decoded['config']) ? $decoded['config'] : $decoded;
        $defaults = ConfigManager::defaults();
        $filtered = [];
        foreach (array_keys($defaults) as $k) {
            if (array_key_exists($k, $incoming)) {
                $filtered[$k] = $incoming[$k];
            }
        }
        if (count($filtered) === 0) {
            $this->redirectPanel('diagnostics', '未在 JSON 中找到任何可识别的 SecurityKit 配置项。', 'error');

            return;
        }
        // Preserve existing secrets when importing a redacted backup with empty secret strings.
        $merged = array_merge($cfg, $filtered);
        foreach (ConfigManager::secretKeys() as $sk) {
            if (!isset($filtered[$sk]) || !is_string($filtered[$sk]) || Support::trim($filtered[$sk]) === '') {
                $merged[$sk] = $cfg[$sk] ?? '';
            }
        }
        $normalized = ConfigManager::normalize($merged);
        $errors = ConfigManager::validate($normalized);
        if (count($errors) > 0) {
            $this->redirectPanel('diagnostics', '导入配置校验未通过：' . implode('；', $errors), 'error');

            return;
        }

        if ((string) ($normalized['customPrivateDir'] ?? '') !== (string) ($cfg['customPrivateDir'] ?? '')) {
            $switchRes = Support::switchCustomPrivateDir(
                (string) ($cfg['customPrivateDir'] ?? ''),
                (string) ($normalized['customPrivateDir'] ?? '')
            );
            if (!$switchRes['ok']) {
                $this->redirectPanel('diagnostics', $switchRes['message'], 'error');

                return;
            }
        }
        ConfigManager::savePreviousBackup($cfg, $this->db);
        ConfigManager::save($normalized, $this->db);
        IpListService::invalidateAndSync($normalized, $this->db);
        AuditLogger::log(
            'audit',
            'info',
            'logged',
            '管理员导入了 SecurityKit 配置备份',
            IpResolver::resolve($normalized)['ip'],
            'CFG-IMPORT',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $normalized,
            $this->db
        );
        $this->redirectPanel('diagnostics', '配置导入成功（已自动备份导入前的配置，支持一键回滚）。', 'success');
    }

    private function handleRollbackConfig(): void
    {
        $cfg = ConfigManager::load($this->options);
        $prev = ConfigManager::readPreviousBackup($this->db);
        if (!is_array($prev)) {
            $this->redirectPanel('diagnostics', '暂无可回滚的历史配置备份。', 'error');

            return;
        }
        if ((string) ($prev['customPrivateDir'] ?? '') !== (string) ($cfg['customPrivateDir'] ?? '')) {
            $switchRes = Support::switchCustomPrivateDir(
                (string) ($cfg['customPrivateDir'] ?? ''),
                (string) ($prev['customPrivateDir'] ?? '')
            );
            if (!$switchRes['ok']) {
                $this->redirectPanel('diagnostics', $switchRes['message'], 'error');

                return;
            }
        }
        ConfigManager::savePreviousBackup($cfg, $this->db);
        ConfigManager::save($prev, $this->db);
        IpListService::invalidateAndSync($prev, $this->db);
        AuditLogger::log(
            'audit',
            'warning',
            'logged',
            '管理员将配置回滚至上一版本备份',
            IpResolver::resolve($prev)['ip'],
            'CFG-ROLLBACK',
            'POST',
            '',
            (string) $this->user->name,
            [],
            $prev,
            $this->db
        );
        $this->redirectPanel('diagnostics', '已成功回滚至上一版已保存的安全配置。', 'success');
    }

    private static function csvCell(string $value): string
    {
        $clean = str_replace(["\r", "\n"], ' ', $value);
        $trimmed = ltrim($clean, " \t");
        if (
            $clean !== '' && strpos("=+-@\t", $clean[0]) !== false
            || $trimmed !== '' && strpos('=+-@', $trimmed[0]) !== false
        ) {
            $clean = "'" . $clean;
        }

        return '"' . str_replace('"', '""', $clean) . '"';
    }

    private function sendDownload(string $filename, string $contentType, string $body): void
    {
        $safeName = (string) preg_replace('/[^A-Za-z0-9._-]/', '_', $filename);
        $this->response->setStatus(200);
        $this->response->setHeader('Content-Type', $contentType);
        $this->response->setHeader('Content-Disposition', 'attachment; filename="' . $safeName . '"');
        $this->response->setHeader('X-Content-Type-Options', 'nosniff');
        $this->response->setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
        echo $body;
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
        $this->response->redirect(Common::url(
            'options-plugin.php?config=' . Support::PLUGIN_NAME,
            $this->trustedAdminUrl()
        ));
    }

    private function trustedAdminUrl(): string
    {
        $trustedSite = Support::trustedSiteUrl($this->options, $this->db);
        if ($trustedSite === '') {
            return (string) $this->options->adminUrl;
        }
        $adminDir =
            '/'
            . trim(defined('__TYPECHO_ADMIN_DIR__') ? (string) constant('__TYPECHO_ADMIN_DIR__') : '/admin/', '/')
            . '/';

        return $trustedSite . $adminDir;
    }

    private function redirectPanel(string $tab, string $msg, string $type): void
    {
        Notice::alloc()->set($msg, $type);
        $url = Common::url(
            'extending.php?panel=' . rawurlencode(Plugin::PANEL_PATH) . '&tab=' . rawurlencode($tab),
            $this->trustedAdminUrl()
        );
        $this->response->redirect($url);
    }
}
