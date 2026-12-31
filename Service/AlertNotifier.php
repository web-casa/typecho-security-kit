<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Cooldown-aggregated alert dispatcher (best-effort async via Helper::requestService):
 *  - SSRF-safe Webhook (Feishu / WeCom / DingTalk / Telegram / Bark / Generic JSON)
 *    with DNS IP pinning (CURLOPT_RESOLVE), no redirects, and strict TLS verification.
 *  - Pure PHP socket SMTP (465 implicit TLS / 587 STARTTLS with strict peer verification;
 *    STARTTLS failure NEVER degrades to plaintext) + optional mail() fallback.
 */
final class AlertNotifier
{
    /**
     * Schedules an alert if enabled and outside the per-topic cooldown window.
     *
     * @param array<string, mixed> $config
     * @param array<string, mixed> $details
     */
    public static function notifyIfEligible(
        string $topic,
        string $title,
        string $message,
        array $config,
        array $details = [],
        ?Db $db = null
    ): bool {
        $webhookOn = (string) ($config['alertEnabled'] ?? '0') === '1' && (string) ($config['webhookUrl'] ?? '') !== '';
        $emailOn = (string) ($config['emailEnabled'] ?? '0') === '1' && (string) ($config['emailTo'] ?? '') !== '';
        if (!$webhookOn && !$emailOn) {
            return false;
        }
        $allowedTopics = is_array($config['alertCategories'] ?? null) ? $config['alertCategories'] : [];
        if ($topic !== 'test' && !in_array($topic, $allowedTopics, true)) {
            return false;
        }

        $cooldownSeconds = max(60, (int) ($config['alertCooldownMinutes'] ?? 30) * 60);
        if ($topic !== 'test' && !self::acquireCooldown($topic, $cooldownSeconds, $db)) {
            return false;
        }

        $payload = [
            'topic' => $topic,
            'title' => Support::truncateBytes(Support::stripHeaderCrlf($title), 120),
            'message' => Support::truncateBytes($message, 1500),
            'details' => $details,
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z')
        ];

        // Dispatch directly in CLI; in Web SAPIs finish the response via fastcgi_finish_request()
        // inside shutdown so alerts survive 403/429 exit() and NEVER send loopback requests
        // to attacker-controlled Host headers (preventing Typecho timeToken leaks).
        if (PHP_SAPI === 'cli') {
            $res = self::dispatchNow($payload, $config);

            return $res['webhookOk'] || $res['emailOk'];
        }

        register_shutdown_function(static function () use ($payload, $config): void {
            if (function_exists('fastcgi_finish_request')) {
                @fastcgi_finish_request();
            } elseif (function_exists('litespeed_finish_request')) {
                @litespeed_finish_request();
            }
            try {
                self::dispatchNow($payload, $config);
            } catch (\Throwable $e) {
                error_log('[SecurityKit alert shutdown] ' . $e->getMessage());
            }
        });

        return true;
    }

    /**
     * Executes configured webhook & email deliveries immediately (also invoked by Widget\Service).
     *
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $config
     * @return array{webhookOk: bool, webhookMsg: string, emailOk: bool, emailMsg: string}
     */
    public static function dispatchNow(array $payload, array $config): array
    {
        $webhookOk = false;
        $webhookMsg = '未启用 Webhook';
        $emailOk = false;
        $emailMsg = '未启用邮件告警';

        $webhookUrl = Support::trim((string) ($config['webhookUrl'] ?? ''));
        $allowPrivate = (string) ($config['allowPrivateAlertHost'] ?? '0') === '1';
        if (
            ((string) ($config['alertEnabled'] ?? '0') === '1' || ($payload['topic'] ?? '') === 'test')
            && $webhookUrl !== ''
        ) {
            $body = self::formatWebhookPayload(
                (string) ($config['webhookType'] ?? 'generic'),
                (string) ($payload['title'] ?? 'SecurityKit 告警'),
                (string) ($payload['message'] ?? ''),
                $config
            );
            $wRes = self::sendSafeWebhook($webhookUrl, $body, (string) ($config['webhookSecret'] ?? ''), $allowPrivate);
            $webhookOk = $wRes['ok'];
            $webhookMsg = $wRes['message'];
        }

        $emailTo = Support::trim((string) ($config['emailTo'] ?? ''));
        if (
            ((string) ($config['emailEnabled'] ?? '0') === '1' || ($payload['topic'] ?? '') === 'test')
            && $emailTo !== ''
        ) {
            $subject = '[Typecho安全卫士] ' . Support::stripHeaderCrlf((string) ($payload['title'] ?? '安全告警'));
            $textBody =
                (string) ($payload['message'] ?? '')
                . "\n\n时间 (UTC): "
                . (string) ($payload['timestamp'] ?? gmdate('Y-m-d H:i:s'));
            $eRes = self::sendEmail($config, $subject, $textBody);
            $emailOk = $eRes['ok'];
            $emailMsg = $eRes['message'];
        }

        $res = [
            'webhookOk' => $webhookOk,
            'webhookMsg' => $webhookMsg,
            'emailOk' => $emailOk,
            'emailMsg' => $emailMsg
        ];
        self::recordHistory($payload, $config, $res);

        return $res;
    }

    /**
     * Records last 20 alert delivery outcomes (redacted) for Diagnostics view.
     *
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $config
     * @param array{webhookOk: bool, webhookMsg: string, emailOk: bool, emailMsg: string} $result
     */
    public static function recordHistory(array $payload, array $config, array $result, ?Db $db = null): void
    {
        try {
            $dbInstance = $db ?? Db::get();
            $history = self::getHistory($dbInstance);
            $history[] = [
                'ts' => time(),
                'topic' => Support::truncateBytes((string) ($payload['topic'] ?? 'unknown'), 32),
                'title' => Support::truncateBytes((string) ($payload['title'] ?? ''), 100),
                'webhookOk' => $result['webhookOk'],
                'webhookMsg' => Support::redactSecretText($result['webhookMsg']),
                'emailOk' => $result['emailOk'],
                'emailMsg' => Support::redactSecretText($result['emailMsg']),
                'webhookEnabled' =>
                    (string) ($config['alertEnabled'] ?? '0') === '1' || ($payload['topic'] ?? '') === 'test',
                'emailEnabled' =>
                    (string) ($config['emailEnabled'] ?? '0') === '1' || ($payload['topic'] ?? '') === 'test'
            ];
            if (count($history) > 20) {
                $history = array_slice($history, -20);
            }
            $encoded = Support::jsonEncode($history);
            $existing = $dbInstance->fetchRow(
                $dbInstance
                    ->select('state_key')
                    ->from('table.securitykit_states')
                    ->where('state_key = ?', 'alert_history')
                    ->limit(1)
            );
            if (is_array($existing)) {
                $dbInstance->query(
                    $dbInstance
                        ->update('table.securitykit_states')
                        ->rows(['payload' => $encoded, 'created_at' => time(), 'expires_at' => 0])
                        ->where('state_key = ?', 'alert_history')
                );
            } else {
                $dbInstance->query($dbInstance
                    ->insert('table.securitykit_states')
                    ->rows([
                        'state_key' => 'alert_history',
                        'category' => 'alert_history',
                        'owner_uid' => 0,
                        'step_counter' => 0,
                        'payload' => $encoded,
                        'expires_at' => 0,
                        'created_at' => time()
                    ]));
            }
        } catch (\Throwable $e) {
            Support::recordDegradation('alert_history', $e->getMessage());
        }
    }

    /**
     * @return array<int, array{ts: int, topic: string, title: string, webhookOk: bool, webhookMsg: string, emailOk: bool, emailMsg: string, webhookEnabled: bool, emailEnabled: bool}>
     */
    public static function getHistory(?Db $db = null): array
    {
        try {
            $dbInstance = $db ?? Db::get();
            $row = $dbInstance->fetchRow(
                $dbInstance
                    ->select('payload')
                    ->from('table.securitykit_states')
                    ->where('state_key = ?', 'alert_history')
                    ->limit(1)
            );
            if (!is_array($row) || !isset($row['payload']) || !is_string($row['payload'])) {
                return [];
            }
            $decoded = json_decode($row['payload'], true);
            if (!is_array($decoded)) {
                return [];
            }
            $out = [];
            foreach ($decoded as $item) {
                if (!is_array($item)) {
                    continue;
                }
                $out[] = [
                    'ts' => (int) ($item['ts'] ?? 0),
                    'topic' => (string) ($item['topic'] ?? ''),
                    'title' => (string) ($item['title'] ?? ''),
                    'webhookOk' => (bool) ($item['webhookOk'] ?? false),
                    'webhookMsg' => (string) ($item['webhookMsg'] ?? ''),
                    'emailOk' => (bool) ($item['emailOk'] ?? false),
                    'emailMsg' => (string) ($item['emailMsg'] ?? ''),
                    'webhookEnabled' => (bool) ($item['webhookEnabled'] ?? false),
                    'emailEnabled' => (bool) ($item['emailEnabled'] ?? false)
                ];
            }

            return $out;
        } catch (\Throwable $e) {
            return [];
        }
    }

    /**
     * Validates an outbound URL against SSRF (scheme, host, resolved A/AAAA records).
     *
     * @param callable|null $dnsResolver Optional injectable resolver returning array<int, string>.
     * @return array{ok: bool, host: string, port: int, pinnedIp: string, scheme: string, message: string}
     */
    public static function validateOutboundUrl(
        string $url,
        bool $allowPrivate = false,
        ?callable $dnsResolver = null
    ): array {
        $parts = parse_url(Support::trim($url));
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return [
                'ok' => false,
                'host' => '',
                'port' => 0,
                'pinnedIp' => '',
                'scheme' => '',
                'message' => 'URL 格式无效。'
            ];
        }
        $scheme = strtolower((string) $parts['scheme']);
        if ($scheme !== 'http' && $scheme !== 'https') {
            return [
                'ok' => false,
                'host' => '',
                'port' => 0,
                'pinnedIp' => '',
                'scheme' => '',
                'message' => '仅允许 http/https 协议。'
            ];
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            return [
                'ok' => false,
                'host' => '',
                'port' => 0,
                'pinnedIp' => '',
                'scheme' => '',
                'message' => 'URL 不得包含内嵌认证信息。'
            ];
        }
        $host = strtolower(trim((string) $parts['host'], '[]'));
        if ($host === '' || !$allowPrivate && ($host === 'localhost' || Support::endsWith($host, '.localhost'))) {
            return [
                'ok' => false,
                'host' => '',
                'port' => 0,
                'pinnedIp' => '',
                'scheme' => '',
                'message' => '目标主机被安全策略拒绝。'
            ];
        }
        $port = isset($parts['port']) ? (int) $parts['port'] : ($scheme === 'https' ? 443 : 80);
        if ($port < 1 || $port > 65535) {
            return [
                'ok' => false,
                'host' => '',
                'port' => 0,
                'pinnedIp' => '',
                'scheme' => '',
                'message' => '目标端口无效。'
            ];
        }

        $ips = self::resolveHostIps($host, $dnsResolver);
        if (count($ips) === 0) {
            return [
                'ok' => false,
                'host' => $host,
                'port' => $port,
                'pinnedIp' => '',
                'scheme' => $scheme,
                'message' => '无法解析目标主机 IP。'
            ];
        }

        foreach ($ips as $ip) {
            if (!$allowPrivate && IpResolver::isPrivateOrReservedIp($ip)) {
                return [
                    'ok' => false,
                    'host' => $host,
                    'port' => $port,
                    'pinnedIp' => '',
                    'scheme' => $scheme,
                    'message' => '默认禁止向内网、环回或云元数据地址发送告警。'
                ];
            }
        }

        return [
            'ok' => true,
            'host' => $host,
            'port' => $port,
            'pinnedIp' => $ips[0],
            'scheme' => $scheme,
            'message' => 'ok'
        ];
    }

    /**
     * Formats platform-specific JSON body for Feishu / WeCom / DingTalk / Telegram / Bark / Generic.
     *
     * @param array<string, mixed> $config
     * @return array<string, mixed>
     */
    public static function formatWebhookPayload(string $type, string $title, string $message, array $config = []): array
    {
        $combined = $title . "\n" . $message;
        switch ($type) {
            case 'feishu':
                return ['msg_type' => 'text', 'content' => ['text' => $combined]];
            case 'wecom':
            case 'dingtalk':
                return ['msgtype' => 'text', 'text' => ['content' => $combined]];
            case 'bark':
                return ['title' => $title, 'body' => $message, 'group' => 'SecurityKit'];
            case 'telegram':
                return ['text' => $combined, 'disable_web_page_preview' => true];
            default:
                return [
                    'source' => 'TypechoSecurityKit',
                    'title' => $title,
                    'message' => $message,
                    'timestamp' => gmdate('Y-m-d\TH:i:s\Z')
                ];
        }
    }

    /**
     * @param array<string, mixed> $bodyData
     * @return array{ok: bool, message: string}
     */
    public static function sendSafeWebhook(
        string $url,
        array $bodyData,
        string $secret = '',
        bool $allowPrivate = false
    ): array {
        $check = self::validateOutboundUrl($url, $allowPrivate);
        if (!$check['ok']) {
            return ['ok' => false, 'message' => $check['message']];
        }
        if (!function_exists('curl_init')) {
            return ['ok' => false, 'message' => '当前 PHP 环境缺少 cURL 扩展。'];
        }

        $json = Support::jsonEncode($bodyData);
        $headers = ['Content-Type: application/json; charset=UTF-8'];
        if ($secret !== '') {
            $sig = hash_hmac('sha256', $json, $secret);
            $headers[] = 'X-SecurityKit-Signature: sha256=' . $sig;
        }

        $resolveEntry =
            $check['host']
            . ':'
            . $check['port']
            . ':'
            . (strpos($check['pinnedIp'], ':') !== false ? '[' . $check['pinnedIp'] . ']' : $check['pinnedIp']);

        $ch = curl_init($url);
        if ($ch === false) {
            return ['ok' => false, 'message' => '初始化 cURL 失败。'];
        }
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $json,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 4,
            CURLOPT_TIMEOUT => 6,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROXY => '',
            CURLOPT_FRESH_CONNECT => true,
            CURLOPT_FORBID_REUSE => true,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_RESOLVE => [$resolveEntry],
            CURLOPT_HTTPHEADER => $headers
        ]);
        $resp = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        $primaryIp = (string) curl_getinfo($ch, CURLINFO_PRIMARY_IP);
        unset($ch);

        if ($errno !== 0) {
            return ['ok' => false, 'message' => 'Webhook 请求失败（cURL #' . $errno . '）。'];
        }
        if (!$allowPrivate && $primaryIp !== '' && IpResolver::isPrivateOrReservedIp($primaryIp)) {
            return ['ok' => false, 'message' => 'Webhook 实际连接地址触发内网安全阻断。'];
        }
        if ($status < 200 || $status >= 300 || !is_string($resp)) {
            return ['ok' => false, 'message' => 'Webhook 返回异常状态码：HTTP ' . $status];
        }

        return ['ok' => true, 'message' => 'Webhook 发送成功（HTTP ' . $status . '）。'];
    }

    /**
     * @param array<string, mixed> $config
     * @return array{ok: bool, message: string}
     */
    public static function sendEmail(array $config, string $subject, string $body): array
    {
        $to = Support::stripHeaderCrlf(Support::trim((string) ($config['emailTo'] ?? '')));
        if ($to === '' || filter_var($to, FILTER_VALIDATE_EMAIL) === false) {
            return ['ok' => false, 'message' => '收件邮箱格式无效。'];
        }
        $fromRaw = Support::stripHeaderCrlf(Support::trim((string) ($config['emailFrom'] ?? '')));
        $from = $fromRaw !== '' && filter_var($fromRaw, FILTER_VALIDATE_EMAIL) !== false ? $fromRaw : $to;
        $safeSubject = Support::stripHeaderCrlf($subject);
        $encodedSubject = '=?UTF-8?B?' . base64_encode($safeSubject) . '?=';
        $transport = (string) ($config['emailTransport'] ?? 'smtp');

        if ($transport === 'mail') {
            $headers = "From: {$from}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit";
            $sent = @mail($to, $encodedSubject, $body, $headers);

            return (
                $sent
                    ? ['ok' => true, 'message' => '已调用 PHP mail() 发送邮件（送达率取决于主机配置）。']
                    : ['ok' => false, 'message' => 'PHP mail() 发送失败，建议使用 SMTP。']
            );
        }

        $host = strtolower(Support::trim((string) ($config['smtpHost'] ?? '')));
        $port = max(1, min(65535, (int) ($config['smtpPort'] ?? 465)));
        $enc = (string) ($config['smtpEncryption'] ?? 'ssl');
        $user = Support::stripHeaderCrlf((string) ($config['smtpUser'] ?? ''));
        $pass = (string) ($config['smtpPass'] ?? '');
        $allowPrivate = (string) ($config['allowPrivateAlertHost'] ?? '0') === '1';

        if ($host === '') {
            return ['ok' => false, 'message' => 'SMTP 主机未配置。'];
        }

        $ips = self::resolveHostIps($host, null);
        if (count($ips) === 0) {
            return ['ok' => false, 'message' => '无法解析 SMTP 主机地址。'];
        }
        foreach ($ips as $ip) {
            if (!$allowPrivate && IpResolver::isPrivateOrReservedIp($ip)) {
                return ['ok' => false, 'message' => '默认禁止连接内网/环回 SMTP 地址。'];
            }
        }

        $connectHost = strpos($ips[0], ':') !== false ? '[' . $ips[0] . ']' : $ips[0];
        $remote = ($enc === 'ssl' ? 'ssl://' : 'tcp://') . $connectHost . ':' . $port;
        $ctx = stream_context_create([
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
                'peer_name' => $host,
                'allow_self_signed' => false
            ]
        ]);

        $errno = 0;
        $errstr = '';
        $fp = @stream_socket_client($remote, $errno, $errstr, 6, STREAM_CLIENT_CONNECT, $ctx);
        if (!is_resource($fp)) {
            return ['ok' => false, 'message' => 'SMTP 连接失败（#' . $errno . '）。'];
        }
        stream_set_timeout($fp, 6);

        try {
            if (!self::smtpExpect($fp, [220])) {
                return ['ok' => false, 'message' => 'SMTP 欢迎握手失败。'];
            }
            $heloHost = 'securitykit.local';
            self::smtpWrite($fp, "EHLO {$heloHost}\r\n");
            if (!self::smtpExpect($fp, [250])) {
                return ['ok' => false, 'message' => 'SMTP EHLO 失败。'];
            }

            if ($enc === 'tls') {
                self::smtpWrite($fp, "STARTTLS\r\n");
                if (!self::smtpExpect($fp, [220])) {
                    return ['ok' => false, 'message' => 'SMTP STARTTLS 握手被拒绝（已中止，绝不降级明文）。'];
                }
                $cryptoMethod = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
                /** @phpstan-ignore argument.type */
                $crypto = @stream_socket_enable_crypto($fp, true, $cryptoMethod);
                if ($crypto !== true) {
                    return ['ok' => false, 'message' => 'SMTP TLS 加密升级或证书校验失败（已中止）。'];
                }
                self::smtpWrite($fp, "EHLO {$heloHost}\r\n");
                if (!self::smtpExpect($fp, [250])) {
                    return ['ok' => false, 'message' => 'SMTP TLS 后 EHLO 失败。'];
                }
            }

            if ($user !== '') {
                self::smtpWrite($fp, "AUTH LOGIN\r\n");
                if (!self::smtpExpect($fp, [334])) {
                    return ['ok' => false, 'message' => 'SMTP AUTH LOGIN 不受支持或被拒绝。'];
                }
                self::smtpWrite($fp, base64_encode($user) . "\r\n");
                if (!self::smtpExpect($fp, [334])) {
                    return ['ok' => false, 'message' => 'SMTP 用户名验证失败。'];
                }
                self::smtpWrite($fp, base64_encode($pass) . "\r\n");
                if (!self::smtpExpect($fp, [235])) {
                    return ['ok' => false, 'message' => 'SMTP 密码认证失败。'];
                }
            }

            self::smtpWrite($fp, "MAIL FROM:<{$from}>\r\n");
            if (!self::smtpExpect($fp, [250])) {
                return ['ok' => false, 'message' => 'SMTP MAIL FROM 被拒绝。'];
            }
            self::smtpWrite($fp, "RCPT TO:<{$to}>\r\n");
            if (!self::smtpExpect($fp, [250, 251])) {
                return ['ok' => false, 'message' => 'SMTP RCPT TO 被拒绝。'];
            }
            self::smtpWrite($fp, "DATA\r\n");
            if (!self::smtpExpect($fp, [354])) {
                return ['ok' => false, 'message' => 'SMTP DATA 命令失败。'];
            }

            $message = self::buildMimeMessage($from, $to, $encodedSubject, $body);
            self::smtpWrite($fp, $message . "\r\n.\r\n");
            if (!self::smtpExpect($fp, [250])) {
                return ['ok' => false, 'message' => 'SMTP 邮件体提交失败。'];
            }
            self::smtpWrite($fp, "QUIT\r\n");

            return ['ok' => true, 'message' => 'SMTP 告警邮件发送成功。'];
        } finally {
            @fclose($fp);
        }
    }

    public static function buildMimeMessage(string $from, string $to, string $encodedSubject, string $body): string
    {
        $normalizedBody = preg_replace('/\r\n|\r|\n/', "\r\n", $body);
        $safeBody = is_string($normalizedBody) ? $normalizedBody : $body;
        // RFC 5321 dot-stuffing
        $stuffed = preg_replace('/^\./m', '..', $safeBody);
        $finalBody = is_string($stuffed) ? $stuffed : $safeBody;

        return (
            'From: <'
            . Support::stripHeaderCrlf($from)
            . ">\r\n"
            . 'To: <'
            . Support::stripHeaderCrlf($to)
            . ">\r\n"
            . 'Subject: '
            . Support::stripHeaderCrlf($encodedSubject)
            . "\r\n"
            . 'Date: '
            . gmdate('r')
            . "\r\n"
            . "MIME-Version: 1.0\r\n"
            . "Content-Type: text/plain; charset=UTF-8\r\n"
            . "Content-Transfer-Encoding: 8bit\r\n"
            . "\r\n"
            . $finalBody
        );
    }

    /**
     * @param resource $fp
     */
    private static function smtpWrite($fp, string $data): void
    {
        @fwrite($fp, $data);
    }

    /**
     * @param resource $fp
     * @param array<int, int> $expectedCodes
     */
    private static function smtpExpect($fp, array $expectedCodes): bool
    {
        $code = 0;
        for ($i = 0; $i < 50; $i++) {
            $line = @fgets($fp, 1024);
            if (!is_string($line) || strlen($line) < 3) {
                return false;
            }
            $code = (int) substr($line, 0, 3);
            if (!isset($line[3]) || $line[3] !== '-') {
                break;
            }
        }

        return in_array($code, $expectedCodes, true);
    }

    private static function acquireCooldown(string $topic, int $cooldownSeconds, ?Db $db = null): bool
    {
        try {
            $dbInstance = $db ?? Db::get();
            $now = time();
            $key = 'alert_cd:' . hash('sha256', $topic);
            $existing = $dbInstance->fetchRow(
                $dbInstance
                    ->select('expires_at')
                    ->from('table.securitykit_states')
                    ->where('state_key = ?', $key)
                    ->limit(1)
            );
            if (is_array($existing)) {
                $affected = $dbInstance->query(
                    $dbInstance
                        ->update('table.securitykit_states')
                        ->rows(['expires_at' => $now + $cooldownSeconds])
                        ->where('state_key = ?', $key)
                        ->where('expires_at <= ?', $now)
                );

                return (int) $affected === 1;
            }
            $dbInstance->query($dbInstance
                ->insert('table.securitykit_states')
                ->rows([
                    'state_key' => $key,
                    'category' => 'alert_cd',
                    'owner_uid' => 0,
                    'step_counter' => 0,
                    'payload' => $topic,
                    'expires_at' => $now + $cooldownSeconds,
                    'created_at' => $now
                ]));

            return true;
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * @return array<int, string>
     */
    private static function resolveHostIps(string $host, ?callable $dnsResolver): array
    {
        $direct = IpResolver::normalizeIp($host);
        if ($direct !== null) {
            return [$direct];
        }
        if ($dnsResolver !== null) {
            $res = $dnsResolver($host);
            if (!is_array($res)) {
                return [];
            }
            $resolved = [];
            foreach ($res as $candidate) {
                if (!is_string($candidate)) {
                    continue;
                }
                $norm = IpResolver::normalizeIp($candidate);
                if ($norm !== null && $norm !== '') {
                    $resolved[] = $norm;
                }
            }

            return $resolved;
        }
        $ips = [];
        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        if (is_array($records)) {
            foreach ($records as $rec) {
                if (isset($rec['ip']) && is_string($rec['ip'])) {
                    $norm = IpResolver::normalizeIp($rec['ip']);
                    if ($norm !== null) {
                        $ips[] = $norm;
                    }
                } elseif (isset($rec['ipv6']) && is_string($rec['ipv6'])) {
                    $norm = IpResolver::normalizeIp($rec['ipv6']);
                    if ($norm !== null) {
                        $ips[] = $norm;
                    }
                }
            }
        }
        if (count($ips) === 0) {
            $fallback = @gethostbynamel($host);
            if (is_array($fallback)) {
                foreach ($fallback as $ip) {
                    $norm = IpResolver::normalizeIp($ip);
                    if ($norm !== null) {
                        $ips[] = $norm;
                    }
                }
            }
        }

        return array_values(array_unique($ips));
    }
}
