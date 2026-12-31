<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Config;
use Typecho\Db;
use Widget\Options;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Typed configuration storage, validation, upgrade defaulting, Simple/Advanced
 * counter, and atomic prepend snapshot synchronization.
 */
final class ConfigManager
{
    /** @var array<int, string> */
    private const SIMPLE_KEYS = [
        'enabled',
        'wafMode',
        'loginProtection',
        'xmlrpcMode',
        'uploadGuard',
        'commentGuardMode',
        'securityHeaders',
        'logRetentionDays'
    ];

    /**
     * @return array<string, mixed>
     */
    public static function defaults(): array
    {
        return [
            'uiMode' => 'simple',
            'enabled' => '1',
            'wafMode' => 'balanced',
            'wafRulesets' => ['sqli', 'xss', 'lfi', 'rce', 'ssrf', 'probe'],
            'wafAllowRules' => '',
            'wafAllowPaths' => '',
            'adminExemption' => '1',
            'globalRateLimit' => '120',
            'globalRateWindow' => '60',
            'loginRateLimit' => '10',
            'loginRateWindow' => '300',
            'commentRateLimit' => '6',
            'commentRateWindow' => '60',
            'challengeRateLimit' => '30',
            'challengeRateWindow' => '60',
            'autoBanHits' => '6',
            'autoBanMinutes' => '30',
            'trustCloudflare' => '0',
            'trustedProxies' => '',
            'verifySearchBots' => '1',
            'prependMode' => '0',
            'loginProtection' => '1',
            'loginLockThreshold' => '5',
            'loginLockMinutes' => '15',
            'hideAdminEnabled' => '0',
            'hideAdminSecret' => '',
            'loginChallengeMode' => 'passive',
            'loginPowMaxNumber' => '35000',
            'loginPowUi' => 'auto',
            'blockXmlrpcWith2fa' => '1',
            'xmlrpcMode' => 'disable_all',
            'uploadGuard' => '1',
            'disableThemeEditor' => '1',
            'securityHeaders' => '1',
            'commentGuardMode' => 'passive',
            'commentPowMaxNumber' => '25000',
            'commentPowUi' => 'auto',
            'commentActionOnRisk' => 'moderate',
            'turnstileSiteKey' => '',
            'turnstileSecretKey' => '',
            'turnstileFailSafe' => '1',
            'logRetentionDays' => '30',
            'maxEvents' => '5000',
            'alertEnabled' => '0',
            'alertCooldownMinutes' => '30',
            'alertCategories' => ['login_lock', 'waf_ban', 'upload', 'totp'],
            'webhookType' => 'generic',
            'webhookUrl' => '',
            'webhookSecret' => '',
            'allowPrivateAlertHost' => '0',
            'emailEnabled' => '0',
            'emailTransport' => 'smtp',
            'emailTo' => '',
            'emailFrom' => '',
            'smtpHost' => '',
            'smtpPort' => '465',
            'smtpEncryption' => 'ssl',
            'smtpUser' => '',
            'smtpPass' => '',
            'dropOnDeactivate' => '0'
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function load(?Options $options = null): array
    {
        $raw = [];
        try {
            $opts = $options ?? Options::alloc();
            $pluginCfg = $opts->plugin(Support::PLUGIN_NAME);
            if ($pluginCfg instanceof Config) {
                $raw = $pluginCfg->toArray();
            }
        } catch (\Throwable $e) {
            $raw = [];
        }

        return self::normalize($raw);
    }

    /**
     * @param array<string, mixed> $raw
     * @return array<string, mixed>
     */
    public static function normalize(array $raw): array
    {
        $defaults = self::defaults();
        $out = $defaults;

        foreach ($defaults as $key => $defaultVal) {
            if (!array_key_exists($key, $raw)) {
                continue;
            }
            $val = $raw[$key];
            if (is_array($defaultVal)) {
                if (is_array($val)) {
                    $items = [];
                    foreach ($val as $item) {
                        if (is_scalar($item)) {
                            $str = Support::trim((string) $item);
                            if ($str !== '') {
                                $items[] = $str;
                            }
                        }
                    }
                    $out[$key] = array_values(array_unique($items));
                } elseif (is_string($val) && Support::trim($val) !== '') {
                    $parts = preg_split('/[\r\n,]+/', $val);
                    $out[$key] = is_array($parts) ? array_values(array_filter(array_map([Support::class, 'trim'], $parts), static function (string $s): bool {
                        return $s !== '';
                    })) : [];
                } else {
                    $out[$key] = [];
                }
            } else {
                $out[$key] = is_scalar($val) ? Support::trim((string) $val) : (string) $defaultVal;
            }
        }

        $out['uiMode'] = self::enumVal((string) $out['uiMode'], ['simple', 'advanced'], 'simple');
        $out['wafMode'] = self::enumVal((string) $out['wafMode'], ['observe', 'balanced', 'strict', 'off'], 'balanced');
        $out['xmlrpcMode'] = self::enumVal((string) $out['xmlrpcMode'], ['disable_all', 'disable_pingback', 'allow'], 'disable_all');
        $out['loginChallengeMode'] = self::enumVal((string) $out['loginChallengeMode'], ['passive', 'pow', 'turnstile'], 'passive');
        $out['commentGuardMode'] = self::enumVal((string) $out['commentGuardMode'], ['off', 'passive', 'pow', 'turnstile'], 'passive');
        $out['loginPowUi'] = self::enumVal((string) $out['loginPowUi'], ['auto', 'checkbox'], 'auto');
        $out['commentPowUi'] = self::enumVal((string) $out['commentPowUi'], ['auto', 'checkbox'], 'auto');
        $out['commentActionOnRisk'] = self::enumVal((string) $out['commentActionOnRisk'], ['moderate', 'reject'], 'moderate');
        $out['webhookType'] = self::enumVal((string) $out['webhookType'], ['generic', 'feishu', 'wecom', 'dingtalk', 'telegram', 'bark'], 'generic');
        $out['emailTransport'] = self::enumVal((string) $out['emailTransport'], ['smtp', 'mail'], 'smtp');
        $out['smtpEncryption'] = self::enumVal((string) $out['smtpEncryption'], ['ssl', 'tls', 'none'], 'ssl');

        $boolKeys = [
            'enabled', 'adminExemption', 'trustCloudflare', 'verifySearchBots', 'prependMode',
            'loginProtection', 'hideAdminEnabled', 'blockXmlrpcWith2fa',
            'uploadGuard', 'disableThemeEditor', 'securityHeaders', 'turnstileFailSafe',
            'alertEnabled', 'allowPrivateAlertHost', 'emailEnabled', 'dropOnDeactivate'
        ];
        foreach ($boolKeys as $bk) {
            $out[$bk] = ((string) $out[$bk] === '1') ? '1' : '0';
        }

        $out['globalRateLimit'] = (string) self::clampInt((string) $out['globalRateLimit'], 10, 5000, 120);
        $out['globalRateWindow'] = (string) self::clampInt((string) $out['globalRateWindow'], 10, 3600, 60);
        $out['loginRateLimit'] = (string) self::clampInt((string) $out['loginRateLimit'], 2, 200, 10);
        $out['loginRateWindow'] = (string) self::clampInt((string) $out['loginRateWindow'], 30, 3600, 300);
        $out['commentRateLimit'] = (string) self::clampInt((string) $out['commentRateLimit'], 1, 120, 6);
        $out['commentRateWindow'] = (string) self::clampInt((string) $out['commentRateWindow'], 10, 3600, 60);
        $out['challengeRateLimit'] = (string) self::clampInt((string) $out['challengeRateLimit'], 5, 300, 30);
        $out['challengeRateWindow'] = (string) self::clampInt((string) $out['challengeRateWindow'], 10, 3600, 60);
        $out['autoBanHits'] = (string) self::clampInt((string) $out['autoBanHits'], 0, 100, 6);
        $out['autoBanMinutes'] = (string) self::clampInt((string) $out['autoBanMinutes'], 1, 10080, 30);
        $out['loginLockThreshold'] = (string) self::clampInt((string) $out['loginLockThreshold'], 3, 50, 5);
        $out['loginLockMinutes'] = (string) self::clampInt((string) $out['loginLockMinutes'], 1, 1440, 15);
        $out['loginPowMaxNumber'] = (string) self::clampInt((string) $out['loginPowMaxNumber'], 5000, 500000, 35000);
        $out['commentPowMaxNumber'] = (string) self::clampInt((string) $out['commentPowMaxNumber'], 5000, 500000, 25000);
        $out['logRetentionDays'] = (string) self::clampInt((string) $out['logRetentionDays'], 1, 365, 30);
        $out['maxEvents'] = (string) self::clampInt((string) $out['maxEvents'], 100, 50000, 5000);
        $out['alertCooldownMinutes'] = (string) self::clampInt((string) $out['alertCooldownMinutes'], 1, 1440, 30);
        $out['smtpPort'] = (string) self::clampInt((string) $out['smtpPort'], 1, 65535, 465);

        $validRulesets = ['sqli', 'xss', 'lfi', 'rce', 'ssrf', 'probe'];
        $rawRules = is_array($out['wafRulesets']) ? $out['wafRulesets'] : [];
        $out['wafRulesets'] = array_values(array_intersect($validRulesets, $rawRules));

        $validAlerts = ['login_lock', 'waf_ban', 'upload', 'totp'];
        $rawAlerts = is_array($out['alertCategories']) ? $out['alertCategories'] : [];
        $out['alertCategories'] = array_values(array_intersect($validAlerts, $rawAlerts));

        return $out;
    }

    /**
     * @param array<string, mixed> $settings
     * @return array<int, string>
     */
    public static function validate(array $settings): array
    {
        $errors = [];

        if ((string) ($settings['hideAdminEnabled'] ?? '0') === '1') {
            $secret = (string) ($settings['hideAdminSecret'] ?? '');
            if (strlen($secret) < 8 || preg_match('/^[A-Za-z0-9_-]+$/', $secret) !== 1) {
                $errors[] = '后台隐身门禁密钥至少需要 8 位字母、数字、下划线或短横线。';
            }
        }

        $loginChal = (string) ($settings['loginChallengeMode'] ?? 'passive');
        $commentChal = (string) ($settings['commentGuardMode'] ?? 'passive');
        if ($loginChal === 'turnstile' || $commentChal === 'turnstile') {
            if ((string) ($settings['turnstileSiteKey'] ?? '') === '' || (string) ($settings['turnstileSecretKey'] ?? '') === '') {
                $errors[] = '启用 Cloudflare Turnstile 时必须同时填写 Site Key 与 Secret Key。';
            }
        }

        $trusted = self::parseLines((string) ($settings['trustedProxies'] ?? ''));
        foreach ($trusted as $cidr) {
            if (!IpResolver::isValidIpOrCidr($cidr)) {
                $errors[] = sprintf('可信反向代理条目格式无效：%s', $cidr);
            }
        }

        $webhookUrl = (string) ($settings['webhookUrl'] ?? '');
        if ($webhookUrl !== '') {
            $parts = parse_url($webhookUrl);
            $scheme = is_array($parts) && isset($parts['scheme']) ? strtolower((string) $parts['scheme']) : '';
            if ($scheme !== 'https' && $scheme !== 'http') {
                $errors[] = 'Webhook 地址仅支持 http:// 或 https:// 协议。';
            }
        }

        if ((string) ($settings['emailEnabled'] ?? '0') === '1') {
            $to = (string) ($settings['emailTo'] ?? '');
            if ($to === '' || filter_var($to, FILTER_VALIDATE_EMAIL) === false) {
                $errors[] = '启用邮件告警时请填写有效的收件邮箱地址。';
            }
            if ((string) ($settings['emailTransport'] ?? 'smtp') === 'smtp') {
                if ((string) ($settings['smtpHost'] ?? '') === '') {
                    $errors[] = '使用 SMTP 邮件告警时请填写 SMTP 服务器主机名。';
                }
            }
        }

        return $errors;
    }

    /**
     * @param array<string, mixed> $settings
     */
    public static function save(array $settings, ?Db $db = null): void
    {
        $normalized = self::normalize($settings);
        $dbInstance = $db ?? Db::get();
        $encoded = version_compare(\Typecho\Common::VERSION, '1.3.0', '>=')
            ? json_encode($normalized, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
            : serialize($normalized);
        $value = is_string($encoded) ? $encoded : '';
        $optName = 'plugin:' . Support::PLUGIN_NAME;

        $existing = $dbInstance->fetchRow(
            $dbInstance->select('name')
                ->from('table.options')
                ->where('name = ?', $optName)
                ->where('user = ?', 0)
                ->limit(1)
        );
        if (is_array($existing)) {
            $dbInstance->query(
                $dbInstance->update('table.options')
                    ->rows(['value' => $value])
                    ->where('name = ?', $optName)
                    ->where('user = ?', 0)
            );
        } else {
            $dbInstance->query(
                $dbInstance->insert('table.options')
                    ->rows(['name' => $optName, 'user' => 0, 'value' => $value])
            );
        }
    }

    /**
     * Counts non-default top-level advanced settings active while Simple mode is viewed.
     *
     * @param array<string, mixed> $config
     */
    public static function countActiveAdvanced(array $config): int
    {
        $defaults = self::defaults();
        $topLevelAdvanced = [
            'wafAllowRules',
            'wafAllowPaths',
            'trustCloudflare',
            'trustedProxies',
            'prependMode',
            'hideAdminEnabled',
            'loginChallengeMode',
            'disableThemeEditor',
            'alertEnabled',
            'emailEnabled',
            'dropOnDeactivate'
        ];
        $count = 0;
        foreach ($topLevelAdvanced as $key) {
            if (($config[$key] ?? null) !== ($defaults[$key] ?? null)) {
                $count++;
            }
        }
        $defaultRules = $defaults['wafRulesets'];
        $curRules = $config['wafRulesets'] ?? $defaultRules;
        if ($curRules !== $defaultRules) {
            $count++;
        }

        return $count;
    }

    public static function isSimpleField(string $name): bool
    {
        return in_array($name, self::SIMPLE_KEYS, true);
    }

    /**
     * @return array<int, string>
     */
    public static function parseLines(string $raw): array
    {
        if (Support::trim($raw) === '') {
            return [];
        }
        $lines = preg_split('/[\r\n,]+/', $raw);
        if (!is_array($lines)) {
            return [];
        }
        $result = [];
        foreach ($lines as $line) {
            $item = Support::trim($line);
            if ($item !== '' && $item[0] !== '#') {
                $result[] = $item;
            }
        }

        return array_values(array_unique($result));
    }

    /**
     * Writes an atomic DB-free snapshot consumed by bootstrap.php in auto_prepend_file mode.
     *
     * @param array<string, mixed> $config
     */
    public static function syncPrependSnapshot(array $config, ?Db $db = null, bool $forceDisabled = false): bool
    {
        $dir = Support::privateDir();
        if ($dir === '') {
            return false;
        }
        $activeBans = [];
        $activeBanEntries = [];
        $activeAllows = [];
        $now = time();

        if (!$forceDisabled && (string) ($config['enabled'] ?? '1') === '1') {
            try {
                $dbInstance = $db ?? Db::get();
                $rows = $dbInstance->fetchAll(
                    $dbInstance->select('ip_cidr', 'list_type', 'expires_at')
                        ->from('table.securitykit_bans')
                        ->where('(expires_at = ? OR expires_at > ?)', 0, $now)
                        ->order('id', Db::SORT_DESC)
                        ->limit(1000)
                );
                foreach ($rows as $row) {
                    $cidr = (string) ($row['ip_cidr'] ?? '');
                    if ($cidr === '') {
                        continue;
                    }
                    $exp = (int) ($row['expires_at'] ?? 0);
                    if (($row['list_type'] ?? '') === 'allow') {
                        $activeAllows[] = $cidr;
                    } else {
                        $activeBans[] = $cidr;
                        $activeBanEntries[] = ['cidr' => $cidr, 'exp' => $exp];
                    }
                }
            } catch (\Throwable $e) {
                $activeBans = [];
                $activeBanEntries = [];
                $activeAllows = [];
            }
        }

        $enabled = !$forceDisabled
            && (string) ($config['enabled'] ?? '1') === '1'
            && (string) ($config['prependMode'] ?? '0') === '1';

        $snapshot = [
            'version' => 2,
            'enabled' => $enabled,
            'generatedAt' => $now,
            'expiresAt' => $now + 86400 * 7,
            'wafMode' => (string) ($config['wafMode'] ?? 'balanced'),
            'rulesets' => is_array($config['wafRulesets'] ?? null) ? $config['wafRulesets'] : [],
            'allowRules' => self::parseLines((string) ($config['wafAllowRules'] ?? '')),
            'allowPaths' => self::parseLines((string) ($config['wafAllowPaths'] ?? '')),
            'trustCloudflare' => (string) ($config['trustCloudflare'] ?? '0') === '1',
            'trustedProxies' => self::parseLines((string) ($config['trustedProxies'] ?? '')),
            'globalRateLimit' => (int) ($config['globalRateLimit'] ?? 120),
            'globalRateWindow' => (int) ($config['globalRateWindow'] ?? 60),
            'activeBans' => array_values(array_unique($activeBans)),
            'activeBanEntries' => $activeBanEntries,
            'activeAllows' => array_values(array_unique($activeAllows))
        ];

        return Support::atomicWriteFile(
            $dir . DIRECTORY_SEPARATOR . 'prepend-snapshot.json',
            Support::jsonEncode($snapshot),
            0600
        );
    }

    /**
     * @param array<int, string> $allowed
     */
    private static function enumVal(string $val, array $allowed, string $default): string
    {
        return in_array($val, $allowed, true) ? $val : $default;
    }

    private static function clampInt(string $val, int $min, int $max, int $default): int
    {
        if (!is_numeric($val)) {
            return $default;
        }
        $n = (int) $val;
        if ($n < $min) {
            return $min;
        }
        if ($n > $max) {
            return $max;
        }

        return $n;
    }
}
