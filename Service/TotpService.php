<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;
use Widget\Options;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Pure PHP RFC 6238 TOTP 2FA engine:
 *  - AES-256-GCM encrypted secret storage (independent external key)
 *  - Atomic last_step anti-replay via conditional SQL UPDATE
 *  - 8 single-use high-entropy recovery codes with atomic conditional DELETE
 *  - HTTPS-only stateful 30-day trusted-device bearer tokens
 *  - Local pure-PHP inline SVG QR code renderer (zero external API secret leaks)
 */
final class TotpService
{
    private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    private const STEP_SECONDS = 30;
    private const DIGITS = 6;
    private const DEVICE_TTL = 2592000; // 30 days

    /** @var bool */
    private static bool $migrationAttempted = false;

    public static function resetMigrationFlag(): void
    {
        self::$migrationAttempted = false;
    }

    public static function isCryptoAvailable(): bool
    {
        if (!function_exists('openssl_encrypt') || !function_exists('openssl_decrypt')) {
            return false;
        }
        $methods = openssl_get_cipher_methods(true);

        return in_array('aes-256-gcm', $methods, true) || in_array('AES-256-GCM', $methods, true);
    }

    public static function generateSecret(int $bytes = 20): string
    {
        return self::base32Encode(random_bytes(max(16, $bytes)));
    }

    public static function base32Encode(string $binary): string
    {
        $len = strlen($binary);
        if ($len === 0) {
            return '';
        }
        $buffer = 0;
        $bits = 0;
        $out = '';
        for ($i = 0; $i < $len; $i++) {
            $buffer = ($buffer << 8) | ord($binary[$i]);
            $bits += 8;
            while ($bits >= 5) {
                $bits -= 5;
                $out .= self::BASE32_ALPHABET[($buffer >> $bits) & 31];
            }
        }
        if ($bits > 0) {
            $out .= self::BASE32_ALPHABET[($buffer << (5 - $bits)) & 31];
        }

        return $out;
    }

    public static function base32Decode(string $encoded): string
    {
        $clean = strtoupper(str_replace([' ', '-', '='], '', $encoded));
        $len = strlen($clean);
        $buffer = 0;
        $bits = 0;
        $out = '';
        for ($i = 0; $i < $len; $i++) {
            $pos = strpos(self::BASE32_ALPHABET, $clean[$i]);
            if ($pos === false) {
                continue;
            }
            $buffer = ($buffer << 5) | $pos;
            $bits += 5;
            if ($bits >= 8) {
                $bits -= 8;
                $out .= chr(($buffer >> $bits) & 0xFF);
            }
        }

        return $out;
    }

    public static function computeCode(string $base32Secret, ?int $timestamp = null): string
    {
        $step = intdiv($timestamp ?? time(), self::STEP_SECONDS);

        return self::codeForStep($base32Secret, $step);
    }

    public static function codeForStep(string $base32Secret, int $step): string
    {
        $secretBin = self::base32Decode($base32Secret);
        $counter = pack('N*', 0) . pack('N*', $step);
        $hash = hash_hmac('sha1', $counter, $secretBin, true);
        $offset = ord($hash[19]) & 0x0F;
        $binary =
            ((ord($hash[$offset]) & 0x7F) << 24)
            | ((ord($hash[$offset + 1]) & 0xFF) << 16)
            | ((ord($hash[$offset + 2]) & 0xFF) << 8)
            | (ord($hash[$offset + 3]) & 0xFF);
        $mod = 10 ** self::DIGITS;

        return str_pad((string) ($binary % $mod), self::DIGITS, '0', STR_PAD_LEFT);
    }

    /**
     * Returns matched time-step integer on valid code within +-1 step window, or null.
     */
    public static function matchStep(
        string $base32Secret,
        string $inputCode,
        ?int $timestamp = null,
        int $window = 1
    ): ?int {
        $code = Support::trim(str_replace(' ', '', $inputCode));
        if (preg_match('/^\d{6}$/', $code) !== 1) {
            return null;
        }
        $currentStep = intdiv($timestamp ?? time(), self::STEP_SECONDS);
        for ($delta = -$window; $delta <= $window; $delta++) {
            $step = $currentStep + $delta;
            if (hash_equals(self::codeForStep($base32Secret, $step), $code)) {
                return $step;
            }
        }

        return null;
    }

    public static function buildOtpAuthUri(string $issuer, string $account, string $secret): string
    {
        $cleanIssuer = str_replace(':', '', Support::trim($issuer) !== '' ? Support::trim($issuer) : 'Typecho');
        $cleanAccount = str_replace(':', '', Support::trim($account) !== '' ? Support::trim($account) : 'admin');
        $suffix = '?secret=' . rawurlencode($secret) . '&issuer=' . rawurlencode($cleanIssuer) . '&digits=6&period=30';

        // Prefer standard issuer:account label when it fits inside QR Version 8 ECC-L (192 bytes).
        $fullUri = 'otpauth://totp/' . rawurlencode($cleanIssuer . ':' . $cleanAccount) . $suffix;
        if (strlen($fullUri) <= 190) {
            return $fullUri;
        }

        // Fallback 1: omit duplicated issuer from label (keeps full issuer query parameter).
        $shortLabel = rawurlencode($cleanAccount);
        $compactUri = 'otpauth://totp/' . $shortLabel . $suffix;
        if (strlen($compactUri) <= 190) {
            return $compactUri;
        }

        // Fallback 2: bound issuer UTF-8 bytes so QR rendering never overflows Version 8.
        $trimmedAccount = Support::truncateBytes($cleanAccount, 24);
        $shortLabel = rawurlencode($trimmedAccount);
        $baseOverhead = strlen(
            'otpauth://totp/' . $shortLabel . '?secret=' . rawurlencode($secret) . '&issuer=&digits=6&period=30'
        );
        $budget = max(6, 190 - $baseOverhead);
        $safeIssuer = $cleanIssuer;
        while ($safeIssuer !== '' && strlen(rawurlencode($safeIssuer)) > $budget) {
            if (function_exists('mb_substr')) {
                $safeIssuer = mb_substr($safeIssuer, 0, -1, 'UTF-8');
            } else {
                $safeIssuer = substr($safeIssuer, 0, -1);
            }
        }
        if ($safeIssuer === '') {
            $safeIssuer = 'Typecho';
        }

        return (
            'otpauth://totp/'
            . $shortLabel
            . '?secret='
            . rawurlencode($secret)
            . '&issuer='
            . rawurlencode($safeIssuer)
            . '&digits=6&period=30'
        );
    }

    /**
     * @return array{ok: bool, recoveryCodes: array<int, string>, message: string}
     */
    public static function enableForUser(
        int $uid,
        string $base32Secret,
        ?Db $db = null,
        ?Options $options = null,
        int $initialStep = 0
    ): array {
        if (!self::isCryptoAvailable()) {
            return [
                'ok' => false,
                'recoveryCodes' => [],
                'message' => '当前 PHP OpenSSL 不支持 AES-256-GCM 认证加密，已禁用 2FA 绑定。'
            ];
        }
        $encrypted = self::encryptSecret($base32Secret, $options);
        if ($encrypted === '') {
            return ['ok' => false, 'recoveryCodes' => [], 'message' => '无法获取独立加密密钥，请检查私有目录权限。'];
        }

        $dbInstance = $db ?? Db::get();
        $stateKey = 'totp_cfg:' . $uid;
        $now = time();

        $existing = $dbInstance->fetchRow(
            $dbInstance
                ->select('state_key')
                ->from('table.securitykit_states')
                ->where('state_key = ?', $stateKey)
                ->limit(1)
        );
        $stepInit = max(0, $initialStep);
        if (is_array($existing)) {
            $dbInstance->query(
                $dbInstance
                    ->update('table.securitykit_states')
                    ->rows(['payload' => $encrypted, 'step_counter' => $stepInit, 'expires_at' => 0])
                    ->where('state_key = ?', $stateKey)
            );
        } else {
            $dbInstance->query($dbInstance
                ->insert('table.securitykit_states')
                ->rows([
                    'state_key' => $stateKey,
                    'category' => 'totp_cfg',
                    'owner_uid' => $uid,
                    'step_counter' => $stepInit,
                    'payload' => $encrypted,
                    'expires_at' => 0,
                    'created_at' => $now
                ]));
        }

        // Regenerate 8 single-use recovery codes.
        $dbInstance->query(
            $dbInstance
                ->delete('table.securitykit_states')
                ->where('category = ?', 'totp_recovery')
                ->where('owner_uid = ?', $uid)
        );
        $codes = self::insertNewRecoveryCodes($uid, $dbInstance, $options, $now);
        if (count($codes) === 0) {
            return [
                'ok' => false,
                'recoveryCodes' => [],
                'message' => '无法获取持久化独立主密钥生成恢复码，请检查私有目录权限。'
            ];
        }
        // Revoke existing trusted devices whenever TOTP binding is created or replaced.
        self::revokeAllDevices($uid, $dbInstance);

        return [
            'ok' => true,
            'recoveryCodes' => $codes,
            'message' => '两步验证已开启，请妥善保存以下 8 个一次性恢复码。'
        ];
    }

    /**
     * Generates a fresh batch of 8 v2 recovery codes without unbinding TOTP.
     * Revokes existing trusted devices for safety.
     *
     * @return array{ok: bool, recoveryCodes: array<int, string>, message: string}
     */
    public static function regenerateRecoveryCodes(int $uid, ?Db $db = null, ?Options $options = null): array
    {
        if (!self::isEnabledForUser($uid, $db)) {
            return ['ok' => false, 'recoveryCodes' => [], 'message' => '当前账号尚未启用两步验证。'];
        }
        $dbInstance = $db ?? Db::get();
        $dbInstance->query(
            $dbInstance
                ->delete('table.securitykit_states')
                ->where('category = ?', 'totp_recovery')
                ->where('owner_uid = ?', $uid)
        );
        $codes = self::insertNewRecoveryCodes($uid, $dbInstance, $options, time());
        self::revokeAllDevices($uid, $dbInstance);

        return [
            'ok' => true,
            'recoveryCodes' => $codes,
            'message' => '已重新生成 8 个持久化 v2 恢复码（旧恢复码与信任设备已全部失效）。'
        ];
    }

    /**
     * Returns true if the given user still has legacy v1.0.0 recovery codes tied to config.inc.php hash.
     */
    public static function hasLegacyRecoveryCodes(int $uid, ?Db $db = null): bool
    {
        if ($uid <= 0) {
            return false;
        }
        try {
            $dbInstance = $db ?? Db::get();
            $row = $dbInstance->fetchRow(
                $dbInstance
                    ->select('state_key')
                    ->from('table.securitykit_states')
                    ->where('category = ?', 'totp_recovery')
                    ->where('owner_uid = ?', $uid)
                    ->where('payload = ?', 'unused')
                    ->limit(1)
            );

            return is_array($row);
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Counts remaining legacy v1 TOTP secrets (missing v2: prefix) and users holding legacy recovery codes.
     *
     * @return array{legacySecrets: int, legacyRecoveryUsers: int}
     */
    public static function countLegacySecretsOrCodes(?Db $db = null): array
    {
        $legacySecrets = 0;
        $legacyRecoveryUsers = 0;
        try {
            $dbInstance = $db ?? Db::get();
            $secretRows = $dbInstance->fetchAll(
                $dbInstance
                    ->select('payload')
                    ->from('table.securitykit_states')
                    ->where('category = ?', 'totp_cfg')
                    ->limit(200)
            );
            foreach ($secretRows as $row) {
                $payload = (string) ($row['payload'] ?? '');
                if ($payload !== '' && !Support::startsWith($payload, 'v2:')) {
                    $legacySecrets++;
                }
            }

            $rcRows = $dbInstance->fetchAll(
                $dbInstance
                    ->select('owner_uid')
                    ->from('table.securitykit_states')
                    ->where('category = ?', 'totp_recovery')
                    ->where('payload = ?', 'unused')
                    ->limit(500)
            );
            $uids = [];
            foreach ($rcRows as $row) {
                $uids[(int) ($row['owner_uid'] ?? 0)] = true;
            }
            $legacyRecoveryUsers = count($uids);
        } catch (\Throwable $e) {
            return ['legacySecrets' => 0, 'legacyRecoveryUsers' => 0];
        }

        return ['legacySecrets' => $legacySecrets, 'legacyRecoveryUsers' => $legacyRecoveryUsers];
    }

    /**
     * Proactively re-encrypts ALL legacy v1 TOTP secrets (missing v2: prefix) into persistent v2
     * format using cursor pagination and CAS UPDATE so concurrent re-binds are never overwritten.
     */
    public static function migrateLegacySecrets(?Db $db = null, ?Options $options = null): int
    {
        if ($db === null && self::$migrationAttempted) {
            return 0;
        }
        if ($db === null) {
            self::$migrationAttempted = true;
        }
        if (!self::isCryptoAvailable()) {
            return 0;
        }

        $migrated = 0;
        $unreadable = 0;
        try {
            $dbInstance = $db ?? Db::get();
            $lastKey = '';
            for ($batch = 0; $batch < 50; $batch++) {
                $q = $dbInstance
                    ->select('state_key', 'payload')
                    ->from('table.securitykit_states')
                    ->where('category = ?', 'totp_cfg');
                if ($lastKey !== '') {
                    $q->where('state_key > ?', $lastKey);
                }
                $rows = $dbInstance->fetchAll($q->order('state_key', Db::SORT_ASC)->limit(100));
                if (count($rows) === 0) {
                    break;
                }
                foreach ($rows as $row) {
                    $stateKey = (string) ($row['state_key'] ?? '');
                    $payload = (string) ($row['payload'] ?? '');
                    if ($stateKey !== '') {
                        $lastKey = $stateKey;
                    }
                    if ($stateKey === '' || $payload === '' || Support::startsWith($payload, 'v2:')) {
                        continue;
                    }
                    $usedLegacy = false;
                    $secret = self::decryptSecret($payload, $options, $usedLegacy);
                    if ($secret === '') {
                        $unreadable++;
                        continue;
                    }
                    $reEncrypted = self::encryptSecret($secret, $options);
                    if ($reEncrypted === '' || !Support::startsWith($reEncrypted, 'v2:')) {
                        continue;
                    }
                    $affected = $dbInstance->query(
                        $dbInstance
                            ->update('table.securitykit_states')
                            ->rows(['payload' => $reEncrypted])
                            ->where('state_key = ?', $stateKey)
                            ->where('category = ?', 'totp_cfg')
                            ->where('payload = ?', $payload)
                    );
                    if ((int) $affected === 1) {
                        $migrated++;
                    }
                }
                if (count($rows) < 100) {
                    break;
                }
            }
            if ($unreadable > 0) {
                Support::recordDegradation(
                    'totp_v1_migrate',
                    '存在无法用当前密钥环解密的旧版 2FA 密钥（共 ' . $unreadable . ' 项）'
                );
            }
        } catch (\Throwable $e) {
            Support::recordDegradation('totp_v1_migrate', $e->getMessage());
        }

        return $migrated;
    }

    /**
     * Checks whether existing stored TOTP secrets can actually be decrypted with the active key ring.
     *
     * @return array{total: int, unreadable: int}
     */
    public static function verifyConfiguredSecretsReadable(?Db $db = null, ?Options $options = null): array
    {
        $total = 0;
        $unreadable = 0;
        if (!self::isCryptoAvailable()) {
            return ['total' => 0, 'unreadable' => 0];
        }
        try {
            $dbInstance = $db ?? Db::get();
            $rows = $dbInstance->fetchAll(
                $dbInstance
                    ->select('payload')
                    ->from('table.securitykit_states')
                    ->where('category = ?', 'totp_cfg')
                    ->limit(200)
            );
            foreach ($rows as $row) {
                $payload = (string) ($row['payload'] ?? '');
                if ($payload === '') {
                    continue;
                }
                $total++;
                $usedLegacy = false;
                if (self::decryptSecret($payload, $options, $usedLegacy) === '') {
                    $unreadable++;
                }
            }
        } catch (\Throwable $e) {
            return ['total' => $total, 'unreadable' => $unreadable];
        }

        return ['total' => $total, 'unreadable' => $unreadable];
    }

    /**
     * @return array<int, string>
     */
    private static function insertNewRecoveryCodes(int $uid, Db $dbInstance, ?Options $options, int $now): array
    {
        $codes = [];
        $macKey = Support::derivePrimaryKey('totp_recovery', $options);
        if ($macKey === '') {
            return [];
        }
        for ($i = 0; $i < 8; $i++) {
            $raw = strtoupper(bin2hex(random_bytes(5))); // 40 bits per code
            $pretty = substr($raw, 0, 5) . '-' . substr($raw, 5, 5);
            $codes[] = $pretty;
            $digest = hash_hmac('sha256', $uid . '|' . $raw, $macKey);
            $dbInstance->query($dbInstance
                ->insert('table.securitykit_states')
                ->rows([
                    'state_key' => 'recovery:' . $uid . ':' . substr($digest, 0, 48),
                    'category' => 'totp_recovery',
                    'owner_uid' => $uid,
                    'step_counter' => 0,
                    'payload' => 'unused:v2',
                    'expires_at' => 0,
                    'created_at' => $now
                ]));
        }

        return $codes;
    }

    public static function disableForUser(int $uid, ?Db $db = null): void
    {
        $dbInstance = $db ?? Db::get();
        $dbInstance->query($dbInstance->delete('table.securitykit_states')->where('state_key = ?', 'totp_cfg:' . $uid));
        $dbInstance->query(
            $dbInstance
                ->delete('table.securitykit_states')
                ->where('category = ?', 'totp_recovery')
                ->where('owner_uid = ?', $uid)
        );
        self::revokeAllDevices($uid, $dbInstance);
    }

    public static function isEnabledForUser(int $uid, ?Db $db = null): bool
    {
        if ($uid <= 0) {
            return false;
        }
        try {
            $dbInstance = $db ?? Db::get();
            $row = $dbInstance->fetchRow(
                $dbInstance
                    ->select('state_key')
                    ->from('table.securitykit_states')
                    ->where('state_key = ?', 'totp_cfg:' . $uid)
                    ->limit(1)
            );

            return is_array($row);
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Atomically verifies a TOTP code or single-use recovery code.
     *
     * @return array{ok: bool, usedRecovery: bool, message: string}
     */
    public static function verifyAndConsume(
        int $uid,
        string $input,
        ?Db $db = null,
        ?Options $options = null,
        ?int $timestamp = null
    ): array {
        $dbInstance = $db ?? Db::get();
        $stateKey = 'totp_cfg:' . $uid;
        $row = $dbInstance->fetchRow(
            $dbInstance
                ->select('payload', 'step_counter')
                ->from('table.securitykit_states')
                ->where('state_key = ?', $stateKey)
                ->limit(1)
        );
        if (!is_array($row) || !isset($row['payload']) || !is_string($row['payload'])) {
            return ['ok' => false, 'usedRecovery' => false, 'message' => '该账号未启用两步验证。'];
        }

        $clean = Support::trim($input);
        $digitsOnly = str_replace(' ', '', $clean);

        // 1. Try 6-digit TOTP with atomic step_counter anti-replay UPDATE.
        if (preg_match('/^\d{6}$/', $digitsOnly) === 1) {
            $secret = self::decryptSecret($row['payload'], $options, $usedLegacy);
            if ($secret === '') {
                return ['ok' => false, 'usedRecovery' => false, 'message' => '两步验证密钥解密失败。'];
            }
            $matchedStep = self::matchStep($secret, $digitsOnly, $timestamp);
            if ($matchedStep === null) {
                return ['ok' => false, 'usedRecovery' => false, 'message' => '动态验证码不正确或已过期。'];
            }
            $updateRows = ['step_counter' => $matchedStep];
            if ($usedLegacy === true) {
                // Transparently upgrade legacy v1 (config.inc.php hash) ciphertext to persistent v2 key.
                $reEncrypted = self::encryptSecret($secret, $options);
                if ($reEncrypted !== '') {
                    $updateRows['payload'] = $reEncrypted;
                }
            }
            $affected = $dbInstance->query(
                $dbInstance
                    ->update('table.securitykit_states')
                    ->rows($updateRows)
                    ->where('state_key = ?', $stateKey)
                    ->where('step_counter < ?', $matchedStep)
            );
            if ((int) $affected < 1) {
                return ['ok' => false, 'usedRecovery' => false, 'message' => '该验证码已被使用，请等待下一组动态码。'];
            }

            return ['ok' => true, 'usedRecovery' => false, 'message' => '动态验证码校验通过。'];
        }

        // 2. Try single-use recovery code with atomic DELETE across primary + legacy key candidates.
        $normalizedRecovery = strtoupper(str_replace(['-', ' '], '', $clean));
        if (preg_match('/^[A-F0-9]{10}$/', $normalizedRecovery) === 1) {
            foreach (Support::deriveKeyCandidates('totp_recovery', $options) as $cand) {
                $digest = hash_hmac('sha256', $uid . '|' . $normalizedRecovery, $cand['key']);
                $recKey = 'recovery:' . $uid . ':' . substr($digest, 0, 48);
                $deleted = $dbInstance->query(
                    $dbInstance
                        ->delete('table.securitykit_states')
                        ->where('state_key = ?', $recKey)
                        ->where('category = ?', 'totp_recovery')
                        ->where('owner_uid = ?', $uid)
                );
                if ((int) $deleted === 1) {
                    // Recovery login revokes prior trusted devices for safety.
                    self::revokeAllDevices($uid, $dbInstance);

                    return [
                        'ok' => true,
                        'usedRecovery' => true,
                        'message' => '已使用一次性恢复码完成验证（旧信任设备已撤销）。'
                    ];
                }
            }
        }

        return ['ok' => false, 'usedRecovery' => false, 'message' => '验证码或恢复码无效。'];
    }

    public static function countRecoveryCodes(int $uid, ?Db $db = null): int
    {
        try {
            $dbInstance = $db ?? Db::get();
            $obj = $dbInstance->fetchObject(
                $dbInstance
                    ->select(['COUNT(*)' => 'cnt'])
                    ->from('table.securitykit_states')
                    ->where('category = ?', 'totp_recovery')
                    ->where('owner_uid = ?', $uid)
            );

            return is_object($obj) ? (int) $obj->cnt : 0;
        } catch (\Throwable $e) {
            return 0;
        }
    }

    /**
     * Issues a stateful 30-day trusted-device bearer token (HTTPS only unless overridden in tests).
     */
    public static function issueTrustedDevice(
        int $uid,
        ?Db $db = null,
        ?int $now = null,
        string $ip = '',
        string $userAgent = ''
    ): string {
        $ts = $now ?? time();
        $token = Support::randomHex(32);
        $stateKey = 'device:' . hash('sha256', $token);
        $dbInstance = $db ?? Db::get();
        $uaSummary = self::summarizeUserAgent($userAgent);
        $dbInstance->query($dbInstance
            ->insert('table.securitykit_states')
            ->rows([
                'state_key' => $stateKey,
                'category' => 'totp_device',
                'owner_uid' => $uid,
                'step_counter' => 0,
                'payload' => Support::jsonEncode([
                    'issued' => $ts,
                    'ip' => Support::truncateBytes($ip, 64),
                    'ua' => $uaSummary
                ]),
                'expires_at' => $ts + self::DEVICE_TTL,
                'created_at' => $ts
            ]));

        return $token;
    }

    /**
     * @return array<int, array{stateKey: string, ip: string, ua: string, issued: int, expiresAt: int}>
     */
    public static function listTrustedDevices(int $uid, ?Db $db = null, ?int $now = null): array
    {
        try {
            $dbInstance = $db ?? Db::get();
            $rows = $dbInstance->fetchAll(
                $dbInstance
                    ->select('state_key', 'payload', 'created_at', 'expires_at')
                    ->from('table.securitykit_states')
                    ->where('category = ?', 'totp_device')
                    ->where('owner_uid = ?', $uid)
                    ->where('expires_at > ?', $now ?? time())
                    ->order('created_at', Db::SORT_DESC)
                    ->limit(50)
            );
            $out = [];
            foreach ($rows as $row) {
                $data = json_decode((string) ($row['payload'] ?? '{}'), true);
                if (!is_array($data)) {
                    $data = [];
                }
                $out[] = [
                    'stateKey' => (string) ($row['state_key'] ?? ''),
                    'ip' => (string) ($data['ip'] ?? '—'),
                    'ua' => (string) ($data['ua'] ?? '未知设备'),
                    'issued' => (int) ($data['issued'] ?? $row['created_at'] ?? 0),
                    'expiresAt' => (int) ($row['expires_at'] ?? 0)
                ];
            }

            return $out;
        } catch (\Throwable $e) {
            return [];
        }
    }

    public static function revokeDevice(int $uid, string $stateKey, ?Db $db = null): bool
    {
        if (preg_match('/^device:[a-f0-9]{64}$/', $stateKey) !== 1) {
            return false;
        }
        $dbInstance = $db ?? Db::get();
        $affected = $dbInstance->query(
            $dbInstance
                ->delete('table.securitykit_states')
                ->where('state_key = ?', $stateKey)
                ->where('category = ?', 'totp_device')
                ->where('owner_uid = ?', $uid)
        );

        return (int) $affected > 0;
    }

    /**
     * One-time physical file 2FA reset (expires after 15 minutes, immediately unlinked upon use).
     * Drop `<siteRoot>/.securitykit-reset-2fa` or `<persistentPrivateDir>/reset-2fa.txt` containing
     * target username (or `ALL`) via SFTP/SSH to safely unbind TOTP without losing database state.
     */
    public static function consumePhysicalResetIfPresent(?Db $db = null, ?int $now = null): ?string
    {
        $ts = $now ?? time();
        $paths = [
            Support::siteRootDir() . DIRECTORY_SEPARATOR . '.securitykit-reset-2fa'
        ];
        $pDir = Support::persistentPrivateDir();
        if ($pDir !== '') {
            $paths[] = $pDir . DIRECTORY_SEPARATOR . 'reset-2fa.txt';
        }

        foreach ($paths as $file) {
            if (!is_file($file) || is_link($file)) {
                continue;
            }
            clearstatcache(true, $file);
            $size = @filesize($file);
            $mtime = @filemtime($file);
            if (!is_int($size) || $size <= 0 || $size > 256 || !is_int($mtime) || $mtime < ($ts - 900)) {
                @unlink($file);
                continue;
            }
            $target = Support::trim((string) @file_get_contents($file, false, null, 0, 256));
            // Always unlink immediately so the file is strictly single-use.
            @unlink($file);
            if ($target === '') {
                continue;
            }

            try {
                $dbInstance = $db ?? Db::get();
                if (strtoupper($target) === 'ALL') {
                    $dbInstance->query($dbInstance->delete('table.securitykit_states')->where(
                        'category = ?',
                        'totp_cfg'
                    ));
                    $dbInstance->query($dbInstance->delete('table.securitykit_states')->where(
                        'category = ?',
                        'totp_recovery'
                    ));
                    $dbInstance->query($dbInstance->delete('table.securitykit_states')->where(
                        'category = ?',
                        'totp_device'
                    ));

                    return 'ALL';
                }
                $uRow = $dbInstance->fetchRow(
                    $dbInstance->select('uid', 'name')->from('table.users')->where('name = ?', $target)->limit(1)
                );
                if (is_array($uRow) && isset($uRow['uid'])) {
                    self::disableForUser((int) $uRow['uid'], $dbInstance);

                    return (string) ($uRow['name'] ?? $target);
                }
            } catch (\Throwable $e) {
                Support::recordDegradation('totp_physical_reset', $e->getMessage());
            }
        }

        return null;
    }

    private static function summarizeUserAgent(string $ua): string
    {
        $clean = Support::trim($ua);
        if ($clean === '') {
            return '未知设备';
        }
        $browser = 'Browser';
        if (strpos($clean, 'Edg/') !== false) {
            $browser = 'Edge';
        } elseif (strpos($clean, 'Chrome/') !== false) {
            $browser = 'Chrome';
        } elseif (strpos($clean, 'Firefox/') !== false) {
            $browser = 'Firefox';
        } elseif (strpos($clean, 'Safari/') !== false) {
            $browser = 'Safari';
        }
        $os = 'Unknown OS';
        if (stripos($clean, 'iPhone') !== false || stripos($clean, 'iPad') !== false) {
            $os = 'iOS';
        } elseif (stripos($clean, 'Android') !== false) {
            $os = 'Android';
        } elseif (stripos($clean, 'Mac OS X') !== false || stripos($clean, 'Macintosh') !== false) {
            $os = 'macOS';
        } elseif (stripos($clean, 'Windows') !== false) {
            $os = 'Windows';
        } elseif (stripos($clean, 'Linux') !== false) {
            $os = 'Linux';
        }

        return $browser . ' · ' . $os;
    }

    public static function isTrustedDeviceValid(int $uid, string $token, ?Db $db = null, ?int $now = null): bool
    {
        $clean = Support::trim($token);
        if (preg_match('/^[a-f0-9]{64}$/i', $clean) !== 1) {
            return false;
        }
        try {
            $dbInstance = $db ?? Db::get();
            $row = $dbInstance->fetchRow(
                $dbInstance
                    ->select('state_key')
                    ->from('table.securitykit_states')
                    ->where('state_key = ?', 'device:' . hash('sha256', $clean))
                    ->where('category = ?', 'totp_device')
                    ->where('owner_uid = ?', $uid)
                    ->where('expires_at > ?', $now ?? time())
                    ->limit(1)
            );

            return is_array($row);
        } catch (\Throwable $e) {
            return false;
        }
    }

    public static function revokeAllDevices(int $uid, ?Db $db = null): void
    {
        $dbInstance = $db ?? Db::get();
        $dbInstance->query(
            $dbInstance
                ->delete('table.securitykit_states')
                ->where('category = ?', 'totp_device')
                ->where('owner_uid = ?', $uid)
        );
    }

    public static function countTrustedDevices(int $uid, ?Db $db = null): int
    {
        try {
            $dbInstance = $db ?? Db::get();
            $obj = $dbInstance->fetchObject(
                $dbInstance
                    ->select(['COUNT(*)' => 'cnt'])
                    ->from('table.securitykit_states')
                    ->where('category = ?', 'totp_device')
                    ->where('owner_uid = ?', $uid)
                    ->where('expires_at > ?', time())
            );

            return is_object($obj) ? (int) $obj->cnt : 0;
        } catch (\Throwable $e) {
            return 0;
        }
    }

    public static function encryptSecret(string $plain, ?Options $options = null): string
    {
        $key = Support::derivePrimaryKey('totp_enc', $options);
        if ($key === '' || !self::isCryptoAvailable()) {
            return '';
        }
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        if (!is_string($cipher) || strlen($tag) !== 16) {
            return '';
        }

        return 'v2:' . base64_encode($iv . $tag . $cipher);
    }

    /**
     * @param-out bool $usedLegacyKey
     */
    public static function decryptSecret(string $blob, ?Options $options = null, ?bool &$usedLegacyKey = null): string
    {
        $usedLegacyKey = false;
        if (!self::isCryptoAvailable()) {
            return '';
        }
        $isV2 = Support::startsWith($blob, 'v2:');
        $payload = $isV2 ? substr($blob, 3) : $blob;
        $raw = base64_decode($payload, true);
        if (!is_string($raw) || strlen($raw) <= 28) {
            return '';
        }
        $iv = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $cipher = substr($raw, 28);

        $candidates = Support::deriveKeyCandidates('totp_enc', $options);
        foreach ($candidates as $idx => $cand) {
            $plain = openssl_decrypt($cipher, 'aes-256-gcm', $cand['key'], OPENSSL_RAW_DATA, $iv, $tag);
            if (is_string($plain) && $plain !== '') {
                $usedLegacyKey = !$isV2 || $idx > 0;

                return $plain;
            }
        }

        return '';
    }

    /**
     * Pure-PHP QR Code (Byte mode, ECC-L, Versions 1..8) rendered as inline SVG.
     * Ensures otpauth:// secrets never leave the server to third-party QR APIs.
     */
    public static function renderQrSvg(string $data, int $pixelSize = 180): string
    {
        $matrix = self::buildQrMatrix($data);
        $count = count($matrix);
        if ($count === 0) {
            return '';
        }
        $quiet = 4;
        $total = $count + ($quiet * 2);
        $paths = [];
        for ($r = 0; $r < $count; $r++) {
            for ($c = 0; $c < $count; $c++) {
                if ($matrix[$r][$c] === 1) {
                    $x = $c + $quiet;
                    $y = $r + $quiet;
                    $paths[] = 'M' . $x . ',' . $y . 'h1v1h-1z';
                }
            }
        }
        $dim = max(120, min(320, $pixelSize));

        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '
            . $total
            . ' '
            . $total
            . '"'
            . ' width="'
            . $dim
            . '" height="'
            . $dim
            . '" role="img" aria-label="TOTP QR Code"'
            . ' style="background:#fff;border:1px solid #e5e7eb;border-radius:8px;display:block;">'
            . '<rect width="'
            . $total
            . '" height="'
            . $total
            . '" fill="#ffffff"/>'
            . '<path d="'
            . implode('', $paths)
            . '" fill="#111827"/></svg>'
        );
    }

    /**
     * @return array<int, array<int, int>>
     */
    public static function buildQrMatrix(string $data): array
    {
        // Version specs for ECC-L: [totalDataCodewords, ecPerBlock, numBlocks, alignmentCenters]
        $specs = [
            1 => [19, 7, 1, []],
            2 => [34, 10, 1, [6, 18]],
            3 => [55, 15, 1, [6, 22]],
            4 => [80, 20, 1, [6, 26]],
            5 => [108, 26, 1, [6, 30]],
            6 => [136, 18, 2, [6, 34]],
            7 => [156, 20, 2, [6, 22, 38]],
            8 => [194, 24, 2, [6, 24, 42]]
        ];

        $len = strlen($data);
        $version = 0;
        foreach ($specs as $v => $spec) {
            if (($len + 2) <= $spec[0]) {
                $version = $v;
                break;
            }
        }
        if ($version === 0) {
            return [];
        }

        [$totalData, $ecPerBlock, $numBlocks, $alignCenters] = $specs[$version];
        $size = 17 + ($version * 4);

        // Byte mode bitstream (0100 + 8-bit length + data bytes + terminator + padding)
        $bits = '0100' . str_pad(decbin($len), 8, '0', STR_PAD_LEFT);
        for ($i = 0; $i < $len; $i++) {
            $bits .= str_pad(decbin(ord($data[$i])), 8, '0', STR_PAD_LEFT);
        }
        $capBits = $totalData * 8;
        $bits .= str_repeat('0', min(4, max(0, $capBits - strlen($bits))));
        if ((strlen($bits) % 8) !== 0) {
            $bits .= str_repeat('0', 8 - (strlen($bits) % 8));
        }

        $dataCodewords = [];
        for ($i = 0, $bl = strlen($bits); $i < $bl; $i += 8) {
            $dataCodewords[] = (int) bindec(substr($bits, $i, 8));
        }
        $padBytes = [0xEC, 0x11];
        $padIdx = 0;
        while (count($dataCodewords) < $totalData) {
            $dataCodewords[] = $padBytes[$padIdx % 2];
            $padIdx++;
        }

        // Split into RS blocks & interleave
        $blockSize = intdiv($totalData, $numBlocks);
        $dataBlocks = [];
        $ecBlocks = [];
        for ($b = 0; $b < $numBlocks; $b++) {
            $slice = array_slice($dataCodewords, $b * $blockSize, $blockSize);
            $dataBlocks[] = $slice;
            $ecBlocks[] = self::rsEncode($slice, $ecPerBlock);
        }
        $allBytes = [];
        for ($i = 0; $i < $blockSize; $i++) {
            for ($b = 0; $b < $numBlocks; $b++) {
                $allBytes[] = $dataBlocks[$b][$i];
            }
        }
        for ($i = 0; $i < $ecPerBlock; $i++) {
            for ($b = 0; $b < $numBlocks; $b++) {
                $allBytes[] = $ecBlocks[$b][$i];
            }
        }

        $finalBits = '';
        foreach ($allBytes as $byte) {
            $finalBits .= str_pad(decbin($byte), 8, '0', STR_PAD_LEFT);
        }

        $matrix = array_fill(0, $size, array_fill(0, $size, 0));
        $reserved = array_fill(0, $size, array_fill(0, $size, false));

        // Finder patterns + separators
        self::placeFinder($matrix, $reserved, $size, 0, 0);
        self::placeFinder($matrix, $reserved, $size, $size - 7, 0);
        self::placeFinder($matrix, $reserved, $size, 0, $size - 7);

        // Timing patterns
        for ($i = 8; $i < ($size - 8); $i++) {
            $bit = ($i % 2) === 0 ? 1 : 0;
            $matrix[6][$i] = $bit;
            $reserved[6][$i] = true;
            $matrix[$i][6] = $bit;
            $reserved[$i][6] = true;
        }

        // Alignment patterns
        foreach ($alignCenters as $rCenter) {
            foreach ($alignCenters as $cCenter) {
                if ($reserved[$rCenter][$cCenter]) {
                    continue;
                }
                for ($dr = -2; $dr <= 2; $dr++) {
                    for ($dc = -2; $dc <= 2; $dc++) {
                        $val = max(abs($dr), abs($dc)) === 2 || $dr === 0 && $dc === 0 ? 1 : 0;
                        $matrix[$rCenter + $dr][$cCenter + $dc] = $val;
                        $reserved[$rCenter + $dr][$cCenter + $dc] = true;
                    }
                }
            }
        }

        // Dark module
        $matrix[(4 * $version) + 9][8] = 1;
        $reserved[(4 * $version) + 9][8] = true;

        // Reserve format info strips
        for ($i = 0; $i < 9; $i++) {
            if ($i !== 6) {
                $reserved[8][$i] = true;
                $reserved[$i][8] = true;
            }
        }
        for ($i = 0; $i < 8; $i++) {
            $reserved[8][$size - 1 - $i] = true;
            $reserved[$size - 1 - $i][8] = true;
        }

        // Version info (V7+)
        if ($version >= 7) {
            $verBits = self::bchVersionInfo($version);
            for ($i = 0; $i < 18; $i++) {
                $bit = ($verBits >> $i) & 1;
                $r = intdiv($i, 3);
                $c = $size - 11 + ($i % 3);
                $matrix[$r][$c] = $bit;
                $reserved[$r][$c] = true;
                $matrix[$c][$r] = $bit;
                $reserved[$c][$r] = true;
            }
        }

        // Zigzag data placement
        $bitIdx = 0;
        $bitLen = strlen($finalBits);
        $up = true;
        for ($col = $size - 1; $col >= 1; $col -= 2) {
            if ($col === 6) {
                $col = 5;
            }
            for ($i = 0; $i < $size; $i++) {
                $r = $up ? $size - 1 - $i : $i;
                for ($d = 0; $d < 2; $d++) {
                    $c = $col - $d;
                    if (!$reserved[$r][$c]) {
                        $matrix[$r][$c] = $bitIdx < $bitLen ? (int) $finalBits[$bitIdx] : 0;
                        $bitIdx++;
                    }
                }
            }
            $up = !$up;
        }

        // Apply Mask 0 ((r + c) % 2 === 0) and write ECC-L format bits
        for ($r = 0; $r < $size; $r++) {
            for ($c = 0; $c < $size; $c++) {
                if (!$reserved[$r][$c] && (($r + $c) % 2) === 0) {
                    $matrix[$r][$c] ^= 1;
                }
            }
        }

        // ECC-L (01) + Mask 0 (000) => BCH(15,5) masked with 101010000010010 => 0x77C4 (MSB first)
        $format = 0x77C4;
        for ($i = 0; $i <= 5; $i++) {
            $matrix[8][$i] = ($format >> (14 - $i)) & 1;
            $matrix[$size - 1 - $i][8] = ($format >> (14 - $i)) & 1;
        }
        $matrix[8][7] = ($format >> 8) & 1;
        $matrix[8][8] = ($format >> 7) & 1;
        $matrix[7][8] = ($format >> 6) & 1;
        for ($i = 9; $i < 15; $i++) {
            $matrix[14 - $i][8] = ($format >> (14 - $i)) & 1;
        }
        $matrix[$size - 7][8] = ($format >> 8) & 1;
        for ($i = 0; $i < 8; $i++) {
            $matrix[8][$size - 8 + $i] = ($format >> (7 - $i)) & 1;
        }

        return $matrix;
    }

    /**
     * @param array<int, array<int, int>> $matrix
     * @param array<int, array<int, bool>> $reserved
     */
    private static function placeFinder(array &$matrix, array &$reserved, int $size, int $top, int $left): void
    {
        for ($dr = -1; $dr <= 7; $dr++) {
            for ($dc = -1; $dc <= 7; $dc++) {
                $r = $top + $dr;
                $c = $left + $dc;
                if ($r < 0 || $c < 0 || $r >= $size || $c >= $size) {
                    continue;
                }
                $inOuter = $dr >= 0 && $dr <= 6 && $dc >= 0 && $dc <= 6;
                $val = 0;
                if ($inOuter) {
                    if (
                        $dr === 0
                        || $dr === 6
                        || $dc === 0
                        || $dc === 6
                        || $dr >= 2 && $dr <= 4 && $dc >= 2 && $dc <= 4
                    ) {
                        $val = 1;
                    }
                }
                $matrix[$r][$c] = $val;
                $reserved[$r][$c] = true;
            }
        }
    }

    /**
     * @param array<int, int> $data
     * @return array<int, int>
     */
    private static function rsEncode(array $data, int $ecCount): array
    {
        $gen = [1];
        for ($i = 0; $i < $ecCount; $i++) {
            $next = [];
            $genLen = count($gen);
            for ($k = 0; $k <= $genLen; $k++) {
                $next[$k] = 0;
            }
            $factor = self::gfExp($i);
            foreach ($gen as $j => $coef) {
                $next[$j] ^= $coef;
                $next[$j + 1] ^= self::gfMul($coef, $factor);
            }
            $gen = $next;
        }

        $res = [];
        for ($k = 0; $k < $ecCount; $k++) {
            $res[$k] = 0;
        }
        foreach ($data as $byte) {
            $lead = $byte ^ (int) array_shift($res);
            $res[] = 0;
            for ($i = 0; $i < $ecCount; $i++) {
                $res[$i] ^= self::gfMul($gen[$i + 1] ?? 0, $lead);
            }
        }

        return $res;
    }

    private static function gfExp(int $n): int
    {
        $val = 1;
        for ($i = 0; $i < $n; $i++) {
            $val <<= 1;
            if ($val >= 256) {
                $val ^= 0x11D;
            }
        }

        return $val;
    }

    private static function gfMul(int $a, int $b): int
    {
        if ($a === 0 || $b === 0) {
            return 0;
        }
        $p = 0;
        for ($i = 0; $i < 8; $i++) {
            if (($b & 1) !== 0) {
                $p ^= $a;
            }
            $hi = ($a & 0x80) !== 0;
            $a = ($a << 1) & 0xFF;
            if ($hi) {
                $a ^= 0x11D;
            }
            $b >>= 1;
        }

        return $p;
    }

    private static function bchVersionInfo(int $version): int
    {
        $d = $version << 12;
        for ($i = 17; $i >= 12; $i--) {
            if (($d & (1 << $i)) !== 0) {
                $d ^= 0x1F25 << ($i - 12);
            }
        }

        return ($version << 12) | $d;
    }
}
