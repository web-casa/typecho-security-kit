<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Common;
use Typecho\Db;
use Utils\PasswordHash;
use Widget\Options;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Login protection, lossless hidden admin gate, pre-auth rate/lockout guard
 * (preventing Typecho's sleep(3) from exhausting PHP-FPM workers), and zero-leak
 * pre-commit two-stage TOTP 2FA state machine.
 */
final class LoginGuard
{
    private const PENDING_2FA_TTL = 300;
    private const GATE_COOKIE_TTL = 7200;

    /** @var bool */
    private static bool $failRecordedThisRequest = false;

    public static function resetRequestFlag(): void
    {
        self::$failRecordedThisRequest = false;
    }

    /**
     * Checks whether the current request holds a valid hidden-admin gate cookie.
     *
     * @param array<string, mixed> $config
     * @param array<string, mixed>|null $cookies
     */
    public static function hasValidGateCookie(array $config, ?Options $options = null, ?array $cookies = null): bool
    {
        if ((string) ($config['hideAdminEnabled'] ?? '0') !== '1') {
            return true;
        }
        $secret = (string) ($config['hideAdminSecret'] ?? '');
        if ($secret === '') {
            return false;
        }
        $bag = $cookies ?? $_COOKIE;
        $raw = isset($bag[Support::COOKIE_GATE]) && is_string($bag[Support::COOKIE_GATE])
            ? Support::trim($bag[Support::COOKIE_GATE])
            : '';
        if ($raw === '') {
            return false;
        }
        $parts = explode('.', $raw, 2);
        if (count($parts) !== 2 || !ctype_digit($parts[0])) {
            return false;
        }
        $expires = (int) $parts[0];
        if ($expires < time()) {
            return false;
        }
        $key = Support::deriveKey('gate|' . $secret, $options);
        if ($key === '') {
            return false;
        }
        $expected = hash_hmac('sha256', (string) $expires, $key);

        return hash_equals($expected, $parts[1]);
    }

    /**
     * @param array<string, mixed> $config
     */
    public static function buildGateCookieValue(array $config, ?Options $options = null, ?int $now = null): string
    {
        $secret = (string) ($config['hideAdminSecret'] ?? '');
        $expires = ($now ?? time()) + self::GATE_COOKIE_TTL;
        $key = Support::deriveKey('gate|' . $secret, $options);

        return $expires . '.' . hash_hmac('sha256', (string) $expires, $key);
    }

    /**
     * Verifies ?sk=<secret> query parameter (constant-time) for initial hidden-admin admission.
     *
     * @param array<string, mixed> $config
     */
    public static function matchesGateSecret(array $config, string $submitted): bool
    {
        $expected = (string) ($config['hideAdminSecret'] ?? '');
        $got = Support::trim($submitted);

        return $expected !== '' && $got !== '' && hash_equals($expected, $got);
    }

    /**
     * Checks whether IP or IP+account is currently locked out.
     *
     * @return array{locked: bool, retryAfter: int, reason: string}
     */
    public static function checkLockout(string $ip, string $account, ?Db $db = null, ?int $now = null): array
    {
        $ts = $now ?? time();
        $keys = ['login_fail:ip:' . hash('sha256', $ip)];
        $normAcc = strtolower(Support::trim($account));
        if ($normAcc !== '') {
            $keys[] = 'login_fail:pair:' . hash('sha256', $ip . '|' . $normAcc);
        }

        try {
            $dbInstance = $db ?? Db::get();
            foreach ($keys as $key) {
                $row = $dbInstance->fetchRow(
                    $dbInstance
                        ->select('payload', 'expires_at')
                        ->from('table.securitykit_states')
                        ->where('state_key = ?', $key)
                        ->where('expires_at > ?', $ts)
                        ->limit(1)
                );
                if (!is_array($row)) {
                    continue;
                }
                $data = json_decode((string) ($row['payload'] ?? '{}'), true);
                if (is_array($data) && (int) ($data['lockedUntil'] ?? 0) > $ts) {
                    return [
                        'locked' => true,
                        'retryAfter' => max(1, (int) $data['lockedUntil'] - $ts),
                        'reason' => strpos($key, ':pair:') !== false ? 'account_pair_lock' : 'ip_lock'
                    ];
                }
            }
        } catch (\Throwable $e) {
            return ['locked' => false, 'retryAfter' => 0, 'reason' => ''];
        }

        return ['locked' => false, 'retryAfter' => 0, 'reason' => ''];
    }

    public static function hasRecordedFailureThisRequest(): bool
    {
        return self::$failRecordedThisRequest;
    }

    /**
     * Records one failed login attempt with per-request deduplication across Login/User hooks.
     * Returns true if this failure newly triggered a lockout.
     *
     * @param array<string, mixed> $config
     */
    public static function recordFailure(
        string $ip,
        string $account,
        array $config,
        ?Db $db = null,
        ?int $now = null,
        bool $ignoreRequestFlag = false
    ): bool {
        if (!$ignoreRequestFlag && self::$failRecordedThisRequest) {
            return false;
        }
        self::$failRecordedThisRequest = true;

        $ts = $now ?? time();
        $threshold = max(3, (int) ($config['loginLockThreshold'] ?? 5));
        $lockMinutes = max(1, (int) ($config['loginLockMinutes'] ?? 15));
        $windowSeconds = max(60, (int) ($config['loginRateWindow'] ?? 300));
        $normAcc = strtolower(Support::trim($account));

        $triggered = false;
        $dbInstance = $db ?? Db::get();

        // Pair lock uses configured threshold; IP-wide lock uses 3x threshold to spare shared NAT offices.
        $targets = [
            ['key' => 'login_fail:ip:' . hash('sha256', $ip), 'limit' => $threshold * 3]
        ];
        if ($normAcc !== '') {
            $targets[] = ['key' => 'login_fail:pair:' . hash('sha256', $ip . '|' . $normAcc), 'limit' => $threshold];
        }

        foreach ($targets as $target) {
            $key = $target['key'];
            $limit = $target['limit'];
            $existing = $dbInstance->fetchRow(
                $dbInstance
                    ->select('step_counter', 'payload', 'expires_at')
                    ->from('table.securitykit_states')
                    ->where('state_key = ?', $key)
                    ->limit(1)
            );

            $count = 1;
            $lockedUntil = 0;
            if (is_array($existing) && (int) ($existing['expires_at'] ?? 0) > $ts) {
                $count = (int) ($existing['step_counter'] ?? 0) + 1;
                $oldData = json_decode((string) ($existing['payload'] ?? '{}'), true);
                if (is_array($oldData)) {
                    $lockedUntil = (int) ($oldData['lockedUntil'] ?? 0);
                }
            }

            if ($count >= $limit) {
                // Escalating backoff capped at 24h for repeat offenders.
                $mult = min(8, max(1, intdiv($count, $limit)));
                $lockedUntil = max($lockedUntil, $ts + ($lockMinutes * 60 * $mult));
                $triggered = true;
            }

            $expires = max($ts + $windowSeconds, $lockedUntil);
            $payload = Support::jsonEncode(['lockedUntil' => $lockedUntil, 'count' => $count]);

            if (is_array($existing)) {
                $dbInstance->query(
                    $dbInstance
                        ->update('table.securitykit_states')
                        ->rows(['step_counter' => $count, 'payload' => $payload, 'expires_at' => $expires])
                        ->where('state_key = ?', $key)
                );
            } else {
                $dbInstance->query($dbInstance
                    ->insert('table.securitykit_states')
                    ->rows([
                        'state_key' => $key,
                        'category' => 'login_fail',
                        'owner_uid' => 0,
                        'step_counter' => $count,
                        'payload' => $payload,
                        'expires_at' => $expires,
                        'created_at' => $ts
                    ]));
            }
        }

        return $triggered;
    }

    public static function clearFailures(string $ip, string $account, ?Db $db = null): void
    {
        $normAcc = strtolower(Support::trim($account));
        $dbInstance = $db ?? Db::get();
        if ($normAcc !== '') {
            $dbInstance->query($dbInstance->delete('table.securitykit_states')->where(
                'state_key = ?',
                'login_fail:pair:' . hash('sha256', $ip . '|' . $normAcc)
            ));
        }
    }

    /**
     * Read-only user lookup and password hash verification (NEVER calls commitLogin()
     * and NEVER touches table.users.authCode or sets __typecho_authCode cookie).
     *
     * @return array<string, mixed>|null
     */
    public static function verifyCredentialsReadOnly(string $name, string $password, ?Db $db = null): ?array
    {
        $cleanName = Support::trim($name);
        if ($cleanName === '' || $password === '') {
            return null;
        }
        $dbInstance = $db ?? Db::get();
        $user = $dbInstance->fetchRow(
            $dbInstance->select()->from('table.users')->where('name = ?', $cleanName)->limit(1)
        );
        if (!is_array($user) && strpos($cleanName, '@') !== false) {
            $user = $dbInstance->fetchRow(
                $dbInstance->select()->from('table.users')->where('mail = ?', $cleanName)->limit(1)
            );
        }
        if (!is_array($user) || !isset($user['password']) || !is_string($user['password'])) {
            return null;
        }

        $stored = $user['password'];
        if (substr($stored, 0, 3) === '$P$') {
            $hasher = new PasswordHash(8, true);
            $valid = $hasher->checkPassword($password, $stored);
        } else {
            $valid = Common::hashValidate($password, $stored);
        }

        /** @var array<string, mixed> $user */

        return $valid ? $user : null;
    }

    /**
     * Looks up a user by login name or email without checking password.
     *
     * @return array<string, mixed>|null
     */
    public static function findUserByLogin(string $name, ?Db $db = null): ?array
    {
        $cleanName = Support::trim($name);
        if ($cleanName === '') {
            return null;
        }
        $dbInstance = $db ?? Db::get();
        $user = $dbInstance->fetchRow(
            $dbInstance
                ->select('uid', 'name', 'mail', 'group')
                ->from('table.users')
                ->where('name = ?', $cleanName)
                ->limit(1)
        );
        if (!is_array($user) && strpos($cleanName, '@') !== false) {
            $user = $dbInstance->fetchRow(
                $dbInstance
                    ->select('uid', 'name', 'mail', 'group')
                    ->from('table.users')
                    ->where('mail = ?', $cleanName)
                    ->limit(1)
            );
        }

        if (!is_array($user)) {
            return null;
        }

        /** @var array<string, mixed> $user */

        return $user;
    }

    /**
     * Creates a short-lived opaque pending 2FA token (only SHA-256 hash stored server-side).
     */
    public static function createPending2fa(
        int $uid,
        bool $remember,
        string $referer,
        string $ip,
        ?Db $db = null,
        ?int $now = null
    ): string {
        $ts = $now ?? time();
        $token = Support::randomHex(24);
        $stateKey = '2fa_pending:' . hash('sha256', $token);
        $dbInstance = $db ?? Db::get();
        $dbInstance->query($dbInstance
            ->insert('table.securitykit_states')
            ->rows([
                'state_key' => $stateKey,
                'category' => '2fa_pending',
                'owner_uid' => $uid,
                'step_counter' => 0,
                'payload' => Support::jsonEncode([
                    'uid' => $uid,
                    'remember' => $remember ? 1 : 0,
                    'referer' => Support::truncateBytes($referer, 255),
                    'ip' => $ip
                ]),
                'expires_at' => $ts + self::PENDING_2FA_TTL,
                'created_at' => $ts
            ]));

        return $token;
    }

    /**
     * Looks up a pending 2FA challenge without consuming it.
     *
     * @return array{uid: int, remember: bool, referer: string, ip: string}|null
     */
    public static function getPending2fa(string $token, ?Db $db = null, ?int $now = null): ?array
    {
        $clean = Support::trim($token);
        if (preg_match('/^[a-f0-9]{48}$/i', $clean) !== 1) {
            return null;
        }
        $dbInstance = $db ?? Db::get();
        $row = $dbInstance->fetchRow(
            $dbInstance
                ->select('payload')
                ->from('table.securitykit_states')
                ->where('state_key = ?', '2fa_pending:' . hash('sha256', $clean))
                ->where('category = ?', '2fa_pending')
                ->where('expires_at > ?', $now ?? time())
                ->limit(1)
        );
        if (!is_array($row)) {
            return null;
        }
        $data = json_decode((string) ($row['payload'] ?? '{}'), true);
        if (!is_array($data) || (int) ($data['uid'] ?? 0) <= 0) {
            return null;
        }

        return [
            'uid' => (int) $data['uid'],
            'remember' => (int) ($data['remember'] ?? 0) === 1,
            'referer' => (string) ($data['referer'] ?? ''),
            'ip' => (string) ($data['ip'] ?? '')
        ];
    }

    /**
     * Atomically consumes a pending 2FA token so concurrent submissions cannot reuse it.
     */
    public static function consumePending2fa(string $token, ?Db $db = null): bool
    {
        $clean = Support::trim($token);
        if (preg_match('/^[a-f0-9]{48}$/i', $clean) !== 1) {
            return false;
        }
        $dbInstance = $db ?? Db::get();
        $deleted = $dbInstance->query(
            $dbInstance
                ->delete('table.securitykit_states')
                ->where('state_key = ?', '2fa_pending:' . hash('sha256', $clean))
                ->where('category = ?', '2fa_pending')
        );

        return (int) $deleted === 1;
    }

    public static function isSafeRedirect(string $referer, string $siteUrl, string $adminUrl): bool
    {
        $ref = Support::trim($referer);
        if ($ref === '' || preg_match('/[\r\n\0\\\\]/', $ref) === 1) {
            return false;
        }
        // Safe relative path (must start with single '/').
        if ($ref[0] === '/') {
            return !isset($ref[1]) || $ref[1] !== '/';
        }

        $refParts = parse_url($ref);
        if (!is_array($refParts) || isset($refParts['user']) || isset($refParts['pass'])) {
            return false;
        }
        $refScheme = isset($refParts['scheme']) ? strtolower((string) $refParts['scheme']) : '';
        $refHost = isset($refParts['host']) ? strtolower((string) $refParts['host']) : '';
        if ($refScheme !== 'http' && $refScheme !== 'https' || $refHost === '') {
            return false;
        }
        $refPort = isset($refParts['port']) ? (int) $refParts['port'] : ($refScheme === 'https' ? 443 : 80);
        $refPath = isset($refParts['path']) ? (string) $refParts['path'] : '/';

        foreach ([$adminUrl, $siteUrl] as $base) {
            $baseClean = Support::trim($base);
            if ($baseClean === '') {
                continue;
            }
            $baseParts = parse_url($baseClean);
            if (!is_array($baseParts)) {
                continue;
            }
            $bScheme = isset($baseParts['scheme']) ? strtolower((string) $baseParts['scheme']) : '';
            $bHost = isset($baseParts['host']) ? strtolower((string) $baseParts['host']) : '';
            if ($bScheme !== $refScheme || $bHost !== $refHost) {
                continue;
            }
            $bPort = isset($baseParts['port']) ? (int) $baseParts['port'] : ($bScheme === 'https' ? 443 : 80);
            if ($bPort !== $refPort) {
                continue;
            }
            $bPath = isset($baseParts['path']) ? rtrim((string) $baseParts['path'], '/') : '';
            if ($bPath === '' || $refPath === $bPath || Support::startsWith($refPath, $bPath . '/')) {
                return true;
            }
        }

        return false;
    }
}
