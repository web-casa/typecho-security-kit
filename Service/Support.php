<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;
use Widget\Options;

if (!defined('__TYPECHO_ROOT_DIR__') && !defined('__SECURITYKIT_PREPEND__')) {
    exit;
}

/**
 * Shared PHP 7.4-8.6 safe helpers: whitespace trimming, context-aware escaping,
 * isolated private filesystem storage, trusted siteUrl lookup, and safe HTTP emission.
 */
final class Support
{
    public const WHITESPACE = " \f\n\r\t\v\x00";
    public const PLUGIN_NAME = 'SecurityKit';
    public const PLUGIN_VERSION = '1.1.2';
    public const PHP_GUARD_PREFIX = "<?php http_response_code(403); exit; ?>\n";
    public const COOKIE_GATE = '__sk_gate';
    public const COOKIE_PENDING_2FA = '__sk_2fa';
    public const COOKIE_TRUSTED_DEVICE = '__sk_td';
    public const COOKIE_CHALLENGE_TS = '__sk_cts';
    public const COOKIE_SEARCH_PASS = '__sk_sp';

    /** @var string|null */
    private static ?string $baseDirOverride = null;

    /** @var string|null */
    private static ?string $persistentDirOverride = null;

    /** @var string|null */
    private static ?string $rootDirOverride = null;

    /** @var bool */
    private static bool $persistentDirDegraded = false;

    /** @var array<string, int> */
    private static array $degradationLastTs = [];

    public static function trim(string $value): string
    {
        return trim($value, self::WHITESPACE);
    }

    public static function ltrim(string $value): string
    {
        return ltrim($value, self::WHITESPACE);
    }

    public static function rtrim(string $value): string
    {
        return rtrim($value, self::WHITESPACE);
    }

    public static function startsWith(string $haystack, string $needle): bool
    {
        if ($needle === '') {
            return true;
        }

        return strpos($haystack, $needle) === 0;
    }

    public static function endsWith(string $haystack, string $needle): bool
    {
        if ($needle === '') {
            return true;
        }
        $len = strlen($needle);

        return strlen($haystack) >= $len && substr($haystack, -$len) === $needle;
    }

    public static function contains(string $haystack, string $needle): bool
    {
        return $needle === '' || strpos($haystack, $needle) !== false;
    }

    public static function escHtml(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function escUrl(string $url): string
    {
        $clean = str_replace(["\r", "\n", "\t", "\0"], '', self::trim($url));
        if ($clean === '' || strpos($clean, '\\') !== false) {
            return '#';
        }
        if ($clean[0] === '/') {
            if (isset($clean[1]) && $clean[1] === '/') {
                return '#';
            }

            return self::escHtml($clean);
        }
        $parts = parse_url($clean);
        $scheme = is_array($parts) && isset($parts['scheme']) ? strtolower((string) $parts['scheme']) : '';
        if ($scheme !== 'http' && $scheme !== 'https') {
            return '#';
        }

        return self::escHtml($clean);
    }

    /**
     * @param mixed $data
     */
    public static function jsonEncode($data): string
    {
        $encoded = json_encode(
            $data,
            JSON_UNESCAPED_UNICODE
            | JSON_UNESCAPED_SLASHES
            | JSON_HEX_TAG
            | JSON_HEX_AMP
            | JSON_HEX_APOS
            | JSON_HEX_QUOT
        );

        return is_string($encoded) ? $encoded : '{}';
    }

    public static function stripHeaderCrlf(string $value): string
    {
        return str_replace(["\r", "\n", "\0"], '', $value);
    }

    public static function truncateBytes(string $value, int $maxBytes): string
    {
        if ($maxBytes <= 0) {
            return '';
        }
        if (strlen($value) <= $maxBytes) {
            return $value;
        }
        if (function_exists('mb_strcut')) {
            return mb_strcut($value, 0, $maxBytes, 'UTF-8');
        }

        return substr($value, 0, $maxBytes);
    }

    public static function randomHex(int $bytes = 16): string
    {
        return bin2hex(random_bytes(max(1, $bytes)));
    }

    public static function setBaseDirOverride(?string $dir): void
    {
        self::$baseDirOverride = $dir !== null && $dir !== '' ? rtrim($dir, '/\\') : null;
    }

    public static function setPersistentDirOverride(?string $dir): void
    {
        self::$persistentDirOverride = $dir !== null && $dir !== '' ? rtrim($dir, '/\\') : null;
        self::$persistentDirDegraded = false;
    }

    public static function setRootDirOverride(?string $dir): void
    {
        self::$rootDirOverride = $dir !== null && $dir !== '' ? rtrim($dir, '/\\') : null;
    }

    public static function isPersistentDirDegraded(): bool
    {
        return self::$persistentDirDegraded;
    }

    public static function isPluginActive(string $pluginName): bool
    {
        if (!class_exists('\Typecho\Plugin', false)) {
            return false;
        }
        try {
            $exported = \Typecho\Plugin::export();

            return (
                isset($exported['activated'])
                && is_array($exported['activated'])
                && isset($exported['activated'][$pluginName])
            );
        } catch (\Throwable $e) {
            return false;
        }
    }

    public static function redactSecretText(string $text): string
    {
        // Strip ANSI OSC/CSI escape sequences and non-printable control chars first.
        $noAnsi = (string) preg_replace('/\x1b\][^\x07]*(?:\x07|\x1b\\\\)|\x1b\[[0-?]*[ -\/]*[@-~]/', '', $text);
        $noCtrl = (string) preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $noAnsi);
        $clean = (string) preg_replace(
            '/(["\']?(?:password|passwd|secret|secretkey|turnstilesecretkey|webhooksecret|token|apikey|api_key|smtppass|authcode|authorization|bearer)["\']?\s*[:=]\s*["\']?)([^"\'\s,;}]+)/i',
            '$1[REDACTED]',
            $noCtrl
        );
        $clean = (string) preg_replace(
            '/\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,})\b/',
            '[REDACTED]',
            $clean
        );

        return self::truncateBytes($clean, 240);
    }

    public static function recordDegradation(string $module, string $message): void
    {
        $now = time();
        if (isset(self::$degradationLastTs[$module]) && ($now - self::$degradationLastTs[$module]) < 60) {
            return;
        }
        self::$degradationLastTs[$module] = $now;
        $dir = self::privateDir();
        if ($dir === '') {
            return;
        }
        $path = $dir . DIRECTORY_SEPARATOR . 'degradations.php';
        $data = self::readProtectedJsonFile($path) ?? [];
        $prev = isset($data[$module]) && is_array($data[$module]) ? $data[$module] : ['count' => 0];
        $data[$module] = [
            'module' => self::truncateBytes($module, 48),
            'count' => (int) ($prev['count'] ?? 0) + 1,
            'lastAt' => $now,
            'lastMessage' => self::redactSecretText($message)
        ];
        if (count($data) > 20) {
            $data = array_slice($data, -20, null, true);
        }
        self::writeProtectedJsonFile($path, $data, 0600);
    }

    /**
     * @return array<string, array{module: string, count: int, lastAt: int, lastMessage: string}>
     */
    public static function getDegradationLog(): array
    {
        $dir = self::privateDir();
        if ($dir === '') {
            return [];
        }
        $raw = self::readProtectedJsonFile($dir . DIRECTORY_SEPARATOR . 'degradations.php');
        if (!is_array($raw)) {
            return [];
        }
        $out = [];
        foreach ($raw as $k => $v) {
            if (!is_string($k) || !is_array($v)) {
                continue;
            }
            $out[$k] = [
                'module' => (string) ($v['module'] ?? $k),
                'count' => (int) ($v['count'] ?? 0),
                'lastAt' => (int) ($v['lastAt'] ?? 0),
                'lastMessage' => (string) ($v['lastMessage'] ?? '')
            ];
        }

        return $out;
    }

    /**
     * Persistent protected directory surviving /tmp wipes and container restarts.
     * Resolution order:
     *  1) Explicit unit-test override ($persistentDirOverride / $baseDirOverride)
     *  2) SECURITYKIT_PRIVATE_DIR env var or explicit $customDir
     *  3) Anchor file <siteRoot>/usr/.securitykit-anchor.php pointing to usr/securitykit-<24hex>/ (or custom)
     *  4) Newly created <siteRoot>/usr/securitykit-<24hex>/ hardened with .htaccess + index.php
     *  5) Ephemeral privateDir() fallback (flags persistentDirDegraded = true for diagnostics)
     */
    public static function persistentPrivateDir(string $sub = '', ?string $customDir = null): string
    {
        if (self::$persistentDirOverride !== null) {
            $base = self::$persistentDirOverride;
            self::$persistentDirDegraded = false;
        } elseif (self::$baseDirOverride !== null) {
            $base = self::$baseDirOverride;
            self::$persistentDirDegraded = false;
        } else {
            $base = self::resolvePersistentBase($customDir);
            if ($base === '') {
                self::$persistentDirDegraded = true;

                return self::privateDir($sub);
            }
            self::$persistentDirDegraded = false;
        }

        $target = $sub === '' ? $base : $base . DIRECTORY_SEPARATOR . trim($sub, '/\\');
        if (!self::ensurePrivateDir($base, true)) {
            self::$persistentDirDegraded = true;

            return self::privateDir($sub);
        }
        self::hardenWebProtectedDir($base);
        if ($target !== $base && !self::ensurePrivateDir($target, true)) {
            return '';
        }

        return $target;
    }

    public static function persistCustomPrivateDirAnchor(string $customDir): bool
    {
        $clean = self::trim($customDir);
        $usrDir = self::siteRootDir() . DIRECTORY_SEPARATOR . 'usr';
        if (!is_dir($usrDir) || is_link($usrDir) || !is_writable($usrDir)) {
            return false;
        }
        $anchorPath = $usrDir . DIRECTORY_SEPARATOR . '.securitykit-anchor.php';
        $existing = self::readProtectedJsonFile($anchorPath);
        $dir = is_array($existing) && isset($existing['dir']) && is_string($existing['dir'])
            ? $existing['dir']
            : 'securitykit-' . self::randomHex(12);

        return self::writeProtectedJsonFile($anchorPath, ['dir' => $dir, 'custom' => $clean], 0600);
    }

    /**
     * Safely migrates master-key.php and keyring.php before switching customPrivateDir anchor.
     * Refuses to switch if the destination directory cannot be validated/written.
     *
     * @return array{ok: bool, message: string}
     */
    public static function switchCustomPrivateDir(string $oldCustom, string $newCustom): array
    {
        $oldClean = self::trim($oldCustom);
        $newClean = self::trim($newCustom);
        if ($oldClean === $newClean) {
            return ['ok' => true, 'message' => 'ok'];
        }

        $oldDir = self::persistentPrivateDir('', $oldClean);
        if ($newClean !== '') {
            if (!self::isAbsolutePath($newClean) || is_link($newClean)) {
                return ['ok' => false, 'message' => '自定义私有目录必须为非符号链接的绝对路径。'];
            }
            if (!self::ensurePrivateDir($newClean, true)) {
                return [
                    'ok' => false,
                    'message' => '无法创建或安全校验目标私有目录，请检查权限与归属（拒绝复用非空业务目录）。'
                ];
            }
            self::hardenWebProtectedDir($newClean);
            $newDir = rtrim($newClean, '/\\');
        } else {
            // Returning to default usr/securitykit-<anchor> dir.
            $anchorInfo = self::readAnchorInfo();
            $usrDir = self::siteRootDir() . DIRECTORY_SEPARATOR . 'usr';
            if ($anchorInfo['dir'] !== '' && is_dir($usrDir) && !is_link($usrDir)) {
                $newDir = $usrDir . DIRECTORY_SEPARATOR . $anchorInfo['dir'];
            } else {
                $newDir = self::resolvePersistentBase('');
            }
            if ($newDir === '' || !self::ensurePrivateDir($newDir, true)) {
                return ['ok' => false, 'message' => '无法准备默认持久化目录，已取消切换。'];
            }
            self::hardenWebProtectedDir($newDir);
        }

        if ($oldDir !== '' && $oldDir !== $newDir) {
            $oldKeyFile = $oldDir . DIRECTORY_SEPARATOR . 'master-key.php';
            $newKeyFile = $newDir . DIRECTORY_SEPARATOR . 'master-key.php';
            $oldKey = self::readProtectedMasterKeyFile($oldKeyFile);
            if ($oldKey !== '') {
                if (!is_file($newKeyFile)) {
                    $keyContent = self::PHP_GUARD_PREFIX . bin2hex($oldKey) . "\n";
                    if (!self::atomicWriteFile($newKeyFile, $keyContent, 0600)) {
                        return ['ok' => false, 'message' => '迁移主密钥至目标私有目录失败，已中止切换。'];
                    }
                } else {
                    $existingNewKey = self::readProtectedMasterKeyFile($newKeyFile);
                    if ($existingNewKey !== '' && $existingNewKey !== $oldKey) {
                        self::recordKeyringEntry($newDir, bin2hex($oldKey), '');
                    }
                }
                self::recordKeyringEntry($newDir, bin2hex($oldKey), '');
            }
            $oldRing = self::readKeyringFile($oldDir);
            foreach ($oldRing['keys'] as $kh) {
                self::recordKeyringEntry($newDir, $kh, '');
            }
            foreach ($oldRing['legacyCfgHashes'] as $ch) {
                self::recordKeyringEntry($newDir, '', $ch);
            }
        }

        if (!self::persistCustomPrivateDirAnchor($newClean)) {
            return ['ok' => false, 'message' => '更新私有目录锚点文件失败，已中止切换。'];
        }

        return ['ok' => true, 'message' => 'ok'];
    }

    public static function isAbsolutePath(string $path): bool
    {
        if ($path === '') {
            return false;
        }
        if ($path[0] === '/') {
            return true;
        }

        return preg_match('/^[A-Za-z]:[\\\\\/]/', $path) === 1;
    }

    /**
     * @return array{dir: string, custom: string}
     */
    private static function readAnchorInfo(): array
    {
        $usrDir = self::siteRootDir() . DIRECTORY_SEPARATOR . 'usr';
        if (!is_dir($usrDir) || is_link($usrDir)) {
            return ['dir' => '', 'custom' => ''];
        }
        $anchor = self::readProtectedJsonFile($usrDir . DIRECTORY_SEPARATOR . '.securitykit-anchor.php');
        if (!is_array($anchor)) {
            return ['dir' => '', 'custom' => ''];
        }
        $dir = isset($anchor['dir']) && is_string($anchor['dir']) ? basename(self::trim($anchor['dir'])) : '';
        $custom = isset($anchor['custom']) && is_string($anchor['custom']) ? self::trim($anchor['custom']) : '';

        return [
            'dir' => preg_match('/^securitykit-[a-f0-9]{16,32}$/', $dir) === 1 ? $dir : '',
            'custom' => $custom
        ];
    }

    private static function resolvePersistentBase(?string $customDir = null): string
    {
        $envDir = getenv('SECURITYKIT_PRIVATE_DIR');
        if (
            is_string($envDir)
            && self::trim($envDir) !== ''
            && self::isAbsolutePath(self::trim($envDir))
            && !is_link(self::trim($envDir))
        ) {
            $cand = rtrim(self::trim($envDir), '/\\');
            if (self::ensurePrivateDir($cand, true)) {
                return $cand;
            }
        }
        if (
            $customDir !== null
            && self::trim($customDir) !== ''
            && self::isAbsolutePath(self::trim($customDir))
            && !is_link(self::trim($customDir))
        ) {
            $cand = rtrim(self::trim($customDir), '/\\');
            if (self::ensurePrivateDir($cand, true)) {
                return $cand;
            }
        }

        $usrDir = self::siteRootDir() . DIRECTORY_SEPARATOR . 'usr';
        if (!is_dir($usrDir) || is_link($usrDir)) {
            return '';
        }
        $anchorPath = $usrDir . DIRECTORY_SEPARATOR . '.securitykit-anchor.php';
        $anchorInfo = self::readAnchorInfo();
        if ($anchorInfo['custom'] !== '' && self::isAbsolutePath($anchorInfo['custom'])) {
            $cPath = rtrim($anchorInfo['custom'], '/\\');
            if (!is_link($cPath) && self::ensurePrivateDir($cPath, true)) {
                return $cPath;
            }
            self::recordDegradation(
                'persistent_dir',
                'Configured custom anchor directory is inaccessible for current user.'
            );

            return '';
        }
        if ($anchorInfo['dir'] !== '') {
            $full = $usrDir . DIRECTORY_SEPARATOR . $anchorInfo['dir'];
            if (self::ensurePrivateDir($full, true)) {
                return $full;
            }
            self::recordDegradation('persistent_dir', 'Anchored persistent directory is owned by another OS user.');

            return '';
        }
        if (is_file($anchorPath) || is_link($anchorPath)) {
            self::recordDegradation(
                'persistent_dir',
                'Existing anchor file cannot be read or parsed; refusing to overwrite.'
            );

            return '';
        }

        if (!is_writable($usrDir)) {
            return '';
        }

        // Cross-process exclusive lock prevents concurrent first-run requests from generating divergent master keys.
        $lockPath = $usrDir . DIRECTORY_SEPARATOR . '.securitykit-anchor.lock';
        $fp = !is_link($lockPath) ? @fopen($lockPath, 'c+') : false;
        if (is_resource($fp)) {
            self::preserveParentOwnershipIfRoot($lockPath, $usrDir);
            @flock($fp, LOCK_EX);
        }
        try {
            $recheck = self::readAnchorInfo();
            if ($recheck['custom'] !== '' && self::isAbsolutePath($recheck['custom'])) {
                $cPath = rtrim($recheck['custom'], '/\\');
                if (!is_link($cPath) && self::ensurePrivateDir($cPath, true)) {
                    return $cPath;
                }
                self::recordDegradation(
                    'persistent_dir',
                    'Configured custom anchor directory is inaccessible for current user.'
                );

                return '';
            }
            if ($recheck['dir'] !== '') {
                $full = $usrDir . DIRECTORY_SEPARATOR . $recheck['dir'];
                if (self::ensurePrivateDir($full, true)) {
                    return $full;
                }
                self::recordDegradation('persistent_dir', 'Anchored persistent directory is owned by another OS user.');

                return '';
            }
            if (is_file($anchorPath) || is_link($anchorPath)) {
                self::recordDegradation(
                    'persistent_dir',
                    'Existing anchor file cannot be read or parsed; refusing to overwrite.'
                );

                return '';
            }
            $dirName = 'securitykit-' . self::randomHex(12);
            $full = $usrDir . DIRECTORY_SEPARATOR . $dirName;
            if (!self::ensurePrivateDir($full, true)) {
                return '';
            }
            if (!self::writeProtectedJsonFile($anchorPath, ['dir' => $dirName, 'custom' => ''], 0600)) {
                return '';
            }

            return $full;
        } finally {
            if (is_resource($fp)) {
                @flock($fp, LOCK_UN);
                @fclose($fp);
            }
        }
    }

    private static function hardenWebProtectedDir(string $dir): void
    {
        if (is_link($dir) || !is_dir($dir)) {
            return;
        }
        $marker = $dir . DIRECTORY_SEPARATOR . '.securitykit-dir';
        if (!is_file($marker) && !is_link($marker)) {
            @file_put_contents($marker, "securitykit-private\n", LOCK_EX);
            @chmod($marker, 0600);
            self::preserveParentOwnershipIfRoot($marker, $dir);
        }
        $ht = $dir . DIRECTORY_SEPARATOR . '.htaccess';
        if (!is_file($ht) && !is_link($ht)) {
            $rules =
                "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n"
                . "<IfModule !mod_authz_core.c>\n    Deny from all\n</IfModule>\n";
            @file_put_contents($ht, $rules, LOCK_EX);
            @chmod($ht, 0644);
            self::preserveParentOwnershipIfRoot($ht, $dir);
        }
        $idx = $dir . DIRECTORY_SEPARATOR . 'index.php';
        if (!is_file($idx) && !is_link($idx)) {
            @file_put_contents($idx, self::PHP_GUARD_PREFIX, LOCK_EX);
            @chmod($idx, 0644);
            self::preserveParentOwnershipIfRoot($idx, $dir);
        }
    }

    public static function siteRootDir(): string
    {
        if (self::$rootDirOverride !== null) {
            return self::$rootDirOverride;
        }
        if (defined('__TYPECHO_ROOT_DIR__')) {
            $root = constant('__TYPECHO_ROOT_DIR__');

            return is_string($root) ? rtrim($root, '/\\') : dirname(__DIR__, 4);
        }

        // <root>/usr/plugins/SecurityKit/Service -> 4 levels up is site root.
        return dirname(__DIR__, 4);
    }

    /**
     * Returns an isolated, non-symlink, owner-only (0700) directory outside the web root.
     * Keyed strictly by the canonical plugin directory so auto_prepend_file and CMS phases
     * always resolve the exact same private directory even before __TYPECHO_ROOT_DIR__ is defined.
     */
    public static function privateDir(string $sub = ''): string
    {
        if (self::$baseDirOverride !== null) {
            $base = self::$baseDirOverride;
        } else {
            $pluginDir = realpath(dirname(__DIR__));
            $anchor = is_string($pluginDir) ? $pluginDir : dirname(__DIR__);
            $siteId = substr(hash('sha256', $anchor), 0, 20);
            $uidSuffix = function_exists('posix_geteuid') ? (string) posix_geteuid() : 'u0';
            $base = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'typecho-sk-' . $uidSuffix . '-' . $siteId;
        }

        $target = $sub === '' ? $base : $base . DIRECTORY_SEPARATOR . trim($sub, '/\\');
        if (!self::ensurePrivateDir($base)) {
            return '';
        }
        if ($target !== $base && !self::ensurePrivateDir($target)) {
            return '';
        }

        return $target;
    }

    private static function preserveParentOwnershipIfRoot(string $path, ?string $referencePath = null): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('posix_geteuid') || posix_geteuid() !== 0) {
            return;
        }
        if (is_link($path)) {
            return;
        }
        $ref = $referencePath !== null && file_exists($referencePath) && !is_link($referencePath)
            ? $referencePath
            : dirname($path);
        $uid = @fileowner($ref);
        $gid = @filegroup($ref);
        if (is_int($uid) && $uid > 0) {
            @chown($path, $uid);
        }
        if (is_int($gid) && $gid >= 0) {
            @chgrp($path, $gid);
        }
    }

    private static function ensurePrivateDir(string $dir, bool $allowRootOnForeignOwned = false): bool
    {
        if (is_link($dir)) {
            return false;
        }
        $wasExisting = is_dir($dir);
        if (!$wasExisting) {
            if (!@mkdir($dir, 0700, true) && !is_dir($dir)) {
                return false;
            }
        }
        if (is_link($dir)) {
            return false;
        }
        $real = realpath($dir);
        if ($real === false) {
            return false;
        }
        // Refuse to chmod or drop .htaccess into an existing non-empty directory that doesn't belong to SecurityKit.
        if ($wasExisting && !self::isOwnedOrEmptyPrivateDir($real)) {
            return false;
        }
        if (DIRECTORY_SEPARATOR === '/') {
            if (!$wasExisting && $allowRootOnForeignOwned) {
                self::preserveParentOwnershipIfRoot($real, dirname($real));
            }
            if (function_exists('posix_geteuid')) {
                $euid = posix_geteuid();
                $owner = @fileowner($real);
                if (is_int($owner) && $owner !== $euid && !($allowRootOnForeignOwned && $euid === 0)) {
                    return false;
                }
            }
            $perms = @fileperms($real);
            if (!is_int($perms) || ($perms & 0077) !== 0) {
                @chmod($real, 0700);
                clearstatcache(true, $real);
                $perms = @fileperms($real);
                if (!is_int($perms) || ($perms & 0077) !== 0) {
                    // On non-POSIX or restricted filesystems still allow if owned and writable only when not world-writable.
                    if (!is_int($perms) || ($perms & 0002) !== 0) {
                        return false;
                    }
                }
            }
        }

        return is_writable($real);
    }

    public static function atomicWriteFile(string $path, string $content, int $mode = 0600): bool
    {
        $dir = dirname($path);
        if (!is_dir($dir) || is_link($dir) || is_link($path)) {
            return false;
        }
        $tmp = $dir . DIRECTORY_SEPARATOR . '.tmp-' . basename($path) . '-' . self::randomHex(6);
        $written = @file_put_contents($tmp, $content, LOCK_EX);
        if (!is_int($written) || $written !== strlen($content)) {
            @unlink($tmp);

            return false;
        }
        @chmod($tmp, $mode);
        $ref = file_exists($path) && !is_link($path) ? $path : $dir;
        self::preserveParentOwnershipIfRoot($tmp, $ref);
        clearstatcache(true, $tmp);
        if (!@rename($tmp, $path)) {
            @unlink($tmp);

            return false;
        }
        clearstatcache(true, $path);

        return true;
    }

    private static function isOwnedOrEmptyPrivateDir(string $dir): bool
    {
        $norm = rtrim(str_replace('\\', '/', $dir), '/');
        $sysTmpReal = realpath(sys_get_temp_dir());
        $sysTmp = is_string($sysTmpReal) ? rtrim(str_replace('\\', '/', $sysTmpReal), '/') : '';
        $forbiddenSystem = [
            '/tmp',
            '/var',
            '/var/tmp',
            '/etc',
            '/usr',
            '/bin',
            '/sbin',
            '/lib',
            '/lib64',
            '/home',
            '/root',
            '/dev',
            '/dev/shm',
            '/run',
            '/opt',
            '/srv'
        ];
        if ($norm === '' || $sysTmp !== '' && $norm === $sysTmp || in_array($norm, $forbiddenSystem, true)) {
            return false;
        }
        $baseOverrideReal = self::$baseDirOverride !== null ? realpath(self::$baseDirOverride) : false;
        if (is_string($baseOverrideReal) && ($dir === $baseOverrideReal || dirname($dir) === $baseOverrideReal)) {
            return true;
        }
        $persistentOverrideReal = self::$persistentDirOverride !== null
            ? realpath(self::$persistentDirOverride)
            : false;
        if (
            is_string($persistentOverrideReal)
            && ($dir === $persistentOverrideReal || dirname($dir) === $persistentOverrideReal)
        ) {
            return true;
        }
        $base = basename($dir);
        if (
            preg_match('/^securitykit-[a-f0-9]{24}$/', $base) === 1
            || preg_match('/^typecho-sk-[A-Za-z0-9_]+-[a-f0-9]{20}$/', $base) === 1
        ) {
            return true;
        }
        if ($base === 'rl' && self::isOwnedOrEmptyPrivateDir(dirname($dir))) {
            return true;
        }
        foreach (['.securitykit-dir', 'master-key.php', 'prepend-snapshot.php', 'keyring.php'] as $marker) {
            if (is_file($dir . DIRECTORY_SEPARATOR . $marker)) {
                return true;
            }
        }
        $entries = @scandir($dir);
        if (!is_array($entries)) {
            return false;
        }
        foreach ($entries as $entry) {
            if ($entry !== '.' && $entry !== '..') {
                return false;
            }
        }

        return true;
    }

    /**
     * @return array{keys: array<int, string>, legacyCfgHashes: array<int, string>}
     */
    private static function readKeyringFile(string $dir): array
    {
        $raw = self::readProtectedJsonFile($dir . DIRECTORY_SEPARATOR . 'keyring.php');
        $keys = [];
        $legacy = [];
        if (is_array($raw)) {
            if (is_array($raw['keys'] ?? null)) {
                foreach ($raw['keys'] as $kh) {
                    if (is_string($kh) && preg_match('/^[a-f0-9]{64}$/i', $kh) === 1) {
                        $keys[] = strtolower($kh);
                    }
                }
            }
            if (is_array($raw['legacyCfgHashes'] ?? null)) {
                foreach ($raw['legacyCfgHashes'] as $ch) {
                    if (is_string($ch) && preg_match('/^[a-f0-9]{64}$/i', $ch) === 1) {
                        $legacy[] = strtolower($ch);
                    }
                }
            }
        }

        return [
            'keys' => array_values(array_unique($keys)),
            'legacyCfgHashes' => array_values(array_unique($legacy))
        ];
    }

    private static function recordKeyringEntry(string $dir, string $keyHex = '', string $cfgHashHex = ''): void
    {
        if ($dir === '' || !is_dir($dir) || is_link($dir) || !is_writable($dir)) {
            return;
        }
        $ring = self::readKeyringFile($dir);
        $changed = false;
        if ($keyHex !== '' && preg_match('/^[a-f0-9]{64}$/i', $keyHex) === 1) {
            $norm = strtolower($keyHex);
            if (!in_array($norm, $ring['keys'], true)) {
                $ring['keys'][] = $norm;
                if (count($ring['keys']) > 8) {
                    $ring['keys'] = array_slice($ring['keys'], -8);
                }
                $changed = true;
            }
        }
        if ($cfgHashHex !== '' && preg_match('/^[a-f0-9]{64}$/i', $cfgHashHex) === 1) {
            $normCfg = strtolower($cfgHashHex);
            if (!in_array($normCfg, $ring['legacyCfgHashes'], true)) {
                $ring['legacyCfgHashes'][] = $normCfg;
                if (count($ring['legacyCfgHashes']) > 5) {
                    $ring['legacyCfgHashes'] = array_slice($ring['legacyCfgHashes'], -5);
                }
                $changed = true;
            }
        }
        if ($changed) {
            self::writeProtectedJsonFile($dir . DIRECTORY_SEPARATOR . 'keyring.php', $ring, 0600);
        }
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function readJsonFile(string $path, int $maxBytes = 2097152): ?array
    {
        if (!is_file($path) || is_link($path)) {
            return null;
        }
        $size = @filesize($path);
        if (!is_int($size) || $size <= 0 || $size > $maxBytes) {
            return null;
        }
        $raw = @file_get_contents($path);
        if (!is_string($raw) || $raw === '') {
            return null;
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return null;
        }

        /** @var array<string, mixed> $decoded */

        return $decoded;
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function writeProtectedJsonFile(string $path, array $data, int $mode = 0600): bool
    {
        return self::atomicWriteFile($path, self::PHP_GUARD_PREFIX . self::jsonEncode($data), $mode);
    }

    /**
     * Reads JSON stored either directly or behind PHP_GUARD_PREFIX.
     *
     * @return array<string, mixed>|null
     */
    public static function readProtectedJsonFile(string $path, int $maxBytes = 2097152): ?array
    {
        if (!is_file($path) || is_link($path)) {
            return null;
        }
        $size = @filesize($path);
        if (!is_int($size) || $size <= 0 || $size > $maxBytes) {
            return null;
        }
        $raw = @file_get_contents($path);
        if (!is_string($raw) || $raw === '') {
            return null;
        }
        if (self::startsWith($raw, '<?php')) {
            $nl = strpos($raw, "\n");
            if ($nl === false) {
                return null;
            }
            $raw = substr($raw, $nl + 1);
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return null;
        }

        /** @var array<string, mixed> $decoded */

        return $decoded;
    }

    /**
     * Unified Pre-CMS & CMS emergency bypass detector.
     * Returns 'constant' | 'config_preload' | 'rescue_file' | '' (not bypassed).
     */
    public static function bypassReason(): string
    {
        if (defined('__SECURITYKIT_BYPASS__') && constant('__SECURITYKIT_BYPASS__') === true) {
            return 'constant';
        }

        // Pre-CMS auto_prepend_file runs before config.inc.php is included; inspect statically without require().
        if (!defined('__TYPECHO_ROOT_DIR__')) {
            $cfgPath = self::siteRootDir() . DIRECTORY_SEPARATOR . 'config.inc.php';
            if (is_file($cfgPath) && !is_link($cfgPath) && is_readable($cfgPath)) {
                $code = (string) @file_get_contents($cfgPath, false, null, 0, 131072);
                if (self::hasActiveBypassDefine($code)) {
                    return 'config_preload';
                }
            }
        }

        $candidates = [];
        $candidates[] = self::siteRootDir() . DIRECTORY_SEPARATOR . '.securitykit-bypass';
        $pDir = self::persistentPrivateDir();
        if ($pDir !== '') {
            $candidates[] = $pDir . DIRECTORY_SEPARATOR . '.bypass';
        }
        $tDir = self::privateDir();
        if ($tDir !== '' && $tDir !== $pDir) {
            $candidates[] = $tDir . DIRECTORY_SEPARATOR . '.bypass';
        }

        $now = time();
        foreach ($candidates as $file) {
            if (!is_file($file) || is_link($file)) {
                continue;
            }
            $raw = self::trim((string) @file_get_contents($file, false, null, 0, 64));
            if ($raw !== '' && ctype_digit($raw)) {
                $exp = (int) $raw;
                if ($exp >= 1000000000 && $exp < $now) {
                    @unlink($file);
                    continue;
                }
            }

            return 'rescue_file';
        }

        return '';
    }

    public static function isBypassed(): bool
    {
        return self::bypassReason() !== '';
    }

    /**
     * Context-aware lexical check for TOP-LEVEL active bypass declarations:
     *   define('__SECURITYKIT_BYPASS__', true);   (optional trailing comma, \define, (true))
     *   const __SECURITYKIT_BYPASS__ = true;
     * Ignores comments, strings, conditional/function blocks ({ ... }), and member calls (->, ?->, ::).
     */
    public static function hasActiveBypassDefine(string $phpSource): bool
    {
        if (strpos($phpSource, '__SECURITYKIT_BYPASS__') === false) {
            return false;
        }
        $fqConst = 'T_NAME_' . 'FULLY_QUALIFIED';
        $nsConst = 'T_NULLSAFE_' . 'OBJECT_OPERATOR';
        $tFullyQualified = defined($fqConst) ? (int) constant($fqConst) : -1;
        $tNullsafe = defined($nsConst) ? (int) constant($nsConst) : -1;
        $tokens = @token_get_all($phpSource);
        $sig = [];
        foreach ($tokens as $tk) {
            if (is_array($tk)) {
                if ($tk[0] === T_WHITESPACE || $tk[0] === T_COMMENT || $tk[0] === T_DOC_COMMENT) {
                    continue;
                }
                $sig[] = [$tk[0], $tk[1]];
            } else {
                $sig[] = [0, $tk];
            }
        }
        $n = count($sig);
        $braceDepth = 0;
        for ($i = 0; $i < $n; $i++) {
            $tokId = $sig[$i][0];
            $tokText = $sig[$i][1];
            if ($tokText === '{' || $tokId === T_CURLY_OPEN || $tokId === T_DOLLAR_OPEN_CURLY_BRACES) {
                $braceDepth++;
                continue;
            }
            if ($tokText === '}') {
                $braceDepth = max(0, $braceDepth - 1);
                continue;
            }
            if ($braceDepth !== 0) {
                continue;
            }

            // Support top-level: const __SECURITYKIT_BYPASS__ = true;
            if (
                $tokId === T_CONST
                && ($i + 4) < $n
                && $sig[$i + 1][0] === T_STRING
                && $sig[$i + 1][1] === '__SECURITYKIT_BYPASS__'
                && $sig[$i + 2][1] === '='
                && $sig[$i + 3][0] === T_STRING
                && strtolower($sig[$i + 3][1]) === 'true'
                && $sig[$i + 4][1] === ';'
            ) {
                return true;
            }

            // Support top-level: define('__SECURITYKIT_BYPASS__', true); or \define(..., (true),)
            $isDefineTok =
                $tokId === T_STRING && strtolower($tokText) === 'define'
                || $tokId === $tFullyQualified && strtolower($tokText) === '\\define';
            if (!$isDefineTok) {
                continue;
            }
            $prevId = $i > 0 ? $sig[$i - 1][0] : 0;
            if (
                $prevId === T_OBJECT_OPERATOR
                || $prevId === T_DOUBLE_COLON
                || $prevId === T_FUNCTION
                || $tNullsafe !== -1 && $prevId === $tNullsafe
            ) {
                continue;
            }
            if (($i + 5) >= $n || $sig[$i + 1][1] !== '(' || $sig[$i + 2][0] !== T_CONSTANT_ENCAPSED_STRING) {
                continue;
            }
            $lit = $sig[$i + 2][1];
            if (strlen($lit) < 2) {
                continue;
            }
            $constName = substr($lit, 1, -1);
            if ($constName !== '__SECURITYKIT_BYPASS__' || $sig[$i + 3][1] !== ',') {
                continue;
            }
            $valIdx = $i + 4;
            $openParens = 0;
            while ($valIdx < $n && $sig[$valIdx][1] === '(') {
                $openParens++;
                $valIdx++;
            }
            if ($valIdx >= $n || $sig[$valIdx][0] !== T_STRING || strtolower($sig[$valIdx][1]) !== 'true') {
                continue;
            }
            $afterIdx = $valIdx + 1;
            while ($openParens > 0 && $afterIdx < $n && $sig[$afterIdx][1] === ')') {
                $openParens--;
                $afterIdx++;
            }
            if ($openParens !== 0) {
                continue;
            }
            if ($afterIdx < $n && $sig[$afterIdx][1] === ',') {
                $afterIdx++;
            }
            if ($afterIdx < $n && $sig[$afterIdx][1] === ')') {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns primary independent 32-byte key + ordered historical & legacy verification candidates.
     * Primary key NEVER hashes config.inc.php so normal maintenance / bypass toggling never breaks 2FA!
     *
     * @return array{primary: string, source: string, candidates: array<int, array{source: string, key: string}>}
     */
    public static function masterKeyRing(?string $customDir = null): array
    {
        $candidates = [];
        $primary = '';
        $source = 'unavailable';

        if (defined('__SECURITYKIT_SECRET_KEY__')) {
            $constVal = constant('__SECURITYKIT_SECRET_KEY__');
            if (is_string($constVal) && strlen($constVal) >= 16) {
                $bin = hash('sha256', $constVal, true);
                $primary = $bin;
                $source = 'constant';
                $candidates[] = ['source' => 'constant', 'key' => $bin];
            }
        }

        $pDir = self::persistentPrivateDir('', $customDir);
        $anchorInfo = self::readAnchorInfo();
        $usrDir = self::siteRootDir() . DIRECTORY_SEPARATOR . 'usr';
        $defaultAnchorDir = $anchorInfo['dir'] !== '' && is_dir($usrDir) && !is_link($usrDir)
            ? $usrDir . DIRECTORY_SEPARATOR . $anchorInfo['dir']
            : '';

        if ($pDir !== '') {
            $pKeyFile = $pDir . DIRECTORY_SEPARATOR . 'master-key.php';
            $pKey = self::getOrCreateProtectedKeyFile($pKeyFile);
            if ($pKey !== '') {
                if ($primary === '') {
                    $primary = $pKey;
                    $source = self::$persistentDirDegraded ? 'temp_file' : 'persistent_file';
                }
                $candidates[] = [
                    'source' => self::$persistentDirDegraded ? 'temp_file' : 'persistent_file',
                    'key' => $pKey
                ];
                self::recordKeyringEntry($pDir, bin2hex($pKey), '');
            }
        }

        // Include historical keys persisted in keyring.php and default anchor dir (survives customPrivateDir / degradation).
        $ringDirs = array_values(array_unique(array_filter([
            $pDir,
            $defaultAnchorDir
        ], static function (string $d): bool {
            return $d !== '';
        })));
        foreach ($ringDirs as $rDir) {
            $kr = self::readKeyringFile($rDir);
            foreach ($kr['keys'] as $kh) {
                $bin = hex2bin($kh);
                if (is_string($bin) && strlen($bin) === 32) {
                    $candidates[] = ['source' => 'keyring_history', 'key' => $bin];
                }
            }
            if ($rDir !== $pDir) {
                $dKey = self::readProtectedMasterKeyFile($rDir . DIRECTORY_SEPARATOR . 'master-key.php');
                if ($dKey !== '') {
                    $candidates[] = ['source' => 'anchor_dir_key', 'key' => $dKey];
                }
            }
        }

        // Include temporary fallback directory keys (both new master-key.php and legacy master.key).
        $tDir = self::privateDir();
        if ($tDir !== '' && $tDir !== $pDir) {
            $tmpNew = $tDir . DIRECTORY_SEPARATOR . 'master-key.php';
            if (is_file($tmpNew) && !is_link($tmpNew)) {
                $tn = self::readProtectedMasterKeyFile($tmpNew);
                if ($tn !== '') {
                    $candidates[] = ['source' => 'temp_file', 'key' => $tn];
                }
            }
            $legacyTmp = $tDir . DIRECTORY_SEPARATOR . 'master.key';
            if (is_file($legacyTmp) && !is_link($legacyTmp)) {
                $tk = self::readMasterKeyFile($legacyTmp);
                if ($tk !== '') {
                    if ($primary === '') {
                        $primary = $tk;
                        $source = 'temp_file';
                    }
                    $candidates[] = ['source' => 'temp_file', 'key' => $tk];
                }
            }
        }

        // Persist and load legacy v1.0.0 config.inc.php hashes for read-only verification / recovery-code survival.
        foreach ($ringDirs as $rDir) {
            $kr = self::readKeyringFile($rDir);
            foreach ($kr['legacyCfgHashes'] as $ch) {
                $bin = hex2bin($ch);
                if (is_string($bin) && strlen($bin) === 32) {
                    $candidates[] = ['source' => 'legacy_config_hash', 'key' => $bin];
                }
            }
        }
        $configPath = self::siteRootDir() . DIRECTORY_SEPARATOR . 'config.inc.php';
        if (is_file($configPath) && !is_link($configPath) && is_readable($configPath)) {
            $cfgHash = @hash_file('sha256', $configPath, true);
            if (is_string($cfgHash) && strlen($cfgHash) === 32) {
                $candidates[] = ['source' => 'legacy_config_hash', 'key' => $cfgHash];
                foreach ($ringDirs as $rDir) {
                    self::recordKeyringEntry($rDir, '', bin2hex($cfgHash));
                }
            }
        }

        // Deduplicate by binary key bytes preserving order.
        $seen = [];
        $dedup = [];
        foreach ($candidates as $cand) {
            $hex = bin2hex($cand['key']);
            if (isset($seen[$hex])) {
                continue;
            }
            $seen[$hex] = true;
            $dedup[] = $cand;
        }

        return [
            'primary' => $primary,
            'source' => $source,
            'candidates' => $dedup
        ];
    }

    /**
     * Backward-compatible accessor returning the primary persistent 32-byte key.
     */
    public static function fileMasterKey(): string
    {
        return self::masterKeyRing()['primary'];
    }

    private static function getOrCreateProtectedKeyFile(string $keyFile): string
    {
        if (is_file($keyFile) || is_link($keyFile)) {
            return self::readProtectedMasterKeyFile($keyFile);
        }

        $hex = self::randomHex(32);
        $content = self::PHP_GUARD_PREFIX . $hex . "\n";
        $tmp = $keyFile . '.tmp.' . self::randomHex(6);
        $fp = @fopen($tmp, 'xb');
        if (!is_resource($fp)) {
            clearstatcache(true, $keyFile);

            return self::readProtectedMasterKeyFile($keyFile);
        }
        $written = @fwrite($fp, $content);
        $flushed = @fflush($fp);
        @fclose($fp);
        if ($written !== strlen($content) || !$flushed) {
            @unlink($tmp);

            return '';
        }
        @chmod($tmp, 0600);
        self::preserveParentOwnershipIfRoot($tmp, dirname($keyFile));
        clearstatcache(true, $tmp);
        if (self::readProtectedMasterKeyFile($tmp) === '') {
            @unlink($tmp);

            return '';
        }

        // Publish exclusively so concurrent creators never overwrite an existing key file.
        if (!@link($tmp, $keyFile)) {
            clearstatcache(true, $keyFile);
            if (!is_file($keyFile) && !is_link($keyFile)) {
                @rename($tmp, $keyFile);
            }
        }
        @unlink($tmp);
        clearstatcache(true, $keyFile);

        return self::readProtectedMasterKeyFile($keyFile);
    }

    private static function readProtectedMasterKeyFile(string $keyFile): string
    {
        if (!is_file($keyFile) || is_link($keyFile)) {
            return '';
        }
        $raw = (string) @file_get_contents($keyFile);
        if (self::startsWith($raw, '<?php')) {
            $nl = strpos($raw, "\n");
            if ($nl === false) {
                return '';
            }
            $raw = substr($raw, $nl + 1);
        }
        $hex = self::trim($raw);
        if (preg_match('/^[a-f0-9]{64}$/i', $hex) === 1) {
            $bin = hex2bin($hex);
            if (is_string($bin) && strlen($bin) === 32) {
                return $bin;
            }
        }

        // File exists but is unreadable or corrupt: never silently overwrite!
        return '';
    }

    private static function readMasterKeyFile(string $keyFile): string
    {
        if (!is_file($keyFile) || is_link($keyFile)) {
            return '';
        }
        $hex = self::trim((string) @file_get_contents($keyFile));
        if (preg_match('/^[a-f0-9]{64}$/i', $hex) === 1) {
            $bin = hex2bin($hex);
            if (is_string($bin) && strlen($bin) === 32) {
                return $bin;
            }
        }

        // File exists but is unreadable or corrupt: never silently overwrite and break existing 2FA secrets.
        return '';
    }

    /**
     * Derive a domain-separated 32-byte key from primary persistent master key and canonical site secret.
     */
    public static function deriveKey(string $purpose, ?Options $options = null): string
    {
        $candidates = self::deriveKeyCandidates($purpose, $options);

        return count($candidates) > 0 ? $candidates[0]['key'] : '';
    }

    /**
     * Fail-closed key derivation strictly using the primary persistent master key (never legacy_config_hash or DB secret).
     */
    public static function derivePrimaryKey(string $purpose, ?Options $options = null): string
    {
        $ring = self::masterKeyRing();
        if ($ring['primary'] === '') {
            return '';
        }
        $siteSecret = self::resolveSiteSecret($options);

        return hash_hmac('sha256', 'securitykit|' . $purpose . '|' . $siteSecret, $ring['primary'], true);
    }

    /**
     * Returns ordered derived keys (primary first, legacy candidates after) for seamless verification/migration.
     *
     * @return array<int, array{source: string, key: string}>
     */
    public static function deriveKeyCandidates(string $purpose, ?Options $options = null): array
    {
        $ring = self::masterKeyRing();
        $siteSecret = self::resolveSiteSecret($options);

        $out = [];
        foreach ($ring['candidates'] as $cand) {
            $out[] = [
                'source' => $cand['source'],
                'key' => hash_hmac('sha256', 'securitykit|' . $purpose . '|' . $siteSecret, $cand['key'], true)
            ];
        }

        return $out;
    }

    private static function resolveSiteSecret(?Options $options = null): string
    {
        if ($options !== null) {
            try {
                $raw = $options->secret;
                if (is_string($raw)) {
                    return $raw;
                }
            } catch (\Throwable $e) {
                return '';
            }
        }
        if (!defined('__TYPECHO_ROOT_DIR__')) {
            return '';
        }
        try {
            $dbInstance = Db::get();
            $row = $dbInstance->fetchRow(
                $dbInstance
                    ->select('value')
                    ->from('table.options')
                    ->where('name = ?', 'secret')
                    ->where('user = ?', 0)
                    ->limit(1)
            );
            if (is_array($row) && isset($row['value']) && is_string($row['value'])) {
                return $row['value'];
            }
        } catch (\Throwable $e) {
            try {
                $raw = Options::alloc()->secret;
                if (is_string($raw)) {
                    return $raw;
                }
            } catch (\Throwable $e2) {
                return '';
            }
        }

        return '';
    }

    /**
     * Trusted canonical site URL immune to Host-header poisoning under __TYPECHO_DYNAMIC_SITE_URL__.
     */
    public static function trustedSiteUrl(?Options $options = null, ?Db $db = null): string
    {
        if (defined('__TYPECHO_SITE_URL__')) {
            $constUrl = constant('__TYPECHO_SITE_URL__');
            if (is_string($constUrl) && self::trim($constUrl) !== '') {
                return rtrim(self::trim($constUrl), '/');
            }
        }

        try {
            $dbInstance = $db ?? Db::get();
            $row = $dbInstance->fetchRow(
                $dbInstance
                    ->select('value')
                    ->from('table.options')
                    ->where('name = ?', 'siteUrl')
                    ->where('user = ?', 0)
                    ->limit(1)
            );
            if (is_array($row) && isset($row['value']) && is_string($row['value'])) {
                $val = rtrim(self::trim($row['value']), '/');
                if ($val !== '') {
                    return $val;
                }
            }
        } catch (\Throwable $e) {
            if (defined('__TYPECHO_DYNAMIC_SITE_URL__') && (bool) constant('__TYPECHO_DYNAMIC_SITE_URL__')) {
                return '';
            }
        }

        if (defined('__TYPECHO_DYNAMIC_SITE_URL__') && (bool) constant('__TYPECHO_DYNAMIC_SITE_URL__')) {
            return '';
        }

        if ($options !== null) {
            try {
                $val = $options->siteUrl;
                if (is_string($val) && self::trim($val) !== '') {
                    return rtrim(self::trim($val), '/');
                }
            } catch (\Throwable $e) {
                return '';
            }
        }

        return '';
    }

    public static function cookiePath(?Options $options = null, ?Db $db = null): string
    {
        $siteUrl = self::trustedSiteUrl($options, $db);
        if ($siteUrl === '') {
            return '/';
        }
        $path = parse_url($siteUrl, PHP_URL_PATH);
        if (!is_string($path) || $path === '' || $path === '/') {
            return '/';
        }

        return '/' . trim($path, '/') . '/';
    }

    /**
     * Detects HTTPS directly or via trusted reverse-proxy headers (Cloudflare / configured trustedProxies).
     * Never trusts X-Forwarded-Proto or CF-Visitor from untrusted direct peers.
     *
     * @param array<string, mixed>|null $server
     * @param array<string, mixed>|null $config
     */
    public static function isHttps(?array $server = null, ?array $config = null): bool
    {
        $srv = $server ?? $_SERVER;
        if (isset($srv['HTTPS']) && is_string($srv['HTTPS'])) {
            $https = strtolower(self::trim($srv['HTTPS']));
            if ($https !== '' && $https !== 'off' && $https !== '0') {
                return true;
            }
        }
        if (isset($srv['SERVER_PORT']) && (int) $srv['SERVER_PORT'] === 443) {
            return true;
        }

        if ($config !== null && class_exists(IpResolver::class)) {
            $rawRemote = isset($srv['REMOTE_ADDR']) && is_string($srv['REMOTE_ADDR']) ? $srv['REMOTE_ADDR'] : '';
            $remote = IpResolver::normalizeIp($rawRemote);
            if ($remote !== null) {
                $trustCf = (string) ($config['trustCloudflare'] ?? '0') === '1';
                if ($trustCf && IpResolver::matchesAnyCidr($remote, IpResolver::CLOUDFLARE_CIDRS)) {
                    if (isset($srv['HTTP_CF_VISITOR']) && is_string($srv['HTTP_CF_VISITOR'])) {
                        $visitor = json_decode($srv['HTTP_CF_VISITOR'], true);
                        if (is_array($visitor) && strtolower((string) ($visitor['scheme'] ?? '')) === 'https') {
                            return true;
                        }
                    }
                    if (isset($srv['HTTP_X_FORWARDED_PROTO']) && is_string($srv['HTTP_X_FORWARDED_PROTO'])) {
                        $proto = strtolower(self::trim(explode(',', $srv['HTTP_X_FORWARDED_PROTO'])[0]));
                        if ($proto === 'https') {
                            return true;
                        }
                    }
                }
                $rawProxies = $config['trustedProxies'] ?? '';
                $proxies = is_array($rawProxies)
                    ? array_values(array_filter($rawProxies, 'is_string'))
                    : (is_string($rawProxies) ? IpResolver::parseCidrs($rawProxies) : []);
                if (count($proxies) > 0 && IpResolver::matchesAnyCidr($remote, $proxies)) {
                    if (isset($srv['HTTP_X_FORWARDED_PROTO']) && is_string($srv['HTTP_X_FORWARDED_PROTO'])) {
                        $proto = strtolower(self::trim(explode(',', $srv['HTTP_X_FORWARDED_PROTO'])[0]));
                        if ($proto === 'https') {
                            return true;
                        }
                    }
                }
            }
        }

        return false;
    }

    /**
     * @param 'Lax'|'Strict'|'None'|'lax'|'strict'|'none' $sameSite
     */
    public static function setCookie(
        string $name,
        string $value,
        int $expires,
        string $path = '/',
        bool $httpOnly = true,
        string $sameSite = 'Lax',
        bool $secure = false
    ): void {
        if (PHP_SAPI === 'cli' || headers_sent()) {
            return;
        }
        $safeSameSite = in_array($sameSite, ['Lax', 'Strict', 'None', 'lax', 'strict', 'none'], true)
            ? $sameSite
            : 'Lax';
        setcookie($name, $value, [
            'expires' => $expires,
            'path' => $path !== '' ? $path : '/',
            'domain' => '',
            'secure' => $secure,
            'httponly' => $httpOnly,
            'samesite' => $safeSameSite
        ]);
    }

    public static function deleteCookie(string $name, string $path = '/', bool $secure = false): void
    {
        self::setCookie($name, '', time() - 3600, $path, true, 'Lax', $secure);
    }

    public static function sanitizeUri(string $uri, int $maxLength = 255): string
    {
        $clean = str_replace(["\r", "\n", "\0"], '', $uri);

        return self::truncateBytes($clean, $maxLength);
    }

    public static function buildStatusLine(int $status): string
    {
        switch ($status) {
            case 400:
                return 'HTTP/1.1 400 Bad Request';
            case 403:
                return 'HTTP/1.1 403 Forbidden';
            case 404:
                return 'HTTP/1.1 404 Not Found';
            case 405:
                return 'HTTP/1.1 405 Method Not Allowed';
            case 429:
                return 'HTTP/1.1 429 Too Many Requests';
            case 503:
                return 'HTTP/1.1 503 Service Unavailable';
            default:
                return 'HTTP/1.1 ' . $status . ' Error';
        }
    }

    /**
     * Safely drain removable output buffers and emit exact HTTP status (including 429).
     *
     * @param array<string, string> $extraHeaders
     */
    public static function emitStatusAndExit(
        int $status,
        string $body,
        string $contentType = 'text/html',
        array $extraHeaders = []
    ): void {
        if (PHP_SAPI !== 'cli') {
            while (($lvl = ob_get_level()) > 0 && @ob_end_clean() && ob_get_level() < $lvl) {
                // Stop immediately if a non-removable buffer prevents level reduction.
            }
            if (class_exists('\Typecho\Response')) {
                try {
                    $resp = \Typecho\Response::getInstance();
                    $resp->setStatus($status);
                    $resp->enableAutoSendHeaders(false);
                } catch (\Throwable $e) {
                    // Ignore outside initialized Typecho context.
                }
            }
            if (!headers_sent()) {
                $statusLine = self::buildStatusLine($status);
                header($statusLine, true, $status);
                if (PHP_SAPI === 'cgi-fcgi') {
                    header('Status: ' . substr($statusLine, 9), true, $status);
                }
                header('Content-Type: ' . self::stripHeaderCrlf($contentType) . '; charset=UTF-8', true);
                foreach ($extraHeaders as $k => $v) {
                    $name = self::stripHeaderCrlf($k);
                    $val = self::stripHeaderCrlf($v);
                    if ($name !== '') {
                        header($name . ': ' . $val, true);
                    }
                }
            }
        }

        echo $body;
        exit;
    }

    /**
     * Emits an explicit redirect synced with Typecho\Response so Apache mod_php and Caddy
     * never overwrite the 302 status back to 200 during shutdown.
     */
    public static function emitRedirectAndExit(string $location, int $status = 302): void
    {
        $safeLoc = self::stripHeaderCrlf($location);
        if (PHP_SAPI !== 'cli') {
            if (class_exists('\Typecho\Response')) {
                try {
                    $resp = \Typecho\Response::getInstance();
                    $resp->setStatus($status);
                    $resp->enableAutoSendHeaders(false);
                } catch (\Throwable $e) {
                    // Ignore outside initialized Typecho context.
                }
            }
            if (!headers_sent()) {
                header('Cache-Control: no-store, no-cache, must-revalidate', true);
                header('Referrer-Policy: no-referrer', true);
                header('Location: ' . $safeLoc, true, $status);
            }
        }
        exit;
    }

    public static function renderBlockPage(int $status, string $title, string $message, string $eventId = ''): string
    {
        $safeTitle = self::escHtml($title);
        $safeMsg = self::escHtml($message);
        $safeStatus = (string) $status;
        $refHtml = '';
        if ($eventId !== '') {
            $refHtml = '<p class="ref">事件编号：<code>' . self::escHtml($eventId) . '</code></p>';
        }

        return (
            '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<title>'
            . $safeStatus
            . ' - '
            . $safeTitle
            . '</title>'
            . '<style>'
            . ':root{color-scheme:light dark}'
            . '*{box-sizing:border-box}'
            . 'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;'
            . 'padding:24px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;'
            . 'background:#f5f7fa;color:#1f2937}'
            . '.card{max-width:460px;width:100%;background:#fff;border:1px solid #e5e7eb;'
            . 'border-radius:12px;padding:32px;box-shadow:0 8px 24px rgba(15,23,42,.06)}'
            . '.code{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;'
            . 'font-weight:600;background:#eef2ff;color:#3730a3;letter-spacing:.04em}'
            . 'h1{margin:16px 0 8px;font-size:20px;line-height:1.35}'
            . 'p{margin:0 0 12px;font-size:14px;line-height:1.65;color:#4b5563}'
            . '.ref{margin-top:20px;padding-top:16px;border-top:1px solid #f3f4f6;font-size:12px;color:#6b7280}'
            . 'code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#111827}'
            . '@media(prefers-color-scheme:dark){body{background:#0f172a;color:#e5e7eb}'
            . '.card{background:#111827;border-color:#1f2937}.code{background:#1e293b;color:#93c5fd}'
            . 'p{color:#9ca3af}.ref{border-top-color:#1f2937}code{color:#e5e7eb}}'
            . '</style></head><body><main class="card">'
            . '<span class="code">HTTP '
            . $safeStatus
            . '</span>'
            . '<h1>'
            . $safeTitle
            . '</h1>'
            . '<p>'
            . $safeMsg
            . '</p>'
            . $refHtml
            . '</main></body></html>'
        );
    }

    public static function currentDriver(?Db $db = null): string
    {
        $dbInstance = $db ?? Db::get();
        $lower = strtolower($dbInstance->getAdapterName());
        if (strpos($lower, 'pgsql') !== false || strpos($lower, 'postgres') !== false) {
            return 'pgsql';
        }
        if (strpos($lower, 'sqlite') !== false) {
            return 'sqlite';
        }

        return 'mysql';
    }
}
