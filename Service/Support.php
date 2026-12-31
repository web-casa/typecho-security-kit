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
    public const PLUGIN_VERSION = '1.0.0';
    public const COOKIE_GATE = '__sk_gate';
    public const COOKIE_PENDING_2FA = '__sk_2fa';
    public const COOKIE_TRUSTED_DEVICE = '__sk_td';
    public const COOKIE_CHALLENGE_TS = '__sk_cts';

    /** @var string|null */
    private static ?string $baseDirOverride = null;

    /** @var string|null */
    private static ?string $rootDirOverride = null;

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
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT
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

    public static function setRootDirOverride(?string $dir): void
    {
        self::$rootDirOverride = $dir !== null && $dir !== '' ? rtrim($dir, '/\\') : null;
    }

    public static function siteRootDir(): string
    {
        if (self::$rootDirOverride !== null) {
            return self::$rootDirOverride;
        }
        if (defined('__TYPECHO_ROOT_DIR__')) {
            return rtrim(__TYPECHO_ROOT_DIR__, '/\\');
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

    private static function ensurePrivateDir(string $dir): bool
    {
        if (is_link($dir)) {
            return false;
        }
        if (!is_dir($dir)) {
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
        if (DIRECTORY_SEPARATOR === '/') {
            if (function_exists('posix_geteuid')) {
                $owner = @fileowner($real);
                if (is_int($owner) && $owner !== posix_geteuid()) {
                    return false;
                }
            }
            $perms = @fileperms($real);
            if (!is_int($perms) || (($perms & 0077) !== 0)) {
                @chmod($real, 0700);
                clearstatcache(true, $real);
                $perms = @fileperms($real);
                if (!is_int($perms) || (($perms & 0077) !== 0)) {
                    // On non-POSIX or restricted filesystems still allow if owned and writable only when not world-writable.
                    if (!is_int($perms) || (($perms & 0002) !== 0)) {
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
        clearstatcache(true, $tmp);
        if (!@rename($tmp, $path)) {
            @unlink($tmp);

            return false;
        }
        clearstatcache(true, $path);

        return true;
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

        return is_array($decoded) ? $decoded : null;
    }

    public static function isBypassed(): bool
    {
        if (defined('__SECURITYKIT_BYPASS__') && constant('__SECURITYKIT_BYPASS__') === true) {
            return true;
        }
        $dir = self::privateDir();
        if ($dir !== '') {
            $bypassFile = $dir . DIRECTORY_SEPARATOR . '.bypass';
            if (is_file($bypassFile) && !is_link($bypassFile)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns an independent 32-byte binary master key stored outside the database.
     * Preference order:
     *  1) Explicit __SECURITYKIT_SECRET_KEY__ constant (>= 16 chars)
     *  2) SHA-256 fingerprint of persistent site config.inc.php (survives /tmp wipes & container restarts)
     *  3) Exclusively created privateDir()/master.key (fallback for unit tests; never overwrites an existing unreadable file)
     */
    public static function fileMasterKey(): string
    {
        if (defined('__SECURITYKIT_SECRET_KEY__')) {
            $constVal = constant('__SECURITYKIT_SECRET_KEY__');
            if (is_string($constVal) && strlen($constVal) >= 16) {
                return hash('sha256', $constVal, true);
            }
        }

        $configPath = self::siteRootDir() . DIRECTORY_SEPARATOR . 'config.inc.php';
        if (is_file($configPath) && !is_link($configPath) && is_readable($configPath)) {
            $cfgHash = @hash_file('sha256', $configPath, true);
            if (is_string($cfgHash) && strlen($cfgHash) === 32) {
                return $cfgHash;
            }
        }

        $dir = self::privateDir();
        if ($dir !== '') {
            $keyFile = $dir . DIRECTORY_SEPARATOR . 'master.key';
            if (is_file($keyFile) || is_link($keyFile)) {
                return self::readMasterKeyFile($keyFile);
            }

            $hex = self::randomHex(32);
            $fp = @fopen($keyFile, 'xb');
            if (is_resource($fp)) {
                @fwrite($fp, $hex);
                @fflush($fp);
                @fclose($fp);
                @chmod($keyFile, 0600);
                clearstatcache(true, $keyFile);
                $bin = hex2bin($hex);
                if (is_string($bin) && strlen($bin) === 32) {
                    return $bin;
                }
            } else {
                clearstatcache(true, $keyFile);

                return self::readMasterKeyFile($keyFile);
            }
        }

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
     * Derive a domain-separated 32-byte key from external master key and canonical site secret.
     * Always resolves table.options(name='secret', user=0) consistently even when $options is omitted.
     */
    public static function deriveKey(string $purpose, ?Options $options = null): string
    {
        $external = self::fileMasterKey();
        $siteSecret = '';
        if ($options !== null) {
            try {
                $raw = $options->secret;
                if (is_string($raw)) {
                    $siteSecret = $raw;
                }
            } catch (\Throwable $e) {
                $siteSecret = '';
            }
        } elseif (defined('__TYPECHO_ROOT_DIR__')) {
            try {
                $dbInstance = Db::get();
                $row = $dbInstance->fetchRow(
                    $dbInstance->select('value')
                        ->from('table.options')
                        ->where('name = ?', 'secret')
                        ->where('user = ?', 0)
                        ->limit(1)
                );
                if (is_array($row) && isset($row['value']) && is_string($row['value'])) {
                    $siteSecret = $row['value'];
                }
            } catch (\Throwable $e) {
                try {
                    $raw = Options::alloc()->secret;
                    if (is_string($raw)) {
                        $siteSecret = $raw;
                    }
                } catch (\Throwable $e2) {
                    $siteSecret = '';
                }
            }
        }
        if ($external === '' && $siteSecret === '') {
            return '';
        }

        return hash_hmac('sha256', 'securitykit|' . $purpose . '|' . $siteSecret, $external !== '' ? $external : $siteSecret, true);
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
                $dbInstance->select('value')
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
            if (defined('__TYPECHO_DYNAMIC_SITE_URL__') && constant('__TYPECHO_DYNAMIC_SITE_URL__')) {
                return '';
            }
        }

        if (defined('__TYPECHO_DYNAMIC_SITE_URL__') && constant('__TYPECHO_DYNAMIC_SITE_URL__')) {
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
                $trustCf = ((string) ($config['trustCloudflare'] ?? '0') === '1');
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

    public static function renderBlockPage(
        int $status,
        string $title,
        string $message,
        string $eventId = ''
    ): string {
        $safeTitle = self::escHtml($title);
        $safeMsg = self::escHtml($message);
        $safeStatus = (string) $status;
        $refHtml = '';
        if ($eventId !== '') {
            $refHtml = '<p class="ref">事件编号：<code>' . self::escHtml($eventId) . '</code></p>';
        }

        return '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<title>' . $safeStatus . ' - ' . $safeTitle . '</title>'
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
            . '<span class="code">HTTP ' . $safeStatus . '</span>'
            . '<h1>' . $safeTitle . '</h1>'
            . '<p>' . $safeMsg . '</p>'
            . $refHtml
            . '</main></body></html>';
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
