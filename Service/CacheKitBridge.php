<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

if (!defined('__TYPECHO_ROOT_DIR__') && !defined('__SECURITYKIT_PREPEND__')) {
    exit;
}

/**
 * Zero-coupling soft-dependency bridge to CacheKit (/usr/plugins/CacheKit).
 * Works safely in both Pre-CMS auto_prepend_file mode and normal Typecho runtime.
 * Never autoloads deactivated CacheKit when DB is initialized.
 */
final class CacheKitBridge
{
    public const GROUP_RL = 'securitykit_rl';
    public const GROUP_IPLIST = 'securitykit_iplist';
    public const GROUP_LOCK = 'securitykit_lock';
    public const GROUP_BOT = 'securitykit_bot';

    /** @var bool|null */
    private static ?bool $forcedUnavailable = null;

    public static function setForcedUnavailable(?bool $flag): void
    {
        self::$forcedUnavailable = $flag;
    }

    public static function tryBootstrapPreCms(): void
    {
        if (self::$forcedUnavailable === true) {
            return;
        }
        if (class_exists('\TypechoPlugin\CacheKit\CacheKit', false)) {
            return;
        }
        $bootPath = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'CacheKit' . DIRECTORY_SEPARATOR . 'bootstrap.php';
        if (is_file($bootPath) && !is_link($bootPath)) {
            try {
                require_once $bootPath;
            } catch (\Throwable $e) {
                Support::recordDegradation('cachekit_bootstrap', $e->getMessage());
            }
        }
    }

    public static function isInstalledOnDisk(): bool
    {
        if (self::$forcedUnavailable === true) {
            return false;
        }
        if (class_exists('\TypechoPlugin\CacheKit\CacheKit', false)) {
            return true;
        }

        return is_file(Support::siteRootDir() . '/usr/plugins/CacheKit/CacheKit.php');
    }

    private static function canInvokeCacheKit(): bool
    {
        if (self::$forcedUnavailable === true) {
            return false;
        }
        if (class_exists('\Typecho\Db', false)) {
            try {
                \Typecho\Db::get();
                if (!Support::isPluginActive('CacheKit')) {
                    return false;
                }

                return class_exists('\TypechoPlugin\CacheKit\CacheKit');
            } catch (\Throwable $e) {
                return class_exists('\TypechoPlugin\CacheKit\CacheKit', false);
            }
        }
        if (defined('__CACHEKIT_BOOTSTRAPPED__')) {
            return class_exists('\TypechoPlugin\CacheKit\CacheKit', false);
        }

        return class_exists('\TypechoPlugin\CacheKit\CacheKit', false);
    }

    public static function isAvailable(): bool
    {
        if (!self::canInvokeCacheKit()) {
            return false;
        }
        try {
            return \TypechoPlugin\CacheKit\CacheKit::isAvailable();
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * @return array{
     *   available: bool,
     *   installed: bool,
     *   activeDriver: string,
     *   transport: string,
     *   degraded: bool,
     *   prependReady: bool,
     *   contractVersion: int
     * }
     */
    public static function status(): array
    {
        $installed = self::isInstalledOnDisk();
        if (!$installed) {
            return [
                'available' => false,
                'installed' => false,
                'activeDriver' => 'none',
                'transport' => 'none',
                'degraded' => false,
                'prependReady' => false,
                'contractVersion' => 0
            ];
        }
        if (!self::canInvokeCacheKit()) {
            return [
                'available' => false,
                'installed' => true,
                'activeDriver' => 'inactive',
                'transport' => 'none',
                'degraded' => false,
                'prependReady' => false,
                'contractVersion' => 0
            ];
        }
        try {
            $st = \TypechoPlugin\CacheKit\CacheKit::status();

            return [
                'available' => \TypechoPlugin\CacheKit\CacheKit::isAvailable(),
                'installed' => true,
                'activeDriver' => (string) $st['activeDriver'],
                'transport' => (string) $st['transport'],
                'degraded' => (bool) $st['degraded'],
                'prependReady' => (bool) $st['prependReady'],
                'contractVersion' => (int) $st['contractVersion']
            ];
        } catch (\Throwable $e) {
            return [
                'available' => false,
                'installed' => true,
                'activeDriver' => 'error',
                'transport' => 'none',
                'degraded' => true,
                'prependReady' => false,
                'contractVersion' => 0
            ];
        }
    }

    /**
     * @param mixed $default
     * @param-out bool $hit
     * @return mixed
     */
    public static function get(string $group, string $key, $default = null, ?bool &$hit = null)
    {
        $hit = false;
        if (!self::isAvailable()) {
            return $default;
        }
        try {
            $localHit = false;
            $val = \TypechoPlugin\CacheKit\CacheKit::get($group, $key, $default, $localHit);
            $hit = $localHit;

            return $hit ? $val : $default;
        } catch (\Throwable $e) {
            return $default;
        }
    }

    /**
     * @param mixed $value
     */
    public static function set(string $group, string $key, $value, int $ttl = 600): bool
    {
        if (!self::isAvailable()) {
            return false;
        }
        try {
            return \TypechoPlugin\CacheKit\CacheKit::set($group, $key, $value, $ttl);
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * @param mixed $value
     */
    public static function add(string $group, string $key, $value, int $ttl = 60): bool
    {
        if (!self::isAvailable()) {
            return false;
        }
        try {
            return \TypechoPlugin\CacheKit\CacheKit::add($group, $key, $value, $ttl);
        } catch (\Throwable $e) {
            return false;
        }
    }

    public static function increment(string $group, string $key, int $step = 1, int $ttl = 60): ?int
    {
        if (!self::isAvailable()) {
            return null;
        }
        try {
            return \TypechoPlugin\CacheKit\CacheKit::increment($group, $key, $step, $ttl);
        } catch (\Throwable $e) {
            return null;
        }
    }

    public static function flushGroup(string $group): bool
    {
        if (!self::isAvailable()) {
            return false;
        }
        try {
            return \TypechoPlugin\CacheKit\CacheKit::flushGroup($group);
        } catch (\Throwable $e) {
            return false;
        }
    }
}
