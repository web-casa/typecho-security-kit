<?php

declare(strict_types=1);

namespace TypechoPlugin\CacheKit;

// Read-only static-analysis stub matching /home/ivmm/typecho/cachekit/CacheKit.php.
// Excluded from tests/bootstrap.php and dist/SecurityKit.zip.
final class CacheKit
{
    public const VERSION = '1.0.1';
    public const CONTRACT_VERSION = 1;

    public static function isAvailable(): bool
    {
        return false;
    }

    /**
     * @return array{
     *   enabled: bool,
     *   configuredDriver: string,
     *   activeDriver: string,
     *   transport: string,
     *   degraded: bool,
     *   lastError: string,
     *   prependReady: bool,
     *   prefix: string,
     *   contractVersion: int
     * }
     */
    public static function status(): array
    {
        return [
            'enabled' => false,
            'configuredDriver' => 'file',
            'activeDriver' => 'none',
            'transport' => 'none',
            'degraded' => false,
            'lastError' => '',
            'prependReady' => false,
            'prefix' => '',
            'contractVersion' => 1
        ];
    }

    /**
     * @param mixed $default
     * @param-out bool $hit
     * @return mixed
     */
    public static function get(string $group, string $key, $default = null, ?bool &$hit = null)
    {
        $hit = false;

        return $default;
    }

    /**
     * @param mixed $value
     */
    public static function set(string $group, string $key, $value, int $ttl = 3600): bool
    {
        return false;
    }

    /**
     * @param mixed $value
     */
    public static function add(string $group, string $key, $value, int $ttl = 3600): bool
    {
        return false;
    }

    public static function delete(string $group, string $key): bool
    {
        return false;
    }

    /**
     * @param array<int|string, mixed> $keys
     * @return array<string, mixed>
     */
    public static function getMultiple(string $group, array $keys): array
    {
        return [];
    }

    /**
     * @param array<int|string, mixed> $values
     */
    public static function setMultiple(string $group, array $values, int $ttl = 3600): bool
    {
        return false;
    }

    public static function increment(string $group, string $key, int $step = 1, int $ttl = 60): ?int
    {
        return null;
    }

    public static function decrement(string $group, string $key, int $step = 1, int $ttl = 60): ?int
    {
        return null;
    }

    /**
     * @param callable(): mixed $callback
     * @return mixed
     */
    public static function remember(string $group, string $key, int $ttl, callable $callback)
    {
        return $callback();
    }

    public static function flushGroup(string $group): bool
    {
        return false;
    }

    public static function flushAll(): bool
    {
        return false;
    }

    /**
     * @param array<int, string> $keys
     */
    public static function prefetch(string $group, array $keys): void
    {
    }

    /**
     * @return array<string, int|float>
     */
    public static function telemetry(): array
    {
        return [];
    }

    public static function reset(): void
    {
    }
}
