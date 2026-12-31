<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

if (!defined('__TYPECHO_ROOT_DIR__') && !defined('__SECURITYKIT_PREPEND__')) {
    exit;
}

/**
 * Single-node bounded sharded sliding-window rate limiter using flock(LOCK_EX)
 * inside the isolated private directory. Zero DB writes on normal requests.
 */
final class RateLimiter
{
    private const SHARD_COUNT = 64;
    private const MAX_KEYS_PER_SHARD = 512;

    /**
     * @return array{allowed: bool, remaining: int, retryAfter: int, count: int, degraded: bool}
     */
    public static function checkAndHit(
        string $scope,
        string $identifier,
        int $limit,
        int $windowSeconds,
        ?int $now = null,
        bool $increment = true
    ): array {
        $ts = $now ?? time();
        $safeLimit = max(1, $limit);
        $safeWindow = max(1, $windowSeconds);

        // Prefer CacheKit atomic sliding-window counters when active (zero local disk I/O).
        if (CacheKitBridge::isAvailable()) {
            $curWindowStart = $ts - ($ts % $safeWindow);
            $prevWindowStart = $curWindowStart - $safeWindow;
            $elapsed = $ts - $curWindowStart;
            $weightPrev = ($safeWindow - $elapsed) / $safeWindow;
            $baseKey = substr(hash('sha256', $scope . '|' . $identifier), 0, 24);
            $curKey = $baseKey . ':' . $curWindowStart;
            $prevKey = $baseKey . ':' . $prevWindowStart;
            $ttl = ($safeWindow * 2) + 5;

            $prevHit = false;
            $prevRaw = CacheKitBridge::get(CacheKitBridge::GROUP_RL, $prevKey, 0, $prevHit);
            $prevCount = $prevHit && is_numeric($prevRaw) ? (int) $prevRaw : 0;

            if ($increment) {
                $newCur = CacheKitBridge::increment(CacheKitBridge::GROUP_RL, $curKey, 1, $ttl);
                if ($newCur !== null) {
                    $estimated = (int) ceil($prevCount * $weightPrev) + $newCur;
                    $allowed = $estimated <= $safeLimit;

                    return [
                        'allowed' => $allowed,
                        'remaining' => max(0, $safeLimit - $estimated),
                        'retryAfter' => $allowed ? 0 : max(1, $safeWindow - $elapsed),
                        'count' => $estimated,
                        'degraded' => false
                    ];
                }

                // Backend degraded/bypassed: fall through to local sharded flock store.
            } else {
                $curHit = false;
                $curRaw = CacheKitBridge::get(CacheKitBridge::GROUP_RL, $curKey, 0, $curHit);
                $curCount = $curHit && is_numeric($curRaw) ? (int) $curRaw : 0;
                $estimated = (int) ceil($prevCount * $weightPrev) + $curCount;
                $allowed = $estimated <= $safeLimit;

                return [
                    'allowed' => $allowed,
                    'remaining' => max(0, $safeLimit - $estimated),
                    'retryAfter' => $allowed ? 0 : max(1, $safeWindow - $elapsed),
                    'count' => $estimated,
                    'degraded' => false
                ];
            }
        }

        $dir = Support::privateDir('rl');
        if ($dir === '') {
            return ['allowed' => true, 'remaining' => $safeLimit, 'retryAfter' => 0, 'count' => 0, 'degraded' => true];
        }

        $keyHash = hash('sha256', $scope . '|' . $identifier);
        $shardIdx = hexdec(substr($keyHash, 0, 2)) % self::SHARD_COUNT;
        $shardFile = sprintf('%s%ss%02d.json', $dir, DIRECTORY_SEPARATOR, $shardIdx);

        if (is_link($shardFile)) {
            return ['allowed' => true, 'remaining' => $safeLimit, 'retryAfter' => 0, 'count' => 0, 'degraded' => true];
        }

        $fp = @fopen($shardFile, 'c+');
        if (!is_resource($fp)) {
            return ['allowed' => true, 'remaining' => $safeLimit, 'retryAfter' => 0, 'count' => 0, 'degraded' => true];
        }

        try {
            if (!@flock($fp, LOCK_EX)) {
                return [
                    'allowed' => true,
                    'remaining' => $safeLimit,
                    'retryAfter' => 0,
                    'count' => 0,
                    'degraded' => true
                ];
            }
            @chmod($shardFile, 0600);
            rewind($fp);
            $raw = stream_get_contents($fp, 262144);
            $buckets = [];
            if (is_string($raw) && $raw !== '') {
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    $buckets = $decoded;
                }
            }

            // Prune stale buckets whose previous window expired.
            $pruned = [];
            foreach ($buckets as $k => $entry) {
                if (!is_string($k) || !is_array($entry) || count($entry) < 4) {
                    continue;
                }
                $entryWin = (int) $entry[3];
                $entryStart = (int) $entry[0];
                if (($ts - $entryStart) < ($entryWin * 2)) {
                    $pruned[$k] = [$entryStart, (int) $entry[1], (int) $entry[2], $entryWin];
                }
            }
            $buckets = $pruned;

            $shortKey = substr($keyHash, 0, 24);
            $curWindowStart = $ts - ($ts % $safeWindow);
            $elapsed = $ts - $curWindowStart;
            $weightPrev = ($safeWindow - $elapsed) / $safeWindow;

            $curCount = 0;
            $prevCount = 0;
            if (isset($buckets[$shortKey])) {
                $storedStart = $buckets[$shortKey][0];
                $storedCur = $buckets[$shortKey][1];
                $storedPrev = $buckets[$shortKey][2];
                if ($storedStart === $curWindowStart) {
                    $curCount = $storedCur;
                    $prevCount = $storedPrev;
                } elseif ($storedStart === ($curWindowStart - $safeWindow)) {
                    $prevCount = $storedCur;
                    $curCount = 0;
                }
            }

            $estimated = (int) ceil($prevCount * $weightPrev) + $curCount;
            $allowed = ($estimated + ($increment ? 1 : 0)) <= $safeLimit;

            if ($increment && $allowed) {
                $curCount++;
                $estimated++;
            }

            if ($increment || isset($buckets[$shortKey])) {
                $buckets[$shortKey] = [$curWindowStart, $curCount, $prevCount, $safeWindow];
                if (count($buckets) > self::MAX_KEYS_PER_SHARD) {
                    uasort($buckets, static function (array $a, array $b): int {
                        return (int) $a[0] <=> (int) $b[0];
                    });
                    $buckets = array_slice($buckets, -self::MAX_KEYS_PER_SHARD, null, true);
                }

                $encoded = json_encode($buckets);
                if (is_string($encoded)) {
                    rewind($fp);
                    ftruncate($fp, 0);
                    fwrite($fp, $encoded);
                    fflush($fp);
                }
            }

            $retryAfter = $allowed ? 0 : max(1, $safeWindow - $elapsed);
            $remaining = max(0, $safeLimit - $estimated);

            return [
                'allowed' => $allowed,
                'remaining' => $remaining,
                'retryAfter' => $retryAfter,
                'count' => $estimated,
                'degraded' => false
            ];
        } finally {
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }
    }

    public static function clearAll(): void
    {
        $dir = Support::privateDir('rl');
        if ($dir === '' || !is_dir($dir)) {
            return;
        }
        $files = @glob($dir . DIRECTORY_SEPARATOR . 's*.json');
        if (!is_array($files)) {
            return;
        }
        foreach ($files as $file) {
            if (is_file($file) && !is_link($file)) {
                @unlink($file);
            }
        }
    }
}
