<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;

if (!defined('__TYPECHO_ROOT_DIR__') && !defined('__SECURITYKIT_PREPEND__')) {
    exit;
}

/**
 * Unified IP allow/block list compiler & matcher shared by:
 *  - Pre-CMS bootstrap.php (snapshot file)
 *  - CMS RequestPipeline (request-local memo + CacheKit + persistent snapshot -> 0 DB reads on normal visits!)
 *  - Admin console & Action mutations (consistent 5,000-row cap, strict allow-before-block, expiry enforced on BOTH lists).
 */
final class IpListService
{
    public const MAX_ENTRIES = 5000;
    private const CACHE_KEY = 'compiled_v1';
    private const CACHE_TTL = 600;

    /** @var array{allowExact: array<string, int>, allowCidrs: array<int, array{cidr: string, exp: int}>, blockExact: array<string, array{exp: int, id: int}>, blockCidrs: array<int, array{cidr: string, exp: int, id: int}>, generatedAt: int}|null */
    private static ?array $requestCache = null;

    public static function resetRequestCache(): void
    {
        self::$requestCache = null;
    }

    /**
     * @return array{allowExact: array<string, int>, allowCidrs: array<int, array{cidr: string, exp: int}>, blockExact: array<string, array{exp: int, id: int}>, blockCidrs: array<int, array{cidr: string, exp: int, id: int}>, generatedAt: int}
     */
    public static function emptyList(): array
    {
        return [
            'allowExact' => [],
            'allowCidrs' => [],
            'blockExact' => [],
            'blockCidrs' => [],
            'generatedAt' => 0
        ];
    }

    /**
     * Loads and compiles active allow/block entries from DB.
     *
     * @param-out bool $ok
     * @return array{allowExact: array<string, int>, allowCidrs: array<int, array{cidr: string, exp: int}>, blockExact: array<string, array{exp: int, id: int}>, blockCidrs: array<int, array{cidr: string, exp: int, id: int}>, generatedAt: int}
     */
    public static function compileFromDb(?Db $db = null, ?int $now = null, ?bool &$ok = null): array
    {
        $ts = $now ?? time();
        $out = self::emptyList();
        $out['generatedAt'] = $ts;
        $ok = false;

        try {
            $dbInstance = $db ?? Db::get();
            $rows = $dbInstance->fetchAll(
                $dbInstance
                    ->select('id', 'ip_cidr', 'list_type', 'expires_at')
                    ->from('table.securitykit_bans')
                    ->where('(expires_at = ? OR expires_at > ?)', 0, $ts)
                    ->order('id', Db::SORT_DESC)
                    ->limit(self::MAX_ENTRIES)
            );
            foreach ($rows as $row) {
                $cidr = Support::trim((string) ($row['ip_cidr'] ?? ''));
                if ($cidr === '') {
                    continue;
                }
                $exp = (int) ($row['expires_at'] ?? 0);
                $id = (int) ($row['id'] ?? 0);
                $isAllow = ($row['list_type'] ?? '') === 'allow';
                $isCidr = strpos($cidr, '/') !== false;

                if ($isAllow) {
                    if ($isCidr) {
                        $out['allowCidrs'][] = ['cidr' => $cidr, 'exp' => $exp];
                    } else {
                        $norm = IpResolver::normalizeIp($cidr);
                        if ($norm !== null && !isset($out['allowExact'][$norm])) {
                            $out['allowExact'][$norm] = $exp;
                        }
                    }
                } else {
                    if ($isCidr) {
                        $out['blockCidrs'][] = ['cidr' => $cidr, 'exp' => $exp, 'id' => $id];
                    } else {
                        $norm = IpResolver::normalizeIp($cidr);
                        if ($norm !== null && !isset($out['blockExact'][$norm])) {
                            $out['blockExact'][$norm] = ['exp' => $exp, 'id' => $id];
                        }
                    }
                }
            }
            $ok = true;
        } catch (\Throwable $e) {
            Support::recordDegradation('iplist_compile', $e->getMessage());
        }

        return $out;
    }

    /**
     * Loads the compiled IP list with zero DB queries on hot requests via:
     *  1) Request-local static memo
     *  2) CacheKit (securitykit_iplist)
     *  3) DB compile -> backfill CacheKit (never caches empty list on DB error!)
     *
     * @return array{allowExact: array<string, int>, allowCidrs: array<int, array{cidr: string, exp: int}>, blockExact: array<string, array{exp: int, id: int}>, blockCidrs: array<int, array{cidr: string, exp: int, id: int}>, generatedAt: int}
     */
    public static function loadCompiled(?Db $db = null, ?int $now = null): array
    {
        if ($db === null && self::$requestCache !== null) {
            return self::$requestCache;
        }

        if ($db === null) {
            $hit = false;
            $cached = CacheKitBridge::get(CacheKitBridge::GROUP_IPLIST, self::CACHE_KEY, null, $hit);
            if ($hit && is_array($cached) && self::isValidCompiled($cached)) {
                /** @var array{allowExact: array<string, int>, allowCidrs: array<int, array{cidr: string, exp: int}>, blockExact: array<string, array{exp: int, id: int}>, blockCidrs: array<int, array{cidr: string, exp: int, id: int}>, generatedAt: int} $cached */
                self::$requestCache = $cached;

                return $cached;
            }
        }

        $compileOk = false;
        $compiled = self::compileFromDb($db, $now, $compileOk);
        if (!$compileOk && $db === null) {
            $snap = ConfigManager::readPrependSnapshot();
            if (is_array($snap)) {
                return self::fromSnapshot($snap);
            }

            return $compiled;
        }
        if ($compileOk && $db === null) {
            self::$requestCache = $compiled;
            CacheKitBridge::set(CacheKitBridge::GROUP_IPLIST, self::CACHE_KEY, $compiled, self::CACHE_TTL);
        }

        return $compiled;
    }

    /**
     * Evaluates an IP against a compiled list with strict allow-before-block priority
     * and expiry enforcement on BOTH allow and block entries.
     *
     * @param array<string, mixed> $compiled
     * @return array{decision: string, matchedId: int} decision: 'allow' | 'block' | 'none'
     */
    public static function evaluateCompiled(string $ip, array $compiled, ?int $now = null): array
    {
        $ts = $now ?? time();
        $normIp = IpResolver::normalizeIp($ip);
        if ($normIp === null) {
            return ['decision' => 'none', 'matchedId' => 0];
        }

        // 1. Allow exact (O(1))
        $allowExact = is_array($compiled['allowExact'] ?? null) ? $compiled['allowExact'] : [];
        if (isset($allowExact[$normIp])) {
            $exp = (int) $allowExact[$normIp];
            if ($exp === 0 || $exp > $ts) {
                return ['decision' => 'allow', 'matchedId' => 0];
            }
        }

        // 2. Allow CIDRs
        $allowCidrs = is_array($compiled['allowCidrs'] ?? null) ? $compiled['allowCidrs'] : [];
        foreach ($allowCidrs as $entry) {
            if (!is_array($entry) || !isset($entry['cidr']) || !is_string($entry['cidr'])) {
                continue;
            }
            $exp = (int) ($entry['exp'] ?? 0);
            if (($exp === 0 || $exp > $ts) && IpResolver::matchesCidr($normIp, $entry['cidr'])) {
                return ['decision' => 'allow', 'matchedId' => 0];
            }
        }

        // 3. Block exact (O(1))
        $blockExact = is_array($compiled['blockExact'] ?? null) ? $compiled['blockExact'] : [];
        if (isset($blockExact[$normIp]) && is_array($blockExact[$normIp])) {
            $exp = (int) ($blockExact[$normIp]['exp'] ?? 0);
            if ($exp === 0 || $exp > $ts) {
                return ['decision' => 'block', 'matchedId' => (int) ($blockExact[$normIp]['id'] ?? 0)];
            }
        }

        // 4. Block CIDRs
        $blockCidrs = is_array($compiled['blockCidrs'] ?? null) ? $compiled['blockCidrs'] : [];
        foreach ($blockCidrs as $entry) {
            if (!is_array($entry) || !isset($entry['cidr']) || !is_string($entry['cidr'])) {
                continue;
            }
            $exp = (int) ($entry['exp'] ?? 0);
            if (($exp === 0 || $exp > $ts) && IpResolver::matchesCidr($normIp, $entry['cidr'])) {
                return ['decision' => 'block', 'matchedId' => (int) ($entry['id'] ?? 0)];
            }
        }

        return ['decision' => 'none', 'matchedId' => 0];
    }

    public static function incrementHitCount(int $banId, ?Db $db = null): void
    {
        if ($banId <= 0) {
            return;
        }
        try {
            $dbInstance = $db ?? Db::get();
            $row = $dbInstance->fetchRow(
                $dbInstance->select('hit_count')->from('table.securitykit_bans')->where('id = ?', $banId)->limit(1)
            );
            if (is_array($row)) {
                $dbInstance->query(
                    $dbInstance
                        ->update('table.securitykit_bans')
                        ->rows(['hit_count' => (int) ($row['hit_count'] ?? 0) + 1])
                        ->where('id = ?', $banId)
                );
            }
        } catch (\Throwable $e) {
            // Best-effort counter update.
        }
    }

    /**
     * Invalidates request memo + CacheKit group + syncs Pre-CMS prepend snapshot atomically.
     *
     * @param array<string, mixed> $cfg
     */
    public static function invalidateAndSync(array $cfg, ?Db $db = null): void
    {
        self::resetRequestCache();
        CacheKitBridge::flushGroup(CacheKitBridge::GROUP_IPLIST);
        ConfigManager::syncPrependSnapshot($cfg, $db, (string) ($cfg['prependMode'] ?? '0') !== '1');
    }

    /**
     * Converts legacy snapshot activeAllows / activeBanEntries into compiled shape for backward compat.
     *
     * @param array<string, mixed> $snapshot
     * @return array{allowExact: array<string, int>, allowCidrs: array<int, array{cidr: string, exp: int}>, blockExact: array<string, array{exp: int, id: int}>, blockCidrs: array<int, array{cidr: string, exp: int, id: int}>, generatedAt: int}
     */
    public static function fromSnapshot(array $snapshot): array
    {
        if (
            isset($snapshot['compiledIpList'])
            && is_array($snapshot['compiledIpList'])
            && self::isValidCompiled($snapshot['compiledIpList'])
        ) {
            /** @var array{allowExact: array<string, int>, allowCidrs: array<int, array{cidr: string, exp: int}>, blockExact: array<string, array{exp: int, id: int}>, blockCidrs: array<int, array{cidr: string, exp: int, id: int}>, generatedAt: int} $compiled */
            $compiled = $snapshot['compiledIpList'];

            return $compiled;
        }

        $out = self::emptyList();
        $out['generatedAt'] = (int) ($snapshot['generatedAt'] ?? 0);
        if (is_array($snapshot['activeAllows'] ?? null)) {
            foreach ($snapshot['activeAllows'] as $entry) {
                if (is_array($entry) && isset($entry['cidr']) && is_string($entry['cidr'])) {
                    $cidr = $entry['cidr'];
                    $exp = (int) ($entry['exp'] ?? 0);
                } elseif (is_string($entry)) {
                    $cidr = $entry;
                    $exp = 0;
                } else {
                    continue;
                }
                if (strpos($cidr, '/') !== false) {
                    $out['allowCidrs'][] = ['cidr' => $cidr, 'exp' => $exp];
                } else {
                    $norm = IpResolver::normalizeIp($cidr);
                    if ($norm !== null) {
                        $out['allowExact'][$norm] = $exp;
                    }
                }
            }
        }
        $bans = is_array($snapshot['activeBanEntries'] ?? null)
            ? $snapshot['activeBanEntries']
            : (is_array($snapshot['activeBans'] ?? null) ? $snapshot['activeBans'] : []);
        foreach ($bans as $entry) {
            if (is_array($entry) && isset($entry['cidr']) && is_string($entry['cidr'])) {
                $cidr = $entry['cidr'];
                $exp = (int) ($entry['exp'] ?? 0);
                $id = (int) ($entry['id'] ?? 0);
            } elseif (is_string($entry)) {
                $cidr = $entry;
                $exp = 0;
                $id = 0;
            } else {
                continue;
            }
            if (strpos($cidr, '/') !== false) {
                $out['blockCidrs'][] = ['cidr' => $cidr, 'exp' => $exp, 'id' => $id];
            } else {
                $norm = IpResolver::normalizeIp($cidr);
                if ($norm !== null) {
                    $out['blockExact'][$norm] = ['exp' => $exp, 'id' => $id];
                }
            }
        }

        return $out;
    }

    /**
     * @param array<array-key, mixed> $candidate
     */
    private static function isValidCompiled(array $candidate): bool
    {
        return (
            is_array($candidate['allowExact'] ?? null)
            && is_array($candidate['allowCidrs'] ?? null)
            && is_array($candidate['blockExact'] ?? null)
            && is_array($candidate['blockCidrs'] ?? null)
        );
    }
}
