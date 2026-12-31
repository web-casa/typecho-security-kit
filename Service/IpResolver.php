<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;

if (!defined('__TYPECHO_ROOT_DIR__') && !defined('__SECURITYKIT_PREPEND__')) {
    exit;
}

/**
 * Strict trusted-proxy IP resolver (never blindly trusts X-Forwarded-For) and
 * non-blocking verified search-engine bot helper using official PTR domain suffixes.
 */
final class IpResolver
{
    /**
     * Snapshot of official Cloudflare proxy IPv4/IPv6 ranges (ips-v4 / ips-v6).
     * Admins should verify updates periodically via Cloudflare's published list.
     *
     * @var array<int, string>
     */
    public const CLOUDFLARE_CIDRS = [
        '173.245.48.0/20',
        '103.21.244.0/22',
        '103.22.200.0/22',
        '103.31.4.0/22',
        '141.101.64.0/18',
        '108.162.192.0/18',
        '190.93.240.0/20',
        '188.114.96.0/20',
        '197.234.240.0/22',
        '198.41.128.0/17',
        '162.158.0.0/15',
        '104.16.0.0/13',
        '104.24.0.0/14',
        '172.64.0.0/13',
        '131.0.72.0/22',
        '2400:cb00::/32',
        '2606:4700::/32',
        '2803:f800::/32',
        '2405:b500::/32',
        '2405:8100::/32',
        '2a06:98c0::/29',
        '2c0f:f248::/32'
    ];

    /**
     * @var array<string, array{uaPattern: string, suffixes: array<int, string>}>
     */
    private const BOT_RULES = [
        'google' => [
            'uaPattern' => '/Googlebot|AdsBot-Google|Google-InspectionTool|Mediapartners-Google/i',
            'suffixes' => ['.googlebot.com', '.google.com', '.googleusercontent.com']
        ],
        'bing' => [
            'uaPattern' => '/bingbot|adidxbot|BingPreview/i',
            'suffixes' => ['.search.msn.com']
        ],
        'baidu' => [
            'uaPattern' => '/Baiduspider/i',
            'suffixes' => ['.crawl.baidu.com', '.crawl.baidu.jp']
        ]
    ];

    /**
     * @param array<string, mixed> $config
     * @param array<string, mixed>|null $server
     * @return array{ip: string, remoteAddr: string, source: string, trustedProxy: bool, uncertain: bool}
     */
    public static function resolve(array $config, ?array $server = null): array
    {
        $srv = $server ?? $_SERVER;
        $rawRemote = isset($srv['REMOTE_ADDR']) && is_string($srv['REMOTE_ADDR']) ? $srv['REMOTE_ADDR'] : '127.0.0.1';
        $remote = self::normalizeIp($rawRemote) ?? '127.0.0.1';

        $trustCf =
            (string) ($config['trustCloudflare'] ?? '0') === '1' || ($config['trustCloudflare'] ?? false) === true;
        $rawProxies = $config['trustedProxies'] ?? [];
        if (is_string($rawProxies)) {
            $trustedCidrs = self::parseCidrs($rawProxies);
        } elseif (is_array($rawProxies)) {
            $trustedCidrs = [];
            foreach ($rawProxies as $item) {
                if (is_string($item) && self::isValidIpOrCidr($item)) {
                    $trustedCidrs[] = $item;
                }
            }
        } else {
            $trustedCidrs = [];
        }

        // 1. Direct peer is Cloudflare edge and Cloudflare trust is explicitly enabled.
        if ($trustCf && self::matchesAnyCidr($remote, self::CLOUDFLARE_CIDRS)) {
            $cfRaw = isset($srv['HTTP_CF_CONNECTING_IP']) && is_string($srv['HTTP_CF_CONNECTING_IP'])
                ? $srv['HTTP_CF_CONNECTING_IP']
                : '';
            $cfIp = self::normalizeIp($cfRaw);
            if ($cfIp !== null) {
                return [
                    'ip' => $cfIp,
                    'remoteAddr' => $remote,
                    'source' => 'CF-Connecting-IP',
                    'trustedProxy' => true,
                    'uncertain' => false
                ];
            }

            return [
                'ip' => $remote,
                'remoteAddr' => $remote,
                'source' => 'REMOTE_ADDR',
                'trustedProxy' => true,
                'uncertain' => $cfRaw !== ''
            ];
        }

        // 2. Direct peer matches explicitly configured reverse-proxy CIDRs.
        if (count($trustedCidrs) > 0 && self::matchesAnyCidr($remote, $trustedCidrs)) {
            $allTrusted = $trustCf ? array_merge($trustedCidrs, self::CLOUDFLARE_CIDRS) : $trustedCidrs;
            $xffRaw = isset($srv['HTTP_X_FORWARDED_FOR']) && is_string($srv['HTTP_X_FORWARDED_FOR'])
                ? $srv['HTTP_X_FORWARDED_FOR']
                : '';
            if ($xffRaw !== '') {
                if (strlen($xffRaw) > 512) {
                    return [
                        'ip' => $remote,
                        'remoteAddr' => $remote,
                        'source' => 'REMOTE_ADDR',
                        'trustedProxy' => true,
                        'uncertain' => true
                    ];
                }
                $parts = explode(',', $xffRaw);
                if (count($parts) > 16) {
                    return [
                        'ip' => $remote,
                        'remoteAddr' => $remote,
                        'source' => 'REMOTE_ADDR',
                        'trustedProxy' => true,
                        'uncertain' => true
                    ];
                }
                // Walk strictly right-to-left skipping trusted proxy hops.
                for ($i = count($parts) - 1; $i >= 0; $i--) {
                    $candidate = self::normalizeIp($parts[$i]);
                    if ($candidate === null) {
                        return [
                            'ip' => $remote,
                            'remoteAddr' => $remote,
                            'source' => 'REMOTE_ADDR',
                            'trustedProxy' => true,
                            'uncertain' => true
                        ];
                    }
                    if (!self::matchesAnyCidr($candidate, $allTrusted)) {
                        return [
                            'ip' => $candidate,
                            'remoteAddr' => $remote,
                            'source' => 'X-Forwarded-For',
                            'trustedProxy' => true,
                            'uncertain' => false
                        ];
                    }
                }
            }
        }

        return [
            'ip' => $remote,
            'remoteAddr' => $remote,
            'source' => 'REMOTE_ADDR',
            'trustedProxy' => false,
            'uncertain' => false
        ];
    }

    public static function normalizeIp(string $raw): ?string
    {
        $val = Support::trim($raw);
        if ($val === '' || strlen($val) > 64) {
            return null;
        }
        if ($val[0] === '[' && Support::endsWith($val, ']')) {
            $val = substr($val, 1, -1);
        }
        if (filter_var($val, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $bin = @inet_pton($val);
        if (!is_string($bin)) {
            return null;
        }
        // Canonicalize IPv4-mapped IPv6 addresses (e.g., ::ffff:192.0.2.1 -> 192.0.2.1).
        if (strlen($bin) === 16 && substr($bin, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
            $v4 = @inet_ntop(substr($bin, 12, 4));

            return is_string($v4) ? $v4 : null;
        }
        $norm = @inet_ntop($bin);

        return is_string($norm) ? $norm : null;
    }

    public static function isValidIpOrCidr(string $entry): bool
    {
        $item = Support::trim($entry);
        if ($item === '') {
            return false;
        }
        if (strpos($item, '/') === false) {
            return self::normalizeIp($item) !== null;
        }
        $parts = explode('/', $item, 2);
        if (count($parts) !== 2) {
            return false;
        }
        $ip = self::normalizeIp($parts[0]);
        if ($ip === null || !ctype_digit($parts[1])) {
            return false;
        }
        $prefix = (int) $parts[1];
        $bin = @inet_pton($ip);
        if (!is_string($bin)) {
            return false;
        }
        $maxBits = strlen($bin) * 8;

        return $prefix >= 0 && $prefix <= $maxBits;
    }

    public static function matchesCidr(string $ip, string $cidr): bool
    {
        $normIp = self::normalizeIp($ip);
        if ($normIp === null) {
            return false;
        }
        $item = Support::trim($cidr);
        if (strpos($item, '/') === false) {
            $normTarget = self::normalizeIp($item);

            return $normTarget !== null && $normIp === $normTarget;
        }
        $parts = explode('/', $item, 2);
        if (count($parts) !== 2 || !ctype_digit($parts[1])) {
            return false;
        }
        $normNet = self::normalizeIp($parts[0]);
        if ($normNet === null) {
            return false;
        }
        $ipBin = @inet_pton($normIp);
        $netBin = @inet_pton($normNet);
        if (!is_string($ipBin) || !is_string($netBin) || strlen($ipBin) !== strlen($netBin)) {
            return false;
        }
        $prefix = (int) $parts[1];
        $maxBits = strlen($ipBin) * 8;
        if ($prefix < 0 || $prefix > $maxBits) {
            return false;
        }

        $fullBytes = intdiv($prefix, 8);
        $remBits = $prefix % 8;
        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($netBin, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($netBin[$fullBytes]) & $mask)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<int, string> $cidrs
     */
    public static function matchesAnyCidr(string $ip, array $cidrs): bool
    {
        foreach ($cidrs as $cidr) {
            if (self::matchesCidr($ip, $cidr)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns true for private, loopback, link-local, metadata, multicast, or reserved IPs.
     */
    public static function isPrivateOrReservedIp(string $ip): bool
    {
        $norm = self::normalizeIp($ip);
        if ($norm === null) {
            return true;
        }
        if (filter_var($norm, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return true;
        }
        // Explicitly guard NAT64, 6to4, Teredo, CGNAT (100.64.0.0/10), and documentation ranges.
        $extraBlocked = [
            '100.64.0.0/10',
            '169.254.0.0/16',
            '192.0.2.0/24',
            '198.51.100.0/24',
            '203.0.113.0/24',
            '64:ff9b::/96',
            '2001:0000::/32',
            '2002::/16',
            'fc00::/7',
            'fe80::/10',
            'ff00::/8'
        ];

        return self::matchesAnyCidr($norm, $extraBlocked);
    }

    /**
     * @return array<int, string>
     */
    public static function parseCidrs(string $raw): array
    {
        if (Support::trim($raw) === '') {
            return [];
        }
        $lines = preg_split('/[\r\n,]+/', $raw);
        if (!is_array($lines)) {
            return [];
        }
        $out = [];
        foreach ($lines as $line) {
            $item = Support::trim($line);
            if ($item !== '' && $item[0] !== '#' && self::isValidIpOrCidr($item)) {
                $out[] = $item;
            }
        }

        return array_values(array_unique($out));
    }

    /**
     * Non-blocking check against cached verified search-engine bot results.
     * Never executes live DNS during normal visitor traffic.
     */
    public static function isCachedVerifiedBot(string $ip, string $ua, ?Db $db = null): bool
    {
        $matchedBot = self::detectClaimedBot($ua);
        if ($matchedBot === null) {
            return false;
        }
        $normIp = self::normalizeIp($ip);
        if ($normIp === null) {
            return false;
        }

        $botKey = 'spider:' . hash('sha256', $matchedBot . '|' . $normIp);
        $ckHit = false;
        $ckStatus = CacheKitBridge::get(CacheKitBridge::GROUP_BOT, $botKey, '', $ckHit);
        if ($ckHit && is_string($ckStatus)) {
            return $ckStatus === 'verified';
        }

        try {
            $dbInstance = $db ?? Db::get();
            $key = $botKey;
            $row = $dbInstance->fetchRow(
                $dbInstance
                    ->select('payload', 'expires_at')
                    ->from('table.securitykit_states')
                    ->where('state_key = ?', $key)
                    ->where('expires_at > ?', time())
                    ->limit(1)
            );
            if (is_array($row) && isset($row['payload']) && is_string($row['payload'])) {
                $data = json_decode($row['payload'], true);

                return is_array($data) && ($data['status'] ?? '') === 'verified';
            }
        } catch (\Throwable $e) {
            return false;
        }

        return false;
    }

    /**
     * Checks whether any non-expired verification cache entry exists (verified, fake, or unknown)
     * so background DNS probing does not re-check the same IP repeatedly.
     */
    public static function hasCachedBotStatus(string $ip, string $ua, ?Db $db = null): bool
    {
        $matchedBot = self::detectClaimedBot($ua);
        $normIp = self::normalizeIp($ip);
        if ($matchedBot === null || $normIp === null) {
            return true;
        }
        $botKey = 'spider:' . hash('sha256', $matchedBot . '|' . $normIp);
        $ckHit = false;
        CacheKitBridge::get(CacheKitBridge::GROUP_BOT, $botKey, '', $ckHit);
        if ($ckHit) {
            return true;
        }
        try {
            $dbInstance = $db ?? Db::get();
            $key = $botKey;
            $row = $dbInstance->fetchRow(
                $dbInstance
                    ->select('state_key')
                    ->from('table.securitykit_states')
                    ->where('state_key = ?', $key)
                    ->where('expires_at > ?', time())
                    ->limit(1)
            );

            return is_array($row);
        } catch (\Throwable $e) {
            return true;
        }
    }

    /**
     * Pure hostname suffix boundary matcher (prevents googlebot.com.evil.example spoofing).
     *
     * @param array<int, string> $suffixes
     */
    public static function matchesBotHostname(string $hostname, array $suffixes): bool
    {
        $host = strtolower(rtrim(Support::trim($hostname), '.'));
        if ($host === '') {
            return false;
        }
        foreach ($suffixes as $suffix) {
            $cleanSuffix = strtolower(ltrim(rtrim(Support::trim($suffix), '.'), '.'));
            if ($cleanSuffix === '') {
                continue;
            }
            if ($host === $cleanSuffix || Support::endsWith($host, '.' . $cleanSuffix)) {
                return true;
            }
        }

        return false;
    }

    public static function detectClaimedBot(string $ua): ?string
    {
        foreach (self::BOT_RULES as $name => $rule) {
            if (preg_match($rule['uaPattern'], $ua) === 1) {
                return $name;
            }
        }

        return null;
    }

    /**
     * Verifies a claimed search bot via reverse PTR + official suffix + forward A/AAAA match.
     * Intended strictly for background or manual verification tasks, never blocking normal requests.
     *
     * @param callable|null $ptrResolver Optional injectable PTR lookup for unit testing.
     * @param callable|null $fwdResolver Optional injectable forward lookup returning array<int, string>.
     * @return string 'verified' | 'fake' | 'unknown'
     */
    public static function verifyAndCacheBot(
        string $ip,
        string $ua,
        ?Db $db = null,
        ?callable $ptrResolver = null,
        ?callable $fwdResolver = null
    ): string {
        $bot = self::detectClaimedBot($ua);
        $normIp = self::normalizeIp($ip);
        if ($bot === null || $normIp === null) {
            return 'unknown';
        }
        $suffixes = self::BOT_RULES[$bot]['suffixes'];
        $ptr = $ptrResolver !== null ? $ptrResolver($normIp) : @gethostbyaddr($normIp);
        if (!is_string($ptr) || $ptr === '' || $ptr === $normIp) {
            $status = 'unknown';
        } elseif (!self::matchesBotHostname($ptr, $suffixes)) {
            $status = 'fake';
        } else {
            $forwardIps = self::resolveForwardIps($ptr, $normIp, $fwdResolver);
            $matched = false;
            foreach ($forwardIps as $fip) {
                if (self::normalizeIp($fip) === $normIp) {
                    $matched = true;
                    break;
                }
            }
            $status = count($forwardIps) === 0 ? 'unknown' : ($matched ? 'verified' : 'fake');
        }

        $ttl = $status === 'verified' ? 86400 * 7 : ($status === 'fake' ? 3600 : 600);
        $botKey = 'spider:' . hash('sha256', $bot . '|' . $normIp);
        CacheKitBridge::set(CacheKitBridge::GROUP_BOT, $botKey, $status, $ttl);
        try {
            $dbInstance = $db ?? Db::get();
            $key = $botKey;
            $now = time();
            $payload = Support::jsonEncode(['status' => $status, 'bot' => $bot, 'ip' => $normIp]);
            $exists = $dbInstance->fetchRow(
                $dbInstance
                    ->select('state_key')
                    ->from('table.securitykit_states')
                    ->where('state_key = ?', $key)
                    ->limit(1)
            );
            if (is_array($exists)) {
                $dbInstance->query(
                    $dbInstance
                        ->update('table.securitykit_states')
                        ->rows(['payload' => $payload, 'expires_at' => $now + $ttl])
                        ->where('state_key = ?', $key)
                );
            } else {
                $dbInstance->query($dbInstance
                    ->insert('table.securitykit_states')
                    ->rows([
                        'state_key' => $key,
                        'category' => 'spider',
                        'owner_uid' => 0,
                        'step_counter' => 0,
                        'payload' => $payload,
                        'expires_at' => $now + $ttl,
                        'created_at' => $now
                    ]));
            }
        } catch (\Throwable $e) {
            // Best-effort cache write.
        }

        return $status;
    }

    /**
     * @return array<int, string>
     */
    private static function resolveForwardIps(string $host, string $expectedIp, ?callable $fwdResolver): array
    {
        if ($fwdResolver !== null) {
            $res = $fwdResolver($host);

            return is_array($res) ? array_values(array_filter($res, 'is_string')) : [];
        }
        $type = strpos($expectedIp, ':') !== false ? DNS_AAAA : DNS_A;
        $records = @dns_get_record($host, $type);
        if (!is_array($records)) {
            return [];
        }
        $ips = [];
        foreach ($records as $rec) {
            if (isset($rec['ip']) && is_string($rec['ip'])) {
                $ips[] = $rec['ip'];
            } elseif (isset($rec['ipv6']) && is_string($rec['ipv6'])) {
                $ips[] = $rec['ipv6'];
            }
        }

        return $ips;
    }
}
