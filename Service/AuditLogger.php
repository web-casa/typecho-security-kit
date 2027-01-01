<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Bounded, redacted security event & admin audit logger with automatic pruning.
 * Never persists passwords, TOTP codes, recovery codes, cookies, or full bodies.
 */
final class AuditLogger
{
    /**
     * @param array<string, mixed> $context
     * @param array<string, mixed> $config
     */
    public static function log(
        string $category,
        string $severity,
        string $actionTaken,
        string $summary,
        string $ip = '',
        string $ruleId = '',
        string $method = '',
        string $uri = '',
        string $targetAccount = '',
        array $context = [],
        array $config = [],
        ?Db $db = null
    ): void {
        try {
            $dbInstance = $db ?? Db::get();
            $now = time();
            $safeContext = self::redactContext($context);
            $ctxJson = Support::truncateBytes(Support::jsonEncode($safeContext), 2048);

            $dbInstance->query($dbInstance
                ->insert('table.securitykit_events')
                ->rows([
                    'category' => Support::truncateBytes($category, 24),
                    'severity' => Support::truncateBytes($severity, 16),
                    'action_taken' => Support::truncateBytes($actionTaken, 24),
                    'rule_id' => Support::truncateBytes($ruleId, 64),
                    'ip' => Support::truncateBytes($ip, 64),
                    'method' => Support::truncateBytes(strtoupper($method), 16),
                    'request_uri' => Support::sanitizeUri($uri, 255),
                    'target_account' => Support::truncateBytes($targetAccount, 64),
                    'summary' => Support::truncateBytes($summary, 255),
                    'context_json' => $ctxJson,
                    'created_at' => $now
                ]));

            // Opportunistically prune ~1 in 25 writes to keep storage bounded with minimal overhead.
            if (random_int(1, 25) === 1) {
                $days = max(1, (int) ($config['logRetentionDays'] ?? 30));
                $maxEvents = max(100, (int) ($config['maxEvents'] ?? 5000));
                self::prune($days, $maxEvents, $dbInstance, $now);
            }
        } catch (\Throwable $e) {
            error_log('[SecurityKit audit] ' . $e->getMessage());
        }
    }

    public static function prune(int $retentionDays = 30, int $maxEvents = 5000, ?Db $db = null, ?int $now = null): void
    {
        $ts = $now ?? time();
        $cutoff = $ts - ($retentionDays * 86400);
        $dbInstance = $db ?? Db::get();

        $dbInstance->query($dbInstance->delete('table.securitykit_events')->where('created_at < ?', $cutoff));
        // Clean expired ephemeral states as well (never delete expires_at = 0 permanent rows!).
        $dbInstance->query(
            $dbInstance->delete('table.securitykit_states')->where('expires_at > ?', 0)->where('expires_at < ?', $ts)
        );

        // Retention: expired auto bans > 7d, expired manual bans > 30d.
        $dbInstance->query(
            $dbInstance
                ->delete('table.securitykit_bans')
                ->where('source IN (?, ?)', 'waf', 'auto_waf')
                ->where('expires_at > ?', 0)
                ->where('expires_at < ?', $ts - (7 * 86400))
        );
        $dbInstance->query(
            $dbInstance
                ->delete('table.securitykit_bans')
                ->where('expires_at > ?', 0)
                ->where('expires_at < ?', $ts - (30 * 86400))
        );

        // Retention: keep latest 20 scan reports and latest 3 local baselines.
        foreach (['report' => 20, 'baseline' => 3] as $scanType => $keep) {
            $overflowScan = $dbInstance->fetchRow(
                $dbInstance
                    ->select('id')
                    ->from('table.securitykit_scans')
                    ->where('scan_type = ?', $scanType)
                    ->order('id', Db::SORT_DESC)
                    ->offset($keep - 1)
                    ->limit(1)
            );
            if (is_array($overflowScan) && isset($overflowScan['id'])) {
                $dbInstance->query(
                    $dbInstance
                        ->delete('table.securitykit_scans')
                        ->where('scan_type = ?', $scanType)
                        ->where('id < ?', (int) $overflowScan['id'])
                );
            }
        }

        $cntObj = $dbInstance->fetchObject($dbInstance->select(['COUNT(*)' => 'cnt'])->from(
            'table.securitykit_events'
        ));
        $total = is_object($cntObj) ? (int) $cntObj->cnt : 0;
        if ($total > $maxEvents) {
            $overflow = $dbInstance->fetchRow(
                $dbInstance
                    ->select('id')
                    ->from('table.securitykit_events')
                    ->order('id', Db::SORT_DESC)
                    ->offset($maxEvents - 1)
                    ->limit(1)
            );
            if (is_array($overflow) && isset($overflow['id'])) {
                $dbInstance->query($dbInstance->delete('table.securitykit_events')->where(
                    'id < ?',
                    (int) $overflow['id']
                ));
            }
        }
    }

    /**
     * Returns daily event counts for the last N days for the inline SVG trend chart.
     *
     * @return array<int, array{date: string, count: int}>
     */
    public static function dailyCounts(int $days = 7, ?Db $db = null, ?int $now = null): array
    {
        $ts = $now ?? time();
        $safeDays = max(3, min(30, $days));
        $startDayTs = strtotime(gmdate('Y-m-d', $ts - (($safeDays - 1) * 86400)) . ' 00:00:00 UTC');
        $startTs = is_int($startDayTs) ? $startDayTs : $ts - ($safeDays * 86400);

        $buckets = [];
        $dayKeys = [];
        for ($i = 0; $i < $safeDays; $i++) {
            $dayKey = gmdate('Y-m-d', $startTs + ($i * 86400));
            $buckets[$dayKey] = 0;
            $dayKeys[] = $dayKey;
        }

        try {
            $dbInstance = $db ?? Db::get();
            $rows = $dbInstance->fetchAll(
                $dbInstance
                    ->select('created_at', 'action_taken')
                    ->from('table.securitykit_events')
                    ->where('created_at >= ?', $startTs)
                    ->where('action_taken <> ?', 'logged')
                    ->limit(20000)
            );
            foreach ($rows as $row) {
                $dayKey = gmdate('Y-m-d', (int) ($row['created_at'] ?? 0));
                if (array_key_exists($dayKey, $buckets)) {
                    $buckets[$dayKey]++;
                }
            }
        } catch (\Throwable $e) {
            // Leave zero counts.
        }

        $out = [];
        foreach ($dayKeys as $date) {
            $out[] = ['date' => substr($date, 5), 'count' => $buckets[$date]];
        }

        return $out;
    }

    /**
     * @param array<string, mixed> $context
     * @return array<string, mixed>
     */
    private static function redactContext(array $context): array
    {
        $blockedKeys = [
            'password',
            'pass',
            'pwd',
            'secret',
            'token',
            'cookie',
            'authorization',
            'totp',
            'recovery',
            'smtpPass',
            'webhookSecret'
        ];
        $clean = [];
        foreach ($context as $k => $v) {
            $keyStr = (string) $k;
            $lower = strtolower($keyStr);
            $isSensitive = false;
            foreach ($blockedKeys as $bk) {
                if (strpos($lower, strtolower($bk)) !== false) {
                    $isSensitive = true;
                    break;
                }
            }
            if ($isSensitive) {
                $clean[$keyStr] = '[REDACTED]';
            } elseif (is_scalar($v)) {
                $clean[$keyStr] = Support::truncateBytes((string) $v, 240);
            }
        }

        if (
            isset($clean['snippet'], $context['target'])
            && is_string($context['target'])
            && WafEngine::isSensitiveTarget($context['target'])
        ) {
            $clean['snippet'] = '[REDACTED]';
        }

        return $clean;
    }
}
