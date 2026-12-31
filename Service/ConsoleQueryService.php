<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;
use Typecho\Db\Query;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Shared parameterized query builder for firewall bans and security audit logs.
 * Reused by panel/console.php and AdminAction CSV/JSON export handlers so SQL
 * filtering and pagination stay fully covered by Mago, PHPStan, and PHPantom.
 *
 * Cross-DB note: Typecho's Db\Query::filterColumn() erroneously quotes the SQL
 * ESCAPE keyword, so queries containing LIKE wildcards (%, _, \) are filtered
 * via exact case-insensitive literal substring matching in PHP.
 */
final class ConsoleQueryService
{
    /** @var array<int, string> */
    private const VALID_CATEGORIES = ['waf', 'login', 'spam', 'xmlrpc', 'upload', 'audit'];

    /** @var array<int, string> */
    private const VALID_SEVERITIES = ['info', 'warning', 'critical'];

    /** @var array<int, string> */
    private const VALID_ACTIONS = ['blocked', 'observed', 'moderated', 'logged'];

    /**
     * @return array{rows: array<int, array<string, mixed>>, total: int, page: int, pages: int, listType: string, q: string}
     */
    public static function queryBansPage(
        Db $db,
        string $listType,
        string $searchQuery,
        int $page,
        int $pageSize = 50
    ): array {
        $safeSize = max(1, min(200, $pageSize));
        $cleanType = $listType === 'block' || $listType === 'allow' ? $listType : '';
        $cleanQ = Support::truncateBytes(Support::trim($searchQuery), 128);

        if ($cleanQ !== '' && self::hasLikeWildcard($cleanQ)) {
            $listQ = $db->select()->from('table.securitykit_bans');
            self::applyBanTypeFilter($listQ, $cleanType);
            /** @var array<int, array<string, mixed>> $candidates */
            $candidates = $db->fetchAll($listQ->order('id', Db::SORT_DESC)->limit(IpListService::MAX_ENTRIES));
            $matched = self::filterRowsByLiteral($candidates, $cleanQ, ['ip_cidr', 'reason']);
            $total = count($matched);
            $pages = max(1, (int) ceil($total / $safeSize));
            $safePage = max(1, min($page, $pages));
            $rows = array_slice($matched, ($safePage - 1) * $safeSize, $safeSize);

            return [
                'rows' => $rows,
                'total' => $total,
                'page' => $safePage,
                'pages' => $pages,
                'listType' => $cleanType,
                'q' => $cleanQ
            ];
        }

        $cntQ = $db->select(['COUNT(*)' => 'cnt'])->from('table.securitykit_bans');
        $listQ = $db->select()->from('table.securitykit_bans');
        self::applyBanTypeFilter($cntQ, $cleanType);
        self::applyBanTypeFilter($listQ, $cleanType);
        if ($cleanQ !== '') {
            $like = '%' . $cleanQ . '%';
            $cntQ->where('(ip_cidr LIKE ? OR reason LIKE ?)', $like, $like);
            $listQ->where('(ip_cidr LIKE ? OR reason LIKE ?)', $like, $like);
        }

        $cntObj = $db->fetchObject($cntQ);
        $total = is_object($cntObj) ? (int) $cntObj->cnt : 0;
        $pages = max(1, (int) ceil($total / $safeSize));
        $safePage = max(1, min($page, $pages));

        /** @var array<int, array<string, mixed>> $rows */
        $rows = $db->fetchAll(
            $listQ
                ->order('id', Db::SORT_DESC)
                ->offset(($safePage - 1) * $safeSize)
                ->limit($safeSize)
        );

        return [
            'rows' => $rows,
            'total' => $total,
            'page' => $safePage,
            'pages' => $pages,
            'listType' => $cleanType,
            'q' => $cleanQ
        ];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public static function queryExportBans(
        Db $db,
        string $listType,
        string $searchQuery,
        int $limit = IpListService::MAX_ENTRIES
    ): array {
        $cleanType = $listType === 'block' || $listType === 'allow' ? $listType : '';
        $cleanQ = Support::truncateBytes(Support::trim($searchQuery), 128);
        $safeLimit = max(1, min(IpListService::MAX_ENTRIES, $limit));

        $query = $db->select()->from('table.securitykit_bans');
        self::applyBanTypeFilter($query, $cleanType);
        if ($cleanQ !== '' && self::hasLikeWildcard($cleanQ)) {
            /** @var array<int, array<string, mixed>> $candidates */
            $candidates = $db->fetchAll($query->order('id', Db::SORT_DESC)->limit(IpListService::MAX_ENTRIES));

            return array_slice(self::filterRowsByLiteral($candidates, $cleanQ, ['ip_cidr', 'reason']), 0, $safeLimit);
        }
        if ($cleanQ !== '') {
            $like = '%' . $cleanQ . '%';
            $query->where('(ip_cidr LIKE ? OR reason LIKE ?)', $like, $like);
        }

        /** @var array<int, array<string, mixed>> $rows */
        $rows = $db->fetchAll($query->order('id', Db::SORT_DESC)->limit($safeLimit));

        return $rows;
    }

    /**
     * @param array<string, string> $filters
     * @return array{
     *   rows: array<int, array<string, mixed>>,
     *   total: int,
     *   page: int,
     *   pages: int,
     *   filters: array{q: string, category: string, severity: string, action_taken: string, date_from: string, date_to: string}
     * }
     */
    public static function queryAuditEventsPage(Db $db, array $filters, int $page, int $pageSize = 50): array
    {
        $safeSize = max(1, min(200, $pageSize));
        $clean = self::normalizeEventFilters($filters);

        if ($clean['q'] !== '' && self::hasLikeWildcard($clean['q'])) {
            $listQ = $db->select()->from('table.securitykit_events');
            self::applyEventStructuredFilters($listQ, $clean);
            /** @var array<int, array<string, mixed>> $candidates */
            $candidates = $db->fetchAll($listQ->order('id', Db::SORT_DESC)->limit(50000));
            $matched = self::filterRowsByLiteral($candidates, $clean['q'], [
                'summary',
                'ip',
                'target_account',
                'rule_id'
            ]);
            $total = count($matched);
            $pages = max(1, (int) ceil($total / $safeSize));
            $safePage = max(1, min($page, $pages));
            $rows = array_slice($matched, ($safePage - 1) * $safeSize, $safeSize);

            return [
                'rows' => $rows,
                'total' => $total,
                'page' => $safePage,
                'pages' => $pages,
                'filters' => $clean
            ];
        }

        $cntQ = $db->select(['COUNT(*)' => 'cnt'])->from('table.securitykit_events');
        $listQ = $db->select()->from('table.securitykit_events');
        self::applyEventStructuredFilters($cntQ, $clean);
        self::applyEventStructuredFilters($listQ, $clean);
        if ($clean['q'] !== '') {
            $like = '%' . $clean['q'] . '%';
            $cntQ->where(
                '(summary LIKE ? OR ip LIKE ? OR target_account LIKE ? OR rule_id LIKE ?)',
                $like,
                $like,
                $like,
                $like
            );
            $listQ->where(
                '(summary LIKE ? OR ip LIKE ? OR target_account LIKE ? OR rule_id LIKE ?)',
                $like,
                $like,
                $like,
                $like
            );
        }

        $cntObj = $db->fetchObject($cntQ);
        $total = is_object($cntObj) ? (int) $cntObj->cnt : 0;
        $pages = max(1, (int) ceil($total / $safeSize));
        $safePage = max(1, min($page, $pages));

        /** @var array<int, array<string, mixed>> $rows */
        $rows = $db->fetchAll(
            $listQ
                ->order('id', Db::SORT_DESC)
                ->offset(($safePage - 1) * $safeSize)
                ->limit($safeSize)
        );

        return [
            'rows' => $rows,
            'total' => $total,
            'page' => $safePage,
            'pages' => $pages,
            'filters' => $clean
        ];
    }

    /**
     * @param array<string, string> $filters
     * @return array<int, array<string, mixed>>
     */
    public static function queryExportEvents(Db $db, array $filters, int $limit = 5000): array
    {
        $clean = self::normalizeEventFilters($filters);
        $safeLimit = max(1, min(10000, $limit));

        $query = $db->select()->from('table.securitykit_events');
        self::applyEventStructuredFilters($query, $clean);
        if ($clean['q'] !== '' && self::hasLikeWildcard($clean['q'])) {
            /** @var array<int, array<string, mixed>> $candidates */
            $candidates = $db->fetchAll($query->order('id', Db::SORT_DESC)->limit(50000));

            return array_slice(self::filterRowsByLiteral($candidates, $clean['q'], [
                'summary',
                'ip',
                'target_account',
                'rule_id'
            ]), 0, $safeLimit);
        }
        if ($clean['q'] !== '') {
            $like = '%' . $clean['q'] . '%';
            $query->where(
                '(summary LIKE ? OR ip LIKE ? OR target_account LIKE ? OR rule_id LIKE ?)',
                $like,
                $like,
                $like,
                $like
            );
        }

        /** @var array<int, array<string, mixed>> $rows */
        $rows = $db->fetchAll($query->order('id', Db::SORT_DESC)->limit($safeLimit));

        return $rows;
    }

    /**
     * @param array<string, string> $filters
     * @return array{q: string, category: string, severity: string, action_taken: string, date_from: string, date_to: string}
     */
    private static function normalizeEventFilters(array $filters): array
    {
        $q = Support::truncateBytes(Support::trim($filters['q'] ?? ''), 128);
        $cat = Support::trim($filters['category'] ?? '');
        $sev = Support::trim($filters['severity'] ?? '');
        $act = Support::trim($filters['action_taken'] ?? '');
        $from = Support::trim($filters['date_from'] ?? '');
        $to = Support::trim($filters['date_to'] ?? '');

        return [
            'q' => $q,
            'category' => in_array($cat, self::VALID_CATEGORIES, true) ? $cat : '',
            'severity' => in_array($sev, self::VALID_SEVERITIES, true) ? $sev : '',
            'action_taken' => in_array($act, self::VALID_ACTIONS, true) ? $act : '',
            'date_from' => preg_match('/^\d{4}-\d{2}-\d{2}$/', $from) === 1 ? $from : '',
            'date_to' => preg_match('/^\d{4}-\d{2}-\d{2}$/', $to) === 1 ? $to : ''
        ];
    }

    private static function applyBanTypeFilter(Query $query, string $listType): void
    {
        if ($listType !== '') {
            $query->where('list_type = ?', $listType);
        }
    }

    /**
     * @param array{q: string, category: string, severity: string, action_taken: string, date_from: string, date_to: string} $filters
     */
    private static function applyEventStructuredFilters(Query $query, array $filters): void
    {
        if ($filters['category'] !== '') {
            $query->where('category = ?', $filters['category']);
        }
        if ($filters['severity'] !== '') {
            $query->where('severity = ?', $filters['severity']);
        }
        if ($filters['action_taken'] !== '') {
            $query->where('action_taken = ?', $filters['action_taken']);
        }
        if ($filters['date_from'] !== '') {
            $fromTs = strtotime($filters['date_from'] . ' 00:00:00 UTC');
            if (is_int($fromTs)) {
                $query->where('created_at >= ?', $fromTs);
            }
        }
        if ($filters['date_to'] !== '') {
            $toTs = strtotime($filters['date_to'] . ' 23:59:59 UTC');
            if (is_int($toTs)) {
                $query->where('created_at <= ?', $toTs);
            }
        }
    }

    private static function hasLikeWildcard(string $value): bool
    {
        return strpos($value, '%') !== false || strpos($value, '_') !== false || strpos($value, '\\') !== false;
    }

    /**
     * @param array<int, array<string, mixed>> $rows
     * @param array<int, string> $columns
     * @return array<int, array<string, mixed>>
     */
    private static function filterRowsByLiteral(array $rows, string $needle, array $columns): array
    {
        $out = [];
        foreach ($rows as $row) {
            foreach ($columns as $col) {
                $val = (string) ($row[$col] ?? '');
                $found = function_exists('mb_stripos')
                    ? mb_stripos($val, $needle, 0, 'UTF-8') !== false
                    : stripos($val, $needle) !== false;
                if ($found) {
                    $out[] = $row;
                    break;
                }
            }
        }

        return $out;
    }
}
