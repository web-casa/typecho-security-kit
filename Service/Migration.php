<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;
use Typecho\Plugin\Exception as PluginException;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Cross-database idempotent schema migration for MySQL/MariaDB, PostgreSQL, and SQLite3.
 */
final class Migration
{
    public const TABLE_BANS = 'securitykit_bans';
    public const TABLE_EVENTS = 'securitykit_events';
    public const TABLE_STATES = 'securitykit_states';
    public const TABLE_SCANS = 'securitykit_scans';

    public static function migrate(?Db $db = null): void
    {
        $dbInstance = $db ?? Db::get();
        $driver = self::normalizeDriver($dbInstance->getAdapterName());
        $prefix = $dbInstance->getPrefix();

        $bans = $prefix . self::TABLE_BANS;
        $events = $prefix . self::TABLE_EVENTS;
        $states = $prefix . self::TABLE_STATES;
        $scans = $prefix . self::TABLE_SCANS;

        $statements = self::buildCreateStatements($driver, $bans, $events, $states, $scans);
        foreach ($statements as $sql) {
            $dbInstance->query($sql, Db::WRITE);
        }

        // Idempotent upgrade check example: ensure hit_count exists if upgrading from an older layout.
        self::ensureColumn(
            $dbInstance,
            $driver,
            $bans,
            'hit_count',
            'integer NOT NULL DEFAULT 0',
            'int unsigned NOT NULL DEFAULT 0',
            'INTEGER NOT NULL DEFAULT 0'
        );
    }

    public static function dropAll(?Db $db = null): void
    {
        $dbInstance = $db ?? Db::get();
        $driver = self::normalizeDriver($dbInstance->getAdapterName());
        $prefix = $dbInstance->getPrefix();
        $tables = [
            $prefix . self::TABLE_BANS,
            $prefix . self::TABLE_EVENTS,
            $prefix . self::TABLE_STATES,
            $prefix . self::TABLE_SCANS
        ];

        foreach ($tables as $tbl) {
            $quoted = $driver === 'mysql' ? '`' . $tbl . '`' : '"' . $tbl . '"';
            $dbInstance->query('DROP TABLE IF EXISTS ' . $quoted, Db::WRITE);
        }
    }

    public static function normalizeDriver(string $adapterName): string
    {
        $lower = strtolower($adapterName);
        if (strpos($lower, 'pgsql') !== false || strpos($lower, 'postgres') !== false) {
            return 'pgsql';
        }
        if (strpos($lower, 'sqlite') !== false) {
            return 'sqlite';
        }
        if (strpos($lower, 'mysql') !== false) {
            return 'mysql';
        }

        throw new PluginException('不支持的数据库适配器：' . $adapterName);
    }

    /**
     * @return array<int, string>
     */
    private static function buildCreateStatements(
        string $driver,
        string $bans,
        string $events,
        string $states,
        string $scans
    ): array {
        switch ($driver) {
            case 'mysql':
                return [
                    "CREATE TABLE IF NOT EXISTS `{$bans}` (
                        `id` int unsigned NOT NULL AUTO_INCREMENT,
                        `ip_cidr` varchar(64) NOT NULL DEFAULT '',
                        `list_type` varchar(16) NOT NULL DEFAULT 'block',
                        `source` varchar(24) NOT NULL DEFAULT 'manual',
                        `reason` varchar(255) NOT NULL DEFAULT '',
                        `hit_count` int unsigned NOT NULL DEFAULT 0,
                        `expires_at` int unsigned NOT NULL DEFAULT 0,
                        `created_at` int unsigned NOT NULL DEFAULT 0,
                        PRIMARY KEY (`id`),
                        UNIQUE KEY `uniq_sk_ban_ip_type` (`ip_cidr`, `list_type`),
                        KEY `idx_sk_ban_exp` (`expires_at`)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
                    "CREATE TABLE IF NOT EXISTS `{$events}` (
                        `id` int unsigned NOT NULL AUTO_INCREMENT,
                        `category` varchar(24) NOT NULL DEFAULT 'waf',
                        `severity` varchar(16) NOT NULL DEFAULT 'info',
                        `action_taken` varchar(24) NOT NULL DEFAULT 'logged',
                        `rule_id` varchar(64) NOT NULL DEFAULT '',
                        `ip` varchar(64) NOT NULL DEFAULT '',
                        `method` varchar(16) NOT NULL DEFAULT '',
                        `request_uri` varchar(255) NOT NULL DEFAULT '',
                        `target_account` varchar(64) NOT NULL DEFAULT '',
                        `summary` varchar(255) NOT NULL DEFAULT '',
                        `context_json` text NOT NULL,
                        `created_at` int unsigned NOT NULL DEFAULT 0,
                        PRIMARY KEY (`id`),
                        KEY `idx_sk_evt_cat_time` (`category`, `created_at`),
                        KEY `idx_sk_evt_ip_time` (`ip`, `created_at`),
                        KEY `idx_sk_evt_time` (`created_at`)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
                    "CREATE TABLE IF NOT EXISTS `{$states}` (
                        `state_key` varchar(128) NOT NULL,
                        `category` varchar(32) NOT NULL DEFAULT '',
                        `owner_uid` int unsigned NOT NULL DEFAULT 0,
                        `step_counter` bigint NOT NULL DEFAULT 0,
                        `payload` text NOT NULL,
                        `expires_at` int unsigned NOT NULL DEFAULT 0,
                        `created_at` int unsigned NOT NULL DEFAULT 0,
                        PRIMARY KEY (`state_key`),
                        KEY `idx_sk_state_cat_uid` (`category`, `owner_uid`),
                        KEY `idx_sk_state_exp` (`expires_at`)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
                    "CREATE TABLE IF NOT EXISTS `{$scans}` (
                        `id` int unsigned NOT NULL AUTO_INCREMENT,
                        `scan_type` varchar(24) NOT NULL DEFAULT 'report',
                        `core_version` varchar(32) NOT NULL DEFAULT '',
                        `status` varchar(16) NOT NULL DEFAULT 'ok',
                        `issue_count` int unsigned NOT NULL DEFAULT 0,
                        `summary` varchar(255) NOT NULL DEFAULT '',
                        `payload_json` mediumtext NOT NULL,
                        `created_at` int unsigned NOT NULL DEFAULT 0,
                        PRIMARY KEY (`id`),
                        KEY `idx_sk_scan_type_time` (`scan_type`, `created_at`)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
                ];

            case 'pgsql':
                return [
                    "CREATE TABLE IF NOT EXISTS \"{$bans}\" (
                        \"id\" serial PRIMARY KEY,
                        \"ip_cidr\" varchar(64) NOT NULL DEFAULT '',
                        \"list_type\" varchar(16) NOT NULL DEFAULT 'block',
                        \"source\" varchar(24) NOT NULL DEFAULT 'manual',
                        \"reason\" varchar(255) NOT NULL DEFAULT '',
                        \"hit_count\" integer NOT NULL DEFAULT 0,
                        \"expires_at\" integer NOT NULL DEFAULT 0,
                        \"created_at\" integer NOT NULL DEFAULT 0
                    )",
                    "CREATE UNIQUE INDEX IF NOT EXISTS \"uniq_{$bans}_ip_type\" ON \"{$bans}\" (\"ip_cidr\", \"list_type\")",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$bans}_exp\" ON \"{$bans}\" (\"expires_at\")",
                    "CREATE TABLE IF NOT EXISTS \"{$events}\" (
                        \"id\" serial PRIMARY KEY,
                        \"category\" varchar(24) NOT NULL DEFAULT 'waf',
                        \"severity\" varchar(16) NOT NULL DEFAULT 'info',
                        \"action_taken\" varchar(24) NOT NULL DEFAULT 'logged',
                        \"rule_id\" varchar(64) NOT NULL DEFAULT '',
                        \"ip\" varchar(64) NOT NULL DEFAULT '',
                        \"method\" varchar(16) NOT NULL DEFAULT '',
                        \"request_uri\" varchar(255) NOT NULL DEFAULT '',
                        \"target_account\" varchar(64) NOT NULL DEFAULT '',
                        \"summary\" varchar(255) NOT NULL DEFAULT '',
                        \"context_json\" text NOT NULL DEFAULT '{}',
                        \"created_at\" integer NOT NULL DEFAULT 0
                    )",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$events}_cat_time\" ON \"{$events}\" (\"category\", \"created_at\")",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$events}_ip_time\" ON \"{$events}\" (\"ip\", \"created_at\")",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$events}_time\" ON \"{$events}\" (\"created_at\")",
                    "CREATE TABLE IF NOT EXISTS \"{$states}\" (
                        \"state_key\" varchar(128) PRIMARY KEY,
                        \"category\" varchar(32) NOT NULL DEFAULT '',
                        \"owner_uid\" integer NOT NULL DEFAULT 0,
                        \"step_counter\" bigint NOT NULL DEFAULT 0,
                        \"payload\" text NOT NULL DEFAULT '{}',
                        \"expires_at\" integer NOT NULL DEFAULT 0,
                        \"created_at\" integer NOT NULL DEFAULT 0
                    )",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$states}_cat_uid\" ON \"{$states}\" (\"category\", \"owner_uid\")",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$states}_exp\" ON \"{$states}\" (\"expires_at\")",
                    "CREATE TABLE IF NOT EXISTS \"{$scans}\" (
                        \"id\" serial PRIMARY KEY,
                        \"scan_type\" varchar(24) NOT NULL DEFAULT 'report',
                        \"core_version\" varchar(32) NOT NULL DEFAULT '',
                        \"status\" varchar(16) NOT NULL DEFAULT 'ok',
                        \"issue_count\" integer NOT NULL DEFAULT 0,
                        \"summary\" varchar(255) NOT NULL DEFAULT '',
                        \"payload_json\" text NOT NULL DEFAULT '{}',
                        \"created_at\" integer NOT NULL DEFAULT 0
                    )",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$scans}_type_time\" ON \"{$scans}\" (\"scan_type\", \"created_at\")"
                ];

            default:
                return [
                    "CREATE TABLE IF NOT EXISTS \"{$bans}\" (
                        \"id\" INTEGER PRIMARY KEY AUTOINCREMENT,
                        \"ip_cidr\" TEXT NOT NULL DEFAULT '',
                        \"list_type\" TEXT NOT NULL DEFAULT 'block',
                        \"source\" TEXT NOT NULL DEFAULT 'manual',
                        \"reason\" TEXT NOT NULL DEFAULT '',
                        \"hit_count\" INTEGER NOT NULL DEFAULT 0,
                        \"expires_at\" INTEGER NOT NULL DEFAULT 0,
                        \"created_at\" INTEGER NOT NULL DEFAULT 0
                    )",
                    "CREATE UNIQUE INDEX IF NOT EXISTS \"uniq_{$bans}_ip_type\" ON \"{$bans}\" (\"ip_cidr\", \"list_type\")",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$bans}_exp\" ON \"{$bans}\" (\"expires_at\")",
                    "CREATE TABLE IF NOT EXISTS \"{$events}\" (
                        \"id\" INTEGER PRIMARY KEY AUTOINCREMENT,
                        \"category\" TEXT NOT NULL DEFAULT 'waf',
                        \"severity\" TEXT NOT NULL DEFAULT 'info',
                        \"action_taken\" TEXT NOT NULL DEFAULT 'logged',
                        \"rule_id\" TEXT NOT NULL DEFAULT '',
                        \"ip\" TEXT NOT NULL DEFAULT '',
                        \"method\" TEXT NOT NULL DEFAULT '',
                        \"request_uri\" TEXT NOT NULL DEFAULT '',
                        \"target_account\" TEXT NOT NULL DEFAULT '',
                        \"summary\" TEXT NOT NULL DEFAULT '',
                        \"context_json\" TEXT NOT NULL DEFAULT '{}',
                        \"created_at\" INTEGER NOT NULL DEFAULT 0
                    )",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$events}_cat_time\" ON \"{$events}\" (\"category\", \"created_at\")",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$events}_ip_time\" ON \"{$events}\" (\"ip\", \"created_at\")",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$events}_time\" ON \"{$events}\" (\"created_at\")",
                    "CREATE TABLE IF NOT EXISTS \"{$states}\" (
                        \"state_key\" TEXT PRIMARY KEY,
                        \"category\" TEXT NOT NULL DEFAULT '',
                        \"owner_uid\" INTEGER NOT NULL DEFAULT 0,
                        \"step_counter\" INTEGER NOT NULL DEFAULT 0,
                        \"payload\" TEXT NOT NULL DEFAULT '{}',
                        \"expires_at\" INTEGER NOT NULL DEFAULT 0,
                        \"created_at\" INTEGER NOT NULL DEFAULT 0
                    )",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$states}_cat_uid\" ON \"{$states}\" (\"category\", \"owner_uid\")",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$states}_exp\" ON \"{$states}\" (\"expires_at\")",
                    "CREATE TABLE IF NOT EXISTS \"{$scans}\" (
                        \"id\" INTEGER PRIMARY KEY AUTOINCREMENT,
                        \"scan_type\" TEXT NOT NULL DEFAULT 'report',
                        \"core_version\" TEXT NOT NULL DEFAULT '',
                        \"status\" TEXT NOT NULL DEFAULT 'ok',
                        \"issue_count\" INTEGER NOT NULL DEFAULT 0,
                        \"summary\" TEXT NOT NULL DEFAULT '',
                        \"payload_json\" TEXT NOT NULL DEFAULT '{}',
                        \"created_at\" INTEGER NOT NULL DEFAULT 0
                    )",
                    "CREATE INDEX IF NOT EXISTS \"idx_{$scans}_type_time\" ON \"{$scans}\" (\"scan_type\", \"created_at\")"
                ];
        }
    }

    private static function ensureColumn(
        Db $db,
        string $driver,
        string $table,
        string $column,
        string $pgType,
        string $mysqlType,
        string $sqliteType
    ): void {
        $cols = self::getTableColumns($db, $driver, $table);
        if (in_array($column, $cols, true)) {
            return;
        }
        switch ($driver) {
            case 'mysql':
                $alter = "ALTER TABLE `{$table}` ADD COLUMN `{$column}` {$mysqlType}";
                break;
            case 'pgsql':
                $alter = "ALTER TABLE \"{$table}\" ADD COLUMN \"{$column}\" {$pgType}";
                break;
            default:
                $alter = "ALTER TABLE \"{$table}\" ADD COLUMN \"{$column}\" {$sqliteType}";
                break;
        }
        try {
            $db->query($alter, Db::WRITE);
        } catch (\Throwable $e) {
            if (!in_array($column, self::getTableColumns($db, $driver, $table), true)) {
                throw $e;
            }
        }
    }

    /**
     * @return array<int, string>
     */
    private static function getTableColumns(Db $db, string $driver, string $table): array
    {
        switch ($driver) {
            case 'mysql':
                $rows = $db->fetchAll($db->query("SHOW COLUMNS FROM `{$table}`", Db::WRITE));
                $col = 'Field';
                break;
            case 'pgsql':
                $q = $db
                    ->select('column_name')
                    ->from('information_schema.columns')
                    ->where('table_schema = current_schema()')
                    ->where('table_name = ?', $table);
                $rows = $db->fetchAll($db->query($q, Db::WRITE));
                $col = 'column_name';
                break;
            default:
                $rows = $db->fetchAll($db->query("PRAGMA table_info(\"{$table}\")", Db::WRITE));
                $col = 'name';
                break;
        }
        $columns = [];
        foreach ($rows as $row) {
            if (is_array($row) && isset($row[$col]) && is_scalar($row[$col])) {
                $columns[] = (string) $row[$col];
            }
        }

        return $columns;
    }
}
