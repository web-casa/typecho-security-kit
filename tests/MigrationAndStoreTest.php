<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Tests;

use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\Migration;
use TypechoPlugin\SecurityKit\Tests\TestCase\TypechoSqliteTestCase;

final class MigrationAndStoreTest extends TypechoSqliteTestCase
{
    public function testMigrationIsIdempotentAndCreatesFourTables(): void
    {
        Migration::migrate($this->db);
        Migration::migrate($this->db);

        foreach ([
            Migration::TABLE_BANS,
            Migration::TABLE_EVENTS,
            Migration::TABLE_STATES,
            Migration::TABLE_SCANS
        ] as $tbl) {
            $full = $this->db->getPrefix() . $tbl;
            $cols = $this->db->fetchAll($this->db->query("PRAGMA table_info(\"{$full}\")"));
            $this->assertNotEmpty($cols, "Expected columns in {$full}");
            $colNames = array_column($cols, 'name');
            foreach (['order', 'key', 'user', 'group', 'desc', 'index'] as $reserved) {
                $this->assertNotContains($reserved, $colNames, "Reserved SQL keyword {$reserved} in {$full}");
            }
        }
    }

    public function testNormalizeDriverAcceptsAllThreeEngines(): void
    {
        $this->assertSame('mysql', Migration::normalizeDriver('Mysqli'));
        $this->assertSame('mysql', Migration::normalizeDriver('Pdo_Mysql'));
        $this->assertSame('pgsql', Migration::normalizeDriver('Pdo_Pgsql'));
        $this->assertSame('pgsql', Migration::normalizeDriver('Postgres'));
        $this->assertSame('sqlite', Migration::normalizeDriver('SQLite'));
        $this->assertSame('sqlite', Migration::normalizeDriver('Pdo_SQLite'));
    }

    public function testAuditLoggerRedactsSecretsAndPrunesBounded(): void
    {
        AuditLogger::log(
            'login',
            'warning',
            'blocked',
            'test event',
            '203.0.113.5',
            'RULE-1',
            'POST',
            '/action/login',
            'admin',
            [
                'password' => 'super-secret-pw',
                'totp_code' => '123456',
                'cookie' => 'auth=xyz',
                'note' => 'safe-detail'
            ],
            [],
            $this->db
        );

        $row = $this->db->fetchRow($this->db->select('context_json')->from('table.securitykit_events')->limit(1));
        $this->assertIsArray($row);
        $json = (string) $row['context_json'];
        $this->assertStringNotContainsString('super-secret-pw', $json);
        $this->assertStringNotContainsString('123456', $json);
        $this->assertStringNotContainsString('auth=xyz', $json);
        $this->assertStringContainsString('[REDACTED]', $json);
        $this->assertStringContainsString('safe-detail', $json);

        // Insert old row + expired ephemeral state + permanent state.
        $oldTs = time() - (40 * 86400);
        $this->db->query($this->db
            ->insert('table.securitykit_events')
            ->rows([
                'category' => 'waf',
                'severity' => 'info',
                'action_taken' => 'observed',
                'rule_id' => 'OLD-1',
                'ip' => '198.51.100.1',
                'method' => 'GET',
                'request_uri' => '/old',
                'target_account' => '',
                'summary' => 'old',
                'context_json' => '{}',
                'created_at' => $oldTs
            ]));
        $this->db->query($this->db
            ->insert('table.securitykit_states')
            ->rows([
                'state_key' => 'pow:expired',
                'category' => 'pow',
                'owner_uid' => 0,
                'step_counter' => 0,
                'payload' => 'comment',
                'expires_at' => time() - 10,
                'created_at' => time() - 100
            ]));
        $this->db->query($this->db
            ->insert('table.securitykit_states')
            ->rows([
                'state_key' => 'totp_cfg:99',
                'category' => 'totp_cfg',
                'owner_uid' => 99,
                'step_counter' => 0,
                'payload' => 'perm',
                'expires_at' => 0,
                'created_at' => time() - 100
            ]));

        AuditLogger::prune(30, 5000, $this->db);

        $this->assertNull($this->db->fetchRow(
            $this->db->select('id')->from('table.securitykit_events')->where('rule_id = ?', 'OLD-1')
        ));
        $this->assertNull($this->db->fetchRow(
            $this->db->select('state_key')->from('table.securitykit_states')->where('state_key = ?', 'pow:expired')
        ));
        $this->assertIsArray($this->db->fetchRow(
            $this->db->select('state_key')->from('table.securitykit_states')->where('state_key = ?', 'totp_cfg:99')
        ));

        $days = AuditLogger::dailyCounts(7, $this->db);
        $this->assertCount(7, $days);
        $this->assertSame(1, $days[6]['count']);
    }
}
