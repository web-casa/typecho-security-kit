<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Tests;

use TypechoPlugin\SecurityKit\Service\ChallengeService;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\LoginGuard;
use TypechoPlugin\SecurityKit\Service\TotpService;
use TypechoPlugin\SecurityKit\Tests\TestCase\TypechoSqliteTestCase;

final class LoginTotpAndChallengeTest extends TypechoSqliteTestCase
{
    public function testHiddenGateAndReadOnlyPasswordVerification(): void
    {
        $cfg = ConfigManager::defaults();
        $cfg['hideAdminEnabled'] = '1';
        $cfg['hideAdminSecret'] = 'MyGateKey2026';

        $this->assertTrue(LoginGuard::matchesGateSecret($cfg, 'MyGateKey2026'));
        $this->assertFalse(LoginGuard::matchesGateSecret($cfg, 'WrongSecret'));

        $cookieVal = LoginGuard::buildGateCookieValue($cfg, \Widget\Options::alloc());
        $this->assertTrue(LoginGuard::hasValidGateCookie($cfg, null, ['__sk_gate' => $cookieVal]));
        $this->assertTrue(LoginGuard::hasValidGateCookie($cfg, \Widget\Options::alloc(), ['__sk_gate' => $cookieVal]));
        $this->assertFalse(LoginGuard::hasValidGateCookie($cfg, null, ['__sk_gate' => 'tampered.abc']));

        // Ensure read-only credential check NEVER mutates users.authCode!
        $uid = $this->seedUser('alice', 'StrongPass!123');
        $okUser = LoginGuard::verifyCredentialsReadOnly('alice', 'StrongPass!123', $this->db);
        $this->assertIsArray($okUser);
        $this->assertSame($uid, (int) $okUser['uid']);
        $this->assertNull(LoginGuard::verifyCredentialsReadOnly('alice', 'WrongPass', $this->db));

        $afterRow = $this->db->fetchRow($this->db->select('authCode')->from('table.users')->where('uid = ?', $uid));
        $this->assertIsArray($afterRow);
        $this->assertSame('initial-auth-code-alice', $afterRow['authCode']);
    }

    public function testLockoutAndAtomicPending2faConsumption(): void
    {
        $cfg = ConfigManager::defaults();
        $cfg['loginLockThreshold'] = '3';
        $cfg['loginLockMinutes'] = '10';
        $now = 1700001000;

        $this->assertFalse(LoginGuard::recordFailure('203.0.113.5', 'admin', $cfg, $this->db, $now, true));
        $this->assertFalse(LoginGuard::recordFailure('203.0.113.5', 'admin', $cfg, $this->db, $now + 1, true));
        $this->assertTrue(LoginGuard::recordFailure('203.0.113.5', 'admin', $cfg, $this->db, $now + 2, true));

        $lock = LoginGuard::checkLockout('203.0.113.5', 'admin', $this->db, $now + 5);
        $this->assertTrue($lock['locked']);
        $this->assertSame('account_pair_lock', $lock['reason']);

        // NAT neighbor targeting different account is NOT prematurely locked at pair threshold!
        $neighbor = LoginGuard::checkLockout('203.0.113.5', 'bob', $this->db, $now + 5);
        $this->assertFalse($neighbor['locked']);

        $token = LoginGuard::createPending2fa(1, true, 'https://example.com/admin/', '203.0.113.5', $this->db, $now);
        $pending = LoginGuard::getPending2fa($token, $this->db, $now + 10);
        $this->assertIsArray($pending);
        $this->assertSame(1, $pending['uid']);
        $this->assertTrue(LoginGuard::consumePending2fa($token, $this->db));
        $this->assertFalse(LoginGuard::consumePending2fa($token, $this->db));
    }

    public function testTotpCryptoAntiReplayRecoveryAndQrSvg(): void
    {
        $this->assertTrue(TotpService::isCryptoAvailable());
        $uid = $this->seedUser('secadmin', 'Pass!2026');
        $secret = 'JBSWY3DPEHPK3PXP'; // RFC test key

        // Known RFC 6238 / HOTP check: step 0 produces deterministic 6-digit string.
        $ts = 1700002000;
        $code = TotpService::computeCode($secret, $ts);
        $this->assertSame(6, strlen($code));

        $enable = TotpService::enableForUser($uid, $secret, $this->db);
        $this->assertTrue($enable['ok']);
        $this->assertCount(8, $enable['recoveryCodes']);
        $this->assertTrue(TotpService::isEnabledForUser($uid, $this->db));

        // First use passes; immediate replay in same step is atomically rejected.
        $v1 = TotpService::verifyAndConsume($uid, $code, $this->db, null, $ts);
        $this->assertTrue($v1['ok']);
        $v2 = TotpService::verifyAndConsume($uid, $code, $this->db, null, $ts);
        $this->assertFalse($v2['ok']);

        // Trusted device issuance & revocation on recovery login.
        $devToken = TotpService::issueTrustedDevice($uid, $this->db, $ts);
        $this->assertTrue(TotpService::isTrustedDeviceValid($uid, $devToken, $this->db, $ts + 60));

        $recCode = $enable['recoveryCodes'][0];
        $recRes = TotpService::verifyAndConsume($uid, $recCode, $this->db, null, $ts);
        $this->assertTrue($recRes['ok']);
        $this->assertTrue($recRes['usedRecovery']);
        $this->assertSame(7, TotpService::countRecoveryCodes($uid, $this->db));
        $this->assertFalse(TotpService::isTrustedDeviceValid($uid, $devToken, $this->db, $ts + 60));

        // Reusing same recovery code fails.
        $recAgain = TotpService::verifyAndConsume($uid, $recCode, $this->db, null, $ts);
        $this->assertFalse($recAgain['ok']);

        // Local SVG QR code structure check (zero external requests).
        $uri = TotpService::buildOtpAuthUri('Typecho', 'secadmin', $secret);
        $svg = TotpService::renderQrSvg($uri, 180);
        $this->assertStringStartsWith('<svg ', $svg);
        $this->assertStringNotContainsString('https://', $svg);
        $this->assertStringNotContainsString('src=', $svg);
        $this->assertStringNotContainsString('href=', $svg);
        $this->assertSame(
            '',
            (string) preg_replace('#xmlns="http://www\.w3\.org/2000/svg"#', '', $svg) === $svg
                ? ''
                : (
                    strpos((string) preg_replace('#xmlns="http://www\.w3\.org/2000/svg"#', '', $svg), 'http://')
                    === false
                            ? ''
                            : 'EXT_URL'
                )
        );
        $matrix = TotpService::buildQrMatrix($uri);
        $this->assertGreaterThanOrEqual(21, count($matrix));
        $this->assertSame(1, $matrix[0][0]); // Finder top-left
        $this->assertSame(1, $matrix[6][6]); // Timing corner

        // Long Chinese site title must stay within QR Version 8 byte capacity and render valid SVG.
        $zhUri = TotpService::buildOtpAuthUri('云原生与安全笔记 · 工程实践专栏', 'skadmin', $secret);
        $this->assertLessThanOrEqual(190, strlen($zhUri));
        $zhSvg = TotpService::renderQrSvg($zhUri, 168);
        $this->assertStringStartsWith('<svg ', $zhSvg);
        $this->assertStringContainsString('TOTP QR Code', $zhSvg);

        // Initial binding step prevents immediate same-window replay.
        $uid2 = $this->seedUser('secadmin2', 'Pass!2026');
        $initStep = intdiv($ts, 30);
        $en2 = TotpService::enableForUser($uid2, $secret, $this->db, null, $initStep);
        $this->assertTrue($en2['ok']);
        $replay = TotpService::verifyAndConsume($uid2, $code, $this->db, null, $ts);
        $this->assertFalse($replay['ok']);
    }

    public function testAltchaV1PowVerificationAndAtomicReplayPrevention(): void
    {
        $now = 1700003000;
        $knownNumber = 1234;
        $ch = ChallengeService::issuePowChallenge('comment', 25000, 300, $now, \Widget\Options::alloc(), $knownNumber);
        $this->assertSame('SHA-256', $ch['algorithm']);
        $this->assertStringEndsWith('&', $ch['salt']);

        $payload = base64_encode((string) json_encode([
            'algorithm' => $ch['algorithm'],
            'challenge' => $ch['challenge'],
            'number' => $knownNumber,
            'salt' => $ch['salt'],
            'signature' => $ch['signature']
        ]));

        // Scope mismatch rejected.
        $wrongScope = ChallengeService::verifyPowPayload($payload, 'login', $this->db, $now);
        $this->assertFalse($wrongScope['ok']);
        $this->assertSame('scope_mismatch', $wrongScope['code']);

        // Valid payload succeeds once EVEN when verifier omits Options (consistent deriveKey()), replay fails atomically.
        $ok = ChallengeService::verifyPowPayload($payload, 'comment', $this->db, $now);
        $this->assertTrue($ok['ok']);

        $replayed = ChallengeService::verifyPowPayload($payload, 'comment', $this->db, $now);
        $this->assertFalse($replayed['ok']);
        $this->assertSame('replayed', $replayed['code']);

        // Passive token issued with Options matches verifier called without Options.
        $passiveTok = ChallengeService::createPassiveToken('comment', $now - 5, \Widget\Options::alloc());
        $passiveRes = ChallengeService::evaluatePassive(
            [ChallengeService::TS_FIELD => $passiveTok, ChallengeService::HP_FIELD => ''],
            'comment',
            2,
            $now
        );
        $this->assertNotContains('invalid_ts_sig', $passiveRes['reasons']);

        // Wrong solution rejected.
        $ch2 = ChallengeService::issuePowChallenge('comment', 25000, 300, $now, null, 2222);
        $badPayload = base64_encode((string) json_encode([
            'algorithm' => $ch2['algorithm'],
            'challenge' => $ch2['challenge'],
            'number' => 9999,
            'salt' => $ch2['salt'],
            'signature' => $ch2['signature']
        ]));
        $bad = ChallengeService::verifyPowPayload($badPayload, 'comment', $this->db, $now);
        $this->assertFalse($bad['ok']);
        $this->assertSame('bad_solution', $bad['code']);
    }

    public function testTurnstileStrictThreeStateHandling(): void
    {
        // Missing token ALWAYS fails closed (never unavailable/fail-open).
        $missing = ChallengeService::verifyTurnstile('', 'sec', '203.0.113.1', 'example.com');
        $this->assertSame('fail', $missing['state']);

        // Rejected token ALWAYS fails closed.
        $rejected = ChallengeService::verifyTurnstile(
            'bad-tok',
            'sec',
            '203.0.113.1',
            'example.com',
            static function (): array {
                return ['ok' => true, 'status' => 200, 'body' => '{"success":false}'];
            }
        );
        $this->assertSame('fail', $rejected['state']);

        // Hostname mismatch fails closed.
        $wrongHost = ChallengeService::verifyTurnstile(
            'tok',
            'sec',
            '203.0.113.1',
            'example.com',
            static function (): array {
                return ['ok' => true, 'status' => 200, 'body' => '{"success":true,"hostname":"evil.example"}'];
            }
        );
        $this->assertSame('fail', $wrongHost['state']);

        // Valid pass.
        $pass = ChallengeService::verifyTurnstile(
            'tok',
            'sec',
            '203.0.113.1',
            'example.com',
            static function (): array {
                return ['ok' => true, 'status' => 200, 'body' => '{"success":true,"hostname":"example.com"}'];
            }
        );
        $this->assertSame('pass', $pass['state']);

        // Network outage returns unavailable (distinct from fail).
        $down = ChallengeService::verifyTurnstile(
            'tok',
            'sec',
            '203.0.113.1',
            'example.com',
            static function (): array {
                return ['ok' => false, 'status' => 0, 'body' => ''];
            }
        );
        $this->assertSame('unavailable', $down['state']);
    }
}
