<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Tests;

use TypechoPlugin\SecurityKit\Service\IpResolver;
use TypechoPlugin\SecurityKit\Service\RateLimiter;
use TypechoPlugin\SecurityKit\Tests\TestCase\TypechoSqliteTestCase;

final class IpAndRateLimiterTest extends TypechoSqliteTestCase
{
    public function testIgnoresSpoofedHeadersWithoutTrustedProxy(): void
    {
        $res = IpResolver::resolve(['trustCloudflare' => '0', 'trustedProxies' => ''], [
            'REMOTE_ADDR' => '198.51.100.20',
            'HTTP_X_FORWARDED_FOR' => '127.0.0.1, 203.0.113.99',
            'HTTP_CF_CONNECTING_IP' => '203.0.113.88'
        ]);
        $this->assertSame('198.51.100.20', $res['ip']);
        $this->assertSame('REMOTE_ADDR', $res['source']);
        $this->assertFalse($res['trustedProxy']);
    }

    public function testTrustsCloudflareAndPeelsReverseProxyRightToLeft(): void
    {
        $cf = IpResolver::resolve(['trustCloudflare' => '1', 'trustedProxies' => ''], [
            'REMOTE_ADDR' => '104.16.1.2',
            'HTTP_CF_CONNECTING_IP' => '203.0.113.42'
        ]);
        $this->assertSame('203.0.113.42', $cf['ip']);
        $this->assertSame('CF-Connecting-IP', $cf['source']);

        $spoofCf = IpResolver::resolve(['trustCloudflare' => '1', 'trustedProxies' => ''], [
            'REMOTE_ADDR' => '198.51.100.55',
            'HTTP_CF_CONNECTING_IP' => '127.0.0.1'
        ]);
        $this->assertSame('198.51.100.55', $spoofCf['ip']);

        $xff = IpResolver::resolve(['trustCloudflare' => '0', 'trustedProxies' => "10.0.0.0/8\n127.0.0.1"], [
            'REMOTE_ADDR' => '127.0.0.1',
            'HTTP_X_FORWARDED_FOR' => '1.1.1.1, 203.0.113.77, 10.2.3.4'
        ]);
        $this->assertSame('203.0.113.77', $xff['ip']);
        $this->assertSame('X-Forwarded-For', $xff['source']);
        $this->assertFalse($xff['uncertain']);

        $mapped = IpResolver::normalizeIp('::ffff:203.0.113.9');
        $this->assertSame('203.0.113.9', $mapped);
    }

    public function testPrivateAndReservedIpClassification(): void
    {
        $this->assertTrue(IpResolver::isPrivateOrReservedIp('127.0.0.1'));
        $this->assertTrue(IpResolver::isPrivateOrReservedIp('10.0.0.5'));
        $this->assertTrue(IpResolver::isPrivateOrReservedIp('169.254.169.254'));
        $this->assertTrue(IpResolver::isPrivateOrReservedIp('100.64.0.1'));
        $this->assertTrue(IpResolver::isPrivateOrReservedIp('::1'));
        $this->assertTrue(IpResolver::isPrivateOrReservedIp('::ffff:127.0.0.1'));
        $this->assertTrue(IpResolver::isPrivateOrReservedIp('64:ff9b::127.0.0.1'));
        $this->assertTrue(IpResolver::isPrivateOrReservedIp('2002:7f00:0001::'));
        $this->assertFalse(IpResolver::isPrivateOrReservedIp('8.8.8.8'));
    }

    public function testBotHostnameSuffixBoundaryAndVerification(): void
    {
        $this->assertTrue(IpResolver::matchesBotHostname('crawl-66-249-66-1.googlebot.com', ['.googlebot.com']));
        $this->assertFalse(IpResolver::matchesBotHostname('googlebot.com.attacker.example', ['.googlebot.com']));

        $fake = IpResolver::verifyAndCacheBot(
            '203.0.113.1',
            'Mozilla/5.0 Googlebot/2.1',
            $this->db,
            static function (): string {
                return 'googlebot.com.evil.example';
            },
            static function (): array {
                return ['203.0.113.1'];
            }
        );
        $this->assertSame('fake', $fake);
        $this->assertFalse(IpResolver::isCachedVerifiedBot('203.0.113.1', 'Googlebot/2.1', $this->db));

        $ok = IpResolver::verifyAndCacheBot(
            '66.249.66.1',
            'Mozilla/5.0 Googlebot/2.1',
            $this->db,
            static function (): string {
                return 'crawl-66-249-66-1.googlebot.com.';
            },
            static function (): array {
                return ['66.249.66.1'];
            }
        );
        $this->assertSame('verified', $ok);
        $this->assertTrue(IpResolver::isCachedVerifiedBot('66.249.66.1', 'Googlebot/2.1', $this->db));
    }

    public function testSlidingWindowRateLimiterEnforcesLimitAndResets(): void
    {
        $base = 1700000040;
        $r1 = RateLimiter::checkAndHit('login', '203.0.113.50', 3, 60, $base);
        $r2 = RateLimiter::checkAndHit('login', '203.0.113.50', 3, 60, $base + 1);
        $r3 = RateLimiter::checkAndHit('login', '203.0.113.50', 3, 60, $base + 2);
        $r4 = RateLimiter::checkAndHit('login', '203.0.113.50', 3, 60, $base + 3);

        $this->assertTrue($r1['allowed']);
        $this->assertTrue($r2['allowed']);
        $this->assertTrue($r3['allowed']);
        $this->assertFalse($r4['allowed']);
        $this->assertGreaterThan(0, $r4['retryAfter']);

        // After two windows elapse, allowance resets cleanly.
        $rLater = RateLimiter::checkAndHit('login', '203.0.113.50', 3, 60, $base + 130);
        $this->assertTrue($rLater['allowed']);
    }

    public function testTrustedProxyHttpsDetectionRejectsUntrustedSpoofing(): void
    {
        $cfg = ['trustCloudflare' => '1', 'trustedProxies' => '10.0.0.0/8'];

        // Untrusted direct peer spoofing X-Forwarded-Proto MUST remain false.
        $this->assertFalse(\TypechoPlugin\SecurityKit\Service\Support::isHttps([
            'HTTPS' => 'off',
            'SERVER_PORT' => '80',
            'REMOTE_ADDR' => '198.51.100.44',
            'HTTP_X_FORWARDED_PROTO' => 'https'
        ], $cfg));

        // Trusted reverse proxy forwarding HTTPS MUST return true.
        $this->assertTrue(\TypechoPlugin\SecurityKit\Service\Support::isHttps([
            'HTTPS' => 'off',
            'SERVER_PORT' => '80',
            'REMOTE_ADDR' => '10.2.3.4',
            'HTTP_X_FORWARDED_PROTO' => 'https'
        ], $cfg));

        // Cloudflare edge sending CF-Visitor {"scheme":"https"} MUST return true.
        $this->assertTrue(\TypechoPlugin\SecurityKit\Service\Support::isHttps([
            'HTTPS' => 'off',
            'SERVER_PORT' => '80',
            'REMOTE_ADDR' => '104.16.1.2',
            'HTTP_CF_VISITOR' => '{"scheme":"https"}'
        ], $cfg));
    }
}
