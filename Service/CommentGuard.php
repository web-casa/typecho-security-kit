<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;
use Typecho\Widget\Exception as WidgetException;
use Widget\Options;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Low-friction anti-spam guard for comments and trackbacks.
 * Compatible with Typecho 1.2.1 & 1.3+ filter chaining semantics.
 * Prefers moving borderline comments to 'waiting' instead of dropping genuine user text.
 */
final class CommentGuard
{
    /**
     * Evaluates a comment array before insertion.
     *
     * @param array<string, mixed> $comment
     * @param array<string, mixed> $config
     * @param array<array-key, mixed> $postData
     * @param callable|null $turnstilePoster Optional injectable poster for unit tests.
     * @return array{comment: array<string, mixed>, action: string, reason: string, riskScore: int}
     * @throws WidgetException
     */
    public static function evaluateComment(
        array $comment,
        array $config,
        string $clientIp,
        array $postData,
        bool $isLoggedInUser = false,
        ?Db $db = null,
        ?Options $options = null,
        ?callable $turnstilePoster = null
    ): array {
        $mode = (string) ($config['commentGuardMode'] ?? 'passive');
        if ($mode === 'off' || $isLoggedInUser) {
            return ['comment' => $comment, 'action' => 'allow', 'reason' => '', 'riskScore' => 0];
        }

        // Per-IP comment submission rate limit.
        $limit = max(1, (int) ($config['commentRateLimit'] ?? 6));
        $window = max(10, (int) ($config['commentRateWindow'] ?? 60));
        $rate = RateLimiter::checkAndHit('comment', $clientIp, $limit, $window);
        if (!$rate['degraded'] && !$rate['allowed']) {
            throw new WidgetException('评论提交过于频繁，请稍候 ' . max(1, $rate['retryAfter']) . ' 秒再试。', 429);
        }

        $riskScore = 0;
        $reasons = [];

        // 1. Challenge check (passive / ALTCHA-PoW / Turnstile).
        if ($mode === 'pow') {
            $payload = isset($postData[ChallengeService::POW_FIELD])
            && is_string($postData[ChallengeService::POW_FIELD])
                ? $postData[ChallengeService::POW_FIELD]
                : '';
            $powRes = ChallengeService::verifyPowPayload($payload, 'comment', $db, null, $options);
            if (!$powRes['ok']) {
                throw new WidgetException($powRes['message'], 403);
            }
        } elseif ($mode === 'turnstile') {
            $token = isset($postData[ChallengeService::TURNSTILE_FIELD])
            && is_string($postData[ChallengeService::TURNSTILE_FIELD])
                ? $postData[ChallengeService::TURNSTILE_FIELD]
                : '';
            $secret = (string) ($config['turnstileSecretKey'] ?? '');
            $siteHost = strtolower((string) parse_url(Support::trustedSiteUrl($options, $db), PHP_URL_HOST));
            $tsRes = ChallengeService::verifyTurnstile($token, $secret, $clientIp, $siteHost, $turnstilePoster);
            if ($tsRes['state'] === 'fail') {
                // Missing or invalid Turnstile token ALWAYS fails closed (never fail-open).
                throw new WidgetException($tsRes['message'], 403);
            }
            if ($tsRes['state'] === 'unavailable') {
                if ((string) ($config['turnstileFailSafe'] ?? '1') === '1') {
                    // Preserve genuine reader comment in moderation queue during cloud outage.
                    $riskScore += 50;
                    $reasons[] = 'turnstile_unavailable_moderated';
                } else {
                    throw new WidgetException('人机验证服务暂不可用，请稍后重试。', 503);
                }
            }
        } else {
            $passive = ChallengeService::evaluatePassive($postData, 'comment', 2, null, $options);
            $riskScore += $passive['riskScore'];
            $reasons = array_merge($reasons, $passive['reasons']);
        }

        // 2. Content spam heuristics (never auto-drop long benign comments; reserve hard reject for obvious abuse).
        $text = isset($comment['text']) && is_string($comment['text']) ? $comment['text'] : '';
        $author = isset($comment['author']) && is_string($comment['author']) ? $comment['author'] : '';
        $url = isset($comment['url']) && is_string($comment['url']) ? $comment['url'] : '';

        $linkCount = preg_match_all('/https?:\/\//i', $text);
        if (is_int($linkCount) && $linkCount >= 4) {
            $riskScore += 40;
            $reasons[] = 'excessive_links';
        } elseif (is_int($linkCount) && $linkCount >= 2) {
            $riskScore += 15;
            $reasons[] = 'multiple_links';
        }

        if (
            preg_match(
                '/\[url\s*=|<a\s+href\s*=|\b(?:viagra|casino|crypto\s+airdrop|porn|博彩|代开发票|刷单|办证)\b/i',
                $text . ' ' . $author
            ) === 1
        ) {
            $riskScore += 55;
            $reasons[] = 'spam_keywords';
        }

        if ($url !== '' && preg_match('/^https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/', $url) === 1) {
            $riskScore += 20;
            $reasons[] = 'ip_url';
        }

        // High-confidence bot trap (honeypot + spam signal or very high score).
        $riskPolicy = (string) ($config['commentActionOnRisk'] ?? 'moderate');
        if ($riskScore >= 100 || $riskPolicy === 'reject' && $riskScore >= 60) {
            throw new WidgetException('评论未通过反垃圾安全检测，请精简链接或稍后重试。', 403);
        }

        if ($riskScore >= 35) {
            $comment['status'] = 'waiting';

            return [
                'comment' => $comment,
                'action' => 'moderated',
                'reason' => implode(',', $reasons),
                'riskScore' => $riskScore
            ];
        }

        return [
            'comment' => $comment,
            'action' => 'allow',
            'reason' => implode(',', $reasons),
            'riskScore' => $riskScore
        ];
    }

    /**
     * Evaluates legacy trackback requests.
     *
     * @param array<string, mixed> $trackback
     * @param array<string, mixed> $config
     * @return array<string, mixed>
     * @throws WidgetException
     */
    public static function evaluateTrackback(array $trackback, array $config): array
    {
        if ((string) ($config['xmlrpcMode'] ?? 'disable_all') === 'disable_all') {
            throw new WidgetException('站点已关闭 Trackback / Pingback 接收。', 403);
        }
        $trackback['status'] = 'waiting';

        return $trackback;
    }
}
