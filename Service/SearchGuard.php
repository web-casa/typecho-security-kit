<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Widget\Options;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Full-site search anti-abuse & Turnstile-like pre-query gate:
 *  - Validates keyword length, null bytes, and wildcard/term count before LIKE full-table scans
 *  - Issues IP+UA bound HttpOnly HMAC pass cookies so legitimate readers verify once per TTL window
 *  - Issues signed server-side PoW fallback tokens when Cloudflare Turnstile is unreachable
 *  - Renders a clean, noindex/no-store auto-solving challenge interstitial (403)
 */
final class SearchGuard
{
    public const FALLBACK_FIELD = 'sk_pow_fallback';
    public const RETURN_TO_FIELD = 'return_to';
    public const NOINDEX_HEADER = 'noindex, nofollow, noarchive';

    /**
     * @param array<string, mixed> $config
     * @return array{ok: bool, code: string, message: string}
     */
    public static function validateKeywords(string $keywords, array $config): array
    {
        if (strpos($keywords, "\0") !== false) {
            return ['ok' => false, 'code' => 'null_byte', 'message' => '搜索关键词包含非法字符，请重新输入。'];
        }
        $clean = Support::trim($keywords);
        if ($clean === '') {
            return ['ok' => true, 'code' => 'empty', 'message' => ''];
        }
        if (strlen($clean) > 256) {
            return ['ok' => false, 'code' => 'too_long_bytes', 'message' => '搜索关键词过长，请精简后重试。'];
        }

        $maxChars = max(8, min(200, (int) ($config['searchMaxKeywordChars'] ?? 64)));
        $charLen = function_exists('mb_strlen')
            ? mb_strlen($clean, 'UTF-8')
            : (int) preg_match_all('/./us', $clean, $unused);
        if ($charLen > $maxChars) {
            return [
                'ok' => false,
                'code' => 'too_long_chars',
                'message' => '搜索关键词超过 ' . $maxChars . ' 个字符上限，请精简后重试。'
            ];
        }

        if (substr_count($clean, '%') > 4) {
            return ['ok' => false, 'code' => 'wildcard_flood', 'message' => '搜索关键词包含过多通配符，请精简后重试。'];
        }

        $maxTerms = max(2, min(20, (int) ($config['searchMaxTerms'] ?? 8)));
        $parts = preg_split('/[\s%]+/u', $clean, -1, PREG_SPLIT_NO_EMPTY);
        $termCount = is_array($parts) ? count($parts) : 0;
        if ($termCount > $maxTerms) {
            return [
                'ok' => false,
                'code' => 'too_many_terms',
                'message' => '搜索分词超过 ' . $maxTerms . ' 个上限，请合并或减少空格后重试。'
            ];
        }

        return ['ok' => true, 'code' => 'ok', 'message' => ''];
    }

    public static function issuePassToken(
        string $ip,
        string $ua,
        int $ttlSeconds,
        ?int $now = null,
        ?Options $options = null
    ): string {
        $safeTtl = max(60, min(86400, $ttlSeconds));
        $expires = ($now ?? time()) + $safeTtl;
        $key = Support::deriveKey('search_pass', $options);
        if ($key === '') {
            return '';
        }
        $uaHash = substr(hash('sha256', $ua), 0, 16);
        $sig = substr(hash_hmac('sha256', 'search_pass|' . $expires . '|' . $ip . '|' . $uaHash, $key), 0, 32);

        return $expires . '.' . $sig;
    }

    /**
     * @param array<array-key, mixed> $cookies
     */
    public static function hasValidPassCookie(
        array $cookies,
        string $ip,
        string $ua,
        ?int $now = null,
        ?Options $options = null
    ): bool {
        $raw = $cookies[Support::COOKIE_SEARCH_PASS] ?? '';
        if (!is_string($raw) || $raw === '') {
            return false;
        }
        $parts = explode('.', Support::trim($raw), 2);
        if (count($parts) !== 2 || !ctype_digit($parts[0]) || preg_match('/^[a-f0-9]{32}$/', $parts[1]) !== 1) {
            return false;
        }
        $expires = (int) $parts[0];
        if ($expires < ($now ?? time())) {
            return false;
        }
        $candidates = Support::deriveKeyCandidates('search_pass', $options);
        if (count($candidates) === 0) {
            return false;
        }
        $uaHash = substr(hash('sha256', $ua), 0, 16);
        $msg = 'search_pass|' . $expires . '|' . $ip . '|' . $uaHash;
        foreach ($candidates as $cand) {
            $expected = substr(hash_hmac('sha256', $msg, $cand['key']), 0, 32);
            if (hash_equals($expected, $parts[1])) {
                return true;
            }
        }

        return false;
    }

    public static function issuePowFallbackToken(string $ip, ?int $now = null, ?Options $options = null): string
    {
        $expires = ($now ?? time()) + 600;
        $key = Support::deriveKey('search_fallback', $options);
        if ($key === '') {
            return '';
        }
        $sig = substr(hash_hmac('sha256', 'search_fallback|' . $expires . '|' . $ip, $key), 0, 32);

        return $expires . '.' . $sig;
    }

    public static function verifyPowFallbackToken(
        string $token,
        string $ip,
        ?int $now = null,
        ?Options $options = null
    ): bool {
        $clean = Support::trim($token);
        if ($clean === '') {
            return false;
        }
        $parts = explode('.', $clean, 2);
        if (count($parts) !== 2 || !ctype_digit($parts[0]) || preg_match('/^[a-f0-9]{32}$/', $parts[1]) !== 1) {
            return false;
        }
        $expires = (int) $parts[0];
        if ($expires < ($now ?? time())) {
            return false;
        }
        $candidates = Support::deriveKeyCandidates('search_fallback', $options);
        $msg = 'search_fallback|' . $expires . '|' . $ip;
        foreach ($candidates as $cand) {
            $expected = substr(hash_hmac('sha256', $msg, $cand['key']), 0, 32);
            if (hash_equals($expected, $parts[1])) {
                return true;
            }
        }

        return false;
    }

    /**
     * Renders the Turnstile-like search interstitial page.
     *
     * @param array<string, mixed> $config
     */
    public static function renderChallengePage(
        string $returnTo,
        string $keywords,
        array $config,
        string $verifyEndpointUrl,
        string $challengeEndpointUrl,
        string $errorMessage = '',
        string $fallbackToken = '',
        ?Options $options = null,
        string $noticeMessage = ''
    ): string {
        $mode = (string) ($config['searchGuardMode'] ?? 'adaptive');
        $siteKey = Support::trim((string) ($config['turnstileSiteKey'] ?? ''));
        $secretKey = Support::trim((string) ($config['turnstileSecretKey'] ?? ''));
        $useTurnstile = $mode === 'turnstile' && $fallbackToken === '' && $siteKey !== '' && $secretKey !== '';

        $tsToken = Support::escHtml(ChallengeService::createPassiveToken('search', null, $options));
        $ttlMinutes = max(5, (int) ($config['searchPassTtlMinutes'] ?? 30));
        $kwDisplay = Support::truncateBytes(Support::trim($keywords), 48);

        $errHtml = $errorMessage !== ''
            ? '<div class="sk-err" role="alert">' . Support::escHtml($errorMessage) . '</div>'
            : '';
        $noteHtml = $noticeMessage !== '' ? '<div class="sk-note">' . Support::escHtml($noticeMessage) . '</div>' : '';
        $kwHtml = $kwDisplay !== ''
            ? '<p class="sk-kw">待搜索关键词：<strong>' . Support::escHtml($kwDisplay) . '</strong></p>'
            : '';
        $fallbackInput = $fallbackToken !== ''
            ? '<input type="hidden" name="'
            . self::FALLBACK_FIELD
            . '" value="'
            . Support::escHtml($fallbackToken)
            . '">'
            : '';

        if ($useTurnstile) {
            $widgetHtml =
                '<div class="sk-widget-wrap">'
                . '<div class="cf-turnstile" data-sitekey="'
                . Support::escHtml($siteKey)
                . '"></div>'
                . '</div>'
                . '<script data-no-delay="1" src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'
                . '<button type="submit" class="sk-btn">验证并继续搜索</button>';
        } else {
            $widgetHtml =
                '<div class="sk-pow-box sk-turnstile-card" id="sk-pow-search" data-sk-pow-url="'
                . Support::escUrl($challengeEndpointUrl)
                . '" data-sk-pow-scope="search" data-sk-pow-ui="auto" data-sk-pow-autostart="1">'
                . '<input type="hidden" name="'
                . ChallengeService::POW_FIELD
                . '" value="">'
                . '<span class="sk-spin" aria-hidden="true"></span>'
                . '<span class="sk-pow-status" aria-live="polite">正在验证您是正常访客，完成后自动跳转…</span>'
                . '<span class="sk-brand">本地安全校验</span>'
                . '</div>'
                . '<button type="submit" class="sk-btn">继续查看搜索结果</button>'
                . ChallengeService::powInlineScript();
        }

        return (
            '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<meta name="robots" content="'
            . self::NOINDEX_HEADER
            . '">'
            . '<title>搜索安全校验 - Typecho安全卫士</title>'
            . '<style>'
            . '*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:#f3f4f6;color:#0f172a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif}'
            . '.box{width:100%;max-width:420px;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:28px;box-shadow:0 10px 28px rgba(15,23,42,.06)}'
            . 'h1{margin:0 0 8px;font-size:20px;font-weight:700}'
            . '.sub{margin:0 0 14px;font-size:13px;line-height:1.6;color:#64748b}'
            . '.sk-kw{margin:0 0 16px;padding:8px 12px;border-radius:8px;background:#f8fafc;border:1px solid #e2e8f0;font-size:13px;color:#334155;word-break:break-all}'
            . '.sk-err{background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:8px;padding:10px 12px;font-size:13px;margin-bottom:14px}'
            . '.sk-note{background:#fffbeb;border:1px solid #fde68a;color:#92400e;border-radius:8px;padding:10px 12px;font-size:13px;margin-bottom:14px}'
            . '.sk-turnstile-card{display:flex;align-items:center;gap:10px;padding:14px 16px;border:1px solid #cbd5e1;border-radius:8px;background:#f8fafc;margin:8px 0 16px;font-size:13px;color:#1e293b}'
            . '.sk-turnstile-card.is-done{border-color:#86efac;background:#f0fdf4;color:#166534}'
            . '.sk-turnstile-card.is-error{border-color:#fca5a5;background:#fef2f2;color:#991b1b}'
            . '.sk-spin{width:18px;height:18px;flex:0 0 18px;border-radius:50%;border:2.5px solid #cbd5e1;border-top-color:#467b96;animation:skspin .8s linear infinite}'
            . '.sk-turnstile-card.is-done .sk-spin{border-color:#16a34a;background:#16a34a;animation:none;position:relative}'
            . '.sk-turnstile-card.is-done .sk-spin::after{content:"";position:absolute;left:5px;top:2px;width:4px;height:8px;border:solid #fff;border-width:0 2px 2px 0;transform:rotate(45deg)}'
            . '.sk-turnstile-card.is-error .sk-spin{border-color:#dc2626;animation:none}'
            . '.sk-pow-status{flex:1;min-width:0}'
            . '.sk-brand{font-size:11px;color:#64748b;white-space:nowrap}'
            . '.sk-widget-wrap{margin:8px 0 16px;display:flex;justify-content:center}'
            . '.sk-btn{width:100%;padding:10px 14px;border:0;border-radius:8px;background:#467b96;color:#fff;font-size:14px;font-weight:600;cursor:pointer}'
            . '.sk-btn:hover{background:#3b6981}'
            . '.sk-foot{margin-top:14px;font-size:12px;color:#94a3b8;text-align:center}'
            . '@keyframes skspin{to{transform:rotate(360deg)}}'
            . '</style></head><body><main class="box">'
            . '<h1>正在校验全站搜索请求</h1>'
            . '<p class="sub">为防止恶意批量搜索拖慢站点，本次需完成一次快速安全校验。通过后 '
            . $ttlMinutes
            . ' 分钟内搜索与翻页无需再次验证。</p>'
            . $kwHtml
            . $errHtml
            . $noteHtml
            . '<form method="post" action="'
            . Support::escUrl($verifyEndpointUrl)
            . '" autocomplete="off">'
            . '<input type="hidden" name="'
            . self::RETURN_TO_FIELD
            . '" value="'
            . Support::escHtml($returnTo)
            . '">'
            . '<input type="hidden" name="'
            . ChallengeService::TS_FIELD
            . '" value="'
            . $tsToken
            . '">'
            . $fallbackInput
            . '<div style="position:absolute;left:-9999px;top:auto;width:1px;height:1px;overflow:hidden;" aria-hidden="true">'
            . '<label>Website <input type="text" name="'
            . ChallengeService::HP_FIELD
            . '" value="" tabindex="-1" autocomplete="off"></label>'
            . '</div>'
            . $widgetHtml
            . '</form>'
            . '<div class="sk-foot">由 Typecho 安全卫士提供本地保护 · 零追踪 Cookie</div>'
            . '</main></body></html>'
        );
    }

    /**
     * @return array<string, string>
     */
    public static function noindexHeaders(int $retryAfter = 0): array
    {
        $headers = [
            'Cache-Control' => 'no-store, no-cache, must-revalidate, private',
            'Pragma' => 'no-cache',
            'X-Robots-Tag' => self::NOINDEX_HEADER
        ];
        if ($retryAfter > 0) {
            $headers['Retry-After'] = (string) $retryAfter;
        }

        return $headers;
    }
}
