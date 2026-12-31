<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Attack-surface hardening:
 *  - Pre-dispatch XML-RPC blocking (full disable OR pre-filter pingback.ping / system.multicall)
 *  - Non-intrusive $_FILES upload pre-check (does NOT take over Widget\Upload::uploadHandle)
 *  - Polite security headers (never overwrites stricter existing headers; keeps Referer for admin CSRF)
 */
final class HardeningService
{
    /** @var array<int, string> */
    private const DANGEROUS_EXTS = [
        'php',
        'php3',
        'php4',
        'php5',
        'php7',
        'php8',
        'phtml',
        'pht',
        'phps',
        'phar',
        'htaccess',
        'htpasswd',
        'ini',
        'cgi',
        'pl',
        'py',
        'rb',
        'sh',
        'asp',
        'aspx',
        'jsp'
    ];

    /** @var array<int, string> */
    private const RASTER_IMAGE_EXTS = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp'];

    /**
     * Evaluates an incoming XML-RPC request BEFORE Widget\XmlRpc executes.
     *
     * @return array{blocked: bool, code: string, reason: string}
     */
    public static function evaluateXmlRpc(string $mode, string $rawBody): array
    {
        if ($mode === 'allow') {
            return ['blocked' => false, 'code' => 'ok', 'reason' => ''];
        }
        if ($mode === 'disable_all') {
            return ['blocked' => true, 'code' => 'xmlrpc_disabled', 'reason' => 'XML-RPC 接口已被安全策略禁用。'];
        }

        // disable_pingback mode: strict body size cap + XXE rejection + method pre-filter.
        if (strlen($rawBody) > 262144) {
            return ['blocked' => true, 'code' => 'xmlrpc_too_large', 'reason' => 'XML-RPC 请求体超出允许大小限制。'];
        }
        if ($rawBody === '') {
            return ['blocked' => false, 'code' => 'ok', 'reason' => ''];
        }
        if (preg_match('/<!\s*(?:DOCTYPE|ENTITY)\b/i', $rawBody) === 1) {
            return ['blocked' => true, 'code' => 'xmlrpc_xxe', 'reason' => 'XML-RPC 请求包含被禁止的 DTD/实体声明。'];
        }

        // Parse with native XML parser so numeric character references (e.g. &#112;ingback.ping)
        // and CDATA-wrapped method names are decoded exactly before policy matching.
        $parser = xml_parser_create('UTF-8');
        xml_parser_set_option($parser, XML_OPTION_CASE_FOLDING, 1);
        xml_parser_set_option($parser, XML_OPTION_SKIP_WHITE, 1);
        $values = [];
        $parsed = xml_parse_into_struct($parser, $rawBody, $values);
        unset($parser); // PHP 8.5+ safe: never call xml_parser_free().

        if ($parsed !== 1) {
            return ['blocked' => true, 'code' => 'xmlrpc_malformed', 'reason' => 'XML-RPC 请求报文格式无效。'];
        }

        foreach ($values as $node) {
            $tag = strtoupper((string) ($node['tag'] ?? ''));
            if ($tag !== 'METHODNAME' && $tag !== 'STRING') {
                continue;
            }
            $val = isset($node['value']) && is_string($node['value']) ? strtolower(Support::trim($node['value'])) : '';
            if ($val === '') {
                continue;
            }
            if ($tag === 'METHODNAME' && (Support::startsWith($val, 'pingback.') || $val === 'system.multicall')) {
                return [
                    'blocked' => true,
                    'code' => $val === 'system.multicall' ? 'xmlrpc_multicall' : 'xmlrpc_pingback',
                    'reason' => '已拦截被禁用的 XML-RPC 方法：' . Support::truncateBytes($val, 64)
                ];
            }
            if ($tag === 'STRING' && (Support::startsWith($val, 'pingback.') || $val === 'system.multicall')) {
                return [
                    'blocked' => true,
                    'code' => 'xmlrpc_pingback_nested',
                    'reason' => '已拦截嵌套的 Pingback 或 multicall 调用。'
                ];
            }
        }

        return ['blocked' => false, 'code' => 'ok', 'reason' => ''];
    }

    /**
     * Non-intrusive upload pre-check over normalized $_FILES array.
     * Note: explicitly scoped to standard PHP HTTP uploads; does not replace Widget\Upload::uploadHandle.
     *
     * @param array<string, mixed> $files
     * @return array{blocked: bool, code: string, filename: string, reason: string}
     */
    public static function inspectUploadedFiles(array $files): array
    {
        $entries = self::flattenFiles($files);
        foreach ($entries as $file) {
            $error = (int) ($file['error'] ?? UPLOAD_ERR_OK);
            if ($error !== UPLOAD_ERR_OK) {
                continue;
            }
            $name = isset($file['name']) && is_string($file['name']) ? $file['name'] : '';
            $tmp = isset($file['tmp_name']) && is_string($file['tmp_name']) ? $file['tmp_name'] : '';
            if ($name === '') {
                continue;
            }

            $res = self::inspectSingleUpload($name, $tmp);
            if ($res['blocked']) {
                return $res;
            }
        }

        return ['blocked' => false, 'code' => 'ok', 'filename' => '', 'reason' => ''];
    }

    /**
     * @return array{blocked: bool, code: string, filename: string, reason: string}
     */
    public static function inspectSingleUpload(string $originalName, string $tmpPath): array
    {
        $cleanName = basename(str_replace(['\\', "\0"], ['/', ''], $originalName));
        $lowerName = strtolower($cleanName);

        if (
            $lowerName === '.htaccess'
            || $lowerName === '.htpasswd'
            || $lowerName === '.user.ini'
            || $lowerName === 'web.config'
        ) {
            return [
                'blocked' => true,
                'code' => 'upload_server_config',
                'filename' => Support::truncateBytes($cleanName, 120),
                'reason' => '禁止上传服务器配置文件。'
            ];
        }

        $parts = explode('.', $lowerName);
        if (count($parts) >= 2) {
            $ext = end($parts);
            if (is_string($ext) && in_array($ext, self::DANGEROUS_EXTS, true)) {
                return [
                    'blocked' => true,
                    'code' => 'upload_dangerous_ext',
                    'filename' => Support::truncateBytes($cleanName, 120),
                    'reason' => '禁止上传可执行脚本或高危扩展名文件（.' . $ext . '）。'
                ];
            }
            // Reject double extensions such as shell.php.jpg / shell.phtml.png.
            if (count($parts) >= 3) {
                for ($i = 1, $last = count($parts) - 1; $i < $last; $i++) {
                    if (in_array(
                        $parts[$i],
                        ['php', 'php5', 'php7', 'php8', 'phtml', 'phar', 'pht', 'htaccess'],
                        true
                    )) {
                        return [
                            'blocked' => true,
                            'code' => 'upload_double_ext',
                            'filename' => Support::truncateBytes($cleanName, 120),
                            'reason' => '检测到可疑双扩展名上传文件。'
                        ];
                    }
                }
            }
        }

        if ($tmpPath !== '' && is_file($tmpPath) && !is_link($tmpPath)) {
            $finalExt = count($parts) >= 2 ? (string) end($parts) : '';
            $size = @filesize($tmpPath);
            $fileSize = is_int($size) ? $size : 0;
            $head = self::readSlice($tmpPath, 0, 8192);
            $tail = $fileSize > 8192 ? self::readSlice($tmpPath, max(0, $fileSize - 4096), 4096) : '';

            if ($finalExt === 'svg' || $finalExt === 'svgz') {
                if (preg_match('/<\s*script\b|on[a-z]+\s*=|javascript\s*:|<\?php|<\?=/i', $head . $tail) === 1) {
                    return [
                        'blocked' => true,
                        'code' => 'upload_unsafe_svg',
                        'filename' => Support::truncateBytes($cleanName, 120),
                        'reason' => 'SVG 文件包含可执行脚本特征，已被安全策略拦截。'
                    ];
                }
            } elseif (in_array($finalExt, self::RASTER_IMAGE_EXTS, true)) {
                if (!self::hasValidImageMagic($finalExt, $head)) {
                    return [
                        'blocked' => true,
                        'code' => 'upload_invalid_image_magic',
                        'filename' => Support::truncateBytes($cleanName, 120),
                        'reason' => '图片文件头魔数与扩展名不匹配，可能为伪装文件。'
                    ];
                }
                if (preg_match('/<\?(?:php|=)\b/i', $head . $tail) === 1) {
                    return [
                        'blocked' => true,
                        'code' => 'upload_polyglot_php',
                        'filename' => Support::truncateBytes($cleanName, 120),
                        'reason' => '图片文件中检测到可疑 PHP 代码片段。'
                    ];
                }
            }
        }

        return ['blocked' => false, 'code' => 'ok', 'filename' => $cleanName, 'reason' => ''];
    }

    /**
     * Emits polite baseline security headers without overwriting existing stricter values.
     */
    public static function emitSecurityHeaders(): void
    {
        if (PHP_SAPI === 'cli' || headers_sent()) {
            return;
        }
        $existingNames = [];
        foreach (headers_list() as $line) {
            $colon = strpos($line, ':');
            if ($colon !== false) {
                $existingNames[strtolower(Support::trim(substr($line, 0, $colon)))] = true;
            }
        }

        $defaults = [
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'SAMEORIGIN',
            'Referrer-Policy' => 'strict-origin-when-cross-origin'
        ];
        foreach ($defaults as $name => $value) {
            if (!isset($existingNames[strtolower($name)])) {
                header($name . ': ' . $value, false);
            }
        }
    }

    /**
     * @param array<string, mixed> $files
     * @return array<int, array<string, mixed>>
     */
    private static function flattenFiles(array $files): array
    {
        $out = [];
        foreach ($files as $entry) {
            if (!is_array($entry) || !isset($entry['name'])) {
                continue;
            }
            if (is_string($entry['name'])) {
                /** @var array<string, mixed> $entry */
                $out[] = $entry;
            } elseif (is_array($entry['name'])) {
                foreach ($entry['name'] as $idx => $name) {
                    if (is_string($name)) {
                        $out[] = [
                            'name' => $name,
                            'tmp_name' => is_array($entry['tmp_name'] ?? null) ? $entry['tmp_name'][$idx] ?? '' : '',
                            'error' => is_array($entry['error'] ?? null) ? $entry['error'][$idx] ?? 0 : 0
                        ];
                    }
                }
            }
        }

        return $out;
    }

    private static function readSlice(string $path, int $offset, int $length): string
    {
        $fp = @fopen($path, 'rb');
        if (!is_resource($fp)) {
            return '';
        }
        if ($offset > 0) {
            @fseek($fp, $offset);
        }
        if ($length <= 0) {
            return '';
        }
        $data = @fread($fp, $length);
        @fclose($fp);

        return is_string($data) ? $data : '';
    }

    private static function hasValidImageMagic(string $ext, string $head): bool
    {
        if (strlen($head) < 4) {
            return false;
        }
        switch ($ext) {
            case 'jpg':
            case 'jpeg':
                return substr($head, 0, 3) === "\xFF\xD8\xFF";
            case 'png':
                return substr($head, 0, 8) === "\x89PNG\r\n\x1A\n";
            case 'gif':
                $prefix = substr($head, 0, 6);

                return $prefix === 'GIF87a' || $prefix === 'GIF89a';
            case 'webp':
                return strlen($head) >= 12 && substr($head, 0, 4) === 'RIFF' && substr($head, 8, 4) === 'WEBP';
            case 'bmp':
                return substr($head, 0, 2) === 'BM';
            default:
                return true;
        }
    }
}
