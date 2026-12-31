<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Db;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Manages optional .user.ini (auto_prepend_file) integration with strict conflict
 * detection, atomic writes, and two-phase safe teardown so cached PHP-FPM workers
 * never fail during deactivation.
 */
final class PrependManager
{
    private const BEGIN_MARKER = '; BEGIN SecurityKit Prepend';
    private const END_MARKER = '; END SecurityKit Prepend';

    /**
     * @return array{supported: bool, sapi: string, iniFilename: string, iniPath: string, writable: bool, hasManagedBlock: bool, hasThirdPartyPrepend: bool, thirdPartyLine: string, message: string}
     */
    public static function inspect(?string $rootDir = null, ?string $sapiOverride = null): array
    {
        $root = $rootDir !== null && $rootDir !== '' ? rtrim($rootDir, '/\\') : Support::siteRootDir();
        $sapi = $sapiOverride ?? PHP_SAPI;
        $sapiOk = $sapi === 'fpm-fcgi' || $sapi === 'cgi-fcgi' || $sapi === 'litespeed';
        $rawFilename = ini_get('user_ini.filename');
        $iniFilename = is_string($rawFilename) && Support::trim($rawFilename) !== ''
            ? basename(Support::trim($rawFilename))
            : '';
        $iniPath = $iniFilename !== '' ? $root . DIRECTORY_SEPARATOR . $iniFilename : '';

        $hasManaged = false;
        $hasThirdParty = false;
        $thirdPartyLine = '';

        if ($iniPath !== '' && is_file($iniPath) && !is_link($iniPath)) {
            $content = (string) @file_get_contents($iniPath);
            $hasManaged =
                Support::contains($content, self::BEGIN_MARKER) && Support::contains($content, self::END_MARKER);
            $stripped = self::stripManagedBlock($content);
            $lines = preg_split('/\r\n|\r|\n/', $stripped);
            foreach (is_array($lines) ? $lines : [] as $line) {
                $t = Support::trim($line);
                if ($t === '' || $t[0] === ';') {
                    continue;
                }
                if (preg_match('/^auto_prepend_file\s*=/i', $t) === 1) {
                    $hasThirdParty = true;
                    $thirdPartyLine = Support::truncateBytes($t, 120);
                    break;
                }
            }
        }

        $writable = $iniPath !== '' && (is_file($iniPath) ? is_writable($iniPath) : is_writable($root));
        if ($hasThirdParty) {
            $message = '检测到站点根目录已有第三方 auto_prepend_file 指令，为避免冲突已拒绝覆盖。';
            $supported = false;
        } elseif (!$sapiOk) {
            $message =
                '当前 PHP 运行模式（'
                . $sapi
                . '）不读取 .user.ini，前置模式仅适用于 PHP-FPM / CGI / LiteSpeed (LSPHP) 环境；默认双钩子防护仍正常生效。';
            $supported = false;
        } elseif ($iniFilename === '') {
            $message = '当前环境已禁用 user_ini.filename，无法启用 .user.ini 前置模式。';
            $supported = false;
        } elseif (!$writable) {
            $message = '站点根目录或 ' . $iniFilename . ' 不可写，请检查权限或继续使用默认钩子模式。';
            $supported = false;
        } else {
            $message = $hasManaged
                ? '前置加速模式已写入 ' . $iniFilename . '（PHP-FPM 约需等待 user_ini.cache_ttl 秒生效）。'
                : '环境检测通过，可安全开启可选的 .user.ini 极速前置防护。';
            $supported = true;
        }

        return [
            'supported' => $supported,
            'sapi' => $sapi,
            'iniFilename' => $iniFilename,
            'iniPath' => $iniPath,
            'writable' => $writable,
            'hasManagedBlock' => $hasManaged,
            'hasThirdPartyPrepend' => $hasThirdParty,
            'thirdPartyLine' => $thirdPartyLine,
            'message' => $message
        ];
    }

    /**
     * @param array<string, mixed> $config
     * @return array{ok: bool, message: string}
     */
    public static function enable(
        array $config,
        ?Db $db = null,
        ?string $rootDir = null,
        ?string $sapiOverride = null
    ): array {
        $info = self::inspect($rootDir, $sapiOverride);
        if ($info['hasThirdPartyPrepend']) {
            return ['ok' => false, 'message' => $info['message']];
        }
        $effSapi = $sapiOverride ?? PHP_SAPI;
        if (($effSapi !== 'cli' || $sapiOverride !== null) && !$info['supported']) {
            return ['ok' => false, 'message' => $info['message']];
        }
        if ($info['iniPath'] === '' || !$info['writable']) {
            return ['ok' => false, 'message' => $info['message']];
        }
        if (is_link($info['iniPath'])) {
            return ['ok' => false, 'message' => '目标 .user.ini 为符号链接，已拒绝写入。'];
        }

        $bootstrapPath = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'bootstrap.php';
        if (!is_file($bootstrapPath)) {
            return ['ok' => false, 'message' => '缺少 bootstrap.php 引导文件。'];
        }

        // Write snapshot first so any worker immediately loading bootstrap.php has valid state.
        $cfgWithPrepend = $config;
        $cfgWithPrepend['prependMode'] = '1';
        if (!ConfigManager::syncPrependSnapshot($cfgWithPrepend, $db, false)) {
            return ['ok' => false, 'message' => '无法写入私有快照目录，前置模式未启用。'];
        }

        $safeBootstrap = str_replace(["\r", "\n", '"'], '', $bootstrapPath);
        $block =
            self::BEGIN_MARKER . "\n" . 'auto_prepend_file = "' . $safeBootstrap . '"' . "\n" . self::END_MARKER . "\n";

        $existing = is_file($info['iniPath']) ? (string) @file_get_contents($info['iniPath']) : '';
        $clean = self::rtrimBlankLines(self::stripManagedBlock($existing));
        $newContent = $clean !== '' ? $clean . "\n\n" . $block : $block;

        if (!Support::atomicWriteFile($info['iniPath'], $newContent, 0644)) {
            ConfigManager::syncPrependSnapshot($config, $db, true);

            return ['ok' => false, 'message' => '原子写入 ' . $info['iniFilename'] . ' 失败，已保持停用状态。'];
        }

        return ['ok' => true, 'message' => '已启用 .user.ini 前置加速模式，约需数分钟在所有 PHP-FPM Worker 生效。'];
    }

    /**
     * Two-phase safe teardown:
     * 1) Immediately mark snapshot disabled so cached workers become instant no-ops.
     * 2) Remove only our marked block from .user.ini without deleting bootstrap.php.
     *
     * @param array<string, mixed> $config
     * @return array{ok: bool, message: string}
     */
    public static function disable(array $config = [], ?Db $db = null, ?string $rootDir = null): array
    {
        ConfigManager::syncPrependSnapshot($config, $db, true);

        $root = $rootDir !== null && $rootDir !== '' ? rtrim($rootDir, '/\\') : Support::siteRootDir();
        $rawFilename = ini_get('user_ini.filename');
        $iniFilename = is_string($rawFilename) && Support::trim($rawFilename) !== ''
            ? basename(Support::trim($rawFilename))
            : '.user.ini';
        $iniPath = $root . DIRECTORY_SEPARATOR . $iniFilename;

        if (!is_file($iniPath) || is_link($iniPath)) {
            return ['ok' => true, 'message' => '前置加速模式已关闭（快照已停用）。'];
        }

        $content = (string) @file_get_contents($iniPath);
        if (!Support::contains($content, self::BEGIN_MARKER)) {
            return ['ok' => true, 'message' => '前置加速模式已关闭（未发现本插件托管配置）。'];
        }

        $remaining = self::stripManagedBlock($content);
        if (Support::trim($remaining) === '') {
            if (!@unlink($iniPath)) {
                return ['ok' => false, 'message' => '快照已停用，但删除空的 ' . $iniFilename . ' 失败，请手动清理。'];
            }

            return ['ok' => true, 'message' => '前置加速模式已安全停用，并已清理 ' . $iniFilename . '。'];
        }

        if (!Support::atomicWriteFile($iniPath, self::rtrimBlankLines($remaining) . "\n", 0644)) {
            return [
                'ok' => false,
                'message' => '快照已停用，但更新 ' . $iniFilename . ' 失败，请手动移除 SecurityKit 注释块。'
            ];
        }

        return ['ok' => true, 'message' => '前置加速模式已安全停用，已保留站点原有 .user.ini 配置。'];
    }

    public static function stripManagedBlock(string $content): string
    {
        $pattern =
            '/^' . preg_quote(self::BEGIN_MARKER, '/') . '.*?^' . preg_quote(self::END_MARKER, '/') . '\r?\n?/ms';
        $res = preg_replace($pattern, '', $content);

        return is_string($res) ? $res : $content;
    }

    private static function rtrimBlankLines(string $text): string
    {
        return rtrim($text, " \f\n\r\t\v\x00");
    }
}
