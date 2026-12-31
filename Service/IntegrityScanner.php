<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Common;
use Typecho\Db;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Bounded, read-only integrity & hygiene scanner:
 *  - Creates and compares local SHA-256 core baselines (var/, admin/, index.php)
 *  - Scans usr/uploads for executable scripts / server configs
 *  - Checks sensitive leftover files (.env, .git, *.sql, *.bak, etc.) & permissions
 *  - Checks default 'admin' username risk
 *  - Generates Nginx / Apache hardening snippets tailored to the site
 */
final class IntegrityScanner
{
    private const MAX_FILES = 20000;
    private const MAX_SINGLE_FILE_BYTES = 10485760; // 10 MB

    /**
     * Creates and persists a baseline SHA-256 map of core directories (var/, admin/, index.php).
     *
     * @return array{ok: bool, fileCount: int, summary: string}
     */
    public static function buildBaseline(?Db $db = null, ?string $rootDir = null): array
    {
        $root = $rootDir !== null && $rootDir !== '' ? rtrim($rootDir, '/\\') : Support::siteRootDir();
        $truncated = false;
        $map = self::collectCoreHashes($root, $truncated);
        $dbInstance = $db ?? Db::get();
        $now = time();
        $summary = sprintf('已建立核心完整性基线（%d 个文件%s）', count($map), $truncated ? '，已达扫描上限' : '');

        $payload = Support::jsonEncode([
            'files' => $map,
            'truncated' => $truncated,
            'rootHint' => basename($root)
        ]);
        $dbInstance->query($dbInstance
            ->insert('table.securitykit_scans')
            ->rows([
                'scan_type' => 'baseline',
                'core_version' => defined('\Typecho\Common::VERSION') ? Common::VERSION : 'unknown',
                'status' => 'ok',
                'issue_count' => 0,
                'summary' => $summary,
                'payload_json' => $payload,
                'created_at' => $now
            ]));

        return ['ok' => true, 'fileCount' => count($map), 'summary' => $summary];
    }

    /**
     * Runs a read-only security scan and stores the report in securitykit_scans.
     *
     * @return array{status: string, issueCount: int, summary: string, issues: array<int, array{level: string, category: string, path: string, detail: string}>, hasBaseline: bool, coreFilesScanned: int, uploadsFilesScanned: int, uploadsTruncated: bool, coreTruncated: bool, unreadableDirs: array<int, string>, officialMatched: bool|null, officialVersion: string, officialDiffCount: int, durationMs: int, complete: bool, createdAt: int}
     */
    public static function runScan(?Db $db = null, ?string $rootDir = null): array
    {
        $startedMs = (int) round(microtime(true) * 1000);
        $root = $rootDir !== null && $rootDir !== '' ? rtrim($rootDir, '/\\') : Support::siteRootDir();
        $dbInstance = $db ?? Db::get();
        $issues = [];
        $unreadableDirs = [];
        $now = time();

        // 1. Compare core files against latest saved baseline (if any).
        $baselineRow = $dbInstance->fetchRow(
            $dbInstance
                ->select('payload_json', 'core_version', 'created_at')
                ->from('table.securitykit_scans')
                ->where('scan_type = ?', 'baseline')
                ->order('id', Db::SORT_DESC)
                ->limit(1)
        );
        $truncated = false;
        $currentHashes = self::collectCoreHashes($root, $truncated, $unreadableDirs);
        $hasBaseline = false;
        if (is_array($baselineRow) && isset($baselineRow['payload_json']) && is_string($baselineRow['payload_json'])) {
            $decoded = json_decode($baselineRow['payload_json'], true);
            if (is_array($decoded) && isset($decoded['files']) && is_array($decoded['files'])) {
                $hasBaseline = true;
                /** @var array<string, string> $baseFiles */
                $baseFiles = $decoded['files'];
                foreach ($currentHashes as $rel => $hash) {
                    if (!isset($baseFiles[$rel])) {
                        $issues[] = [
                            'level' => 'warning',
                            'category' => 'core_added',
                            'path' => $rel,
                            'detail' => '基线之外的新增核心目录文件（请核实是否为升级或插件正常变更）'
                        ];
                    } elseif (!hash_equals($baseFiles[$rel], $hash)) {
                        $issues[] = [
                            'level' => 'warning',
                            'category' => 'core_modified',
                            'path' => $rel,
                            'detail' => '核心文件内容 SHA-256 与基线不一致（若刚升级 Typecho 请重新建立基线）'
                        ];
                    }
                }
                foreach ($baseFiles as $rel => $hash) {
                    if (!isset($currentHashes[$rel])) {
                        $issues[] = [
                            'level' => 'info',
                            'category' => 'core_removed',
                            'path' => (string) $rel,
                            'detail' => '基线中的文件已不存在'
                        ];
                    }
                }
            }
        }
        // 1b. Compare against official Typecho release SHA-256 manifest (when available).
        $coreVer = defined('\Typecho\Common::VERSION') ? Common::VERSION : 'unknown';
        $officialManifest = OfficialCoreManifest::forVersion($coreVer);
        $officialMatched = null;
        $officialDiffCount = 0;
        if (is_array($officialManifest)) {
            foreach ($currentHashes as $rel => $hash) {
                if (!isset($officialManifest[$rel])) {
                    $officialDiffCount++;
                    $issues[] = [
                        'level' => 'info',
                        'category' => 'official_extra',
                        'path' => $rel,
                        'detail' =>
                            '官方 Typecho ' . $coreVer . ' 发行清单之外的核心文件（请核实是否为自定义补丁或异常文件）'
                    ];
                } elseif (!hash_equals($officialManifest[$rel], $hash)) {
                    $officialDiffCount++;
                    $issues[] = [
                        'level' => 'warning',
                        'category' => 'official_mismatch',
                        'path' => $rel,
                        'detail' => '核心文件 SHA-256 与官方 Typecho ' . $coreVer . ' 发行版本不一致'
                    ];
                }
            }
            $officialMatched = $officialDiffCount === 0;
        }

        if ($truncated) {
            $issues[] = [
                'level' => 'warning',
                'category' => 'scan_limit',
                'path' => '/',
                'detail' => '核心目录文件数量达到安全预算上限（20,000），本次扫描为部分完成'
            ];
        }

        // 2. Scan usr/uploads for executable scripts / dangerous server configs.
        $uploadCount = 0;
        $uploadsTruncated = false;
        $uploadsDir = $root . DIRECTORY_SEPARATOR . 'usr' . DIRECTORY_SEPARATOR . 'uploads';
        if (is_dir($uploadsDir) && !is_link($uploadsDir)) {
            self::scanUploadsDir($uploadsDir, 'usr/uploads', $issues, $uploadCount, $uploadsTruncated, $unreadableDirs);
        }
        if ($uploadsTruncated) {
            $issues[] = [
                'level' => 'warning',
                'category' => 'upload_scan_limit',
                'path' => 'usr/uploads',
                'detail' => '上传目录文件数达到 20,000 预算上限，本次扫描为部分完成（未扫到的历史文件建议配合 Web 服务器禁执行脚本规则）'
            ];
        }
        if (count($unreadableDirs) > 0) {
            $issues[] = [
                'level' => 'warning',
                'category' => 'unreadable_dir',
                'path' => implode(', ', array_slice($unreadableDirs, 0, 5)),
                'detail' => '存在无读取权限的目录（共 ' . count($unreadableDirs) . ' 个），本次扫描未完全覆盖'
            ];
        }

        // 3. Check sensitive leftover files in web root (existence check only; verify HTTP reachability externally).
        $sensitive = [
            '.env',
            '.env.local',
            '.git/HEAD',
            '.git/config',
            'backup.sql',
            'dump.sql',
            'database.sql',
            'site.zip',
            'www.zip',
            'phpinfo.php',
            'info.php',
            'adminer.php'
        ];
        foreach ($sensitive as $rel) {
            $full = $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel);
            if (is_file($full) && !is_link($full)) {
                $issues[] = [
                    'level' => 'critical',
                    'category' => 'sensitive_file',
                    'path' => $rel,
                    'detail' => '站点根目录存在敏感文件，建议核实是否可被 Web 直接下载并及时移除'
                ];
            }
        }

        // 4. Check install.php leftover & config.inc.php permissions.
        $installFile = $root . DIRECTORY_SEPARATOR . 'install.php';
        if (is_file($installFile) && !is_link($installFile)) {
            $issues[] = [
                'level' => 'warning',
                'category' => 'install_leftover',
                'path' => 'install.php',
                'detail' => '站点安装完成后建议移除或限制访问 install.php'
            ];
        }
        $configFile = $root . DIRECTORY_SEPARATOR . 'config.inc.php';
        if (is_file($configFile) && !is_link($configFile)) {
            clearstatcache(true, $configFile);
            $perms = @fileperms($configFile);
            if (is_int($perms) && (($perms & 0002) !== 0 || ($perms & 0004) !== 0 && ($perms & 0020) !== 0)) {
                $issues[] = [
                    'level' => 'warning',
                    'category' => 'weak_permission',
                    'path' => 'config.inc.php',
                    'detail' => sprintf('config.inc.php 权限过宽（当前 %s），建议设为 0640 或 0644', substr(
                        sprintf('%o', $perms),
                        -4
                    ))
                ];
            }
        }

        // 5. Check default 'admin' username risk.
        try {
            $adminRow = $dbInstance->fetchRow(
                $dbInstance->select('uid', 'name')->from('table.users')->where('name = ?', 'admin')->limit(1)
            );
            if (is_array($adminRow)) {
                $issues[] = [
                    'level' => 'warning',
                    'category' => 'default_admin_name',
                    'path' => 'users.name',
                    'detail' => '检测到默认用户名 admin，容易成为暴力破解首选目标（建议配合强密码与 2FA）'
                ];
            }
        } catch (\Throwable $e) {
            // Skip silently if users table is unavailable.
        }

        $criticalCount = 0;
        foreach ($issues as $it) {
            if ($it['level'] === 'critical') {
                $criticalCount++;
            }
        }
        $complete = !$truncated && !$uploadsTruncated && count($unreadableDirs) === 0;
        $durationMs = max(0, (int) round(microtime(true) * 1000) - $startedMs);
        $issueCount = count($issues);
        $status = $criticalCount > 0 ? 'critical' : ($issueCount > 0 || !$complete ? 'warning' : 'ok');
        $summary = $issueCount === 0 && $complete
            ? sprintf(
                '体检通过：已完整扫描 %d 个核心文件与 %d 个上传文件，未发现明显异常。',
                count($currentHashes),
                $uploadCount
            )
            : (
                !$complete
                    ? sprintf(
                        '部分完成：核心 %d 个、上传 %d 个文件，发现 %d 项提示/风险（存在上限截断或不可读目录）。',
                        count($currentHashes),
                        $uploadCount,
                        $issueCount
                    )
                    : sprintf('发现 %d 项待核实风险（高危 %d 项）。', $issueCount, $criticalCount)
            );

        $report = [
            'status' => $status,
            'issueCount' => $issueCount,
            'summary' => $summary,
            'issues' => array_slice($issues, 0, 200),
            'hasBaseline' => $hasBaseline,
            'coreFilesScanned' => count($currentHashes),
            'uploadsFilesScanned' => $uploadCount,
            'uploadsTruncated' => $uploadsTruncated,
            'coreTruncated' => $truncated,
            'unreadableDirs' => array_slice($unreadableDirs, 0, 50),
            'officialMatched' => $officialMatched,
            'officialVersion' => is_array($officialManifest) ? $coreVer : '',
            'officialDiffCount' => $officialDiffCount,
            'durationMs' => $durationMs,
            'complete' => $complete,
            'createdAt' => $now
        ];

        $dbInstance->query($dbInstance
            ->insert('table.securitykit_scans')
            ->rows([
                'scan_type' => 'report',
                'core_version' => defined('\Typecho\Common::VERSION') ? Common::VERSION : 'unknown',
                'status' => $status,
                'issue_count' => $issueCount,
                'summary' => $summary,
                'payload_json' => Support::jsonEncode($report),
                'created_at' => $now
            ]));

        return $report;
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function getLatestReport(?Db $db = null): ?array
    {
        try {
            $dbInstance = $db ?? Db::get();
            $row = $dbInstance->fetchRow(
                $dbInstance
                    ->select('payload_json', 'created_at', 'summary', 'status', 'issue_count')
                    ->from('table.securitykit_scans')
                    ->where('scan_type = ?', 'report')
                    ->order('id', Db::SORT_DESC)
                    ->limit(1)
            );
            if (!is_array($row) || !isset($row['payload_json']) || !is_string($row['payload_json'])) {
                return null;
            }
            $data = json_decode($row['payload_json'], true);
            if (!is_array($data)) {
                return null;
            }

            /** @var array<string, mixed> $data */

            return $data;
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * @return array{hasBaseline: bool, coreVersion: string, createdAt: int}
     */
    public static function getBaselineMeta(?Db $db = null): array
    {
        try {
            $dbInstance = $db ?? Db::get();
            $row = $dbInstance->fetchRow(
                $dbInstance
                    ->select('core_version', 'created_at')
                    ->from('table.securitykit_scans')
                    ->where('scan_type = ?', 'baseline')
                    ->order('id', Db::SORT_DESC)
                    ->limit(1)
            );
            if (is_array($row)) {
                return [
                    'hasBaseline' => true,
                    'coreVersion' => (string) ($row['core_version'] ?? ''),
                    'createdAt' => (int) ($row['created_at'] ?? 0)
                ];
            }
        } catch (\Throwable $e) {
            // Ignore.
        }

        return ['hasBaseline' => false, 'coreVersion' => '', 'createdAt' => 0];
    }

    /**
     * @return array{nginx: string, apache: string, caddy: string, litehttpd: string}
     */
    public static function generateHardeningSnippets(): array
    {
        $nginx = <<<'NGINX'
            # Typecho 安全卫士推荐 Nginx 硬化规则（放入 server {} 块内；若启用 SpeedKit 静态直出请保留基线响应头）
            add_header X-Content-Type-Options "nosniff" always;
            add_header X-Frame-Options "SAMEORIGIN" always;
            add_header Referrer-Policy "strict-origin-when-cross-origin" always;

            # 1. 禁止访问敏感隐藏文件与备份文件
            location ~* /\.(env|git|svn|hg|htaccess|htpasswd|user\.ini) {
                deny all;
                return 404;
            }
            location ~* \.(sql|bak|old|swp|log|orig)$ {
                deny all;
                return 404;
            }

            # 2. 禁止上传目录执行任何 PHP 脚本
            location ~* ^/usr/uploads/.*\.(php|php5|php7|php8|phtml|phar|pht)$ {
                deny all;
            }

            # 3. 限制直接访问核心 PHP 类目录
            location ~* ^/(var|usr/plugins/[^/]+/Service)/.*\.php$ {
                deny all;
            }
            NGINX;

        $apache = <<<'APACHE'
            # Typecho 安全卫士推荐 Apache 硬化规则（置于站点根目录 .htaccess，且位于 SpeedKit # BEGIN SpeedKit 与 Typecho 伪静态之前）
            <FilesMatch "^\.(env|git|svn|hg|ht|user\.ini)|\.(sql|bak|old|swp|log|orig)$">
                Require all denied
            </FilesMatch>

            <IfModule mod_headers.c>
                Header setIfEmpty X-Content-Type-Options "nosniff"
                Header setIfEmpty X-Frame-Options "SAMEORIGIN"
                Header setIfEmpty Referrer-Policy "strict-origin-when-cross-origin"
            </IfModule>

            <IfModule mod_rewrite.c>
                RewriteEngine On
                RewriteRule ^\.(env|git|svn|hg|htaccess|htpasswd|user\.ini)(/|$) - [F,L,NC]
                RewriteRule ^usr/uploads/.*\.(php|php3|php4|php5|php7|php8|phtml|phar|pht)$ - [F,L,NC]
                RewriteRule ^(var|usr/plugins/[^/]+/Service)/.*\.php$ - [F,L,NC]
            </IfModule>
            APACHE;

        $caddy = <<<'CADDY'
            # Typecho 安全卫士推荐 Caddy v2 硬化规则（放入站点块内，且置于 php_fastcgi / SpeedKit 静态路由之前）
            header {
                ?X-Content-Type-Options "nosniff"
                ?X-Frame-Options "SAMEORIGIN"
                ?Referrer-Policy "strict-origin-when-cross-origin"
            }
            @sk_blocked path_regexp sk_blocked (?i)(^|/)(\.(env|git|svn|hg|htaccess|htpasswd|user\.ini)(/|$))|\.(sql|bak|old|swp|log|orig)$|^/usr/uploads/.*\.(php[3-8]?|phtml|phar|pht)$|^/(var|usr/plugins/[^/]+/Service)/.*\.php$
            respond @sk_blocked "Forbidden" 403
            CADDY;

        $litehttpd = <<<'LITEHTTPD'
            # Typecho 安全卫士推荐 LiteHTTPD / OpenLiteSpeed 硬化规则
            # 1. 在 VHost 配置 vhconf.conf 中启用：
            #    allowOverride 255
            #    autoLoadHtaccess 0
            #    rewrite { enable 1 }
            #    （直连公网无反代时务必设置 useIpInProxyHeader 0，防止 XFF 覆盖 REMOTE_ADDR！）
            # 2. 在站点根目录 .htaccess（置于 SpeedKit # BEGIN SpeedKit 与 Typecho 伪静态规则之前）复用 Apache 硬化片段：
            <FilesMatch "^\.(env|git|svn|hg|ht|user\.ini)|\.(sql|bak|old|swp|log|orig)$">
                Require all denied
            </FilesMatch>

            <IfModule mod_rewrite.c>
                RewriteEngine On
                RewriteRule ^\.(env|git|svn|hg|htaccess|htpasswd|user\.ini)(/|$) - [F,L,NC]
                RewriteRule ^usr/uploads/.*\.(php|php3|php4|php5|php7|php8|phtml|phar|pht)$ - [F,L,NC]
                RewriteRule ^(var|usr/plugins/[^/]+/Service)/.*\.php$ - [F,L,NC]
            </IfModule>
            LITEHTTPD;

        return [
            'nginx' => $nginx,
            'apache' => $apache,
            'caddy' => $caddy,
            'litehttpd' => $litehttpd
        ];
    }

    /**
     * @param-out bool $truncated
     * @param array<int, string> $unreadableDirs
     * @return array<string, string>
     */
    private static function collectCoreHashes(
        string $root,
        bool &$truncated = false,
        array &$unreadableDirs = []
    ): array {
        $truncated = false;
        $hashes = [];
        $count = 0;

        $single = $root . DIRECTORY_SEPARATOR . 'index.php';
        if (is_file($single) && !is_link($single)) {
            $h = @hash_file('sha256', $single);
            if (is_string($h)) {
                $hashes['index.php'] = $h;
                $count++;
            }
        }

        foreach (['var', 'admin'] as $subDir) {
            $full = $root . DIRECTORY_SEPARATOR . $subDir;
            if (!is_dir($full) || is_link($full)) {
                continue;
            }
            self::walkHashDir($full, $subDir, $hashes, $count, $truncated, $unreadableDirs);
            if ($truncated) {
                break;
            }
        }
        ksort($hashes);

        return $hashes;
    }

    /**
     * @param array<string, string> $hashes
     * @param array<int, string> $unreadableDirs
     */
    private static function walkHashDir(
        string $absDir,
        string $relPrefix,
        array &$hashes,
        int &$count,
        bool &$truncated,
        array &$unreadableDirs
    ): void {
        $entries = @scandir($absDir);
        if (!is_array($entries)) {
            $unreadableDirs[] = $relPrefix;

            return;
        }
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            if ($count >= self::MAX_FILES) {
                $truncated = true;

                return;
            }
            $full = $absDir . DIRECTORY_SEPARATOR . $entry;
            $rel = $relPrefix . '/' . $entry;
            if (is_link($full)) {
                continue;
            }
            if (is_dir($full)) {
                self::walkHashDir($full, $rel, $hashes, $count, $truncated, $unreadableDirs);
                if ($truncated) {
                    return;
                }
            } elseif (is_file($full)) {
                $size = @filesize($full);
                if (!is_int($size) || $size > self::MAX_SINGLE_FILE_BYTES) {
                    continue;
                }
                $h = @hash_file('sha256', $full);
                if (is_string($h)) {
                    $hashes[$rel] = $h;
                    $count++;
                }
            }
        }
    }

    /**
     * @param array<int, array{level: string, category: string, path: string, detail: string}> $issues
     * @param-out bool $truncated
     * @param array<int, string> $unreadableDirs
     */
    private static function scanUploadsDir(
        string $absDir,
        string $relPrefix,
        array &$issues,
        int &$count,
        bool &$truncated,
        array &$unreadableDirs
    ): void {
        $entries = @scandir($absDir);
        if (!is_array($entries)) {
            $unreadableDirs[] = $relPrefix;

            return;
        }
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            if ($count >= self::MAX_FILES) {
                $truncated = true;

                return;
            }
            $full = $absDir . DIRECTORY_SEPARATOR . $entry;
            $rel = $relPrefix . '/' . $entry;
            if (is_link($full)) {
                continue;
            }
            if (is_dir($full)) {
                self::scanUploadsDir($full, $rel, $issues, $count, $truncated, $unreadableDirs);
                if ($truncated) {
                    return;
                }
            } elseif (is_file($full)) {
                $count++;
                $lower = strtolower($entry);
                if (
                    preg_match('/\.(?:php|php3|php4|php5|php7|php8|phtml|pht|phar)$/i', $lower) === 1
                    || $lower === '.user.ini'
                    || $lower === '.htaccess'
                ) {
                    $issues[] = [
                        'level' => 'critical',
                        'category' => 'upload_script',
                        'path' => $rel,
                        'detail' => '上传目录发现可执行脚本或服务器配置文件，请立即人工核查！'
                    ];
                }
            }
        }
    }
}
