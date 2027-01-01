<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

if (!defined('__TYPECHO_ROOT_DIR__') && !defined('__SECURITYKIT_PREPEND__')) {
    exit;
}

/**
 * Modular, low-false-positive WAF rule engine with rule families
 * (sqli/xss/lfi/rce/ssrf/probe), observe/balanced/strict modes, allowlists,
 * and authenticated role+CSRF field-level editing exemptions.
 */
final class WafEngine
{
    private const MAX_RECURSION_DEPTH = 6;
    private const MAX_SCANNED_FIELDS = 256;
    private const MAX_FIELD_BYTES = 65536;
    private const WINDOW_OVERLAP_BYTES = 1024;
    private const MAX_TOTAL_FIELD_BYTES = 1048576;

    /**
     * @return array<int, array{id: string, family: string, severity: string, mode: string, targets: array<int, string>, pattern: string, label: string}>
     */
    public static function rules(): array
    {
        return [
            [
                'id' => 'PROTO-001',
                'family' => 'probe',
                'severity' => 'warning',
                'mode' => 'balanced',
                'targets' => ['proto'],
                'pattern' => '#\A__SK_PROTO_LIMIT__\z#',
                'label' => '请求参数体积、字段数量或嵌套深度异常超限'
            ],
            // Probe rules (safe to run even before CMS auth context)
            [
                'id' => 'PROBE-001',
                'family' => 'probe',
                'severity' => 'warning',
                'mode' => 'balanced',
                'targets' => ['uri'],
                'pattern' => '#(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)?|\.git(?:/|$)|\.svn(?:/|$)|\.hg(?:/|$)|\.htaccess|\.htpasswd|\.user\.ini|wp-config\.php|web\.config)(?:$|[/?])#i',
                'label' => '敏感配置或版本库路径探测'
            ],
            [
                'id' => 'PROBE-002',
                'family' => 'probe',
                'severity' => 'warning',
                'mode' => 'balanced',
                'targets' => ['uri'],
                'pattern' => '#(?:^|/)(?:wp-admin|wp-login\.php|wp-includes|phpmyadmin|pma|adminer\.php|eval-stdin\.php|shell\.php|alfa\.php|cgi-bin/)(?:$|[/?])#i',
                'label' => '常见后台/后门路径扫描'
            ],
            [
                'id' => 'PROBE-003',
                'family' => 'probe',
                'severity' => 'warning',
                'mode' => 'strict',
                'targets' => ['uri'],
                'pattern' => '#\.(?:sql|bak|old|orig|swp|save|tar\.gz|zip\.bak)(?:$|[?])#i',
                'label' => '备份或数据库转储文件探测'
            ],
            // SQL injection rules
            [
                'id' => 'SQLI-001',
                'family' => 'sqli',
                'severity' => 'critical',
                'mode' => 'balanced',
                'targets' => ['query', 'body', 'cookie'],
                'pattern' => '/\bunion\s+(?:all\s+)?select\b/i',
                'label' => 'SQL UNION SELECT 联合查询注入'
            ],
            [
                'id' => 'SQLI-002',
                'family' => 'sqli',
                'severity' => 'critical',
                'mode' => 'balanced',
                'targets' => ['query', 'body'],
                'pattern' => '/\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(\s*\d+/i',
                'label' => 'SQL 时间盲注函数'
            ],
            [
                'id' => 'SQLI-003',
                'family' => 'sqli',
                'severity' => 'critical',
                'mode' => 'balanced',
                'targets' => ['query', 'body'],
                'pattern' => '/\b(?:extractvalue|updatexml)\s*\(|information_schema\.(?:tables|columns|schemata)/i',
                'label' => 'SQL 报错或元数据探测注入'
            ],
            [
                'id' => 'SQLI-004',
                'family' => 'sqli',
                'severity' => 'warning',
                'mode' => 'balanced',
                'targets' => ['query', 'body'],
                'pattern' => '/(?:\'|\")\s*(?:or|and)\s+(?:\d+\s*=\s*\d+|\'[^\']{1,16}\'\s*=\s*\'[^\']{1,16}\'|true\b)/i',
                'label' => 'SQL 布尔永真绕过特征'
            ],
            [
                'id' => 'SQLI-005',
                'family' => 'sqli',
                'severity' => 'warning',
                'mode' => 'strict',
                'targets' => ['query', 'body'],
                'pattern' => '/;\s*(?:drop|truncate|alter|delete\s+from|insert\s+into|update\s+\w+\s+set)\b/i',
                'label' => 'SQL 堆叠危险语句'
            ],
            // XSS rules
            [
                'id' => 'XSS-001',
                'family' => 'xss',
                'severity' => 'critical',
                'mode' => 'balanced',
                'targets' => ['uri', 'query', 'body'],
                'pattern' => '/<\s*script\b[^>]*>/i',
                'label' => 'XSS <script> 标签注入'
            ],
            [
                'id' => 'XSS-002',
                'family' => 'xss',
                'severity' => 'warning',
                'mode' => 'balanced',
                'targets' => ['query', 'body'],
                'pattern' => '/<\s*(?:svg|img|iframe|object|embed|body|details|marquee)\b[^>]{0,200}\bon(?:error|load|mouseover|focus|toggle|animationstart)\s*=/i',
                'label' => 'XSS HTML 事件属性注入'
            ],
            [
                'id' => 'XSS-003',
                'family' => 'xss',
                'severity' => 'warning',
                'mode' => 'balanced',
                'targets' => ['query', 'body'],
                'pattern' => '/\b(?:javascript|vbscript|data)\s*:\s*(?:text\/html|[^;\s]{0,30}\b(?:alert|prompt|confirm|eval|document\.))/i',
                'label' => 'XSS 伪协议脚本载荷'
            ],
            // LFI / path traversal
            [
                'id' => 'LFI-001',
                'family' => 'lfi',
                'severity' => 'critical',
                'mode' => 'balanced',
                'targets' => ['uri', 'query', 'body'],
                'pattern' => '/(?:\.\.[\/\\\\]){2,}/',
                'label' => '目录穿越路径序列 (../)'
            ],
            [
                'id' => 'LFI-002',
                'family' => 'lfi',
                'severity' => 'critical',
                'mode' => 'balanced',
                'targets' => ['uri', 'query', 'body'],
                'pattern' => '/\b(?:php:\/\/(?:filter|input|expect|phar)|phar:\/\/|expect:\/\/|zip:\/\/|file:\/\/\/etc\/)/i',
                'label' => 'PHP 危险流封装伪协议'
            ],
            [
                'id' => 'LFI-003',
                'family' => 'lfi',
                'severity' => 'critical',
                'mode' => 'balanced',
                'targets' => ['uri', 'query', 'body'],
                'pattern' => '/\/etc\/(?:passwd|shadow|hosts)|\/proc\/self\/environ|win\.ini/i',
                'label' => '系统敏感文件读取特征'
            ],
            // RCE / injection
            [
                'id' => 'RCE-001',
                'family' => 'rce',
                'severity' => 'critical',
                'mode' => 'balanced',
                'targets' => ['query', 'body', 'header'],
                'pattern' => '/\$\{\s*jndi\s*:\s*(?:ldap|ldaps|rmi|dns|iiop)\s*:/i',
                'label' => 'Log4Shell JNDI 远程注入'
            ],
            [
                'id' => 'RCE-002',
                'family' => 'rce',
                'severity' => 'critical',
                'mode' => 'balanced',
                'targets' => ['query', 'body'],
                'pattern' => '/\b(?:eval|assert|system|exec|passthru|shell_exec|proc_open|popen)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|base64_decode|gzinflate|chr\()/i',
                'label' => 'PHP 动态代码执行载荷'
            ],
            [
                'id' => 'RCE-003',
                'family' => 'rce',
                'severity' => 'warning',
                'mode' => 'strict',
                'targets' => ['query', 'body'],
                'pattern' => '/(?:;|\|\||&&|\|)\s*(?:cat\s+\/etc|whoami|id\b|curl\s+https?:|wget\s+https?:|nc\s+-[el]|bash\s+-i)/i',
                'label' => 'OS 命令注入特征'
            ],
            [
                'id' => 'RCE-004',
                'family' => 'rce',
                'severity' => 'critical',
                'mode' => 'balanced',
                'targets' => ['query', 'body', 'cookie'],
                'pattern' => '/O:\d+:"[A-Za-z0-9_\\\\]+":\d+:\{/i',
                'label' => '可疑 PHP 对象反序列化载荷'
            ],
            // SSRF
            [
                'id' => 'SSRF-001',
                'family' => 'ssrf',
                'severity' => 'critical',
                'mode' => 'balanced',
                'targets' => ['query', 'body'],
                'pattern' => '/https?:\/\/(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)(?:\/|:|$)/i',
                'label' => '云主机元数据 SSRF 探测'
            ],
            [
                'id' => 'SSRF-002',
                'family' => 'ssrf',
                'severity' => 'warning',
                'mode' => 'strict',
                'targets' => ['query', 'body'],
                'pattern' => '/(?:gopher|dict|ldap):\/\/[^\s]{1,120}/i',
                'label' => '非 HTTP 危险 SSRF 协议'
            ]
        ];
    }

    /**
     * Evaluates deterministic URI probe rules only (safe before DB/CMS auth context).
     *
     * @param array<int, string> $rulesets
     * @param array<int, string> $allowRules
     * @param array<int, string> $allowPaths
     * @return array{ruleId: string, family: string, severity: string, label: string, target: string, snippet: string}|null
     */
    public static function inspectProbeUri(
        string $uri,
        string $mode,
        array $rulesets,
        array $allowRules,
        array $allowPaths
    ): ?array {
        if ($mode === 'off' || !in_array('probe', $rulesets, true)) {
            return null;
        }
        $decodedUri = self::normalizeValue($uri);
        if (self::isPathAllowlisted($decodedUri, $allowPaths)) {
            return null;
        }

        foreach (self::rules() as $rule) {
            if ($rule['family'] !== 'probe') {
                continue;
            }
            if (!self::ruleActiveForMode($rule['mode'], $mode)) {
                continue;
            }
            if (in_array($rule['id'], $allowRules, true)) {
                continue;
            }
            if (@preg_match($rule['pattern'], $decodedUri) === 1) {
                return [
                    'ruleId' => $rule['id'],
                    'family' => $rule['family'],
                    'severity' => $rule['severity'],
                    'label' => $rule['label'],
                    'target' => 'uri',
                    'snippet' => self::safeSnippet($decodedUri)
                ];
            }
        }

        return null;
    }

    /**
     * Full request inspection with optional field-level exemptions (populated ONLY
     * after verifying authentic CMS login + role + exact action + CSRF token).
     *
     * @param array<string, mixed> $config
     * @param array<array-key, mixed> $query
     * @param array<array-key, mixed> $body
     * @param array<array-key, mixed> $cookies
     * @param array<string, mixed> $headers
     * @param array<int, string> $exemptBodyFields
     * @return array{ruleId: string, family: string, severity: string, label: string, target: string, snippet: string}|null
     */
    public static function inspectRequest(
        array $config,
        string $uri,
        array $query,
        array $body,
        array $cookies = [],
        array $headers = [],
        array $exemptBodyFields = []
    ): ?array {
        $mode = (string) ($config['wafMode'] ?? 'balanced');
        if ($mode === 'off') {
            return null;
        }
        $rawRulesets = $config['wafRulesets'] ?? [];
        $rulesets = is_array($rawRulesets) ? $rawRulesets : [];
        if (count($rulesets) === 0) {
            return null;
        }

        $allowRules = self::normalizeList($config['wafAllowRules'] ?? '');
        $allowPaths = self::normalizeList($config['wafAllowPaths'] ?? '');
        $decodedUri = self::normalizeValue($uri);
        if (self::isPathAllowlisted($decodedUri, $allowPaths)) {
            return null;
        }

        $activeRules = [];
        foreach (self::rules() as $rule) {
            if (!in_array($rule['family'], $rulesets, true)) {
                continue;
            }
            if (!self::ruleActiveForMode($rule['mode'], $mode)) {
                continue;
            }
            if (in_array($rule['id'], $allowRules, true)) {
                continue;
            }
            $activeRules[] = $rule;
        }
        if (count($activeRules) === 0) {
            return null;
        }

        $fieldCount = 0;
        $limitExceeded = false;
        $limitTarget = '';

        // 1. URI
        $hit = self::matchValueAgainstRules('uri', $decodedUri, $activeRules);
        if ($hit !== null) {
            return $hit;
        }

        // 2. Query parameters
        $queryFlat = [];
        self::flattenInput('query', $query, $queryFlat, 0, $fieldCount, [], $limitExceeded, $limitTarget);
        foreach ($queryFlat as $item) {
            $hit = self::matchValueAgainstRules($item['label'], $item['value'], $activeRules, 'query');
            if ($hit !== null) {
                return $hit;
            }
        }

        // 3. Body parameters (with exact top-level key exemption for authorized editors)
        $bodyFlat = [];
        self::flattenInput('body', $body, $bodyFlat, 0, $fieldCount, $exemptBodyFields, $limitExceeded, $limitTarget);
        foreach ($bodyFlat as $item) {
            $hit = self::matchValueAgainstRules($item['label'], $item['value'], $activeRules, 'body');
            if ($hit !== null) {
                return $hit;
            }
        }

        // 4. Cookies (never log cookie value snippet)
        $cookieFlat = [];
        self::flattenInput('cookie', $cookies, $cookieFlat, 0, $fieldCount, [], $limitExceeded, $limitTarget);
        foreach ($cookieFlat as $item) {
            $hit = self::matchValueAgainstRules($item['label'], $item['value'], $activeRules, 'cookie');
            if ($hit !== null) {
                $hit['snippet'] = '[redacted cookie value]';

                return $hit;
            }
        }

        // 5. Inspect safe scalar headers (User-Agent, Referer)
        foreach (['HTTP_USER_AGENT' => 'header:user-agent', 'HTTP_REFERER' => 'header:referer'] as $srvKey => $hLabel) {
            if (!isset($headers[$srvKey]) || !is_string($headers[$srvKey])) {
                continue;
            }
            $hit = self::matchValueAgainstRules(
                $hLabel,
                self::normalizeValue($headers[$srvKey]),
                $activeRules,
                'header'
            );
            if ($hit !== null) {
                return $hit;
            }
        }

        if ($limitExceeded) {
            $protoHit = self::matchValueAgainstRules(
                $limitTarget !== '' ? $limitTarget : 'request',
                '__SK_PROTO_LIMIT__',
                $activeRules,
                'proto'
            );
            if ($protoHit !== null) {
                $protoHit['snippet'] = '[oversized or excessive parameters]';

                return $protoHit;
            }
        }

        return null;
    }

    /**
     * @param array<int, string> $allowList
     * @param array<int, string> $banList
     * @return string 'allow' | 'block' | 'none'
     */
    public static function evaluateIpLists(string $ip, array $allowList, array $banList): string
    {
        if (IpResolver::matchesAnyCidr($ip, $allowList)) {
            return 'allow';
        }
        if (IpResolver::matchesAnyCidr($ip, $banList)) {
            return 'block';
        }

        return 'none';
    }

    /**
     * @param array<int, string> $allowPaths
     */
    public static function isPathAllowlisted(string $decodedUri, array $allowPaths): bool
    {
        $qPos = strpos($decodedUri, '?');
        $path = $qPos !== false ? substr($decodedUri, 0, $qPos) : $decodedUri;
        foreach ($allowPaths as $prefix) {
            $clean = Support::trim($prefix);
            if ($clean === '' || $clean[0] !== '/') {
                continue;
            }
            $base = rtrim($clean, '/');
            // Never allow bare '/' to silently disable the entire WAF.
            if ($base === '') {
                continue;
            }
            if ($path === $clean || $path === $base || Support::startsWith($path, $base . '/')) {
                return true;
            }
        }

        return false;
    }

    public static function isSensitiveTarget(string $targetLabel): bool
    {
        $segments = preg_split('/[.:\/\[\]]+/', $targetLabel, -1, PREG_SPLIT_NO_EMPTY);
        if (!is_array($segments)) {
            return false;
        }
        foreach ($segments as $seg) {
            if (
                preg_match(
                    '/(?:^|[_-])(?:password|passwd|pass|pwd|secret|secretkey|token|auth|authcode|authorization|totp|recovery|apikey|cookie|session|cvv)(?:$|[_-])|(?:password|passwd|secret|token|apikey|smtppass|authcode|totp)/i',
                    $seg
                ) === 1
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<int, array{id: string, family: string, severity: string, mode: string, targets: array<int, string>, pattern: string, label: string}> $rules
     * @return array{ruleId: string, family: string, severity: string, label: string, target: string, snippet: string}|null
     */
    private static function matchValueAgainstRules(
        string $targetLabel,
        string $value,
        array $rules,
        string $bucket = ''
    ): ?array {
        if ($value === '') {
            return null;
        }
        $targetBucket = $bucket !== '' ? $bucket : $targetLabel;
        foreach ($rules as $rule) {
            if (!in_array($targetBucket, $rule['targets'], true)) {
                continue;
            }
            if (@preg_match($rule['pattern'], $value) === 1) {
                return [
                    'ruleId' => $rule['id'],
                    'family' => $rule['family'],
                    'severity' => $rule['severity'],
                    'label' => $rule['label'],
                    'target' => Support::truncateBytes($targetLabel, 64),
                    'snippet' => self::isSensitiveTarget($targetLabel) ? '[REDACTED]' : self::safeSnippet($value)
                ];
            }
        }

        return null;
    }

    /**
     * @param array<array-key, mixed> $input
     * @param array<int, array{label: string, value: string}> $out
     * @param array<int, string> $exemptTopKeys
     */
    private static function flattenInput(
        string $prefix,
        array $input,
        array &$out,
        int $depth,
        int &$fieldCount,
        array $exemptTopKeys,
        bool &$limitExceeded,
        string &$limitTarget
    ): void {
        if ($depth > self::MAX_RECURSION_DEPTH || $fieldCount >= self::MAX_SCANNED_FIELDS) {
            if (!$limitExceeded) {
                $limitExceeded = true;
                $limitTarget = $prefix;
            }

            return;
        }
        foreach ($input as $k => $v) {
            $keyStr = (string) $k;
            if ($depth === 0 && in_array($keyStr, $exemptTopKeys, true)) {
                continue;
            }
            $label = $prefix . '.' . $keyStr;
            if ($fieldCount >= self::MAX_SCANNED_FIELDS) {
                if (!$limitExceeded) {
                    $limitExceeded = true;
                    $limitTarget = $label;
                }

                return;
            }
            if (is_array($v)) {
                self::flattenInput($label, $v, $out, $depth + 1, $fieldCount, [], $limitExceeded, $limitTarget);
            } elseif (is_scalar($v)) {
                $fieldCount++;
                $norm = self::normalizeValue((string) $v);
                $len = strlen($norm);
                if ($len <= self::MAX_FIELD_BYTES) {
                    $out[] = ['label' => $label, 'value' => $norm];
                } elseif ($len <= self::MAX_TOTAL_FIELD_BYTES) {
                    $stride = self::MAX_FIELD_BYTES - self::WINDOW_OVERLAP_BYTES;
                    for ($offset = 0; $offset < $len; $offset += $stride) {
                        $chunk = substr($norm, $offset, self::MAX_FIELD_BYTES);
                        if (is_string($chunk)) {
                            $out[] = ['label' => $label, 'value' => $chunk];
                        }
                        if (($offset + self::MAX_FIELD_BYTES) >= $len) {
                            break;
                        }
                    }
                } else {
                    if (!$limitExceeded) {
                        $limitExceeded = true;
                        $limitTarget = $label;
                    }
                    $head = substr($norm, 0, self::MAX_FIELD_BYTES);
                    $tail = substr($norm, -self::MAX_FIELD_BYTES);
                    if (is_string($head)) {
                        $out[] = ['label' => $label, 'value' => $head];
                    }
                    if (is_string($tail)) {
                        $out[] = ['label' => $label, 'value' => $tail];
                    }
                }
            }
        }
    }

    private static function normalizeValue(string $raw): string
    {
        $clean = str_replace("\0", '', $raw);
        // Single-pass decode only to match server parsing semantics without double-decode loops.
        $decoded = rawurldecode($clean);

        return str_replace("\0", '', $decoded);
    }

    private static function ruleActiveForMode(string $ruleMode, string $configuredMode): bool
    {
        if ($configuredMode === 'strict') {
            return true;
        }

        return $ruleMode === 'balanced';
    }

    /**
     * @param mixed $raw
     * @return array<int, string>
     */
    private static function normalizeList($raw): array
    {
        if (is_array($raw)) {
            $out = [];
            foreach ($raw as $item) {
                if (is_scalar($item)) {
                    $s = Support::trim((string) $item);
                    if ($s !== '') {
                        $out[] = $s;
                    }
                }
            }

            return array_values(array_unique($out));
        }
        if (is_string($raw) && Support::trim($raw) !== '') {
            $parts = preg_split('/[\r\n,]+/', $raw);

            return (
                is_array($parts)
                    ? array_values(array_filter(
                        array_map([Support::class, 'trim'], $parts),
                        static function (string $s): bool {
                            return $s !== '';
                        }
                    ))
                    : []
            );
        }

        return [];
    }

    private static function safeSnippet(string $value): string
    {
        $single = preg_replace('/[\r\n\t]+/', ' ', $value);
        $text = is_string($single) ? $single : $value;

        return Support::truncateBytes($text, 160);
    }
}
