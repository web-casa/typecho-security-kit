<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Common;
use Typecho\Widget\Helper\Form;
use Typecho\Widget\Helper\Form\Element\Checkbox;
use Typecho\Widget\Helper\Form\Element\Hidden;
use Typecho\Widget\Helper\Form\Element\Password;
use Typecho\Widget\Helper\Form\Element\Radio;
use Typecho\Widget\Helper\Form\Element\Select;
use Typecho\Widget\Helper\Form\Element\Text;
use Typecho\Widget\Helper\Form\Element\Textarea;
use Typecho\Widget\Helper\Layout;
use TypechoPlugin\SecurityKit\Plugin;
use Widget\Options;
use Widget\Security;
use Widget\User;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Dual-mode (Simple / Advanced) plugin settings form renderer extracted from Plugin.php.
 */
final class SettingsFormRenderer
{
    public static function render(Form $form): void
    {
        $cfg = ConfigManager::load();
        $uiMode = (string) ($cfg['uiMode'] ?? 'simple');
        if ($uiMode !== 'simple' && $uiMode !== 'advanced') {
            $uiMode = 'simple';
        }

        $form->setAttribute('data-securitykit-mode', $uiMode);
        $form->addInput(new Hidden('uiMode', null, $uiMode));

        $ipInfo = IpResolver::resolve($cfg);
        $prependInfo = PrependManager::inspect();
        $advCount = ConfigManager::countActiveAdvanced($cfg);
        $security = Security::alloc();
        $options = Options::alloc();
        $user = User::alloc();
        $hasTotp = $user->hasLogin() === true && TotpService::isEnabledForUser((int) $user->uid);
        $trustedSite = Support::trustedSiteUrl($options);
        $adminDir =
            '/'
            . trim(defined('__TYPECHO_ADMIN_DIR__') ? (string) constant('__TYPECHO_ADMIN_DIR__') : '/admin/', '/')
            . '/';
        $adminBase = $trustedSite !== '' ? $trustedSite . $adminDir : (string) $options->adminUrl;
        $panelUrl = Common::url('extending.php?panel=' . rawurlencode(Plugin::PANEL_PATH), $adminBase);
        $diagUrl = $panelUrl . '&tab=diagnostics';
        $testAlertUrl = $security->getIndex('/action/' . Plugin::ACTION_ADMIN . '?do=test_alert');
        $prependEnableUrl = $security->getIndex('/action/' . Plugin::ACTION_ADMIN . '?do=prepend_enable');
        $prependDisableUrl = $security->getIndex('/action/' . Plugin::ACTION_ADMIN . '?do=prepend_disable');
        $rollbackUrl = $security->getIndex('/action/' . Plugin::ACTION_ADMIN . '?do=rollback_config');
        $exportCfgUrl = $security->getIndex('/action/' . Plugin::ACTION_ADMIN . '?do=export_config');
        $hasPrevBackup = ConfigManager::readPreviousBackup() !== null;
        $bypassReason = Support::bypassReason();

        $form->addItem(self::buildStyleAndScript($uiMode));
        $form->addItem(self::buildTopDashboardBanner(
            $ipInfo,
            $adminBase,
            $panelUrl,
            $diagUrl,
            $advCount,
            $uiMode,
            $hasTotp,
            $prependInfo,
            $bypassReason
        ));

        // === SIMPLE MODE CORE CONTROLS (8 zero-barrier toggles) ===
        $form->addItem(self::sectionBanner(
            'simple',
            '核心防护（简单模式）',
            '开箱即用的平衡策略：拦截高确信度攻击，降低正常访客打扰并豁免已授权编辑正文。'
        ));

        $form->addInput(
            new Radio(
                'enabled',
                ['1' => _t('开启总防护'), '0' => _t('暂停（保留配置与数据）')],
                (string) $cfg['enabled'],
                _t('防护总开关'),
                self::fieldIntro(
                    '控制 WAF、限流、登录保护与安全响应头的总开关。',
                    '排查站点兼容性时可临时暂停，无需停用插件。'
                )
            )
        );

        $form->addInput(
            new Select(
                'wafMode',
                [
                    'observe' => _t('观察模式（仅记录日志，不拦截）'),
                    'balanced' => _t('均衡拦截（推荐，仅拦高确信度载荷）'),
                    'strict' => _t('严格模式（启用全部扩展规则）'),
                    'off' => _t('关闭 WAF 规则匹配')
                ],
                (string) $cfg['wafMode'],
                _t('防火墙 (WAF) 工作模式'),
                self::fieldIntro(
                    '拦截 SQL 注入、XSS、目录穿越、命令执行、SSRF 与敏感探测。',
                    '新站或复杂自定义站点建议先运行 1-2 天观察模式确认零误报。'
                )
            )
        );

        $form->addInput(
            new Radio(
                'loginProtection',
                ['1' => _t('开启（推荐）'), '0' => _t('关闭')],
                (string) $cfg['loginProtection'],
                _t('登录前置防爆破'),
                self::fieldIntro(
                    '按「IP × 账号」双维度阶梯冷却，先于 Typecho 内核 sleep(3) 拦截撞库。',
                    '可有效防止暴力破解耗尽 PHP-FPM 进程，且降低 NAT 共享出口误伤。'
                )
            )
        );

        $form->addInput(
            new Select(
                'xmlrpcMode',
                [
                    'disable_all' => _t('全部禁用（推荐）'),
                    'disable_pingback' => _t('仅拦截 Pingback 与 multicall'),
                    'allow' => _t('完全放行')
                ],
                (string) $cfg['xmlrpcMode'],
                _t('XML-RPC / Pingback 管控'),
                self::fieldIntro(
                    '在分发进入 Widget\\XmlRpc 前置阻断，避免晚期 SSRF 与放大爆破。',
                    '不使用第三方桌面/App 离线写作客户端时保持「全部禁用」最安全。'
                )
            )
        );

        $form->addInput(
            new Radio(
                'uploadGuard',
                ['1' => _t('开启（推荐）'), '0' => _t('关闭')],
                (string) $cfg['uploadGuard'],
                _t('上传文件安全预检'),
                self::fieldIntro(
                    '非接管式检查标准 HTTP 上传：阻断危险扩展名、双扩展名与伪装图片 PHP 马。',
                    '不冲突对象存储/OSS 插件；强烈建议同时在 Nginx/Apache 禁执行 uploads 脚本。'
                )
            )
        );

        $form->addInput(
            new Select(
                'commentGuardMode',
                [
                    'passive' => _t('无感被动（推荐：时间窗 + 蜜罐，可疑转待审）'),
                    'pow' => _t('开源 ALTCHA / PoW（零外部依赖本地校验）'),
                    'turnstile' => _t('Cloudflare Turnstile（需在高级模式配置 Key）'),
                    'off' => _t('关闭评论防刷')
                ],
                (string) $cfg['commentGuardMode'],
                _t('评论反垃圾策略'),
                self::fieldIntro(
                    '默认不弹验证码，边缘可疑评论转入 Typecho 原生待审队列；已兼容 SpeedKit 7 天页面缓存。',
                    '若遭高频机器灌水，推荐切换「开源 ALTCHA / PoW」，免 Key 且国内海外秒开。'
                )
            )
        );

        $form->addInput(
            new Select(
                'searchGuardMode',
                [
                    'adaptive' => _t('智能自适应（推荐：低频直通，高频/并发突增先校验）'),
                    'pow' => _t('开源 ALTCHA / PoW（首次搜索无感自动校验）'),
                    'turnstile' => _t('Cloudflare Turnstile（需在高级模式配置 Key）'),
                    'off' => _t('关闭全站搜索验证门禁')
                ],
                (string) $cfg['searchGuardMode'],
                _t('全站搜索防暴力验证'),
                self::fieldIntro(
                    '在进入数据库 LIKE 全表扫描前拦截恶意刷搜索；验证通过后 30 分钟内免重复校验。',
                    '默认「智能自适应」兼顾普通访客体验与小主机数据库性能；搜索命中 WAF 不再自动封禁读者 IP。'
                )
            )
        );

        $form->addInput(
            new Radio(
                'securityHeaders',
                ['1' => _t('开启（推荐）'), '0' => _t('关闭')],
                (string) $cfg['securityHeaders'],
                _t('基线安全响应头'),
                self::fieldIntro(
                    '仅在响应尚未设置对应头时补充 nosniff / SAMEORIGIN / strict-origin-when-cross-origin。',
                    '不会覆盖站长或反代配置的更严格响应头，也不会破坏后台 CSRF Referer。'
                )
            )
        );

        $form->addInput(
            new Text(
                'logRetentionDays',
                null,
                (string) $cfg['logRetentionDays'],
                _t('安全日志保留天数'),
                self::fieldIntro(
                    '配合定长裁剪机制（同时清理过期封禁与旧扫描报告），确保小主机数据库绝不膨胀。',
                    '推荐 14 ~ 30 天。'
                )
            )
        );

        $form->addItem(self::simpleModeFooterCta());

        // === ADVANCED MODE MODULES ===
        $form->addItem(self::sectionBanner(
            'advanced',
            '一、防火墙规则族、白名单与可信反代',
            '仅在确认直连来源为可信反向代理或 Cloudflare 时启用代理头解析；默认仅信任 REMOTE_ADDR。'
        ));

        $form->addInput(self::markAdv(
            new Checkbox(
                'wafRulesets',
                [
                    'sqli' => _t('SQL 注入 (sqli)'),
                    'xss' => _t('跨站脚本 (xss)'),
                    'lfi' => _t('目录穿越与伪协议 (lfi)'),
                    'rce' => _t('命令/代码执行与反序列化 (rce)'),
                    'ssrf' => _t('云元数据 SSRF (ssrf)'),
                    'probe' => _t('敏感配置与后门探测 (probe)')
                ],
                is_array($cfg['wafRulesets']) ? $cfg['wafRulesets'] : ['sqli', 'xss', 'lfi', 'rce', 'ssrf', 'probe'],
                _t('启用的 WAF 规则族')
            )
        ));

        $form->addInput(self::markAdv(
            new Radio(
                'adminExemption',
                ['1' => _t('开启（推荐）'), '0' => _t('关闭')],
                (string) $cfg['adminExemption'],
                _t('已授权编辑正文豁免'),
                self::fieldIntro(
                    '仅当登录态、对应角色及 Typecho CSRF Token 均校验通过时，豁免文章/页面正文与代码片段的通用 WAF 检测。',
                    '防止站长发布 SQL/XSS 技术文章时误触拦截。'
                )
            )
        ));

        $form->addInput(self::markAdv(
            new Textarea(
                'wafAllowRules',
                null,
                (string) $cfg['wafAllowRules'],
                _t('WAF 规则白名单'),
                self::fieldIntro(
                    '每行或逗号分隔一条规则 ID（如 XSS-002）。',
                    '建议在「安全中心 → 防火墙」拦截日志旁一键加白。'
                )
            )
        ));

        $form->addInput(self::markAdv(
            new Textarea(
                'wafAllowPaths',
                null,
                (string) $cfg['wafAllowPaths'],
                _t('WAF 路径前缀白名单'),
                self::fieldIntro(
                    '以 / 开头的路径前缀（如 /api/webhook），匹配请求将跳过 WAF 检测。',
                    '请勿添加过大前缀以免降低防护覆盖。'
                )
            )
        ));

        $form->addInput(self::markAdv(
            new Radio(
                'trustCloudflare',
                ['0' => _t('关闭'), '1' => _t('开启（仅 REMOTE_ADDR 属 Cloudflare 网段时读取 CF-Connecting-IP）')],
                (string) $cfg['trustCloudflare'],
                _t('信任 Cloudflare 代理'),
                self::fieldIntro(
                    '内置 Cloudflare 官方 IPv4/IPv6 CIDR 预设快照，严格防止伪造请求头绕过。',
                    '非 Cloudflare 接入站点请保持关闭。'
                )
            )
        ));

        $form->addInput(self::markAdv(
            new Textarea(
                'trustedProxies',
                null,
                (string) $cfg['trustedProxies'],
                _t('自定义可信反向代理 CIDR'),
                self::fieldIntro(
                    '每行一个 IP 或 CIDR（如 127.0.0.1 或 10.0.0.0/8）。',
                    '仅当直连对端命中此列表时才右向左解析 X-Forwarded-For。'
                )
            )
        ));

        $form->addInput(self::markAdv(
            new Radio(
                'verifySearchBots',
                ['1' => _t('开启'), '0' => _t('关闭')],
                (string) $cfg['verifySearchBots'],
                _t('真搜索引擎蜘蛛豁免（仅读缓存）'),
                self::fieldIntro(
                    '常规请求只读取已验证缓存（优先 CacheKit），绝不执行同步阻塞 DNS 查询。',
                    '对已核验的 Googlebot/Bingbot/Baiduspider 放宽抓取频控。'
                )
            )
        ));

        $form->addItem(self::sectionBanner(
            'advanced',
            '二、滑动窗口限流与可选 .user.ini 前置加速',
            '接入 CacheKit 后自动走 Redis/Valkey/Memcached/APCu 原子计数；未安装时使用私有分片锁文件。前置快照现已持久化且每 24h 自动续期。'
        ));

        $form->addInput(self::markAdv(
            new Text('globalRateLimit', null, (string) $cfg['globalRateLimit'], _t('全局频控阈值（次/窗口）'))
        ));
        $form->addInput(self::markAdv(
            new Text('globalRateWindow', null, (string) $cfg['globalRateWindow'], _t('全局频控窗口（秒）'))
        ));
        $form->addInput(self::markAdv(
            new Text('loginRateLimit', null, (string) $cfg['loginRateLimit'], _t('登录接口阈值（次/窗口）'))
        ));
        $form->addInput(self::markAdv(
            new Text('loginRateWindow', null, (string) $cfg['loginRateWindow'], _t('登录接口窗口（秒）'))
        ));
        $form->addInput(self::markAdv(
            new Text('commentRateLimit', null, (string) $cfg['commentRateLimit'], _t('评论提交阈值（次/窗口）'))
        ));
        $form->addInput(self::markAdv(
            new Text('commentRateWindow', null, (string) $cfg['commentRateWindow'], _t('评论提交窗口（秒）'))
        ));
        $form->addInput(self::markAdv(
            new Text('challengeRateLimit', null, (string) $cfg['challengeRateLimit'], _t('人机挑战拉取阈值（次/窗口）'))
        ));
        $form->addInput(self::markAdv(
            new Text('challengeRateWindow', null, (string) $cfg['challengeRateWindow'], _t('人机挑战拉取窗口（秒）'))
        ));
        $form->addInput(self::markAdv(
            new Text(
                'autoBanHits',
                null,
                (string) $cfg['autoBanHits'],
                _t('WAF 连续命中自动封禁次数'),
                self::fieldIntro('填 0 则仅拦截不自动封禁 IP。', '推荐 5 ~ 10 次以兼顾误报容错。')
            )
        ));
        $form->addInput(self::markAdv(
            new Text('autoBanMinutes', null, (string) $cfg['autoBanMinutes'], _t('自动临时封禁时长（分钟）'))
        ));

        $form->addInput(self::markAdv(new Hidden('prependMode', null, (string) $cfg['prependMode'])));
        $form->addItem(self::prependControlCard($prependInfo, $prependEnableUrl, $prependDisableUrl));

        $form->addItem(self::sectionBanner(
            'advanced',
            '三、登录安全、无损隐身门禁与两步验证 (TOTP 2FA)',
            '2FA 密钥现由独立持久化主密钥 (master-key.php / __SECURITYKIT_SECRET_KEY__) 加密，修改 config.inc.php 不再影响已绑定的 2FA 与恢复码。'
        ));

        $form->addInput(self::markAdv(
            new Text('loginLockThreshold', null, (string) $cfg['loginLockThreshold'], _t('单 IP×账号连续失败锁定阈值'))
        ));
        $form->addInput(self::markAdv(
            new Text('loginLockMinutes', null, (string) $cfg['loginLockMinutes'], _t('初始锁定冷却时长（分钟）'))
        ));

        $form->addInput(self::markAdv(
            new Radio(
                'hideAdminEnabled',
                ['0' => _t('关闭（默认）'), '1' => _t('开启无损后台隐身门禁')],
                (string) $cfg['hideAdminEnabled'],
                _t('后台隐身门禁'),
                self::fieldIntro(
                    '不改物理 /admin 目录：未登录且无门禁 Cookie 访问 /admin/* 或 POST /action/login 时返回 404。',
                    '开启后使用 /admin/login.php?sk=你的密钥 首次入站，系统会自动种下 Cookie 并 302 剥离参数。'
                )
            )
        ));

        $form->addInput(self::markAdv(
            new Text(
                'hideAdminSecret',
                null,
                (string) $cfg['hideAdminSecret'],
                _t('隐身门禁密钥 (sk 参数)'),
                self::fieldIntro(
                    '至少 8 位字母/数字/下划线/短横线。',
                    '开启门禁后请收藏含 ?sk=... 的入口链接，避免使用过于简单的单词。'
                )
            )
        ));

        $form->addInput(self::markAdv(
            new Select(
                'loginChallengeMode',
                [
                    'passive' => _t('无感被动（默认）'),
                    'pow' => _t('开源 ALTCHA / PoW（免 Key 纯本地）'),
                    'turnstile' => _t('Cloudflare Turnstile')
                ],
                (string) $cfg['loginChallengeMode'],
                _t('登录页人机验证模式')
            )
        ));

        $form->addInput(self::markAdv(
            new Select(
                'loginPowUi',
                ['auto' => _t('静默无感自动计算（推荐）'), 'checkbox' => _t('显式本地勾选框')],
                (string) $cfg['loginPowUi'],
                _t('登录 PoW 展示形态')
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'loginPowMaxNumber',
                null,
                (string) $cfg['loginPowMaxNumber'],
                _t('登录 PoW 难度上限 (maxnumber)'),
                self::fieldIntro('默认 35000（浏览器后台 Worker 约 100-250ms 完成）。', '范围 5000 ~ 500000。')
            )
        ));
        $form->addInput(self::markAdv(
            new Select(
                'commentPowUi',
                ['auto' => _t('静默无感自动计算（推荐）'), 'checkbox' => _t('显式本地勾选框')],
                (string) $cfg['commentPowUi'],
                _t('评论 PoW 展示形态')
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'commentPowMaxNumber',
                null,
                (string) $cfg['commentPowMaxNumber'],
                _t('评论 PoW 难度上限 (maxnumber)'),
                self::fieldIntro('默认 25000，低端手机也无感秒过。', '范围 5000 ~ 500000。')
            )
        ));

        $form->addInput(self::markAdv(
            new Radio(
                'blockXmlrpcWith2fa',
                ['1' => _t('开启（推荐）'), '0' => _t('关闭')],
                (string) $cfg['blockXmlrpcWith2fa'],
                _t('禁止 2FA 账号通过 XML-RPC 密码直连'),
                self::fieldIntro(
                    '防止启用了两步验证的管理员账号被绕过 2FA 通过 XML-RPC 登录。',
                    '可在「安全中心」控制台绑定纯本地 TOTP 验证器、查看恢复码及逐台管理 30 天信任设备。'
                )
            )
        ));

        $form->addInput(self::markAdv(
            new Radio(
                'disableThemeEditor',
                ['1' => _t('双端禁用（推荐）'), '0' => _t('允许在线编辑主题 PHP')],
                (string) $cfg['disableThemeEditor'],
                _t('禁止后台在线编辑主题源码'),
                self::fieldIntro(
                    '同时拦截 theme-editor.php 页面与 /action/themes-edit?edit 提交动作（保留外观设置与切换主题）。',
                    '如需临时修改主题文件，请使用 SFTP 或临时切换此开关。'
                )
            )
        ));

        $form->addItem(self::sectionBanner(
            'advanced',
            '四、Cloudflare Turnstile、评论与全站搜索策略',
            '仅在登录、评论或全站搜索模式选择 Turnstile 时才加载 Cloudflare 验证脚本；密钥缺失或无效令牌永远不会放行。'
        ));

        $form->addInput(self::markAdv(
            new Text('turnstileSiteKey', null, (string) $cfg['turnstileSiteKey'], _t('Turnstile Site Key'))
        ));
        $form->addInput(self::markAdv(
            new Password('turnstileSecretKey', null, (string) $cfg['turnstileSecretKey'], _t('Turnstile Secret Key'))
        ));
        $form->addInput(self::markAdv(
            new Radio(
                'turnstileFailSafe',
                ['1' => _t('云端故障时评论转待审 / 登录提示重试（推荐）'), '0' => _t('严格拒收 (503)')],
                (string) $cfg['turnstileFailSafe'],
                _t('Turnstile 网络故障保护'),
                self::fieldIntro(
                    '仅在 Cloudflare 接口超时/5xx 不可达时触发；缺失或错误 Token 始终拒绝。',
                    '防止国内网络波动导致无法接收评论。'
                )
            )
        ));
        $form->addInput(self::markAdv(
            new Select(
                'commentActionOnRisk',
                ['moderate' => _t('边缘可疑评论转 waiting 待审（推荐）'), 'reject' => _t('高风险直接拒收')],
                (string) $cfg['commentActionOnRisk'],
                _t('评论风险处置策略')
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'searchAdaptiveFreeLimit',
                null,
                (string) $cfg['searchAdaptiveFreeLimit'],
                _t('搜索自适应免检次数（单 IP / 60 秒）'),
                self::fieldIntro(
                    '仅在「智能自适应」模式下生效，超出后自动弹出类 Turnstile 无感校验。',
                    '范围 1 ~ 60，默认 3。'
                )
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'searchAdaptiveGlobalLimit',
                null,
                (string) $cfg['searchAdaptiveGlobalLimit'],
                _t('搜索自适应全站免检上限（60 秒）'),
                self::fieldIntro('防止分布式代理池分散绕过单 IP 阈值。', '范围 3 ~ 500，默认 20。')
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'searchPassTtlMinutes',
                null,
                (string) $cfg['searchPassTtlMinutes'],
                _t('搜索通行证有效期（分钟）'),
                self::fieldIntro(
                    '验证通过后签发 HttpOnly HMAC Cookie（绑定 IP 与 UA），有效期内翻页和换词免重复弹窗。',
                    '范围 5 ~ 1440，默认 30。'
                )
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'searchRateLimit',
                null,
                (string) $cfg['searchRateLimit'],
                _t('搜索执行速率上限（次 / 窗口）'),
                self::fieldIntro('持证访客同样受此速率限制保护，防止已解题脚本暴力扫库。', '范围 2 ~ 300，默认 15。')
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'searchRateWindow',
                null,
                (string) $cfg['searchRateWindow'],
                _t('搜索限流窗口（秒）'),
                self::fieldIntro('与上方「搜索执行速率上限」配合使用。', '范围 10 ~ 3600，默认 60。')
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'searchMaxKeywordChars',
                null,
                (string) $cfg['searchMaxKeywordChars'],
                _t('搜索关键词最大字符数'),
                self::fieldIntro('拦截超长恶意关键词探测。', '范围 8 ~ 200，默认 64。')
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'searchMaxTerms',
                null,
                (string) $cfg['searchMaxTerms'],
                _t('搜索最大分词段数'),
                self::fieldIntro('防止大量空格或通配符拼接 LIKE %a%b%c% 拖垮数据库 CPU。', '范围 2 ~ 20，默认 8。')
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'searchPowMaxNumber',
                null,
                (string) $cfg['searchPowMaxNumber'],
                _t('搜索 PoW 难度上限 (maxnumber)'),
                self::fieldIntro('默认 25000，常规设备约 0.3~0.8 秒自动通过。', '范围 5000 ~ 500000。')
            )
        ));

        $form->addItem(self::sectionBanner(
            'advanced',
            '五、异步聚合告警（Webhook + SMTP / mail()）',
            '自带 30 分钟冷却窗口防止告警风暴；最近 20 次投递结果可在「运行诊断」查看。'
        ));

        $form->addInput(self::markAdv(
            new Radio(
                'alertEnabled',
                ['0' => _t('关闭'), '1' => _t('开启 Webhook 告警')],
                (string) $cfg['alertEnabled'],
                _t('启用 Webhook 告警')
            )
        ));
        $form->addInput(self::markAdv(
            new Select(
                'webhookType',
                [
                    'generic' => _t('通用 JSON'),
                    'feishu' => _t('飞书机器人'),
                    'wecom' => _t('企业微信机器人'),
                    'dingtalk' => _t('钉钉机器人'),
                    'telegram' => _t('Telegram Bot API'),
                    'bark' => _t('Bark 推送')
                ],
                (string) $cfg['webhookType'],
                _t('Webhook 格式模板')
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'webhookUrl',
                null,
                (string) $cfg['webhookUrl'],
                _t('Webhook 地址'),
                self::fieldIntro('支持 https:// 或 http:// 地址。', '如使用 Telegram，请填写完整的 sendMessage URL。')
            )
        ));
        $form->addInput(self::markAdv(
            new Password(
                'webhookSecret',
                null,
                (string) $cfg['webhookSecret'],
                _t('Webhook 签名密钥（可选）'),
                self::fieldIntro('非空时将附带 X-SecurityKit-Signature: sha256=... 请求头。', '留空则不附加签名头。')
            )
        ));

        $form->addInput(self::markAdv(
            new Radio(
                'emailEnabled',
                ['0' => _t('关闭'), '1' => _t('开启邮件告警')],
                (string) $cfg['emailEnabled'],
                _t('启用邮件告警')
            )
        ));
        $form->addInput(self::markAdv(
            new Select(
                'emailTransport',
                ['smtp' => _t('内置 TLS SMTP（推荐）'), 'mail' => _t('PHP mail() 函数')],
                (string) $cfg['emailTransport'],
                _t('邮件发送方式')
            )
        ));
        $form->addInput(self::markAdv(new Text('emailTo', null, (string) $cfg['emailTo'], _t('收件邮箱'))));
        $form->addInput(self::markAdv(
            new Text('emailFrom', null, (string) $cfg['emailFrom'], _t('发件邮箱（留空则同收件邮箱）'))
        ));
        $form->addInput(self::markAdv(new Text('smtpHost', null, (string) $cfg['smtpHost'], _t('SMTP 主机'))));
        $form->addInput(self::markAdv(
            new Text(
                'smtpPort',
                null,
                (string) $cfg['smtpPort'],
                _t('SMTP 端口'),
                self::fieldIntro('常见：465 (SSL/隐式TLS) 或 587 (STARTTLS)。', '请与下方加密方式保持一致。')
            )
        ));
        $form->addInput(self::markAdv(
            new Select(
                'smtpEncryption',
                [
                    'ssl' => _t('SSL / 隐式 TLS (465)'),
                    'tls' => _t('STARTTLS (587，失败中止)'),
                    'none' => _t('无加密（仅限受信内网）')
                ],
                (string) $cfg['smtpEncryption'],
                _t('SMTP 加密方式')
            )
        ));
        $form->addInput(self::markAdv(new Text('smtpUser', null, (string) $cfg['smtpUser'], _t('SMTP 用户名'))));
        $form->addInput(self::markAdv(
            new Password('smtpPass', null, (string) $cfg['smtpPass'], _t('SMTP 密码 / 授权码'))
        ));

        $form->addInput(self::markAdv(
            new Checkbox(
                'alertCategories',
                [
                    'login_lock' => _t('登录爆破触发锁定'),
                    'waf_ban' => _t('WAF 连续命中自动封禁'),
                    'upload' => _t('拦截可疑上传文件'),
                    'totp' => _t('两步验证恢复码使用或变更')
                ],
                is_array($cfg['alertCategories'])
                    ? $cfg['alertCategories']
                    : ['login_lock', 'waf_ban', 'upload', 'totp'],
                _t('触发告警事件类别')
            )
        ));
        $form->addInput(self::markAdv(
            new Text(
                'alertCooldownMinutes',
                null,
                (string) $cfg['alertCooldownMinutes'],
                _t('同类告警冷却时间（分钟）')
            )
        ));
        $form->addInput(self::markAdv(
            new Radio(
                'allowPrivateAlertHost',
                ['0' => _t('禁止（推荐，防 SSRF）'), '1' => _t('允许连接内网/环回告警地址')],
                (string) $cfg['allowPrivateAlertHost'],
                _t('允许内网告警目标')
            )
        ));

        $form->addItem(self::alertTestCard($testAlertUrl));

        $form->addItem(self::sectionBanner(
            'advanced',
            '六、持久化存储、配置备份与停用策略',
            '默认停用插件会完整保留封禁名单、基线快照与审计日志，方便无损升级；保存前自动留存上一版配置用于一键回退。'
        ));
        $form->addInput(self::markAdv(
            new Text(
                'customPrivateDir',
                null,
                (string) $cfg['customPrivateDir'],
                _t('自定义持久化私有目录（可选）'),
                self::fieldIntro(
                    '留空默认使用 usr/ 下自动创建的受保护随机目录（0700 + .htaccess + index.php）。',
                    '推荐高级用户填写 Web 根目录外的绝对路径，迁移站点时一并备份。'
                )
            )
        ));
        $form->addInput(self::markAdv(new Text('maxEvents', null, (string) $cfg['maxEvents'], _t('最大保留日志条数'))));
        $form->addInput(self::markAdv(
            new Radio(
                'dropOnDeactivate',
                ['0' => _t('保留数据（推荐）'), '1' => _t('停用时删除所有插件表')],
                (string) $cfg['dropOnDeactivate'],
                _t('停用插件时数据策略')
            )
        ));

        $form->addItem(self::configBackupCard($exportCfgUrl, $rollbackUrl, $hasPrevBackup));
    }

    /**
     * @param array{ip: string, remoteAddr: string, source: string, trustedProxy: bool, uncertain: bool} $ipInfo
     * @param array{supported: bool, sapi: string, iniFilename: string, iniPath: string, writable: bool, hasManagedBlock: bool, hasThirdPartyPrepend: bool, thirdPartyLine: string, message: string} $prependInfo
     */
    private static function buildTopDashboardBanner(
        array $ipInfo,
        string $adminBase,
        string $panelUrl,
        string $diagUrl,
        int $advCount,
        string $uiMode,
        bool $hasTotp,
        array $prependInfo,
        string $bypassReason
    ): Layout {
        $simpleActive = $uiMode === 'simple' ? 'true' : 'false';
        $advActive = $uiMode === 'advanced' ? 'true' : 'false';
        $pillHtml = '';
        if ($advCount > 0) {
            $pillHtml =
                '<button type="button" class="sk-adv-pill" data-sk-switch="advanced">'
                . '已保留 '
                . $advCount
                . ' 项高级配置生效中（点击查看）'
                . '</button>';
        }
        $totpBadge = $hasTotp
            ? '<span class="sk-badge sk-ok">2FA 已绑定</span>'
            : '<span class="sk-badge sk-muted">2FA 未绑定</span>';
        $prependBadge = $prependInfo['hasManagedBlock']
            ? '<span class="sk-badge sk-ok">前置模式已写入</span>'
            : '<span class="sk-badge sk-muted">标准双钩子</span>';
        $ck = CacheKitBridge::status();
        $ckBadge = $ck['available']
            ? '<span class="sk-badge sk-ok">CacheKit: ' . Support::escHtml($ck['activeDriver']) . '</span>'
            : '<span class="sk-badge sk-muted">CacheKit: 内置文件</span>';
        $bypassHtml = $bypassReason !== ''
            ? '<div style="margin-top:10px;padding:8px 12px;border-radius:6px;background:#fef2f2;border:1px solid #fecaca;color:#991b1b;font-size:12px;">'
            . '<strong>警告：当前处于紧急旁路模式（'
            . Support::escHtml($bypassReason)
            . '）</strong>，全部拦截规则已暂停，排障完成后请立即移除旁路常量或救援文件！'
            . '</div>'
            : '';

        $siblingTabs = '';
        foreach ([
            ['CacheKit', 'CacheKit/panel/console.php', 'CacheKit 控制台 ↗'],
            ['SpeedKit', 'SpeedKit/panel/console.php', 'SpeedKit 加速中心 ↗'],
            ['SEOKit', 'SEOKit/panel.php', 'SEOKit 工作台 ↗']
        ] as [$plug, $path, $label]) {
            if (Support::isPluginActive($plug)) {
                $siblingTabs .=
                    '<li><a href="'
                    . Support::escUrl(Common::url('extending.php?panel=' . rawurlencode($path), $adminBase))
                    . '">'
                    . Support::escHtml($label)
                    . '</a></li>';
            }
        }

        $topTabs =
            '<ul class="typecho-option-tabs clearfix" style="margin-bottom:12px;">'
            . '<li><a href="'
            . Support::escUrl($panelUrl)
            . '">安全中心控制台</a></li>'
            . '<li><a href="'
            . Support::escUrl($diagUrl)
            . '">运行诊断</a></li>'
            . '<li class="current"><a href="'
            . Support::escUrl(Common::url('options-plugin.php?config=SecurityKit', $adminBase))
            . '">插件设置</a></li>'
            . $siblingTabs
            . '</ul>';

        $html =
            $topTabs
            . '<div class="sk-top-card">'
            . '<div class="sk-top-row">'
            . '<div>'
            . '<div class="sk-title">Typecho 安全卫士 <span class="sk-ver">v'
            . Support::PLUGIN_VERSION
            . '</span></div>'
            . '<div class="sk-meta">当前识别你的真实 IP：<code>'
            . Support::escHtml($ipInfo['ip'])
            . '</code>'
            . '（来源：'
            . Support::escHtml($ipInfo['source'])
            . ($ipInfo['uncertain'] ? ' · 代理链异常已回退' : '')
            . '）'
            . ' '
            . $totpBadge
            . ' '
            . $prependBadge
            . ' '
            . $ckBadge
            . '</div>'
            . '</div>'
            . '<div class="sk-top-actions">'
            . '<a class="btn primary sk-btn-link" href="'
            . Support::escUrl($panelUrl)
            . '">打开安全中心控制台</a>'
            . '</div>'
            . '</div>'
            . $bypassHtml
            . '<div class="sk-mode-bar" role="tablist" aria-label="设置视图模式">'
            . '<button type="button" role="tab" aria-selected="'
            . $simpleActive
            . '" class="sk-tab" data-sk-switch="simple">简单模式（推荐）</button>'
            . '<button type="button" role="tab" aria-selected="'
            . $advActive
            . '" class="sk-tab" data-sk-switch="advanced">高级模式（全量专家选项）</button>'
            . $pillHtml
            . '</div>'
            . '</div>';

        return self::layoutHtml(['class' => 'sk-card-wrap'], $html);
    }

    private static function sectionBanner(string $tier, string $title, string $desc): Layout
    {
        $html =
            '<div class="sk-section-banner">'
            . '<strong>'
            . Support::escHtml($title)
            . '</strong>'
            . '<span>'
            . Support::escHtml($desc)
            . '</span>'
            . '</div>';

        return self::layoutHtml(['data-securitykit-tier' => $tier, 'class' => 'sk-banner-wrap'], $html);
    }

    private static function simpleModeFooterCta(): Layout
    {
        $html =
            '<div class="sk-cta-card">'
            . '<div><strong>需要配置 ALTCHA-PoW 难度、后台隐身门禁、.user.ini 前置加速、Turnstile 或 SMTP/Webhook 告警？</strong>'
            . '<p>切换到高级模式即可无损展开全部 6 大专家配置模块，当前设置不会丢失。</p></div>'
            . '<button type="button" class="btn sk-cta-btn" data-sk-switch="advanced">展开高级模式</button>'
            . '</div>';

        return self::layoutHtml(['class' => 'sk-simple-only'], $html);
    }

    /**
     * @param array{supported: bool, sapi: string, iniFilename: string, iniPath: string, writable: bool, hasManagedBlock: bool, hasThirdPartyPrepend: bool, thirdPartyLine: string, message: string} $info
     */
    private static function prependControlCard(array $info, string $enableUrl, string $disableUrl): Layout
    {
        $statusClass = $info['hasManagedBlock'] ? 'sk-ok' : ($info['supported'] ? 'sk-muted' : 'sk-warn');
        $btn = $info['hasManagedBlock']
            ? '<button type="button" class="btn btn-s" data-sk-post="'
            . Support::escHtml($disableUrl)
            . '" data-sk-confirm="确认安全停用 .user.ini 前置加速模式？系统将先置空快照并移除托管块。">安全停用前置模式</button>'
            : (
                $info['supported']
                    ? '<button type="button" class="btn btn-s primary" data-sk-post="'
                    . Support::escHtml($enableUrl)
                    . '" data-sk-confirm="确认在站点根目录 .user.ini 写入 auto_prepend_file 前置加速指令？">一键启用前置模式</button>'
                    : ''
            );

        $html =
            '<div class="sk-inline-panel">'
            . '<div><span class="sk-badge '
            . $statusClass
            . '">'
            . ($info['hasManagedBlock'] ? '已启用' : '未启用')
            . '</span> '
            . Support::escHtml($info['message'])
            . '</div>'
            . '<div class="sk-inline-actions">'
            . $btn
            . '</div>'
            . '</div>';

        return self::layoutHtml(['data-securitykit-tier' => 'advanced', 'class' => 'sk-adv-wrap'], $html);
    }

    private static function alertTestCard(string $testUrl): Layout
    {
        $html =
            '<div class="sk-inline-panel">'
            . '<div>发送测试通知前请先点击页面底部「保存设置」，以确保测试使用最新保存的 Webhook / SMTP 参数。</div>'
            . '<div class="sk-inline-actions">'
            . '<button type="button" class="btn btn-s" data-sk-post="'
            . Support::escHtml($testUrl)
            . '">发送测试告警</button>'
            . '</div></div>';

        return self::layoutHtml(['data-securitykit-tier' => 'advanced', 'class' => 'sk-adv-wrap'], $html);
    }

    private static function configBackupCard(string $exportUrl, string $rollbackUrl, bool $hasPrev): Layout
    {
        $rollbackBtn = $hasPrev
            ? '<button type="button" class="btn btn-s" data-sk-post="'
            . Support::escHtml($rollbackUrl)
            . '" data-sk-confirm="确认回滚至上一版已保存的安全配置？">一键回滚上一版配置</button>'
            : '<span class="sk-badge sk-muted">暂无历史备份</span>';
        $html =
            '<div class="sk-inline-panel">'
            . '<div>导出脱敏配置 JSON（不含密码与密钥）或回滚最近一次配置修改；导入功能位于「运行诊断」页面。</div>'
            . '<div class="sk-inline-actions">'
            . '<button type="button" class="btn btn-s" data-sk-post="'
            . Support::escHtml($exportUrl)
            . '">导出配置 JSON</button>'
            . $rollbackBtn
            . '</div></div>';

        return self::layoutHtml(['data-securitykit-tier' => 'advanced', 'class' => 'sk-adv-wrap'], $html);
    }

    private static function fieldIntro(string $purpose, string $tip): string
    {
        return (
            '<span class="sk-field-purpose">'
            . Support::escHtml($purpose)
            . '</span>'
            . '<span class="sk-field-tip">'
            . Support::escHtml($tip)
            . '</span>'
        );
    }

    /**
     * @param \Typecho\Widget\Helper\Form\Element $element
     * @return \Typecho\Widget\Helper\Form\Element
     */
    private static function markAdv($element)
    {
        $element->setAttribute('data-securitykit-tier', 'advanced');

        return $element;
    }

    private static function buildStyleAndScript(string $uiMode): Layout
    {
        $css =
            '<style>'
            . 'form[data-securitykit-mode="simple"] [data-securitykit-tier="advanced"],'
            . 'form[data-securitykit-mode="simple"] .sk-adv-wrap{display:none!important}'
            . 'form[data-securitykit-mode="advanced"] .sk-simple-only{display:none!important}'
            . '.sk-top-card{background:#fff;border:1px solid #dbe4ee;border-radius:10px;padding:18px 20px;margin-bottom:18px;box-shadow:0 2px 8px rgba(15,23,42,.04)}'
            . '.sk-top-row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}'
            . '.sk-title{font-size:18px;font-weight:700;color:#0f172a}.sk-ver{font-size:12px;color:#64748b;font-weight:500;margin-left:6px}'
            . '.sk-meta{margin-top:6px;font-size:13px;color:#475569;font-variant-numeric:tabular-nums}'
            . '.sk-meta code{background:#f1f5f9;padding:2px 6px;border-radius:4px;color:#0f172a}'
            . '.sk-btn-link{display:inline-flex;align-items:center;text-decoration:none!important;color:#fff!important;box-sizing:border-box}'
            . '.sk-mode-bar{display:flex;align-items:center;gap:8px;margin-top:14px;padding-top:12px;border-top:1px solid #eef2f6;flex-wrap:wrap}'
            . '.sk-tab{border:1px solid #cbd5e1;background:#f8fafc;color:#334155;border-radius:6px;padding:6px 14px;font-size:13px;cursor:pointer}'
            . '.sk-tab[aria-selected="true"]{background:#467b96;border-color:#467b96;color:#fff;font-weight:600}'
            . '.sk-tab:focus-visible,.sk-adv-pill:focus-visible,.sk-cta-btn:focus-visible{outline:2px solid #467b96;outline-offset:2px}'
            . '.sk-adv-pill{border:1px solid #bfdbfe;background:#eff6ff;color:#1d4ed8;border-radius:999px;padding:4px 12px;font-size:12px;cursor:pointer}'
            . '.sk-badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;margin-left:4px}'
            . '.sk-ok{background:#dcfce7;color:#166534}.sk-warn{background:#fef3c7;color:#92400e}.sk-muted{background:#f1f5f9;color:#475569}'
            . '.sk-section-banner{background:#eff6ff;border-left:3px solid #3b82f6;color:#1e3a8a;padding:10px 14px;border-radius:0 6px 6px 0;margin:18px 0 8px;font-size:13px;line-height:1.55}'
            . '.sk-section-banner strong{display:block;font-size:14px;margin-bottom:2px}'
            . '.sk-field-purpose{display:block;color:#334155}.sk-field-tip{display:block;color:#64748b;margin-top:2px;font-size:12px}'
            . '.sk-cta-card{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:16px 0;padding:14px 16px;background:#f8fafc;border:1px dashed #cbd5e1;border-radius:8px;font-size:13px;color:#334155}'
            . '.sk-cta-card p{margin:4px 0 0;color:#64748b;font-size:12px}'
            . '.sk-inline-panel{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px 14px;margin:8px 0 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;font-size:13px;color:#334155}'
            . '.sk-inline-actions{display:flex;gap:8px;flex-wrap:wrap}'
            . 'form[data-securitykit-mode] select{height:34px;line-height:1.4;padding:4px 10px;box-sizing:border-box;max-width:100%}'
            . '@media(max-width:640px){.sk-top-row,.sk-cta-card,.sk-inline-panel{flex-direction:column;align-items:flex-start}}'
            . '</style>';

        $js =
            '<script>(function(){'
            . 'var form=document.querySelector(\'form[data-securitykit-mode]\');if(!form)return;'
            . 'var hidden=form.querySelector(\'input[name="uiMode"]\');'
            . 'function setMode(m){if(m!=="simple"&&m!=="advanced")m="simple";form.setAttribute("data-securitykit-mode",m);if(hidden)hidden.value=m;'
            . 'form.querySelectorAll("[data-sk-switch]").forEach(function(b){if(b.getAttribute("role")==="tab"){b.setAttribute("aria-selected",b.getAttribute("data-sk-switch")===m?"true":"false");}});}'
            . 'setMode('
            . Support::jsonEncode($uiMode)
            . ');'
            . 'form.addEventListener("click",function(ev){'
            . 'var sw=ev.target.closest("[data-sk-switch]");if(sw){ev.preventDefault();setMode(sw.getAttribute("data-sk-switch"));return;}'
            . 'var pb=ev.target.closest("[data-sk-post]");if(pb){ev.preventDefault();var msg=pb.getAttribute("data-sk-confirm");if(msg&&!window.confirm(msg))return;'
            . 'var f=document.createElement("form");f.method="POST";f.action=pb.getAttribute("data-sk-post");f.style.display="none";document.body.appendChild(f);f.submit();}'
            . '});'
            . '})();</script>';

        return self::layoutHtml(['class' => 'sk-assets'], $css . $js);
    }

    /**
     * @param array<string, string> $attributes
     */
    private static function layoutHtml(array $attributes, string $html): Layout
    {
        $layout = new Layout('div', $attributes);
        $layout->html($html);

        return $layout;
    }
}
