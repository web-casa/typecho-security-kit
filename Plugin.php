<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit;

use Typecho\Common;
use Typecho\Db;
use Typecho\Plugin as TypechoPlugin;
use Typecho\Plugin\Exception as PluginException;
use Typecho\Plugin\PluginInterface;
use Typecho\Request;
use Typecho\Response;
use Typecho\Widget\Exception as WidgetException;
use Typecho\Widget\Helper\Form;
use Typecho\Widget\Helper\Form\Element\Checkbox;
use Typecho\Widget\Helper\Form\Element\Hidden;
use Typecho\Widget\Helper\Form\Element\Password;
use Typecho\Widget\Helper\Form\Element\Radio;
use Typecho\Widget\Helper\Form\Element\Select;
use Typecho\Widget\Helper\Form\Element\Text;
use Typecho\Widget\Helper\Form\Element\Textarea;
use Typecho\Widget\Helper\Layout;
use Typecho\Widget\Response as WidgetResponse;
use TypechoPlugin\SecurityKit\Service\AlertNotifier;
use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\ChallengeService;
use TypechoPlugin\SecurityKit\Service\CommentGuard;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\HardeningService;
use TypechoPlugin\SecurityKit\Service\IpResolver;
use TypechoPlugin\SecurityKit\Service\LoginGuard;
use TypechoPlugin\SecurityKit\Service\Migration;
use TypechoPlugin\SecurityKit\Service\PrependManager;
use TypechoPlugin\SecurityKit\Service\RateLimiter;
use TypechoPlugin\SecurityKit\Service\RouteInspector;
use TypechoPlugin\SecurityKit\Service\Support;
use TypechoPlugin\SecurityKit\Service\TotpService;
use TypechoPlugin\SecurityKit\Service\WafEngine;
use Utils\Helper;
use Widget\Notice;
use Widget\Options;
use Widget\Security;
use Widget\User;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Typecho安全卫士 — 零运行时依赖、体验优先的开源安全防护与健康评分套件（WAF / 限流 / 开源 ALTCHA-PoW / TOTP 2FA / 完整性体检 / 审计告警）。
 *
 * @package SecurityKit
 * @author web.casa
 * @version 1.0.0
 * @since 1.2.1
 * @link https://web.casa/typecho
 */
class Plugin implements PluginInterface
{
    public const ACTION_ADMIN = 'securitykit-admin';
    public const ACTION_PUBLIC = 'securitykit-public';
    public const PANEL_PATH = 'SecurityKit/panel/console.php';

    /** @var bool */
    private static bool $needCommentAssets = false;

    /** @var int */
    private static int $verified2faUid = 0;

    public static function mark2faVerifiedForRequest(int $uid): void
    {
        self::$verified2faUid = $uid;
    }

    /**
     * @return string
     * @throws PluginException
     */
    public static function activate(): string
    {
        Migration::migrate();

        Helper::addAction(self::ACTION_ADMIN, AdminAction::class);
        Helper::addAction(self::ACTION_PUBLIC, PublicAction::class);
        Helper::addPanel(1, self::PANEL_PATH, _t('安全中心'), _t('Typecho安全卫士控制台'), 'administrator');

        // Dual pipeline entry guards.
        self::registerHook('index.php', 'begin', [self::class, 'onFrontendBegin']);
        self::registerHook('admin/common.php', 'begin', [self::class, 'onAdminBegin']);

        // Login failure/success audit & XML-RPC 2FA guard (version-aware hook names).
        self::registerHook('Widget_User', 'loginFail', [self::class, 'onUserLoginFail']);
        self::registerHook('Widget_User', 'loginSucceed', [self::class, 'onUserLoginSucceed']);
        if (version_compare(Common::VERSION, '1.3.0', '>=')) {
            self::registerHook('Widget_Login', 'loginFailure', [self::class, 'onLoginFailure']);
            self::registerHook('Widget_Login', 'loginSuccess', [self::class, 'onLoginSuccess']);
        } else {
            self::registerHook('Widget_Login', 'loginFail', [self::class, 'onLoginFailure']);
            self::registerHook('Widget_Login', 'loginSucceed', [self::class, 'onLoginSuccess']);
        }

        // Comment & trackback low-friction anti-spam filters.
        self::registerHook('Widget_Feedback', 'comment', [self::class, 'onCommentFilter']);
        self::registerHook('Widget_Feedback', 'trackback', [self::class, 'onTrackbackFilter']);

        // Form challenge markup injection (zero core file modifications).
        self::registerHook('admin/footer.php', 'end', [self::class, 'onAdminFooterEnd']);
        self::registerHook('Widget_Archive', 'footer', [self::class, 'onArchiveFooter']);
        self::registerHook('Widget_Archive', 'beforeRender', [self::class, 'onArchiveBeforeRender']);

        // Audit hooks for sensitive administrative actions.
        self::registerHook('Widget_Contents_Post_Edit', 'finishPublish', [self::class, 'onPostPublished']);
        self::registerHook('Widget_Contents_Post_Edit', 'finishDelete', [self::class, 'onPostDeleted']);
        self::registerHook('Widget_Contents_Page_Edit', 'finishDelete', [self::class, 'onPageDeleted']);

        // Prepare disabled snapshot by default until prepend mode is explicitly enabled.
        $cfg = ConfigManager::load();
        ConfigManager::syncPrependSnapshot($cfg, null, true);

        return _t('Typecho安全卫士已启用，请前往「控制台 → 安全中心」查看健康评分与状态。');
    }

    public static function deactivate(): void
    {
        $cfg = [];
        try {
            $cfg = ConfigManager::load();
        } catch (\Throwable $e) {
            $cfg = ConfigManager::defaults();
        }

        // Two-phase safe teardown of .user.ini prepend mode (never deletes bootstrap.php).
        try {
            PrependManager::disable($cfg);
        } catch (\Throwable $e) {
            error_log('[SecurityKit deactivate prepend] ' . $e->getMessage());
        }

        Helper::removeAction(self::ACTION_ADMIN);
        Helper::removeAction(self::ACTION_PUBLIC);
        Helper::removePanel(1, self::PANEL_PATH);

        if ((string) ($cfg['dropOnDeactivate'] ?? '0') === '1') {
            try {
                Migration::dropAll();
            } catch (\Throwable $e) {
                error_log('[SecurityKit deactivate drop] ' . $e->getMessage());
            }
        }
    }

    /**
     * @return void
     */
    public static function config(Form $form): void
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
        $hasTotp = ($user->hasLogin() === true) && TotpService::isEnabledForUser((int) $user->uid);
        $panelUrl = Common::url('extending.php?panel=' . rawurlencode(self::PANEL_PATH), (string) $options->adminUrl);
        $testAlertUrl = $security->getIndex('/action/' . self::ACTION_ADMIN . '?do=test_alert');
        $prependEnableUrl = $security->getIndex('/action/' . self::ACTION_ADMIN . '?do=prepend_enable');
        $prependDisableUrl = $security->getIndex('/action/' . self::ACTION_ADMIN . '?do=prepend_disable');

        $form->addItem(self::buildStyleAndScript($uiMode));
        $form->addItem(self::buildTopDashboardBanner($ipInfo, $panelUrl, $advCount, $uiMode, $hasTotp, $prependInfo));

        // === SIMPLE MODE CORE CONTROLS (8 zero-barrier toggles) ===
        $form->addItem(self::sectionBanner('simple', '核心防护（简单模式）', '开箱即用的平衡策略：拦截高确信度攻击，默认对正常访客零打扰、对已授权编辑正文零误杀。'));

        $form->addInput(new Radio(
            'enabled',
            ['1' => _t('开启总防护'), '0' => _t('暂停（保留配置与数据）')],
            (string) $cfg['enabled'],
            _t('防护总开关'),
            self::fieldIntro('控制 WAF、限流、登录保护与安全响应头的总开关。', '排查站点兼容性时可临时暂停，无需停用插件。')
        ));

        $form->addInput(new Select(
            'wafMode',
            [
                'observe' => _t('观察模式（仅记录日志，不拦截）'),
                'balanced' => _t('均衡拦截（推荐，仅拦高确信度载荷）'),
                'strict' => _t('严格模式（启用全部扩展规则）'),
                'off' => _t('关闭 WAF 规则匹配')
            ],
            (string) $cfg['wafMode'],
            _t('防火墙 (WAF) 工作模式'),
            self::fieldIntro('拦截 SQL 注入、XSS、目录穿越、命令执行、SSRF 与敏感探测。', '新站或复杂自定义站点建议先运行 1-2 天观察模式确认零误报。')
        ));

        $form->addInput(new Radio(
            'loginProtection',
            ['1' => _t('开启（推荐）'), '0' => _t('关闭')],
            (string) $cfg['loginProtection'],
            _t('登录前置防爆破'),
            self::fieldIntro('按「IP × 账号」双维度阶梯冷却，先于 Typecho 内核 sleep(3) 拦截撞库。', '可有效防止暴力破解耗尽 PHP-FPM 进程，且降低 NAT 共享出口误伤。')
        ));

        $form->addInput(new Select(
            'xmlrpcMode',
            [
                'disable_all' => _t('全部禁用（推荐）'),
                'disable_pingback' => _t('仅拦截 Pingback 与 multicall'),
                'allow' => _t('完全放行')
            ],
            (string) $cfg['xmlrpcMode'],
            _t('XML-RPC / Pingback 管控'),
            self::fieldIntro('在分发进入 Widget\\XmlRpc 前置阻断，避免晚期 SSRF 与放大爆破。', '不使用第三方桌面/App 离线写作客户端时保持「全部禁用」最安全。')
        ));

        $form->addInput(new Radio(
            'uploadGuard',
            ['1' => _t('开启（推荐）'), '0' => _t('关闭')],
            (string) $cfg['uploadGuard'],
            _t('上传文件安全预检'),
            self::fieldIntro('非接管式检查标准 HTTP 上传：阻断危险扩展名、双扩展名与伪装图片 PHP 马。', '不冲突对象存储/OSS 插件；强烈建议同时在 Nginx/Apache 禁执行 uploads 脚本。')
        ));

        $form->addInput(new Select(
            'commentGuardMode',
            [
                'passive' => _t('无感被动（推荐：时间窗 + 蜜罐，可疑转待审）'),
                'pow' => _t('开源 ALTCHA / PoW（零外部依赖本地校验）'),
                'turnstile' => _t('Cloudflare Turnstile（需在高级模式配置 Key）'),
                'off' => _t('关闭评论防刷')
            ],
            (string) $cfg['commentGuardMode'],
            _t('评论反垃圾策略'),
            self::fieldIntro('默认不弹验证码，边缘可疑评论转入 Typecho 原生待审队列，绝不弄丢读者长评。', '若遭高频机器灌水，推荐切换「开源 ALTCHA / PoW」，免 Key 且国内海外秒开。')
        ));

        $form->addInput(new Radio(
            'securityHeaders',
            ['1' => _t('开启（推荐）'), '0' => _t('关闭')],
            (string) $cfg['securityHeaders'],
            _t('基线安全响应头'),
            self::fieldIntro('仅在响应尚未设置对应头时补充 nosniff / SAMEORIGIN / strict-origin-when-cross-origin。', '不会覆盖站长或反代配置的更严格响应头，也不会破坏后台 CSRF Referer。')
        ));

        $form->addInput(new Text(
            'logRetentionDays',
            null,
            (string) $cfg['logRetentionDays'],
            _t('安全日志保留天数'),
            self::fieldIntro('配合定长裁剪机制（默认最多 5,000 条），确保小主机数据库绝不膨胀。', '推荐 14 ~ 30 天。')
        ));

        $form->addItem(self::simpleModeFooterCta());

        // === ADVANCED MODE MODULES ===
        $form->addItem(self::sectionBanner('advanced', '一、防火墙规则族、白名单与可信反代', '仅在确认直连来源为可信反向代理或 Cloudflare 时启用代理头解析；默认仅信任 REMOTE_ADDR。'));

        $form->addInput(self::markAdv(new Checkbox(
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
        )));

        $form->addInput(self::markAdv(new Radio(
            'adminExemption',
            ['1' => _t('开启（推荐）'), '0' => _t('关闭')],
            (string) $cfg['adminExemption'],
            _t('已授权编辑正文豁免'),
            self::fieldIntro('仅当登录态、对应角色及 Typecho CSRF Token 均校验通过时，豁免文章/页面正文与代码片段的通用 WAF 检测。', '防止站长发布 SQL/XSS 技术文章时误触拦截。')
        )));

        $form->addInput(self::markAdv(new Textarea(
            'wafAllowRules',
            null,
            (string) $cfg['wafAllowRules'],
            _t('WAF 规则白名单'),
            self::fieldIntro('每行或逗号分隔一条规则 ID（如 XSS-002）。', '建议在「安全中心 → 防火墙」拦截日志旁一键加白。')
        )));

        $form->addInput(self::markAdv(new Textarea(
            'wafAllowPaths',
            null,
            (string) $cfg['wafAllowPaths'],
            _t('WAF 路径前缀白名单'),
            self::fieldIntro('以 / 开头的路径前缀（如 /api/webhook），匹配请求将跳过 WAF 检测。', '请勿添加过大前缀以免降低防护覆盖。')
        )));

        $form->addInput(self::markAdv(new Radio(
            'trustCloudflare',
            ['0' => _t('关闭'), '1' => _t('开启（仅 REMOTE_ADDR 属 Cloudflare 网段时读取 CF-Connecting-IP）')],
            (string) $cfg['trustCloudflare'],
            _t('信任 Cloudflare 代理'),
            self::fieldIntro('内置 Cloudflare 官方 IPv4/IPv6 CIDR 预设快照，严格防止伪造请求头绕过。', '非 Cloudflare 接入站点请保持关闭。')
        )));

        $form->addInput(self::markAdv(new Textarea(
            'trustedProxies',
            null,
            (string) $cfg['trustedProxies'],
            _t('自定义可信反向代理 CIDR'),
            self::fieldIntro('每行一个 IP 或 CIDR（如 127.0.0.1 或 10.0.0.0/8）。', '仅当直连对端命中此列表时才右向左解析 X-Forwarded-For。')
        )));

        $form->addInput(self::markAdv(new Radio(
            'verifySearchBots',
            ['1' => _t('开启'), '0' => _t('关闭')],
            (string) $cfg['verifySearchBots'],
            _t('真搜索引擎蜘蛛豁免（仅读缓存）'),
            self::fieldIntro('常规请求只读取已验证缓存，绝不执行同步阻塞 DNS 查询。', '对已核验的 Googlebot/Bingbot/Baiduspider 放宽抓取频控。')
        )));

        $form->addItem(self::sectionBanner('advanced', '二、滑动窗口限流与可选 .user.ini 前置加速', '正常访客请求零数据库写入（使用 Web 根目录外私有分片锁文件）；前置加速默认关闭，可按需一键启用与两阶段安全停用。'));

        $form->addInput(self::markAdv(new Text('globalRateLimit', null, (string) $cfg['globalRateLimit'], _t('全局频控阈值（次/窗口）'))));
        $form->addInput(self::markAdv(new Text('globalRateWindow', null, (string) $cfg['globalRateWindow'], _t('全局频控窗口（秒）'))));
        $form->addInput(self::markAdv(new Text('loginRateLimit', null, (string) $cfg['loginRateLimit'], _t('登录接口阈值（次/窗口）'))));
        $form->addInput(self::markAdv(new Text('loginRateWindow', null, (string) $cfg['loginRateWindow'], _t('登录接口窗口（秒）'))));
        $form->addInput(self::markAdv(new Text('commentRateLimit', null, (string) $cfg['commentRateLimit'], _t('评论提交阈值（次/窗口）'))));
        $form->addInput(self::markAdv(new Text('commentRateWindow', null, (string) $cfg['commentRateWindow'], _t('评论提交窗口（秒）'))));
        $form->addInput(self::markAdv(new Text('challengeRateLimit', null, (string) $cfg['challengeRateLimit'], _t('人机挑战拉取阈值（次/窗口）'))));
        $form->addInput(self::markAdv(new Text('challengeRateWindow', null, (string) $cfg['challengeRateWindow'], _t('人机挑战拉取窗口（秒）'))));
        $form->addInput(self::markAdv(new Text('autoBanHits', null, (string) $cfg['autoBanHits'], _t('WAF 连续命中自动封禁次数'), self::fieldIntro('填 0 则仅拦截不自动封禁 IP。', '推荐 5 ~ 10 次以兼顾误报容错。'))));
        $form->addInput(self::markAdv(new Text('autoBanMinutes', null, (string) $cfg['autoBanMinutes'], _t('自动临时封禁时长（分钟）'))));

        $form->addInput(self::markAdv(new Hidden('prependMode', null, (string) $cfg['prependMode'])));
        $form->addItem(self::prependControlCard($prependInfo, $prependEnableUrl, $prependDisableUrl));

        $form->addItem(self::sectionBanner('advanced', '三、登录安全、无损隐身门禁与两步验证 (TOTP 2FA)', '隐身门禁默认关闭，开启前请务必记住密钥；如遇紧急锁定可在 config.inc.php 定义 define(\'__SECURITYKIT_BYPASS__\', true); 立即旁路恢复。'));

        $form->addInput(self::markAdv(new Text('loginLockThreshold', null, (string) $cfg['loginLockThreshold'], _t('单 IP×账号连续失败锁定阈值'))));
        $form->addInput(self::markAdv(new Text('loginLockMinutes', null, (string) $cfg['loginLockMinutes'], _t('初始锁定冷却时长（分钟）'))));

        $form->addInput(self::markAdv(new Radio(
            'hideAdminEnabled',
            ['0' => _t('关闭（默认）'), '1' => _t('开启无损后台隐身门禁')],
            (string) $cfg['hideAdminEnabled'],
            _t('后台隐身门禁'),
            self::fieldIntro('不改物理 /admin 目录：未登录且无门禁 Cookie 访问 /admin/* 或 POST /action/login 时返回 404。', '开启后使用 /admin/login.php?sk=你的密钥 首次入站，系统会自动种下 Cookie 并 302 剥离参数。')
        )));

        $form->addInput(self::markAdv(new Text(
            'hideAdminSecret',
            null,
            (string) $cfg['hideAdminSecret'],
            _t('隐身门禁密钥 (sk 参数)'),
            self::fieldIntro('至少 8 位字母/数字/下划线/短横线。', '开启门禁后请收藏含 ?sk=... 的入口链接，避免使用过于简单的单词。')
        )));

        $form->addInput(self::markAdv(new Select(
            'loginChallengeMode',
            [
                'passive' => _t('无感被动（默认）'),
                'pow' => _t('开源 ALTCHA / PoW（免 Key 纯本地）'),
                'turnstile' => _t('Cloudflare Turnstile')
            ],
            (string) $cfg['loginChallengeMode'],
            _t('登录页人机验证模式')
        )));

        $form->addInput(self::markAdv(new Select(
            'loginPowUi',
            ['auto' => _t('静默无感自动计算（推荐）'), 'checkbox' => _t('显式本地勾选框')],
            (string) $cfg['loginPowUi'],
            _t('登录 PoW 展示形态')
        )));
        $form->addInput(self::markAdv(new Text('loginPowMaxNumber', null, (string) $cfg['loginPowMaxNumber'], _t('登录 PoW 难度上限 (maxnumber)'), self::fieldIntro('默认 35000（浏览器后台 Worker 约 100-250ms 完成）。', '范围 5000 ~ 500000。'))));
        $form->addInput(self::markAdv(new Select(
            'commentPowUi',
            ['auto' => _t('静默无感自动计算（推荐）'), 'checkbox' => _t('显式本地勾选框')],
            (string) $cfg['commentPowUi'],
            _t('评论 PoW 展示形态')
        )));
        $form->addInput(self::markAdv(new Text('commentPowMaxNumber', null, (string) $cfg['commentPowMaxNumber'], _t('评论 PoW 难度上限 (maxnumber)'), self::fieldIntro('默认 25000，低端手机也无感秒过。', '范围 5000 ~ 500000。'))));

        $form->addInput(self::markAdv(new Radio(
            'blockXmlrpcWith2fa',
            ['1' => _t('开启（推荐）'), '0' => _t('关闭')],
            (string) $cfg['blockXmlrpcWith2fa'],
            _t('禁止 2FA 账号通过 XML-RPC 密码直连'),
            self::fieldIntro('防止启用了两步验证的管理员账号被绕过 2FA 通过 XML-RPC 登录。', '可在「安全中心」控制台绑定纯本地 TOTP 验证器、查看恢复码及管理 30 天信任设备。')
        )));

        $form->addInput(self::markAdv(new Radio(
            'disableThemeEditor',
            ['1' => _t('双端禁用（推荐）'), '0' => _t('允许在线编辑主题 PHP')],
            (string) $cfg['disableThemeEditor'],
            _t('禁止后台在线编辑主题源码'),
            self::fieldIntro('同时拦截 theme-editor.php 页面与 /action/themes-edit?edit 提交动作（保留外观设置与切换主题）。', '如需临时修改主题文件，请使用 SFTP 或临时切换此开关。')
        )));

        $form->addItem(self::sectionBanner('advanced', '四、Cloudflare Turnstile 与评论风险策略', '仅在登录或评论模式选择 Turnstile 时才加载 Cloudflare 验证脚本；密钥缺失或无效令牌永远不会放行。'));

        $form->addInput(self::markAdv(new Text('turnstileSiteKey', null, (string) $cfg['turnstileSiteKey'], _t('Turnstile Site Key'))));
        $form->addInput(self::markAdv(new Password('turnstileSecretKey', null, (string) $cfg['turnstileSecretKey'], _t('Turnstile Secret Key'))));
        $form->addInput(self::markAdv(new Radio(
            'turnstileFailSafe',
            ['1' => _t('云端故障时评论转待审 / 登录提示重试（推荐）'), '0' => _t('严格拒收 (503)')],
            (string) $cfg['turnstileFailSafe'],
            _t('Turnstile 网络故障保护'),
            self::fieldIntro('仅在 Cloudflare 接口超时/5xx 不可达时触发；缺失或错误 Token 始终拒绝。', '防止国内网络波动导致无法接收评论。')
        )));
        $form->addInput(self::markAdv(new Select(
            'commentActionOnRisk',
            ['moderate' => _t('边缘可疑评论转 waiting 待审（推荐）'), 'reject' => _t('高风险直接拒收')],
            (string) $cfg['commentActionOnRisk'],
            _t('评论风险处置策略')
        )));

        $form->addItem(self::sectionBanner('advanced', '五、异步聚合告警（Webhook + SMTP / mail()）', '自带 30 分钟冷却窗口防止告警风暴；默认禁止连接内网/环回/云元数据地址（防 SSRF / DNS Rebinding），SMTP 严格验证 TLS 证书且失败绝不降级明文。'));

        $form->addInput(self::markAdv(new Radio('alertEnabled', ['0' => _t('关闭'), '1' => _t('开启 Webhook 告警')], (string) $cfg['alertEnabled'], _t('启用 Webhook 告警'))));
        $form->addInput(self::markAdv(new Select(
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
        )));
        $form->addInput(self::markAdv(new Text('webhookUrl', null, (string) $cfg['webhookUrl'], _t('Webhook 地址'), self::fieldIntro('支持 https:// 或 http:// 地址。', '如使用 Telegram，请填写完整的 sendMessage URL。'))));
        $form->addInput(self::markAdv(new Password('webhookSecret', null, (string) $cfg['webhookSecret'], _t('Webhook 签名密钥（可选）'), self::fieldIntro('非空时将附带 X-SecurityKit-Signature: sha256=... 请求头。', '留空则不附加签名头。'))));

        $form->addInput(self::markAdv(new Radio('emailEnabled', ['0' => _t('关闭'), '1' => _t('开启邮件告警')], (string) $cfg['emailEnabled'], _t('启用邮件告警'))));
        $form->addInput(self::markAdv(new Select('emailTransport', ['smtp' => _t('内置 TLS SMTP（推荐）'), 'mail' => _t('PHP mail() 函数')], (string) $cfg['emailTransport'], _t('邮件发送方式'))));
        $form->addInput(self::markAdv(new Text('emailTo', null, (string) $cfg['emailTo'], _t('收件邮箱'))));
        $form->addInput(self::markAdv(new Text('emailFrom', null, (string) $cfg['emailFrom'], _t('发件邮箱（留空则同收件邮箱）'))));
        $form->addInput(self::markAdv(new Text('smtpHost', null, (string) $cfg['smtpHost'], _t('SMTP 主机'))));
        $form->addInput(self::markAdv(new Text('smtpPort', null, (string) $cfg['smtpPort'], _t('SMTP 端口'), self::fieldIntro('常见：465 (SSL/隐式TLS) 或 587 (STARTTLS)。', '请与下方加密方式保持一致。'))));
        $form->addInput(self::markAdv(new Select('smtpEncryption', ['ssl' => _t('SSL / 隐式 TLS (465)'), 'tls' => _t('STARTTLS (587，失败中止)'), 'none' => _t('无加密（仅限受信内网）')], (string) $cfg['smtpEncryption'], _t('SMTP 加密方式'))));
        $form->addInput(self::markAdv(new Text('smtpUser', null, (string) $cfg['smtpUser'], _t('SMTP 用户名'))));
        $form->addInput(self::markAdv(new Password('smtpPass', null, (string) $cfg['smtpPass'], _t('SMTP 密码 / 授权码'))));

        $form->addInput(self::markAdv(new Checkbox(
            'alertCategories',
            [
                'login_lock' => _t('登录爆破触发锁定'),
                'waf_ban' => _t('WAF 连续命中自动封禁'),
                'upload' => _t('拦截可疑上传文件'),
                'totp' => _t('两步验证恢复码使用或变更')
            ],
            is_array($cfg['alertCategories']) ? $cfg['alertCategories'] : ['login_lock', 'waf_ban', 'upload', 'totp'],
            _t('触发告警事件类别')
        )));
        $form->addInput(self::markAdv(new Text('alertCooldownMinutes', null, (string) $cfg['alertCooldownMinutes'], _t('同类告警冷却时间（分钟）'))));
        $form->addInput(self::markAdv(new Radio('allowPrivateAlertHost', ['0' => _t('禁止（推荐，防 SSRF）'), '1' => _t('允许连接内网/环回告警地址')], (string) $cfg['allowPrivateAlertHost'], _t('允许内网告警目标'))));

        $form->addItem(self::alertTestCard($testAlertUrl));

        $form->addItem(self::sectionBanner('advanced', '六、日志容量与停用数据策略', '默认停用插件会完整保留封禁名单、基线快照与审计日志，方便无损升级。'));
        $form->addInput(self::markAdv(new Text('maxEvents', null, (string) $cfg['maxEvents'], _t('最大保留日志条数'))));
        $form->addInput(self::markAdv(new Radio('dropOnDeactivate', ['0' => _t('保留数据（推荐）'), '1' => _t('停用时删除所有插件表')], (string) $cfg['dropOnDeactivate'], _t('停用插件时数据策略'))));
    }

    public static function personalConfig(Form $form): void
    {
    }

    /**
     * @param array<string, mixed> $settings
     */
    public static function configCheck(array $settings): string
    {
        $errors = ConfigManager::validate(ConfigManager::normalize($settings));

        return count($errors) === 0 ? '' : implode('；', $errors);
    }

    /**
     * @param array<string, mixed> $settings
     */
    public static function configHandle(array $settings, bool $isInit = false): void
    {
        $existing = ConfigManager::load();
        $merged = array_merge($existing, $settings);
        $normalized = ConfigManager::normalize($merged);

        if (!$isInit) {
            $errors = ConfigManager::validate($normalized);
            if (count($errors) > 0) {
                Notice::alloc()->set(implode('；', $errors), 'error');

                return;
            }
        }

        try {
            ConfigManager::save($normalized);
            ConfigManager::syncPrependSnapshot($normalized, null, (string) $normalized['prependMode'] !== '1');
            if (!$isInit) {
                $user = User::alloc();
                AuditLogger::log(
                    'audit',
                    'info',
                    'logged',
                    '管理员更新了 SecurityKit 安全配置',
                    IpResolver::resolve($normalized)['ip'],
                    'CONFIG-SAVE',
                    'POST',
                    '/admin/options-plugin.php',
                    $user->hasLogin() === true ? (string) $user->name : '',
                    ['wafMode' => $normalized['wafMode'], 'loginChallenge' => $normalized['loginChallengeMode']],
                    $normalized
                );
            }
        } catch (\Throwable $e) {
            Notice::alloc()->set('保存配置失败：' . $e->getMessage(), 'error');
        }
    }

    /**
     * Front-end & /action/* pipeline guard (index.php:begin).
     */
    public static function onFrontendBegin(): void
    {
        try {
            if (Support::isBypassed()) {
                return;
            }
            LoginGuard::resetRequestFlag();
            self::$verified2faUid = 0;
            $cfg = ConfigManager::load();
            if ((string) ($cfg['enabled'] ?? '1') !== '1') {
                return;
            }
            if ((string) ($cfg['securityHeaders'] ?? '1') === '1') {
                HardeningService::emitSecurityHeaders();
            }

            $request = Request::getInstance();
            $ipInfo = IpResolver::resolve($cfg);
            $ip = $ipInfo['ip'];
            $route = RouteInspector::inspect($request);
            $uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : $route['pathInfo'];
            $method = strtoupper(isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : 'GET');
            $ua = isset($_SERVER['HTTP_USER_AGENT']) && is_string($_SERVER['HTTP_USER_AGENT']) ? $_SERVER['HTTP_USER_AGENT'] : '';

            // 1. Check active DB allow/block IP lists (if prepend didn't already allow).
            $stage = is_array($GLOBALS['__SECURITYKIT_STAGE__'] ?? null) ? $GLOBALS['__SECURITYKIT_STAGE__'] : [];
            $isAllowlisted = false;
            if (self::matchesDbIpList($ip, 'allow')) {
                $isAllowlisted = true;
            } elseif (($stage['ip_ban_checked'] ?? false) !== true && self::matchesDbIpList($ip, 'block', true)) {
                self::blockWithEvent(403, '访问已被安全策略拦截', '当前来源 IP 暂时处于安全封禁名单中。', 'waf', 'IP-BAN', $ip, $method, $uri, $cfg);
            }

            // 2. Skip plugin's own public 2FA/challenge endpoints from aggressive WAF body blocks (still rate-limited inside PublicAction).
            if ($route['action'] === self::ACTION_PUBLIC) {
                return;
            }

            // 3. Global rate limit (exempt cached verified search bots and allowlisted IPs).
            $isVerifiedBot = (string) ($cfg['verifySearchBots'] ?? '1') === '1' && IpResolver::isCachedVerifiedBot($ip, $ua);
            if (
                (string) ($cfg['verifySearchBots'] ?? '1') === '1'
                && !$isVerifiedBot
                && PHP_SAPI !== 'cli'
                && IpResolver::detectClaimedBot($ua) !== null
                && !IpResolver::hasCachedBotStatus($ip, $ua)
                && RateLimiter::checkAndHit('bot_dns_probe', 'global', 10, 60)['allowed']
            ) {
                register_shutdown_function(static function () use ($ip, $ua): void {
                    if (function_exists('fastcgi_finish_request')) {
                        @fastcgi_finish_request();
                    }
                    try {
                        IpResolver::verifyAndCacheBot($ip, $ua);
                    } catch (\Throwable $e) {
                        // Best-effort async verification.
                    }
                });
            }
            if (!$isAllowlisted && ($stage['global_rate_checked'] ?? false) !== true) {
                $limit = (int) ($cfg['globalRateLimit'] ?? 120);
                if ($isVerifiedBot) {
                    $limit = $limit * 3;
                }
                $window = (int) ($cfg['globalRateWindow'] ?? 60);
                $rate = RateLimiter::checkAndHit('global', $ip, $limit, $window);
                if (!$rate['degraded'] && !$rate['allowed']) {
                    self::blockRateLimit($rate['retryAfter'], '全局访问频率过快', $ip, $method, $uri, $cfg);
                }
            }

            // 4. Hardening: XML-RPC pre-dispatch blocking (blocks pingback SSRF & multicall BEFORE Widget\XmlRpc runs).
            if ($route['action'] === 'xmlrpc' || $route['widget'] === '\Widget\XmlRpc') {
                $rawBody = (string) @file_get_contents('php://input');
                $xmlRes = HardeningService::evaluateXmlRpc((string) ($cfg['xmlrpcMode'] ?? 'disable_all'), $rawBody);
                if ($xmlRes['blocked']) {
                    self::blockWithEvent(403, 'XML-RPC 请求已被拦截', $xmlRes['reason'], 'xmlrpc', $xmlRes['code'], $ip, $method, $uri, $cfg);
                }
            }

            // 5. Hardening: Dual-end theme editor write block.
            if (
                (string) ($cfg['disableThemeEditor'] ?? '1') === '1'
                && $route['action'] === 'themes-edit'
                && ($request->is('edit&theme') || isset($_POST['edit']) || isset($_GET['edit']))
            ) {
                self::blockWithEvent(403, '主题源码在线编辑已禁用', '安全策略已禁止通过后台接口修改主题源码。', 'audit', 'THEME-EDIT-BLOCKED', $ip, $method, $uri, $cfg);
            }

            // 6. Hidden admin gate for direct login/register action calls.
            if (in_array($route['action'], ['login', 'register'], true) && (string) ($cfg['hideAdminEnabled'] ?? '0') === '1') {
                $user = User::alloc();
                if ($user->hasLogin() !== true && !LoginGuard::hasValidGateCookie($cfg)) {
                    $html = Support::renderBlockPage(404, '页面未找到', '您访问的地址不存在。');
                    Support::emitStatusAndExit(404, $html, 'text/html', ['Cache-Control' => 'no-store']);
                }
            }

            // 7. Pre-auth login rate limit, lockout check, challenge & zero-leak pre-commit 2FA interception.
            if ($route['action'] === 'login' && $method === 'POST') {
                self::handlePreAuthLogin($cfg, $ip, $method, $uri);
            }

            // 8. Non-intrusive $_FILES upload pre-check (does not hijack Widget\Upload::uploadHandle).
            if ((string) ($cfg['uploadGuard'] ?? '1') === '1' && count($_FILES) > 0) {
                $uploadRes = HardeningService::inspectUploadedFiles($_FILES);
                if ($uploadRes['blocked']) {
                    AuditLogger::log(
                        'upload',
                        'critical',
                        'blocked',
                        $uploadRes['reason'] . ' (' . $uploadRes['filename'] . ')',
                        $ip,
                        $uploadRes['code'],
                        $method,
                        $uri,
                        '',
                        ['file' => $uploadRes['filename']],
                        $cfg
                    );
                    AlertNotifier::notifyIfEligible('upload', '拦截到高危文件上传', '来源 IP: ' . $ip . '，文件: ' . $uploadRes['filename'] . '，原因: ' . $uploadRes['reason'], $cfg);
                    self::emitOrThrowBlock(403, '上传文件未通过安全检测', $uploadRes['reason'], $uploadRes['code']);
                }
            }

            // 9. Full WAF inspection with exact role+CSRF field-level exemptions for authorized editors.
            if (!$isAllowlisted && (string) ($cfg['wafMode'] ?? 'balanced') !== 'off' && !RouteInspector::isFeedPath($route['pathInfo'])) {
                $exemptFields = self::computeAuthorizedExemptBodyFields($cfg, $route['action'], $method);
                $hit = WafEngine::inspectRequest($cfg, $uri, $_GET, $_POST, $_COOKIE, $_SERVER, $exemptFields);
                if ($hit !== null) {
                    $mode = (string) ($cfg['wafMode'] ?? 'balanced');
                    $actionTaken = $mode === 'observe' ? 'observed' : 'blocked';
                    AuditLogger::log(
                        'waf',
                        $hit['severity'],
                        $actionTaken,
                        $hit['label'],
                        $ip,
                        $hit['ruleId'],
                        $method,
                        $uri,
                        '',
                        ['target' => $hit['target'], 'snippet' => $hit['snippet'], 'family' => $hit['family']],
                        $cfg
                    );
                    if ($mode !== 'observe') {
                        self::maybeAutoBanForWaf($ip, $hit['ruleId'], $cfg);
                        self::emitOrThrowBlock(
                            403,
                            '请求已被安全防火墙拦截',
                            '当前请求触发安全规则，已被 Typecho安全卫士 阻断。如属误报，请联系管理员在控制台一键加白。',
                            $hit['ruleId']
                        );
                    }
                }
            }
        } catch (WidgetException $e) {
            throw $e;
        } catch (\Throwable $e) {
            error_log('[SecurityKit frontend] ' . $e->getMessage());
        }
    }

    /**
     * Admin pipeline guard (admin/common.php:begin). Always fails safely so admins never brick the panel.
     */
    public static function onAdminBegin(): void
    {
        try {
            if (Support::isBypassed()) {
                return;
            }
            $cfg = ConfigManager::load();
            if ((string) ($cfg['enabled'] ?? '1') !== '1') {
                return;
            }
            if ((string) ($cfg['securityHeaders'] ?? '1') === '1') {
                HardeningService::emitSecurityHeaders();
            }

            $ip = IpResolver::resolve($cfg)['ip'];
            $script = RouteInspector::currentAdminScript();
            $uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '/admin/' . $script;
            $method = strtoupper(isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : 'GET');

            if (!self::matchesDbIpList($ip, 'allow') && self::matchesDbIpList($ip, 'block', true)) {
                self::blockWithEvent(403, '访问已被安全策略拦截', '当前来源 IP 处于安全封禁名单中。', 'waf', 'IP-BAN', $ip, $method, $uri, $cfg);
            }

            // Hidden admin gate check.
            if ((string) ($cfg['hideAdminEnabled'] ?? '0') === '1') {
                $user = User::alloc();
                if ($user->hasLogin() !== true && !LoginGuard::hasValidGateCookie($cfg)) {
                    $submittedSk = isset($_GET['sk']) && is_string($_GET['sk']) ? $_GET['sk'] : '';
                    if ($submittedSk !== '' && LoginGuard::matchesGateSecret($cfg, $submittedSk)) {
                        $options = Options::alloc();
                        $cookieVal = LoginGuard::buildGateCookieValue($cfg, $options);
                        Support::setCookie(
                            Support::COOKIE_GATE,
                            $cookieVal,
                            time() + 7200,
                            Support::cookiePath($options),
                            true,
                            'Lax',
                            Support::isHttps(null, $cfg)
                        );
                        $trustedSite = Support::trustedSiteUrl($options);
                        $adminDir = '/' . trim(defined('__TYPECHO_ADMIN_DIR__') ? (string) constant('__TYPECHO_ADMIN_DIR__') : '/admin/', '/') . '/';
                        $adminBase = $trustedSite !== '' ? ($trustedSite . $adminDir) : (string) $options->adminUrl;
                        $cleanTarget = Common::url($script !== '' ? $script : 'login.php', $adminBase);
                        if (PHP_SAPI !== 'cli' && !headers_sent()) {
                            Support::emitRedirectAndExit($cleanTarget, 302);
                        }
                    }
                    $html = Support::renderBlockPage(404, '页面未找到', '您访问的地址不存在。');
                    Support::emitStatusAndExit(404, $html, 'text/html', ['Cache-Control' => 'no-store']);
                }
            }

            // Block admin theme editor page when disabled.
            if ((string) ($cfg['disableThemeEditor'] ?? '1') === '1' && $script === 'theme-editor.php') {
                $html = Support::renderBlockPage(403, '主题源码编辑已禁用', 'Typecho安全卫士已禁用后台在线编辑主题 PHP 文件。如需编辑请使用 SFTP 或在插件设置中调整。', 'THEME-EDITOR');
                Support::emitStatusAndExit(403, $html, 'text/html', ['Cache-Control' => 'no-store']);
            }
        } catch (\Throwable $e) {
            error_log('[SecurityKit admin] ' . $e->getMessage());
        }
    }

    /**
     * @param mixed $user
     */
    public static function onUserLoginFail($user, string $name = '', string $password = '', bool $temporarily = false, int $expire = 0): void
    {
        try {
            $cfg = ConfigManager::load();
            if ((string) ($cfg['enabled'] ?? '1') !== '1' || (string) ($cfg['loginProtection'] ?? '1') !== '1') {
                return;
            }
            $ip = IpResolver::resolve($cfg)['ip'];
            $locked = LoginGuard::recordFailure($ip, $name, $cfg);
            AuditLogger::log('login', $locked ? 'critical' : 'warning', $locked ? 'blocked' : 'logged', $locked ? '连续登录失败触发锁定' : '登录密码校验失败', $ip, 'LOGIN-FAIL', 'POST', '', Support::truncateBytes($name, 64), [], $cfg);
            if ($locked) {
                AlertNotifier::notifyIfEligible('login_lock', '登录爆破触发锁定', '来源 IP: ' . $ip . '，目标账号: ' . $name, $cfg);
            }
        } catch (\Throwable $e) {
            error_log('[SecurityKit loginFail] ' . $e->getMessage());
        }
    }

    /**
     * @param mixed $user
     */
    public static function onLoginFailure($user, string $name = '', string $password = '', bool $isRemember = false): void
    {
        self::onUserLoginFail($user, $name, '', false, 0);
    }

    /**
     * @param mixed $user
     */
    public static function onUserLoginSucceed($user, string $name = '', string $password = '', bool $temporarily = false, int $expire = 0): void
    {
        try {
            $cfg = ConfigManager::load();
            $uid = ($user instanceof User && $user->hasLogin() === true) ? (int) $user->uid : 0;

            // Block XML-RPC password authentication for accounts with TOTP 2FA enabled.
            if (
                $temporarily
                && $uid > 0
                && (string) ($cfg['blockXmlrpcWith2fa'] ?? '1') === '1'
                && TotpService::isEnabledForUser($uid)
            ) {
                AuditLogger::log('login', 'warning', 'blocked', '已拦截启用 2FA 账号的 XML-RPC 密码直连', IpResolver::resolve($cfg)['ip'], 'XMLRPC-2FA', 'POST', '', Support::truncateBytes($name, 64), [], $cfg);

                throw new WidgetException('该账号已启用两步验证，已禁止通过 XML-RPC 密码直连。', 403);
            }

            // Defense-in-depth: never permit non-temporary login session to persist without 2FA verification.
            if (
                !$temporarily
                && $uid > 0
                && TotpService::isEnabledForUser($uid)
                && self::$verified2faUid !== $uid
            ) {
                $cookiePath = Support::cookiePath(Options::alloc());
                $isHttps = Support::isHttps(null, $cfg);
                Support::deleteCookie('__typecho_uid', $cookiePath, $isHttps);
                Support::deleteCookie('__typecho_authCode', $cookiePath, $isHttps);
                AuditLogger::log('login', 'critical', 'blocked', '纵深拦截未完成 2FA 的会话提交尝试', IpResolver::resolve($cfg)['ip'], '2FA-BYPASS-BLOCK', 'POST', '', Support::truncateBytes($name, 64), [], $cfg);

                throw new WidgetException('未完成两步验证，会话已被拒绝。', 403);
            }

            $ip = IpResolver::resolve($cfg)['ip'];
            LoginGuard::clearFailures($ip, $name);
            AuditLogger::log('login', 'info', 'logged', $temporarily ? 'XML-RPC 临时登录成功' : '后台用户登录成功', $ip, 'LOGIN-OK', 'POST', '', Support::truncateBytes($name, 64), [], $cfg);
        } catch (WidgetException $e) {
            throw $e;
        } catch (\Throwable $e) {
            error_log('[SecurityKit loginSucceed] ' . $e->getMessage());
        }
    }

    /**
     * @param mixed $user
     */
    public static function onLoginSuccess($user, string $name = '', string $password = '', bool $isRemember = false): void
    {
        // Handled cleanly in onUserLoginSucceed to avoid duplicate audit rows.
    }

    /**
     * Typecho 1.2.1 & 1.3+ safe filter chaining for Widget_Feedback::comment.
     *
     * @param array<string, mixed> $comment
     * @param mixed $content
     * @param mixed $lastResult
     * @return array<string, mixed>
     * @throws WidgetException
     */
    public static function onCommentFilter(array $comment, $content, $lastResult = null): array
    {
        $input = is_array($lastResult) ? $lastResult : $comment;
        $cfg = ConfigManager::load();
        if ((string) ($cfg['enabled'] ?? '1') !== '1') {
            return $input;
        }
        $ip = IpResolver::resolve($cfg)['ip'];
        $user = User::alloc();
        $isLoggedIn = $user->hasLogin() === true;

        try {
            $res = CommentGuard::evaluateComment($input, $cfg, $ip, $_POST, $isLoggedIn);
        } catch (WidgetException $e) {
            AuditLogger::log('spam', 'warning', 'blocked', $e->getMessage(), $ip, 'COMMENT-BLOCK', 'POST', '', '', [], $cfg);

            throw $e;
        }

        if ($res['action'] === 'moderated') {
            AuditLogger::log('spam', 'info', 'moderated', '可疑评论已转待审：' . $res['reason'], $ip, 'COMMENT-MOD', 'POST', '', '', ['risk' => $res['riskScore']], $cfg);
        }

        return $res['comment'];
    }

    /**
     * @param array<string, mixed> $trackback
     * @param mixed $content
     * @param mixed $lastResult
     * @return array<string, mixed>
     * @throws WidgetException
     */
    public static function onTrackbackFilter(array $trackback, $content, $lastResult = null): array
    {
        $input = is_array($lastResult) ? $lastResult : $trackback;
        $cfg = ConfigManager::load();
        if ((string) ($cfg['enabled'] ?? '1') !== '1') {
            return $input;
        }

        return CommentGuard::evaluateTrackback($input, $cfg);
    }

    public static function onAdminFooterEnd(): void
    {
        try {
            if (RouteInspector::currentAdminScript() !== 'login.php') {
                return;
            }
            $cfg = ConfigManager::load();
            if ((string) ($cfg['enabled'] ?? '1') !== '1') {
                return;
            }
            $options = Options::alloc();
            $chalUrl = Common::url('/action/' . self::ACTION_PUBLIC . '?do=challenge&scope=login', (string) $options->index);
            $markup = ChallengeService::renderFormMarkup('login', $cfg, $chalUrl, $options);
            if ($markup === '') {
                return;
            }
            $jsonMarkup = Support::jsonEncode($markup);
            echo '<script>(function(){var f=document.querySelector(\'form[name="login"]\');if(!f)return;var s=f.querySelector(\'p.submit\');var w=document.createElement("div");w.innerHTML=' . $jsonMarkup . ';var scripts=w.querySelectorAll("script");var nodes=[];Array.prototype.forEach.call(w.childNodes,function(n){if(n.tagName!=="SCRIPT")nodes.push(n);});nodes.forEach(function(n){if(s)f.insertBefore(n,s);else f.appendChild(n);});scripts.forEach(function(sc){var ns=document.createElement("script");if(sc.src){ns.src=sc.src;ns.async=true;ns.defer=true;}else{ns.textContent=sc.textContent;}document.body.appendChild(ns);});})();</script>';
        } catch (\Throwable $e) {
            error_log('[SecurityKit adminFooter] ' . $e->getMessage());
        }
    }

    /**
     * @param mixed $archive
     */
    public static function onArchiveBeforeRender($archive): void
    {
        try {
            $cfg = ConfigManager::load();
            if ((string) ($cfg['enabled'] ?? '1') !== '1' || (string) ($cfg['commentGuardMode'] ?? 'passive') === 'off') {
                return;
            }
            if (is_object($archive) && method_exists($archive, 'is') && $archive->is('single')) {
                self::$needCommentAssets = true;
            }
        } catch (\Throwable $e) {
            self::$needCommentAssets = false;
        }
    }

    /**
     * @param mixed $archive
     */
    public static function onArchiveFooter($archive): void
    {
        if (!self::$needCommentAssets) {
            return;
        }
        try {
            $cfg = ConfigManager::load();
            if ((string) ($cfg['enabled'] ?? '1') !== '1' || (string) ($cfg['commentGuardMode'] ?? 'passive') === 'off') {
                return;
            }
            $user = User::alloc();
            if ($user->hasLogin() === true) {
                return;
            }
            $options = Options::alloc();
            $chalUrl = Common::url('/action/' . self::ACTION_PUBLIC . '?do=challenge&scope=comment', (string) $options->index);
            $markup = ChallengeService::renderFormMarkup('comment', $cfg, $chalUrl, $options);
            $jsonMarkup = Support::jsonEncode($markup);
            echo '<script>(function(){var f=document.getElementById("comment-form")||document.querySelector(\'form[action*="comment"]\');if(!f)return;var btn=f.querySelector(\'button[type="submit"],input[type="submit"]\');var anchor=btn?(btn.closest("p")||btn):null;var w=document.createElement("div");w.innerHTML=' . $jsonMarkup . ';var scripts=w.querySelectorAll("script");var nodes=[];Array.prototype.forEach.call(w.childNodes,function(n){if(n.tagName!=="SCRIPT")nodes.push(n);});nodes.forEach(function(n){if(anchor&&anchor.parentNode===f)f.insertBefore(n,anchor);else f.appendChild(n);});scripts.forEach(function(sc){var ns=document.createElement("script");if(sc.src){ns.src=sc.src;ns.async=true;ns.defer=true;}else{ns.textContent=sc.textContent;}document.body.appendChild(ns);});})();</script>';
        } catch (\Throwable $e) {
            error_log('[SecurityKit archiveFooter] ' . $e->getMessage());
        }
    }

    /**
     * @param array<string, mixed> $contents
     * @param mixed $widget
     */
    public static function onPostPublished(array $contents, $widget = null): void
    {
        self::logContentAudit('发布了文章', $contents);
    }

    /**
     * @param mixed $post
     * @param mixed $widget
     */
    public static function onPostDeleted($post, $widget = null): void
    {
        $title = is_array($post) ? (string) ($post['title'] ?? '') : '';
        self::logContentAudit('删除了文章', ['title' => $title]);
    }

    /**
     * @param mixed $page
     * @param mixed $widget
     */
    public static function onPageDeleted($page, $widget = null): void
    {
        $title = is_array($page) ? (string) ($page['title'] ?? '') : '';
        self::logContentAudit('删除了独立页面', ['title' => $title]);
    }

    /**
     * @param array<string, mixed> $cfg
     */
    private static function handlePreAuthLogin(array $cfg, string $ip, string $method, string $uri): void
    {
        // Reject GET query-string login credentials so Typecho Request::get() GET-precedence
        // can never cause pre-auth 2FA checks and Widget\Login to inspect different accounts.
        if (isset($_GET['name']) || isset($_GET['password']) || isset($_GET['remember'])) {
            self::blockWithEvent(400, '登录请求参数异常', '禁止通过 URL 查询参数传递登录凭据。', 'login', 'LOGIN-PARAM-CONFLICT', $ip, $method, $uri, $cfg);
        }

        $req = Request::getInstance();
        $rawName = $req->get('name');
        $rawPass = $req->get('password');
        $rawRem = $req->get('remember');
        $rawRef = $req->get('referer');

        $name = is_string($rawName) ? Support::trim($rawName) : '';
        $password = is_string($rawPass) ? $rawPass : '';
        $remember = is_scalar($rawRem) && (string) $rawRem === '1';
        $referer = is_string($rawRef) ? $rawRef : '';

        if ((string) ($cfg['loginProtection'] ?? '1') === '1') {
            $lock = LoginGuard::checkLockout($ip, $name);
            if ($lock['locked']) {
                self::blockRateLimit($lock['retryAfter'], '登录失败次数过多，账号或来源 IP 处于冷却期', $ip, $method, $uri, $cfg, $name);
            }
            $limit = (int) ($cfg['loginRateLimit'] ?? 10);
            $window = (int) ($cfg['loginRateWindow'] ?? 300);
            $rate = RateLimiter::checkAndHit('login', $ip, $limit, $window);
            if (!$rate['degraded'] && !$rate['allowed']) {
                self::blockRateLimit($rate['retryAfter'], '登录请求过于频繁', $ip, $method, $uri, $cfg, $name);
            }
        }

        // Login challenge check (passive honeypot check, pow, or turnstile).
        $chalMode = (string) ($cfg['loginChallengeMode'] ?? 'passive');
        if ($chalMode === 'passive') {
            $passive = ChallengeService::evaluatePassive($_POST, 'login', 1);
            if (in_array('honeypot_filled', $passive['reasons'], true)) {
                AuditLogger::log('login', 'warning', 'blocked', '登录页蜜罐字段被异常填充', $ip, 'LOGIN-HONEYPOT', $method, $uri, Support::truncateBytes($name, 64), [], $cfg);
                Notice::alloc()->set(_t('安全校验未通过，请刷新登录页后重试。'), 'error');
                (new WidgetResponse(Request::getInstance(), Response::getInstance()))->goBack();
                exit;
            }
        } elseif ($chalMode === 'pow') {
            $payload = isset($_POST[ChallengeService::POW_FIELD]) && is_string($_POST[ChallengeService::POW_FIELD])
                ? $_POST[ChallengeService::POW_FIELD]
                : '';
            $powRes = ChallengeService::verifyPowPayload($payload, 'login');
            if (!$powRes['ok']) {
                Notice::alloc()->set($powRes['message'], 'error');
                (new WidgetResponse(Request::getInstance(), Response::getInstance()))->goBack();
                exit;
            }
        } elseif ($chalMode === 'turnstile') {
            $token = isset($_POST[ChallengeService::TURNSTILE_FIELD]) && is_string($_POST[ChallengeService::TURNSTILE_FIELD])
                ? $_POST[ChallengeService::TURNSTILE_FIELD]
                : '';
            $secret = (string) ($cfg['turnstileSecretKey'] ?? '');
            $host = strtolower((string) parse_url(Support::trustedSiteUrl(), PHP_URL_HOST));
            $tsRes = ChallengeService::verifyTurnstile($token, $secret, $ip, $host);
            if ($tsRes['state'] !== 'pass') {
                $msg = $tsRes['state'] === 'unavailable' && (string) ($cfg['turnstileFailSafe'] ?? '1') === '1'
                    ? 'Cloudflare Turnstile 验证服务暂时不可达，请稍后重试或联系站长启用本地 PoW 模式。'
                    : $tsRes['message'];
                Notice::alloc()->set($msg, 'error');
                (new WidgetResponse(Request::getInstance(), Response::getInstance()))->goBack();
                exit;
            }
        }

        // Pre-commit zero-leak 2FA interception: NEVER commits authCode before TOTP passes!
        $targetUser = LoginGuard::findUserByLogin($name);
        if (is_array($targetUser)) {
            $uid = (int) ($targetUser['uid'] ?? 0);
            if ($uid > 0 && TotpService::isEnabledForUser($uid)) {
                $isHttps = Support::isHttps(null, $cfg);
                $trustedCookie = isset($_COOKIE[Support::COOKIE_TRUSTED_DEVICE]) && is_string($_COOKIE[Support::COOKIE_TRUSTED_DEVICE])
                    ? $_COOKIE[Support::COOKIE_TRUSTED_DEVICE]
                    : '';
                if ($isHttps && $trustedCookie !== '' && TotpService::isTrustedDeviceValid($uid, $trustedCookie)) {
                    // Valid HTTPS trusted device: mark verified for this request and let native Widget\Login proceed.
                    self::mark2faVerifiedForRequest($uid);

                    return;
                }

                $verifiedUser = LoginGuard::verifyCredentialsReadOnly($name, $password);
                if (!is_array($verifiedUser)) {
                    $locked = LoginGuard::recordFailure($ip, $name, $cfg);
                    AuditLogger::log('login', $locked ? 'critical' : 'warning', $locked ? 'blocked' : 'logged', $locked ? '2FA 账号连续失败触发锁定' : '2FA 账号密码校验失败', $ip, 'LOGIN-FAIL', $method, $uri, Support::truncateBytes($name, 64), [], $cfg);
                    if ($locked) {
                        AlertNotifier::notifyIfEligible('login_lock', '登录爆破触发锁定', '来源 IP: ' . $ip . '，目标账号: ' . $name, $cfg);
                    }
                    Notice::alloc()->set(_t('用户名或密码无效'), 'error');
                    (new WidgetResponse(Request::getInstance(), Response::getInstance()))->goBack();
                    exit;
                }

                // Credentials valid: store opaque pending token WITHOUT touching users.authCode or emitting auth Cookie.
                $options = Options::alloc();
                $trustedSite = Support::trustedSiteUrl($options);
                $adminDir = '/' . trim(defined('__TYPECHO_ADMIN_DIR__') ? (string) constant('__TYPECHO_ADMIN_DIR__') : '/admin/', '/') . '/';
                $trustedAdmin = $trustedSite !== '' ? ($trustedSite . $adminDir) : (string) $options->adminUrl;
                $trustedIndex = $trustedSite !== ''
                    ? ($trustedSite . ((int) $options->rewrite === 1 ? '/' : '/index.php/'))
                    : (string) $options->index;
                $safeRef = LoginGuard::isSafeRedirect($referer, $trustedSite !== '' ? $trustedSite : (string) $options->siteUrl, $trustedAdmin)
                    ? $referer
                    : $trustedAdmin;
                $pendingToken = LoginGuard::createPending2fa($uid, $remember, $safeRef, $ip);
                Support::setCookie(
                    Support::COOKIE_PENDING_2FA,
                    $pendingToken,
                    time() + 300,
                    Support::cookiePath($options),
                    true,
                    'Lax',
                    $isHttps
                );
                $twoFaUrl = Common::url('action/' . self::ACTION_PUBLIC . '?do=2fa', $trustedIndex);
                if (PHP_SAPI !== 'cli' && !headers_sent()) {
                    Support::emitRedirectAndExit($twoFaUrl, 302);
                }
            }
        }
    }

    /**
     * Exact role + CSRF verified body field exemption list (never trusts path or Cookie shape alone).
     *
     * @param array<string, mixed> $cfg
     * @return array<int, string>
     */
    private static function computeAuthorizedExemptBodyFields(array $cfg, string $action, string $method): array
    {
        if ((string) ($cfg['adminExemption'] ?? '1') !== '1' || $method !== 'POST') {
            return [];
        }
        $user = User::alloc();
        if ($user->hasLogin() !== true) {
            return [];
        }
        $request = Request::getInstance();
        $security = Security::alloc();
        $referer = (string) $request->getReferer();
        $submitted = $request->get('_');
        if ($referer === '' || !is_string($submitted) || !hash_equals($security->getToken($referer), $submitted)) {
            return [];
        }

        if ($action === 'contents-post-edit' && $user->pass('contributor', true) === true) {
            return ['title', 'text', 'fields', 'slug'];
        }
        if ($action === 'contents-page-edit' && $user->pass('editor', true) === true) {
            return ['title', 'text', 'fields', 'slug'];
        }
        if ($action === 'themes-edit' && $user->pass('administrator', true) === true) {
            return ['content', 'customCss', 'customJs', 'headerCode', 'footerCode'];
        }
        if ($action === self::ACTION_ADMIN && $user->pass('administrator', true) === true) {
            return ['ip_cidr', 'reason', 'wafAllowPaths', 'wafAllowRules'];
        }
        if (Support::startsWith($action, 'options-') && $user->pass('administrator', true) === true) {
            return ['description', 'headerCode', 'footerCode', 'wafAllowPaths', 'wafAllowRules', 'trustedProxies'];
        }

        return [];
    }

    private static function matchesDbIpList(string $ip, string $listType, bool $incrementHit = false): bool
    {
        try {
            $db = Db::get();
            $now = time();
            $rows = $db->fetchAll(
                $db->select('id', 'ip_cidr', 'hit_count')
                    ->from('table.securitykit_bans')
                    ->where('list_type = ?', $listType)
                    ->where('(expires_at = ? OR expires_at > ?)', 0, $now)
                    ->limit(500)
            );
            foreach ($rows as $row) {
                $cidr = (string) ($row['ip_cidr'] ?? '');
                if ($cidr !== '' && IpResolver::matchesCidr($ip, $cidr)) {
                    if ($incrementHit && $listType === 'block') {
                        $db->query(
                            $db->update('table.securitykit_bans')
                                ->rows(['hit_count' => (int) ($row['hit_count'] ?? 0) + 1])
                                ->where('id = ?', (int) $row['id'])
                        );
                    }

                    return true;
                }
            }
        } catch (\Throwable $e) {
            return false;
        }

        return false;
    }

    /**
     * @param array<string, mixed> $cfg
     */
    private static function maybeAutoBanForWaf(string $ip, string $ruleId, array $cfg): void
    {
        $threshold = (int) ($cfg['autoBanHits'] ?? 6);
        if ($threshold <= 0) {
            return;
        }
        $rate = RateLimiter::checkAndHit('waf_hit', $ip, max(1, $threshold - 1), 600);
        if (!$rate['degraded'] && !$rate['allowed']) {
            $minutes = max(1, (int) ($cfg['autoBanMinutes'] ?? 30));
            try {
                $db = Db::get();
                $now = time();
                $exists = $db->fetchRow(
                    $db->select('id')
                        ->from('table.securitykit_bans')
                        ->where('ip_cidr = ?', $ip)
                        ->where('list_type = ?', 'block')
                        ->limit(1)
                );
                if (!is_array($exists)) {
                    $db->query(
                        $db->insert('table.securitykit_bans')
                            ->rows([
                                'ip_cidr' => $ip,
                                'list_type' => 'block',
                                'source' => 'waf',
                                'reason' => 'WAF 连续触发规则：' . $ruleId,
                                'hit_count' => 1,
                                'expires_at' => $now + ($minutes * 60),
                                'created_at' => $now
                            ])
                    );
                }
                ConfigManager::syncPrependSnapshot($cfg, $db, (string) ($cfg['prependMode'] ?? '0') !== '1');
                AlertNotifier::notifyIfEligible('waf_ban', 'WAF 连续命中自动封禁', '已临时封禁 IP ' . $ip . '（' . $minutes . ' 分钟），规则：' . $ruleId, $cfg);
            } catch (\Throwable $e) {
                error_log('[SecurityKit autoBan] ' . $e->getMessage());
            }
        }
    }

    /**
     * @param array<string, mixed> $cfg
     */
    private static function blockWithEvent(
        int $status,
        string $title,
        string $msg,
        string $category,
        string $ruleId,
        string $ip,
        string $method,
        string $uri,
        array $cfg
    ): void {
        AuditLogger::log($category, 'warning', 'blocked', $msg, $ip, $ruleId, $method, $uri, '', [], $cfg);
        self::emitOrThrowBlock($status, $title, $msg, $ruleId);
    }

    /**
     * @param array<string, mixed> $cfg
     */
    private static function blockRateLimit(
        int $retryAfter,
        string $msg,
        string $ip,
        string $method,
        string $uri,
        array $cfg,
        string $account = ''
    ): void {
        $wait = max(1, $retryAfter);
        AuditLogger::log('waf', 'warning', 'blocked', $msg . ' (Retry-After: ' . $wait . 's)', $ip, 'RATE-LIMIT', $method, $uri, $account, [], $cfg);
        $html = Support::renderBlockPage(429, '访问频率过快', $msg . '，请在 ' . $wait . ' 秒后重试。', 'RATE-LIMIT');
        Support::emitStatusAndExit(429, $html, 'text/html', [
            'Retry-After' => (string) $wait,
            'Cache-Control' => 'no-store'
        ]);
    }

    private static function emitOrThrowBlock(int $status, string $title, string $message, string $ruleId): void
    {
        $html = Support::renderBlockPage($status, $title, $message, $ruleId);
        Support::emitStatusAndExit($status, $html, 'text/html', ['Cache-Control' => 'no-store']);
    }

    /**
     * @param array<string, mixed> $contents
     */
    private static function logContentAudit(string $verb, array $contents): void
    {
        try {
            $user = User::alloc();
            $cfg = ConfigManager::load();
            $title = Support::truncateBytes((string) ($contents['title'] ?? ''), 120);
            AuditLogger::log(
                'audit',
                'info',
                'logged',
                $verb . ($title !== '' ? '：' . $title : ''),
                IpResolver::resolve($cfg)['ip'],
                'CONTENT-AUDIT',
                'POST',
                '',
                $user->hasLogin() === true ? (string) $user->name : '',
                [],
                $cfg
            );
        } catch (\Throwable $e) {
            // Silent audit hook.
        }
    }

    /**
     * @param array{ip: string, remoteAddr: string, source: string, trustedProxy: bool, uncertain: bool} $ipInfo
     * @param array{supported: bool, hasManagedBlock: bool, hasThirdPartyPrepend: bool, message: string} $prependInfo
     */
    private static function buildTopDashboardBanner(
        array $ipInfo,
        string $panelUrl,
        int $advCount,
        string $uiMode,
        bool $hasTotp,
        array $prependInfo
    ): Layout {
        $simpleActive = $uiMode === 'simple' ? 'true' : 'false';
        $advActive = $uiMode === 'advanced' ? 'true' : 'false';
        $pillHtml = '';
        if ($advCount > 0) {
            $pillHtml = '<button type="button" class="sk-adv-pill" data-sk-switch="advanced">'
                . '已保留 ' . $advCount . ' 项高级配置生效中（点击查看）'
                . '</button>';
        }
        $totpBadge = $hasTotp ? '<span class="sk-badge sk-ok">2FA 已绑定</span>' : '<span class="sk-badge sk-muted">2FA 未绑定</span>';
        $prependBadge = $prependInfo['hasManagedBlock'] ? '<span class="sk-badge sk-ok">前置模式已写入</span>' : '<span class="sk-badge sk-muted">标准双钩子</span>';

        $html = '<div class="sk-top-card">'
            . '<div class="sk-top-row">'
            . '<div>'
            . '<div class="sk-title">Typecho 安全卫士 <span class="sk-ver">v' . Support::PLUGIN_VERSION . '</span></div>'
            . '<div class="sk-meta">当前识别你的真实 IP：<code>' . Support::escHtml($ipInfo['ip']) . '</code>'
            . '（来源：' . Support::escHtml($ipInfo['source'])
            . ($ipInfo['uncertain'] ? ' · 代理链异常已回退' : '') . '）'
            . ' ' . $totpBadge . ' ' . $prependBadge . '</div>'
            . '</div>'
            . '<div class="sk-top-actions">'
            . '<a class="btn primary sk-btn-link" href="' . Support::escUrl($panelUrl) . '">打开安全中心控制台</a>'
            . '</div>'
            . '</div>'
            . '<div class="sk-mode-bar" role="tablist" aria-label="设置视图模式">'
            . '<button type="button" role="tab" aria-selected="' . $simpleActive . '" class="sk-tab" data-sk-switch="simple">简单模式（推荐）</button>'
            . '<button type="button" role="tab" aria-selected="' . $advActive . '" class="sk-tab" data-sk-switch="advanced">高级模式（全量专家选项）</button>'
            . $pillHtml
            . '</div>'
            . '</div>';

        return self::layoutHtml(['class' => 'sk-card-wrap'], $html);
    }

    private static function sectionBanner(string $tier, string $title, string $desc): Layout
    {
        $html = '<div class="sk-section-banner">'
            . '<strong>' . Support::escHtml($title) . '</strong>'
            . '<span>' . Support::escHtml($desc) . '</span>'
            . '</div>';

        return self::layoutHtml(['data-securitykit-tier' => $tier, 'class' => 'sk-banner-wrap'], $html);
    }

    private static function simpleModeFooterCta(): Layout
    {
        $html = '<div class="sk-cta-card">'
            . '<div><strong>需要配置 ALTCHA-PoW 难度、后台隐身门禁、.user.ini 前置加速、Turnstile 或 SMTP/Webhook 告警？</strong>'
            . '<p>切换到高级模式即可无损展开全部 5 大专家配置模块，当前设置不会丢失。</p></div>'
            . '<button type="button" class="btn sk-cta-btn" data-sk-switch="advanced">展开高级模式</button>'
            . '</div>';

        return self::layoutHtml(['class' => 'sk-simple-only'], $html);
    }

    /**
     * @param array{supported: bool, hasManagedBlock: bool, hasThirdPartyPrepend: bool, message: string} $info
     */
    private static function prependControlCard(array $info, string $enableUrl, string $disableUrl): Layout
    {
        $statusClass = $info['hasManagedBlock'] ? 'sk-ok' : ($info['supported'] ? 'sk-muted' : 'sk-warn');
        $btn = $info['hasManagedBlock']
            ? '<button type="button" class="btn btn-s" data-sk-post="' . Support::escHtml($disableUrl) . '" data-sk-confirm="确认安全停用 .user.ini 前置加速模式？系统将先置空快照并移除托管块。">安全停用前置模式</button>'
            : ($info['supported']
                ? '<button type="button" class="btn btn-s primary" data-sk-post="' . Support::escHtml($enableUrl) . '" data-sk-confirm="确认在站点根目录 .user.ini 写入 auto_prepend_file 前置加速指令？">一键启用前置模式</button>'
                : '');

        $html = '<div class="sk-inline-panel">'
            . '<div><span class="sk-badge ' . $statusClass . '">' . ($info['hasManagedBlock'] ? '已启用' : '未启用') . '</span> '
            . Support::escHtml($info['message']) . '</div>'
            . '<div class="sk-inline-actions">' . $btn . '</div>'
            . '</div>';

        return self::layoutHtml(['data-securitykit-tier' => 'advanced', 'class' => 'sk-adv-wrap'], $html);
    }

    private static function alertTestCard(string $testUrl): Layout
    {
        $html = '<div class="sk-inline-panel">'
            . '<div>发送测试通知前请先点击页面底部「保存设置」，以确保测试使用最新保存的 Webhook / SMTP 参数。</div>'
            . '<div class="sk-inline-actions">'
            . '<button type="button" class="btn btn-s" data-sk-post="' . Support::escHtml($testUrl) . '">发送测试告警</button>'
            . '</div></div>';

        return self::layoutHtml(['data-securitykit-tier' => 'advanced', 'class' => 'sk-adv-wrap'], $html);
    }

    private static function fieldIntro(string $purpose, string $tip): string
    {
        return '<span class="sk-field-purpose">' . Support::escHtml($purpose) . '</span>'
            . '<span class="sk-field-tip">' . Support::escHtml($tip) . '</span>';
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
        $css = '<style>'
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
            . '@media(max-width:640px){.sk-top-row,.sk-cta-card,.sk-inline-panel{flex-direction:column;align-items:flex-start}}'
            . '</style>';

        $js = '<script>(function(){'
            . 'var form=document.querySelector(\'form[data-securitykit-mode]\');if(!form)return;'
            . 'var hidden=form.querySelector(\'input[name="uiMode"]\');'
            . 'function setMode(m){if(m!=="simple"&&m!=="advanced")m="simple";form.setAttribute("data-securitykit-mode",m);if(hidden)hidden.value=m;'
            . 'form.querySelectorAll("[data-sk-switch]").forEach(function(b){if(b.getAttribute("role")==="tab"){b.setAttribute("aria-selected",b.getAttribute("data-sk-switch")===m?"true":"false");}});}'
            . 'setMode(' . Support::jsonEncode($uiMode) . ');'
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

    /**
     * @param array{0: class-string, 1: string} $callback
     */
    private static function registerHook(string $handle, string $hook, array $callback): void
    {
        $factory = TypechoPlugin::factory($handle);
        /** @phpstan-ignore property.dynamicName */
        $factory->{$hook} = $callback;
    }
}
