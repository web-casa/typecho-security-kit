<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit;

use Typecho\Common;
use Typecho\Plugin as TypechoPlugin;
use Typecho\Plugin\Exception as PluginException;
use Typecho\Plugin\PluginInterface;
use Typecho\Widget\Exception as WidgetException;
use Typecho\Widget\Helper\Form;
use TypechoPlugin\SecurityKit\Service\AuditLogger;
use TypechoPlugin\SecurityKit\Service\CommentGuard;
use TypechoPlugin\SecurityKit\Service\ConfigManager;
use TypechoPlugin\SecurityKit\Service\IpListService;
use TypechoPlugin\SecurityKit\Service\IpResolver;
use TypechoPlugin\SecurityKit\Service\Migration;
use TypechoPlugin\SecurityKit\Service\PrependManager;
use TypechoPlugin\SecurityKit\Service\RequestPipeline;
use TypechoPlugin\SecurityKit\Service\SettingsFormRenderer;
use TypechoPlugin\SecurityKit\Service\Support;
use Utils\Helper;
use Widget\Notice;
use Widget\User;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Typecho安全卫士 — 零运行时依赖、体验优先的开源安全防护与健康评分套件（WAF / 限流 / 开源 ALTCHA-PoW / TOTP 2FA / 完整性体检 / 运行诊断 / CacheKit & SpeedKit 协同）。
 *
 * @package SecurityKit
 * @author web.casa
 * @version 1.1.2
 * @since 1.2.1
 * @link https://web.casa/typecho
 */
class Plugin implements PluginInterface
{
    public const ACTION_ADMIN = 'securitykit-admin';
    public const ACTION_PUBLIC = 'securitykit-public';
    public const PANEL_PATH = 'SecurityKit/panel/console.php';

    public static function mark2faVerifiedForRequest(int $uid): void
    {
        RequestPipeline::mark2faVerifiedForRequest($uid);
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

        self::registerHook('index.php', 'begin', [self::class, 'onFrontendBegin']);
        self::registerHook('admin/common.php', 'begin', [self::class, 'onAdminBegin']);

        self::registerHook('Widget_User', 'loginFail', [self::class, 'onUserLoginFail']);
        self::registerHook('Widget_User', 'loginSucceed', [self::class, 'onUserLoginSucceed']);
        if (version_compare(Common::VERSION, '1.3.0', '>=')) {
            self::registerHook('Widget_Login', 'loginFailure', [self::class, 'onLoginFailure']);
            self::registerHook('Widget_Login', 'loginSuccess', [self::class, 'onLoginSuccess']);
        } else {
            self::registerHook('Widget_Login', 'loginFail', [self::class, 'onLoginFailure']);
            self::registerHook('Widget_Login', 'loginSucceed', [self::class, 'onLoginSuccess']);
        }

        self::registerHook('Widget_Feedback', 'comment', [self::class, 'onCommentFilter']);
        self::registerHook('Widget_Feedback', 'trackback', [self::class, 'onTrackbackFilter']);

        self::registerHook('admin/footer.php', 'end', [self::class, 'onAdminFooterEnd']);
        self::registerHook('Widget_Archive', 'footer', [self::class, 'onArchiveFooter']);
        self::registerHook('Widget_Archive', 'beforeRender', [self::class, 'onArchiveBeforeRender']);

        self::registerHook('Widget_Contents_Post_Edit', 'finishPublish', [self::class, 'onPostPublished']);
        self::registerHook('Widget_Contents_Post_Edit', 'finishDelete', [self::class, 'onPostDeleted']);
        self::registerHook('Widget_Contents_Page_Edit', 'finishDelete', [self::class, 'onPageDeleted']);

        $cfg = ConfigManager::load();
        IpListService::invalidateAndSync($cfg);

        return _t('Typecho安全卫士 v1.1.2 已启用，请前往「控制台 → 安全中心」查看健康评分与运行诊断。');
    }

    public static function deactivate(): void
    {
        $cfg = [];
        try {
            $cfg = ConfigManager::load();
        } catch (\Throwable $e) {
            $cfg = ConfigManager::defaults();
        }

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

    public static function config(Form $form): void
    {
        SettingsFormRenderer::render($form);
    }

    public static function personalConfig(Form $form): void {}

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
            if (!$isInit) {
                ConfigManager::savePreviousBackup($existing);
            }
            if ((string) ($normalized['customPrivateDir'] ?? '') !== (string) ($existing['customPrivateDir'] ?? '')) {
                $switchRes = Support::switchCustomPrivateDir(
                    (string) ($existing['customPrivateDir'] ?? ''),
                    (string) ($normalized['customPrivateDir'] ?? '')
                );
                if (!$switchRes['ok']) {
                    Notice::alloc()->set($switchRes['message'], 'error');

                    return;
                }
            }
            ConfigManager::save($normalized);
            IpListService::invalidateAndSync($normalized);

            $commentUiChanged =
                (string) ($normalized['enabled'] ?? '1') !== (string) ($existing['enabled'] ?? '1')
                || (string) ($normalized['commentGuardMode'] ?? 'passive')
                    !== (string) ($existing['commentGuardMode'] ?? 'passive')
                || (string) ($normalized['commentPowUi'] ?? 'auto') !== (string) ($existing['commentPowUi'] ?? 'auto')
                || (string) ($normalized['turnstileSiteKey'] ?? '') !== (string) ($existing['turnstileSiteKey'] ?? '');
            if (!$isInit && $commentUiChanged) {
                RequestPipeline::notifySpeedKitPurgeAll();
            }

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

    public static function onFrontendBegin(): void
    {
        RequestPipeline::onFrontendBegin();
    }

    public static function onAdminBegin(): void
    {
        RequestPipeline::onAdminBegin();
    }

    /**
     * @param mixed $user
     */
    public static function onUserLoginFail(
        $user,
        string $name = '',
        string $password = '',
        bool $temporarily = false,
        int $expire = 0
    ): void {
        RequestPipeline::onUserLoginFail($user, $name, $password, $temporarily, $expire);
    }

    /**
     * @param mixed $user
     */
    public static function onLoginFailure(
        $user,
        string $name = '',
        string $password = '',
        bool $isRemember = false
    ): void {
        RequestPipeline::onUserLoginFail($user, $name, '', false, 0);
    }

    /**
     * @param mixed $user
     */
    public static function onUserLoginSucceed(
        $user,
        string $name = '',
        string $password = '',
        bool $temporarily = false,
        int $expire = 0
    ): void {
        RequestPipeline::onUserLoginSucceed($user, $name, $password, $temporarily, $expire);
    }

    /**
     * @param mixed $user
     */
    public static function onLoginSuccess(
        $user,
        string $name = '',
        string $password = '',
        bool $isRemember = false
    ): void {
        // Handled cleanly in onUserLoginSucceed to avoid duplicate audit rows.
    }

    /**
     * @param array<string, mixed> $comment
     * @param mixed $content
     * @param mixed $lastResult
     * @return array<string, mixed>
     * @throws WidgetException
     */
    public static function onCommentFilter(array $comment, $content, $lastResult = null): array
    {
        return RequestPipeline::onCommentFilter($comment, $content, $lastResult);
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
        /** @var array<string, mixed> $input */
        $input = is_array($lastResult) ? $lastResult : $trackback;
        if (Support::isBypassed()) {
            return $input;
        }
        $cfg = ConfigManager::load();
        if ((string) ($cfg['enabled'] ?? '1') !== '1') {
            return $input;
        }

        return CommentGuard::evaluateTrackback($input, $cfg);
    }

    public static function onAdminFooterEnd(): void
    {
        RequestPipeline::onAdminFooterEnd();
    }

    /**
     * @param mixed $archive
     */
    public static function onArchiveBeforeRender($archive): void
    {
        RequestPipeline::onArchiveBeforeRender($archive);
    }

    /**
     * @param mixed $archive
     */
    public static function onArchiveFooter($archive): void
    {
        RequestPipeline::onArchiveFooter($archive);
    }

    /**
     * @param array<string, mixed> $contents
     * @param mixed $widget
     */
    public static function onPostPublished(array $contents, $widget = null): void
    {
        RequestPipeline::logContentAudit('发布了文章', $contents);
    }

    /**
     * @param mixed $post
     * @param mixed $widget
     */
    public static function onPostDeleted($post, $widget = null): void
    {
        $title = is_array($post) ? (string) ($post['title'] ?? '') : '';
        RequestPipeline::logContentAudit('删除了文章', ['title' => $title]);
    }

    /**
     * @param mixed $page
     * @param mixed $widget
     */
    public static function onPageDeleted($page, $widget = null): void
    {
        $title = is_array($page) ? (string) ($page['title'] ?? '') : '';
        RequestPipeline::logContentAudit('删除了独立页面', ['title' => $title]);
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
