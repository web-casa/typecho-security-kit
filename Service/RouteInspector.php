<?php

declare(strict_types=1);

namespace TypechoPlugin\SecurityKit\Service;

use Typecho\Request;
use Typecho\Router;

if (!defined('__TYPECHO_ROOT_DIR__')) {
    exit;
}

/**
 * Canonical route & action inspector built on Typecho's live Router table so
 * rewrite ON/OFF (/action/login vs /index.php/action/login) and subdirectories
 * are matched accurately without fragile string assumptions.
 */
final class RouteInspector
{
    /**
     * @return array{pathInfo: string, routeKey: string, action: string, widget: string}
     */
    public static function inspect(?Request $request = null): array
    {
        $req = $request ?? Request::getInstance();
        $rawPathInfo = '';
        try {
            $rawPathInfo = (string) $req->getPathInfo();
        } catch (\Throwable $e) {
            $rawPathInfo = '';
        }
        $pathInfo = self::normalizePath($rawPathInfo);

        $routeKey = '';
        $widget = '';
        $action = '';

        $doRoute = Router::get('do');
        if (is_array($doRoute) && isset($doRoute['regx']) && is_string($doRoute['regx'])) {
            $matches = [];
            if (@preg_match($doRoute['regx'], $pathInfo, $matches) === 1) {
                $routeKey = 'do';
                $widget = '\Widget\Action';
                $action = self::extractActionFromRoute($doRoute, $matches, $pathInfo);
            }
        }

        // Fallback when pathInfo still carries /index.php prefix or custom rewrite.
        if ($action === '' && preg_match('#^/(?:index\.php/)?action/([A-Za-z0-9_-]+)/?$#i', $pathInfo, $m) === 1) {
            $routeKey = 'do';
            $widget = '\Widget\Action';
            $action = strtolower($m[1]);
        }

        if ($action === '' && preg_match('#^/(?:index\.php/)?(?:action/)?xmlrpc/?$#i', $pathInfo) === 1) {
            $routeKey = 'do';
            $widget = '\Widget\XmlRpc';
            $action = 'xmlrpc';
        }

        if ($routeKey === '') {
            $fbRoute = Router::get('feedback');
            if (is_array($fbRoute) && isset($fbRoute['regx']) && is_string($fbRoute['regx'])) {
                if (@preg_match($fbRoute['regx'], $pathInfo) === 1) {
                    $routeKey = 'feedback';
                    $widget = '\Widget\Feedback';
                }
            }
        }

        return [
            'pathInfo' => $pathInfo,
            'routeKey' => $routeKey,
            'action' => strtolower($action),
            'widget' => $widget
        ];
    }

    public static function normalizePath(string $rawPath): string
    {
        $path = str_replace("\0", '', $rawPath);
        $qPos = strpos($path, '?');
        if ($qPos !== false) {
            $path = substr($path, 0, $qPos);
        }
        // Single-pass decode only to avoid double-decoding mismatches with the web server.
        $path = rawurldecode($path);
        $path = str_replace('\\', '/', $path);
        $normalized = preg_replace('#/+#', '/', $path);
        $path = is_string($normalized) ? $normalized : $path;
        if ($path === '' || $path[0] !== '/') {
            $path = '/' . $path;
        }

        return $path;
    }

    /**
     * @param array<string, mixed>|null $server
     */
    public static function currentAdminScript(?array $server = null): string
    {
        $srv = $server ?? $_SERVER;
        $candidates = [];
        if (isset($srv['SCRIPT_NAME']) && is_string($srv['SCRIPT_NAME'])) {
            $candidates[] = $srv['SCRIPT_NAME'];
        }
        if (isset($srv['PHP_SELF']) && is_string($srv['PHP_SELF'])) {
            $candidates[] = $srv['PHP_SELF'];
        }
        foreach ($candidates as $cand) {
            $base = strtolower(basename(self::normalizePath($cand)));
            if ($base !== '' && Support::endsWith($base, '.php')) {
                return $base;
            }
        }

        return '';
    }

    /**
     * @param array<array-key, mixed> $route
     * @param array<array-key, string> $matches
     */
    private static function extractActionFromRoute(array $route, array $matches, string $pathInfo): string
    {
        if (isset($route['params']) && is_array($route['params'])) {
            $idx = array_search('action', $route['params'], true);
            if (is_int($idx) && isset($matches[$idx + 1])) {
                return strtolower(Support::trim($matches[$idx + 1]));
            }
        }
        if (isset($matches[1]) && $matches[1] !== '') {
            return strtolower(Support::trim($matches[1]));
        }
        $parts = explode('/', trim($pathInfo, '/'));
        $last = end($parts);

        return is_string($last) ? strtolower($last) : '';
    }

    public static function isFeedPath(string $pathInfo): bool
    {
        $lower = strtolower(self::normalizePath($pathInfo));

        return (
            $lower === '/feed'
            || Support::startsWith($lower, '/feed/')
            || $lower === '/index.php/feed'
            || Support::startsWith($lower, '/index.php/feed/')
        );
    }

    public static function isXmlRpcAction(?Request $request = null): bool
    {
        $info = self::inspect($request);

        return $info['action'] === 'xmlrpc' || $info['widget'] === '\Widget\XmlRpc';
    }
}
