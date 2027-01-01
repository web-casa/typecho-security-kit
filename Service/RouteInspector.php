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
        $stripped = preg_replace('#^/index\.php(?=/|$)#i', '', $pathInfo);
        $cleanPath = is_string($stripped) && $stripped !== '' ? $stripped : '/';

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
            if (self::isFeedPath($pathInfo)) {
                $routeKey = 'feed';
                $widget = '\Widget\Feed';
            } elseif (self::matchSearchPath($cleanPath) !== null) {
                $routeKey = 'search';
                $widget = '\Widget\Archive';
            }
        }

        if ($routeKey === '') {
            $fbRoute = Router::get('feedback');
            if (is_array($fbRoute) && isset($fbRoute['regx']) && is_string($fbRoute['regx'])) {
                $fbMatches = [];
                if (
                    @preg_match($fbRoute['regx'], $cleanPath, $fbMatches) === 1
                    || @preg_match($fbRoute['regx'], $pathInfo, $fbMatches) === 1
                ) {
                    $fbType = self::extractParamFromRoute($fbRoute, $fbMatches, 'type', $cleanPath);
                    if (in_array($fbType, ['comment', 'trackback', 'pingback'], true)) {
                        $routeKey = 'feedback';
                        $widget = '\Widget\Feedback';
                    }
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
        return self::extractParamFromRoute($route, $matches, 'action', $pathInfo);
    }

    /**
     * @param array<array-key, mixed> $route
     * @param array<array-key, string> $matches
     */
    private static function extractParamFromRoute(
        array $route,
        array $matches,
        string $paramName,
        string $fallbackPath
    ): string {
        if (isset($route['params']) && is_array($route['params'])) {
            $idx = array_search($paramName, $route['params'], true);
            if (is_int($idx) && isset($matches[$idx + 1])) {
                return strtolower(Support::trim($matches[$idx + 1]));
            }
        }
        if ($paramName === 'action' && isset($matches[1]) && $matches[1] !== '') {
            return strtolower(Support::trim($matches[1]));
        }
        $parts = explode('/', trim($fallbackPath, '/'));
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

    /**
     * Detects all Typecho full-site search entry points:
     *  1) ?s= / POST s= (default theme search form and query redirect)
     *  2) Live Router 'search' / 'search_page' routes (rewrite ON/OFF)
     *  3) Feed search routes (/feed(/rss|/atom)?/search/...)
     *
     * @param array{pathInfo: string, routeKey: string, action: string, widget: string}|null $routeInfo
     * @return array{isSearch: bool, isFeedSearch: bool, source: string, keywords: string}
     */
    public static function inspectSearch(?Request $request = null, ?array $routeInfo = null): array
    {
        $route = $routeInfo ?? self::inspect($request);
        if ($route['action'] !== '' || $route['routeKey'] === 'feedback') {
            return ['isSearch' => false, 'isFeedSearch' => false, 'source' => '', 'keywords' => ''];
        }

        // 1. ?s= or POST s= (strictly inspect $_GET / $_POST; never $_REQUEST).
        $hasParamS = array_key_exists('s', $_POST) || array_key_exists('s', $_GET);
        if ($hasParamS) {
            $rawS = array_key_exists('s', $_POST) ? $_POST['s'] : $_GET['s'];
            if (is_array($rawS)) {
                return [
                    'isSearch' => true,
                    'isFeedSearch' => false,
                    'source' => 'param_s',
                    'keywords' => "\0invalid_array"
                ];
            }
            $kw = is_scalar($rawS) ? Support::trim((string) $rawS) : '';
            if ($kw !== '') {
                return [
                    'isSearch' => true,
                    'isFeedSearch' => false,
                    'source' => 'param_s',
                    'keywords' => $kw
                ];
            }
        }

        $pathInfo = $route['pathInfo'];

        // 2. Live search / search_page route (strip optional /index.php prefix).
        $stripped = preg_replace('#^/index\.php(?=/|$)#i', '', $pathInfo);
        $routePath = is_string($stripped) && $stripped !== '' ? $stripped : '/';
        $matchedKw = self::matchSearchPath($routePath);
        if ($matchedKw !== null) {
            return [
                'isSearch' => true,
                'isFeedSearch' => false,
                'source' => 'route',
                'keywords' => $matchedKw
            ];
        }

        // 3. Feed search route (/feed(/rss|/atom)?/search/...), including encoded slashes inside keywords.
        if (self::isFeedPath($pathInfo)) {
            $inner = preg_replace('#^/feed(?:/(?:rss|atom))?(?=/|$)#i', '', $routePath);
            $feedInner = is_string($inner) && $inner !== '' ? $inner : '/';
            $feedKw = self::matchSearchPath($feedInner);
            if ($feedKw !== null) {
                return [
                    'isSearch' => true,
                    'isFeedSearch' => true,
                    'source' => 'feed_search',
                    'keywords' => $feedKw
                ];
            }
            $lowerInner = strtolower($feedInner);
            if ($lowerInner === '/search' || Support::startsWith($lowerInner, '/search/')) {
                return [
                    'isSearch' => true,
                    'isFeedSearch' => true,
                    'source' => 'feed_search',
                    'keywords' => rawurldecode(ltrim(substr($feedInner, 7), '/'))
                ];
            }
        }

        return ['isSearch' => false, 'isFeedSearch' => false, 'source' => '', 'keywords' => ''];
    }

    private static function matchSearchPath(string $path): ?string
    {
        foreach (['search', 'search_page'] as $routeName) {
            $routeDef = Router::get($routeName);
            if (is_array($routeDef) && isset($routeDef['regx']) && is_string($routeDef['regx'])) {
                $matches = [];
                if (@preg_match($routeDef['regx'], $path, $matches) === 1) {
                    return self::extractKeywordsFromRoute($routeDef, $matches);
                }
            }
        }

        $fallbackMatches = [];
        if (preg_match('#^/search/([^/]+)(?:/\d+)?/?$#i', $path, $fallbackMatches) === 1) {
            return rawurldecode($fallbackMatches[1]);
        }

        return null;
    }

    /**
     * @param array<array-key, mixed> $route
     * @param array<array-key, string> $matches
     */
    private static function extractKeywordsFromRoute(array $route, array $matches): string
    {
        if (isset($route['params']) && is_array($route['params'])) {
            $idx = array_search('keywords', $route['params'], true);
            if (is_int($idx) && isset($matches[$idx + 1])) {
                return rawurldecode($matches[$idx + 1]);
            }
        }
        if (isset($matches[1])) {
            return rawurldecode($matches[1]);
        }

        return '';
    }
}
