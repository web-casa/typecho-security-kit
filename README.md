# Typecho安全卫士 (`SecurityKit`)

[![QA](https://github.com/web-casa/typecho-security-kit/actions/workflows/qa.yml/badge.svg)](https://github.com/web-casa/typecho-security-kit/actions/workflows/qa.yml)
![Typecho](https://img.shields.io/badge/Typecho-1.2.1%20~%201.3.1--rc-467b96)
![PHP](https://img.shields.io/badge/PHP-7.4%20~%208.6-777bb4)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

融合 Wordfence 与 All-In-One Security (AIOS) 工程质感的 **Typecho 免费开源安全套件**，**运行时零第三方依赖**，坚持「体验优先」原则：默认策略尽量降低正常访客打扰，并基于真实角色 + CSRF 豁免已授权编辑正文；接入 `CacheKit` 时常规请求可避免查询黑白名单表。

[官网主页](https://web.casa/typecho) · [下载安装包 `SecurityKit.zip`](https://github.com/web-casa/typecho-security-kit/releases/latest) · [反馈问题](https://github.com/web-casa/typecho-security-kit/issues)

## 核心特性

- **双模式设置与安全中心控制台**：内置「简单模式（9 项常用开关）/ 高级模式（6 大专家模块）」无损切换；「控制台 → 安全中心」提供 **0–100 配置健康评分环**、**近 7 天内联纯 SVG 趋势图**、**独立「运行诊断」标签页**（实际运行健康度、一键自愈修复、脱敏报告导出、配置 JSON 导入/导出/回滚）、封禁/白名单筛选分页与 CSV/JSON 导出，桌面与移动端（`390×844`）零横向溢出。
- **双管道轻量 WAF + 可选 `.user.ini` 前置加速**：默认零改动覆盖前台 `index.php` 路由入口（含 `/action/*` 与 `/feed/search/*`），后台 `/admin/*` 覆盖 IP 封禁、隐身门禁、禁用主题源码编辑与非接管式上传安全预检；支持 `observe / balanced / strict` 模式、滑动重叠窗口防填充绕过、敏感字段审计脱敏、基于真实角色 + CSRF 的编辑字段豁免以及 **搜索触发 WAF 免 `autoBan` 连坐封禁**；高级模式可选一键启用 `.user.ini` (`auto_prepend_file`) 并支持 **24 小时无感续期持久化快照**（`usr/securitykit-<24hex>/prepend-snapshot.php`，30 天有效期，可自定义目录）。
- **全站搜索前置防刷与类 Turnstile 校验 (`SearchGuard`)**：在 `Widget\Archive` 执行 `LIKE '%...%'` 全表扫描前拦截 `?s=` / `POST s=`、`/search/...` 与 `/feed/search/...`；默认 `adaptive` 模式允许单 IP 3 次/60s 与全站 20 次/60s 免费搜索后弹出自动解算的本地 SHA-256 PoW 卡片，亦支持 `pow`、`turnstile`（带服务端 HMAC 容灾回退）与 `off`；通过后签发 IP+UA 绑定的 `HttpOnly` 通行证 Cookie（`__sk_sp`，默认 30 分钟），并限制搜索频率与关键词长度/分词/`%` 通配符炸弹。
- **三级可插拔人机验证与 PJAX 无刷新兼容**：默认无感被动（时间戳签名 8 天窗口兼容 `SpeedKit` + 蜜罐 + 可疑转待审）；前台所有 `Archive` 页面输出带 `data-no-delay="1"` 的幂等自动挂载器，兼容 PJAX / Swup / Astro / `popstate` 无刷新切页重挂载评论验证；一键切换 **免 Key 纯本地 SHA-256 PoW** 或 **Cloudflare Turnstile**。
- **持久化独立主密钥 v2 与前置零泄漏 TOTP 2FA**：独立于 `config.inc.php` 的持久化 `v2` 主密钥环（支持平滑解密迁移旧版密文，**修改 `config.inc.php` 或添加注释不再导致 2FA / 恢复码失效**）；RFC 6238 TOTP + AES-256-GCM + **纯 PHP 本地内联 SVG 二维码** + 8 个原子核销恢复码 + 30 天信任设备管理与撤销 + 待验证令牌 IP 绑定与账号级频控 + 紧急旁路/暂停防自锁 + 一次性物理文件 2FA 重置。
- **攻击面收敛与只读完整性体检**：前置拦截 XML-RPC / Pingback / multicall、非接管式上传安全预检、双端禁用主题源码在线编辑、谦让式安全响应头、**官方 Typecho 核心版本 SHA-256 清单核对** + 本地基线对比（含上传目录截断/不可读目录与「部分完成」状态标记）、自动历史数据保留清理及 **Nginx / Apache / Caddy / LiteHTTPD** 4 种硬化规则参考。
- **异步冷却聚合告警与生态协同**：SSRF 防护 Webhook + 纯原生 PHP TLS SMTP 与 `mail()` 可选回退，记录最近 20 条脱敏投递历史；无耦合自动协同 **`CacheKit`**（共享限流 / 编译 IP 列表 / 锁 / 爬虫验证缓存，缺省自动回退本地分片文件）与 **`SpeedKit`**（评论验证配置变更联动清缓存）。

## 产品截图

### 后台设置（简单模式）
![后台设置简单模式](docs/screenshots/01-simple-settings.png)

### 后台设置（高级模式与专家分组）
![后台设置高级模式](docs/screenshots/02-advanced-settings.png)

### 安全中心控制台（健康评分、7 天趋势与纯本地 SVG 二维码）
![安全中心控制台概览与 2FA](docs/screenshots/03-security-overview-2fa.png)

### 防火墙与黑白名单管理（误报一键加白）
![防火墙与黑白名单管理](docs/screenshots/04-firewall-and-allowlist.png)

### 核心文件只读完整性体检与四类 Web Server 硬化配置
![完整性体检与硬化配置参考](docs/screenshots/05-integrity-and-snippets.png)

### 前置零泄漏两步验证与 30 天信任设备登录拦截
![两步验证登录拦截](docs/screenshots/06-2fa-login.png)

### 对访客友好的中文安全防火墙拦截页
![友好中文防火墙拦截页](docs/screenshots/07-friendly-block.png)

### 运行状态自检、生态协同与配置备份回滚
![运行诊断与生态协同状态](docs/screenshots/08-runtime-diagnostics.png)

## 实测兼容矩阵与部署要点

以下组合已在独立真实 KVM 虚拟机完成激活、业务回归、攻击模拟、TLS/2FA 信任设备、硬化规则及日志审计验证（全部 PHP `7.4 ~ 8.6` 语法与兼容规则同时通过静态检查与单元测试）：

| Web Server | PHP 运行模式 | 数据库后端 | Typecho 版本 | 系统 / 特殊环境 |
| --- | --- | --- | --- | --- |
| Nginx `1.26.3` | PHP `8.4.29` (`fpm-fcgi`) | MariaDB `11.8.10` | `v1.3.0` | Debian 13 (trixie)，HTTPS + 信任设备 |
| Apache `2.4.72` | PHP `8.2.37` (`mod_php` & `mpm_event` + `proxy_fcgi`) | PostgreSQL `15.20` | `1.3.1-rc` (`master`) | Debian 12 (bookworm)，双模式 + `.user.ini` 前置加速 |
| Caddy `2.6.2` | PHP `8.3.6` (`fpm-fcgi`) | MySQL `8.0.46` | `v1.3.0` | Ubuntu 24.04.5 LTS，HTTPS HTTP/2 + 信任设备 |
| LiteHTTPD `1.9.6` | `lsphp 7.4.33` (`litespeed`) | SQLite `3.34.1` | `v1.2.1` | Rocky Linux 9.9，`SELinux Enforcing` + `.htaccess` 伪静态 |

- **Caddy v2 可信反代**：Caddy `2.6` 在 `php_fastcgi { trusted_proxies 127.0.0.1 ... }` 中配置可信代理（Caddy `2.7+` 支持全局 `servers { trusted_proxies ... }`）；默认自动剥离客户端伪造的 `X-Forwarded-For`。
- **LiteHTTPD / OpenLiteSpeed `REMOTE_ADDR` 覆盖风险**：LiteHTTPD / OLS 默认开启 `useIpInProxyHeader` 时可能用请求头 `X-Forwarded-For` 直接改写 `$_SERVER['REMOTE_ADDR']`；直连公网站点务必设置 `useIpInProxyHeader 0`（或仅信任前置反代），防止伪造源 IP 绕过限流与封禁。
- **显式绑定 `server_name` 防 `Host` 头污染**：插件自身重定向均强制读取数据库 `siteUrl`，但 Typecho 内核部分跳转仍使用动态 `HTTP_HOST`，生产环境建议配置明确域名与默认兜底站点。

## 快速安装

1. 从 Releases 下载 `SecurityKit.zip`，解压 `SecurityKit/` 至 Typecho 站点的 `usr/plugins/SecurityKit/`。
2. 登录 Typecho 后台 **控制台 → 插件**，启用 **Typecho安全卫士**。
3. 前往 **控制台 → 安全中心** 查看健康评分，或在插件「设置」页按需调整模式与告警参数。

## 从 v1.0.0 升级说明

- 升级至 `v1.1.1` 并首次访问后台前，**请勿先修改 `config.inc.php`**（包括添加紧急旁路常量或注释）。
- 首次进入后台时，插件会自动将旧版 TOTP 密钥无感重加密至持久化 `v2` 主密钥；之后再修改 `config.inc.php` 不再影响两步验证。
- 旧版一次性恢复码仅保存 HMAC 摘要无法自动转换，建议升级后前往 **控制台 → 安全中心 → 安全概览与 2FA** 点击一次 **「重新生成恢复码」** 完成 `v2` 升级。

## 紧急逃生舱与 2FA 恢复（防自锁）

1. **统一紧急旁路（普通模式 & `.user.ini` 前置模式均生效）**：在站点根目录 `config.inc.php` 中临时添加：

```php
define('__SECURITYKIT_BYPASS__', true);
```

   前置模式会通过 `token_get_all()` 提前识别该活跃常量（仅注释无效）；也可通过 SSH/SFTP 在站点根目录创建 `.securitykit-bypass`（可选写入 Unix 过期时间戳），登录修复后请立即移除（控制台顶部会持续显示红色旁路告警）。
2. **一次性物理文件 2FA 重置**：如手机与恢复码全部丢失，在站点根目录创建内容为管理员用户名（或 `ALL`）的 `.securitykit-reset-2fa` 文件（15 分钟内有效，首次访问即自动销毁并解绑 TOTP，不丢失其他站点数据）。

## 生态协同（可选，零硬依赖）

- **`CacheKit`（对象缓存）**：启用后 `SecurityKit` 自动将限流计数器、编译后 IP 黑白名单、前置续期锁及搜索引擎反查缓存托管至 `CacheKit`（`securitykit_rl` / `securitykit_iplist` / `securitykit_lock` / `securitykit_bot`），故障或停用时无缝回退本地 64 分片文件。
- **`SpeedKit`（全页加速）**：注入的验证脚本均携带 `data-no-delay="1"`，`sk_ts` 被动时间戳窗口兼容 8 天全页缓存，切换评论人机验证或总开关时自动触发 `SpeedKit::purgeAll()`。
- **已知限制**：插件为开源防护工具，不替代定期离线备份、系统/PHP 安全更新与 Web 服务器硬化规则；多节点集群部署建议配合 `CacheKit`（Redis/Valkey）与显式 `__SECURITYKIT_SECRET_KEY__` 常量。

## 本地开发与验证

```bash
composer install
bash scripts/qa.sh
```

完整兼容矩阵：PHP `7.4 ~ 8.6` × Typecho `v1.2.1` / `v1.3.0` / `master` × MySQL / MariaDB / PostgreSQL / SQLite3。

## 开源协议

[MIT License](LICENSE) © [web.casa](https://web.casa/typecho)
