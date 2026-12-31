# 更新日志 (`SecurityKit` / Typecho安全卫士)

本项目遵循语义化版本规范，兼容 PHP `7.4 ~ 8.6` 与 Typecho `v1.2.1` / `v1.3.0` / `master` (`1.3.1-rc`)。

## v1.1.1 (2027-01-01)

### 可靠性与两步验证持久化
- **独立持久化主密钥 v2 与密钥环 (`keyring.php`)**：主密钥不再依赖 `config.inc.php` SHA-256 摘要，修改数据库配置、添加注释或临时写入旁路常量不再导致 2FA 与恢复码失效。
- **后台主动无感迁移**：首次进入后台或执行自愈时自动将旧版 `v1.0.0` TOTP 密钥重加密升级至 `v2:` 格式（保留历史 `legacyCfgHashes` 供兼容校验）。
- **`v2` 恢复码重生成与引导**：控制台新增「重新生成恢复码」操作与旧版恢复码提示横幅，升级后可一键迁移至 `unused:v2` 格式。
- **跨 OS 用户 / `root` CLI 锚点防覆写（真实 VM 回归修复）**：修复 `www-data` Web 进程与 `root` CLI/Cron 交替运行时 `resolvePersistentBase()` 覆写 `.securitykit-anchor.php` 并分裂出多个 `securitykit-*` 目录的问题；`root` 写入时自动继承站点 `usr/` 与既有文件属主，非 `root` 跨用户或损坏锚点严格 Fail-Closed 降级，绝不静默轮转或覆写主密钥。

### 前置防护、策略一致性与诊断中心
- **`.user.ini` 前置快照自动续期**：持久化快照有效期扩展至 30 天并支持 24 小时周期无感续期（带互斥锁与损坏/缺失自愈），DB 读取失败时拒绝覆盖有效快照。
- **统一紧急旁路**：基于 `token_get_all()` 静态词法解析 `config.inc.php` 中的顶层活跃 `define('__SECURITYKIT_BYPASS__', true);` 与 `const` 声明（忽略注释与死分支），使普通模式与 Pre-CMS 前置模式行为一致。
- **统一黑白名单编译引擎 (`IpListService`)**：统一后台展示、CMS 匹配与前置快照容量上限（5,000 条），支持分页搜索与白名单优先策略。
- **独立「运行诊断」标签页 (`tab=diagnostics`)**：分离「配置健康评分」与「实际运行健康度」，支持一键自愈修复、实时解密自检、生态协同状态展示、配置 JSON 导出/导入/回滚与脱敏诊断报告复制。
- **生态软协同**：无耦合接入 `CacheKit`（共享限流、编译 IP 名单、续期锁与爬虫验证缓存）与 `SpeedKit`（`data-no-delay="1"` 豁免、8 天 `sk_ts` 窗口与配置变更联动清缓存）。
- **官方核心完整性核对与查询抽离**：内置 Typecho 官方发行版 SHA-256 清单核对及上传扫描截断/部分完成状态标记；抽离 `ConsoleQueryService` 并修复 Typecho `Db\Query::filterColumn()` 误转义 SQL `ESCAPE` 导致的通配符查询报错。

### 安全加固（三方交叉评审闭环）
- `LoginGuard::isSafeRedirect()` 改为严格 `parse_url()` 同源/端口/路径边界校验，拒绝 `host@evil.com`、`host.evil.com`、`//`、反斜杠与 CRLF 跳转。
- `AdminAction::handleAllowPath()` 与 `WafEngine::isPathAllowlisted()` 禁止将根路径 `/` 加入 WAF 白名单，并强制路径段边界匹配。
- `TotpService::enableForUser()` 启用时吊销旧信任设备并严格采用独立 `v2` 主密钥 Fail-Closed 加密；`migrateLegacySecrets()` 使用游标分页 + CAS 更新。
- `Support::redactSecretText()` 清除 ANSI 转义与控制字符；`AdminAction::csvCell()` 修剪前导空白后再执行 CSV 公式注入防护；`ConfigManager` 补齐 `webhookUrl` 脱敏键并校验自定义私有目录与路径白名单。
- 刷新 `2x` Retina 产品截图并新增 [08-runtime-diagnostics.png](docs/screenshots/08-runtime-diagnostics.png)。

### 已验证
- 本地 5 层 QA（Mago / PHPStan Level 8 / PHPantom / PHPCompatibility `7.4–8.6` / PHPUnit `43 tests, 469 assertions` × `v1.2.1`/`v1.3.0`/`master` / `audit_typecho_plugin.py` 0 error 0 warning）。
- `ovh-pve` 4 台真实 Web Server 虚拟机（Nginx+PHP 8.4+MariaDB `11.8`、Apache+PHP 8.2+PG `15`、Caddy+PHP 8.3+MySQL `8.0`、LiteHTTPD `1.9.6`+`lsphp 7.4.33`+SQLite `3.34`+SELinux Enforcing）× 5 插件联合回归全项 PASS，单持久化目录且属主正确，错误日志 0 新增异常。

## v1.0.0 (2026-12-31)

### 首发特性
- 双模式后台设置（简单/高级）与「控制台 → 安全中心」可视化面板（0–100 健康环、7 天内联 SVG 趋势图）。
- 双管道轻量 WAF（`observe / balanced / strict`）与基于真实角色 + CSRF 的编辑正文豁免。
- 三级可插拔人机验证（无感被动、免 Key 纯本地 ALTCHA/PoW、可选 Cloudflare Turnstile）。
- 纯本地 SVG 二维码 TOTP 2FA、8 个恢复码、30 天信任设备与一次性物理文件重置。
- XML-RPC 管控、非接管式上传安全预检、双端禁用主题源码编辑、安全响应头、完整性体检与 Nginx / Apache / Caddy / LiteHTTPD 硬化规则片段。
- SSRF 防护 Webhook + 原生 PHP TLS SMTP / `mail()` 异步冷却告警。
