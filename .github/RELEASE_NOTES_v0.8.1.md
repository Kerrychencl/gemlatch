# GemLatch v0.8.1

## 简体中文

本补丁版汇总了 `v0.8.0` 之后的 Gemini Web 模型菜单兼容、冷启动 `@mention` 修复与 Windows 启动/停止脚本修正，建议 `v0.8.0` 用户直接升级。

- **Everyday 模型菜单兼容（#58）**：`--task-reasoning auto` / `everyday` 改为优先匹配新版 `Helium`，在尚未更新的账号上自动回退 `Hydrogen`；`batch_concurrency_advice` 同步将 `helium` 识别为标准档位并按候选列表判断冷却。
- **冷启动 `@mention` 自动转 chip 检测（#61，Refs #54）**：当 Gemini Web 在冷启动或快速输入时直接将精确 `@<应用名>` 转为真实 `inline-chip` 而不弹出 `Connectors` 菜单时，不再误报 `stage=menu_not_found`；纯文本仍严格 fail-closed，菜单等待上限由 `5s` 放宽至 `8s`，并在确实未找到菜单时附带恢复指引。
- **Windows 启动与停止脚本修复（#60，Refs #54）**：`scripts/stop.ps1` 在严格模式下安全跳过 `processes.json` 中的布尔字段和残缺记录；`scripts/start.ps1` 将公网 HTTPS `initialize` 探测超时放宽至单次 `15s` / 总计 `60s` 并附带脱敏后的最后错误原因；`scripts/start-delegate.bat` 两条 `-EnableWebLead` 提示行改为纯 ASCII 以规避 `chcp 65001` 字节偏移告警。
- **遥测与文档（#50、#51）**：补充 `approval_tool` 等任务遥测字段持久化、`.tracejit.toml` 与 MSRV `1.96.0` CI 检查，并精简 README 首页快速上手指引。

下载时按平台选择 Windows x86_64、Linux x86_64 或 macOS Apple Silicon 压缩包，解压前请使用 `SHA256SUMS.txt` 校验。

## English

This patch release rolls up Gemini Web model-menu compatibility, cold-start `@mention` detection, and Windows script fixes since `v0.8.0`.

- **Everyday model menu compatibility (#58)**: `--task-reasoning auto` / `everyday` now prefer `Helium` with automatic fallback to legacy `Hydrogen`; `batch_concurrency_advice` classifies `helium` as standard tier and derives cooldown checks from the candidate list.
- **Cold-start `@mention` auto-chip detection (#61, Refs #54)**: When Gemini Web auto-converts an exact `@<app>` into a real `inline-chip` without opening the `Connectors` popup, GemLatch now confirms and proceeds instead of failing with `stage=menu_not_found`. Plain typed text remains fail-closed, cold-start wait increases from `5s` to `8s`, and `stage=menu_not_found` now includes recovery guidance.
- **Windows script fixes (#60, Refs #54)**: `scripts/stop.ps1` safely ignores boolean flags and malformed entries in `processes.json` under strict mode; `scripts/start.ps1` widens public HTTPS `initialize` probes to `15s` per request / `60s` total with a redacted `last error:` detail; `scripts/start-delegate.bat` uses pure ASCII on the two `-EnableWebLead` hint lines to avoid `chcp 65001` parsing glitches.
- **Telemetry & docs (#50, #51)**: Persist `approval_tool` task telemetry fields, declare `.tracejit.toml` and explicit MSRV `1.96.0` CI, and streamline the README hero.

Choose the Windows x86_64, Linux x86_64 or macOS Apple Silicon archive, and verify it against `SHA256SUMS.txt` before extracting.

[Full changelog](https://github.com/DicSeek/gemlatch/blob/v0.8.1/CHANGELOG.md) · [Compare with v0.8.0](https://github.com/DicSeek/gemlatch/compare/v0.8.0...v0.8.1)
