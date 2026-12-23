**简体中文** | [English](README.md) | [個人版修改紀錄](FORK_CHANGES.md)

# GemLatch-Fast（[DicSeek/gemlatch](https://github.com/DicSeek/gemlatch) 個人二次修改版）

> [!IMPORTANT]
> **非原作者與二次修改聲明**：本倉庫（`Kerrychencl/gemlatch-fast`）是由 **Kerrychencl** 維護的**個人二次修改分支版本**，**我並非 GemLatch 原作者**。原始架構與主要著作權皆歸屬於上游原專案 **[DicSeek/gemlatch](https://github.com/DicSeek/gemlatch)**，本倉庫依原專案之 GNU GPLv3（`GPL-3.0-only`）授權條款釋出與修改。
>
> **本倉庫最主要的修改內容**（純 Rust 實作、零新增第三方依賴，完整檔案對照見 [FORK_CHANGES.md](FORK_CHANGES.md)）：
> - **安全改檔引擎強化（`safe_patch`）**：保留原始換行格式（CRLF/LF/混合）與編碼標記（BOM），新增行數範圍鎖定、嚴格縮排下的行尾空白容錯、預演（`dry_run`）／容錯（`best_effort`）模式，以及經敏感資訊遮罩的近似行診斷。
> - **多語言大綱與精簡骨架模式（`code_outline`）**：在保留原版 Rust／TypeScript 行為下，擴充支援 Python、JS/Go、HTML/Vue/Svelte/CSS、Markdown/YAML/JSON/SQL 等 10+ 語言家族，並新增只保留介面簽名的 `skeleton` 模式。
> - **平行批次搜尋（`batch_search`）**：單次同時執行 1–16 組查詢（文字、正規、檔名、模糊、符號、關聯檔、唯讀 Git），自動過濾鎖定檔與壓縮檔、水填充公平分配輸出預算，並支援遮罩後溢位存檔。
> - **網頁端介面相容清理與框架感知輸出壓縮**：對接 Gemini 網頁端角色時自動清理不相容 Schema 欄位；去除終端機亂碼與進度條雜訊，先遮罩再精簡 Cargo／TSC／Pytest／Vitest／Jest／Go／Node 錯誤輸出。
> - **平行唯讀檢查（`run_checks`）、強化驗證快取與 45 秒背景任務（`shell_task`）**：安全模式下可平行跑多組只讀檢查並支援遇錯快停；擴充快取並修補 `.gitignore` 原始碼變動失效機制；新增長時指令 45 秒自動轉背景與行程樹管理。
> - **個人 Windows 雲端打包流程**：新增獨立手動觸發腳本 `.github/workflows/build-windows.yml`，不改動上游發布流程即可透過 GitHub Actions 產出最新版 `gemlatch.exe`。

---

## 上游原版 GemLatch 簡介

[![CI](https://github.com/DicSeek/gemlatch/actions/workflows/ci.yml/badge.svg)](https://github.com/DicSeek/gemlatch/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/DicSeek/gemlatch?sort=semver)](https://github.com/DicSeek/gemlatch/releases/latest)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

**跨文件任务直省 80%–90% 主力额度 · 等待期 `0` Token · 最多 `8` 路并行打工。**

把 Gemini 网页端变成你的本地 Coding Agent，或 **Claude Code** / **Cursor** / **Codex** / **Antigravity** 的异步子代理——100% 官方 MCP，单文件 Rust，0 浏览器插件，沙箱改码秒级回滚。

<p align="center">
  <img src="docs/images/quota-comparison-zh.png" alt="GemLatch 跨文件任务直省 80%-90% 主力额度对比图" width="820">
</p>
<p align="center">
  <img src="docs/images/demo-2-subagent-split.gif" alt="GemLatch 子代理闭环委派演示" width="820">
</p>

## 3 步极简上手

1. **下载启动 + 暴露 HTTPS 端点**  
   前往 [GitHub Releases](https://github.com/DicSeek/gemlatch/releases/latest) 下载解压（Windows 可直接双击 `start.bat`）：
   ```bash
   ./gemlatch --root /path/to/your/project --allowlist ./allowlist.toml --key-file ./secret.key
   # 新开终端暴露公网 HTTPS（推荐 ngrok 免费固定域名，也支持 cloudflared）：
   ngrok http 127.0.0.1:3006
   ```
   将公网域名与自动生成的密钥（手动运行在 `./secret.key`，Windows 脚本在 `.runtime/secret.key`）拼成：`https://<你的域名>/mcp/<密钥>`。

2. **绑定 Gemini 网页端 Developer Mode**  
   将个人 Google 账号语言设为 **English (United States)**，开启 **Gemini Apps Activity / History**，打开 [gemini.google.com/devmode](https://gemini.google.com/devmode)，填入 `https://<你的域名>/mcp/<密钥>`，协议选 `Streamable HTTP` 并保存。

3. **开始写码，或让主 Agent 自动派单**  
   - **本地独立 Coding Agent**：新开对话输入一次 `@<应用名>`（同一会话后续无需重复 `@`），直接让 Gemini 读写项目；写操作会弹原生 **Allow / Deny** 确认卡。
   - **主 Agent 自动外包（可选）**：启动加 `--enable-delegate`，用 `--remote-debugging-port=9222 --user-data-dir=<独立目录>` 启动 Chrome，执行 `gemlatch install-rule --agent claude --mention <应用名>`（同样支持 `antigravity` / `cursor` / `codex`），然后在主 Agent **新开一个对话**即可生效。

> [!NOTE]
> 前提：个人 Google 账号 + **English (US)** 界面 + 公网 HTTPS 隧道（具体入口是否开放仍以账号实际显示为准）。从 `v0.7.x` 升级后请在 Developer Mode 刷新一次 Custom App。排障一键跑 `gemlatch doctor`（仅本地模式加 `--skip-cdp`）。

## 文档导航

进阶能力——**Swarm 蜂群模式**（最高 8 路并发与 DAG 编排）、**Web Lead 模式**（`v0.8.0` 网页端当队长双主控共存）、**精确代码锚点**（`path#symbol` / `path:start-end`）、**三角色工具与权限矩阵**、密钥脱敏、故障恢复与资源限制——已全部收拢到 `docs/`：

| 文档 | 内容 |
|---|---|
| [docs/setup.md](docs/setup.md) | 完整前提条件、Windows 一键脚本、ngrok/cloudflared 配置、源码编译、Codex MCP 与排障 |
| [docs/delegate-guide.md](docs/delegate-guide.md) | Chrome 136 CDP 配置、`--concurrent` / DAG 蜂群模式、Web Lead 双主控（`@MY-Lead`）、`--attach`、退出码与弹窗 FAQ |
| [docs/reference.md](docs/reference.md) | 架构原理、完整工具与三角色权限矩阵、`allowlist.toml`、密钥脱敏、CAS、恢复与资源策略及配套生态 |
| [examples/README.md](examples/README.md) | 多语言 `allowlist` 模板、主 Agent 委派规则与派单脚本 |
| [CHANGELOG.md](CHANGELOG.md) | 版本更新日志与升级说明（最新：[v0.8.1](https://github.com/DicSeek/gemlatch/releases/tag/v0.8.1)） |
| [FORK_CHANGES.md](FORK_CHANGES.md) | **GemLatch-Fast** 個人二次修改完整紀錄、檔案清單與同步上游步驟 |

## 开源协议

本项目基于 [GNU GPLv3](LICENSE)（`GPL-3.0-only`）开源。
