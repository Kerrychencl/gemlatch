# GemLatch-Fast 個人修改紀錄

本倉庫為個人維護的強化分支版本，對外稱作 **GemLatch-Fast**（建構於上游 `DicSeek/gemlatch` 之上，融入 `agy-fast` 與 `Gemini Space` 的高價值實戰能力）。

為了確保未來隨時能無衝突同步上游更新，並且讓原本的啟動批次檔與連線設定免重設即可沿用，程式碼內部的套件名與執行檔名維持 `gemlatch` / `gemlatch.exe`，所有個人新增改動統一記錄於本檔。

---

## 1. 版本與基準資訊

- **個人版名稱**：GemLatch-Fast
- **個人分叉倉庫**：`https://github.com/Kerrychencl/gemlatch-fast`
- **上游原始倉庫**：`https://github.com/DicSeek/gemlatch`
- **目前對齊的上游基準版本**：`v0.8.1`（`7a05394`，已包含上游 PR #58、#60、#61、#62 修復）
- **核心合併版本**：`610173c`（個人分叉 PR #2）
- **外部依賴變動**：**0 個新增第三方套件**（完全純 Rust 實作，零額外執行環境依賴）

---

## 2. 個人版專屬新增與修改清單（與上游原版的差異）

### 第一波：安全改檔引擎與多語言精簡大綱

| 項目 | 個人版新增的功能 | 涉及檔案（新建標註 `[新增]`） |
|---|---|---|
| 安全補丁引擎強化 | 保留原始換行格式（CRLF/LF/混合）與編碼標記（BOM）；新增 1-based 行數範圍鎖定；行尾空白容錯（維持縮排嚴格）；新增預演（`dry_run`）與容錯（`best_effort`）模式；零命中時提供經過敏感資訊遮罩的近似行診斷。 | `src/tools/patch_match.rs` `[新增]`、`src/tools/patch.rs`、`tests/patch_engine.rs` `[新增]` |
| 多語言大綱與骨架模式 | 在不改動原版 Rust／TypeScript 行為的前提下，擴充支援 Python、JS/JSX/Go、HTML/Vue/Svelte/CSS/SCSS、Markdown/YAML/JSON/SQL 等 10+ 語言家族，並新增只看介面簽名、自動收合函式主體的精簡骨架模式（`skeleton`）。 | `src/outliners.rs` `[新增]`、`src/outliners/{brace,data_sql,js_go,markup_css,python,skeleton}.rs` `[新增]`、`src/symbols.rs`、`src/tools/read.rs`、`tests/multi_outline.rs` `[新增]` |

### 第二波：平行搜尋與執行穩定度強化

| 項目 | 個人版新增的功能 | 涉及檔案（新建標註 `[新增]`） |
|---|---|---|
| 平行批次搜尋（`batch_search`） | 單次同時執行 1–16 組查詢（支援文字、正規、檔名、模糊、符號、關聯檔、唯讀 Git 7 種模式與 3 種輸出精簡模式），自動過濾鎖定檔與壓縮檔，水填充公平分配輸出預算，並支援遮罩後溢位存檔。 | `src/tools/batch_search.rs` `[新增]`、`tests/batch_search.rs` `[新增]` |
| 網頁端介面相容清理 | 對接 Gemini 網頁端角色時自動清理不相容的 JSON Schema 欄位（保留本機與原版標準測試契約不動）。 | `src/schema_clean.rs` `[新增]` |
| 框架感知輸出壓縮 | 自動去除終端機控制碼與進度條覆寫雜訊，先執行敏感資料遮罩再針對 Cargo、TSC、Pytest、Vitest/Jest、Go、Node 等工具精簡錯誤重點（支援指令可選 `compact` 開關）。 | `src/output_compactor.rs` `[新增]`、`src/tools/exec_delegate.rs` |
| 平行唯讀檢查（`run_checks`）與強化快取 | 單次平行執行 1–12 組唯讀檢查並支援遇錯快停（即使關閉一般終端權限亦安全可用）；擴充驗證快取涵蓋更多只讀檢查工具，嚴格拒絕修改型參數，並對被 `.gitignore` 排除的原始碼變動自動失效防誤判。 | `src/tools/run_checks.rs` `[新增]`、`src/exec.rs`、`src/verification_cache.rs` |
| 45 秒自動轉背景與任務管理（`shell_task`） | 指令可選 45 秒智慧等待，超時自動轉為受管背景任務並釋放鎖定，提供列出、查詢進度與乾淨終止行程樹功能。 | `src/tools/shell_tasks.rs` `[新增]`、`src/tools/exec_delegate.rs`、`tests/exec_hardening.rs` `[新增]` |

### 共用接口與個人雲端打包設定

- **共用註冊與測試對齊**：`src/lib.rs`、`src/tools/args.rs`、`src/tools/mod.rs`、`src/tools/tests.rs`、`tests/{core_tools,delegate_bus,enhancements,snapshot_v065}.rs`、`tests/http_smoke.py`。
- **個人版專屬文件與手動編譯**：
  - `FORK_CHANGES.md` `[新增]`：本修改紀錄檔。
  - `.github/workflows/build-windows.yml` `[新增]`：獨立的手動觸發 Windows 正式版編譯腳本（不改動原版 `release.yml` 或 `quality.yml`，避免日後合併上游衝突）。

---

## 3. 日後同步上游與更新本機的標準步驟

1. **合併上游最新更新**（在 `d:\AI_deploy_app\gemlatch-main`）：
   ```powershell
   git checkout main
   git fetch upstream
   git merge upstream/main
   git push origin main
   ```
2. **觸發雲端編譯 Windows 正式版**（不需在本機安裝 Rust）：
   ```powershell
   gh workflow run build-windows.yml --repo Kerrychencl/gemlatch-fast
   ```
3. **下載最新版執行檔並備份替換**：
   - 使用 `gh run download <run-id> --repo Kerrychencl/gemlatch-fast -n gemlatch-fast-windows-x86_64` 取得最新 `gemlatch.exe`。
   - 先暫停執行中的舊版程式、備份原本的 `d:\AI_deploy_app\gemlatch\gemlatch.exe`，再覆蓋新檔（保留 `allowlist.toml`、`.runtime` 與啟動批次檔不動）。
