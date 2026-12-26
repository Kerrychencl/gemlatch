# GemLatch-Fast 個人修改紀錄

本倉庫為個人維護的強化分支版本，對外稱作 **GemLatch-Fast**（建構於上游 `DicSeek/gemlatch` 之上，融入 `agy-fast` 與 `Gemini Space` 的高價值實戰能力）。

為了確保未來隨時能無衝突同步上游更新，並且讓原本的啟動批次檔與連線設定免重設即可沿用，程式碼內部的套件名與執行檔名維持 `gemlatch` / `gemlatch.exe`，所有個人新增改動統一記錄於本檔。

---

## 1. 版本與基準資訊

- **個人版名稱**：GemLatch-Fast
- **個人分叉倉庫**：`https://github.com/Kerrychencl/gemlatch-fast`
- **上游原始倉庫**：`https://github.com/DicSeek/gemlatch`
- **目前對齊的上游基準版本**：`v0.8.1`（`7a05394`，已包含上游 PR #58、#60、#61、#62 修復）
- **核心合併版本**：`610173c`（個人分叉 PR #2）；實戰穩定度修補於分支 `feat/fix-send-receipt-and-polish`（個人分叉 PR #3）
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

### 第三波：實戰穩定度修補與輸出清理（PR #3）

| 項目 | 個人版新增與修復內容 | 涉及檔案 |
|---|---|---|
| 送出狀態未明防空轉與結束碼拆分（P0） | 網頁端送出確認逾時（非明確遭攔截亦非授權卡片）時，不再立刻撤銷本機閘道任務，改保留原任務進入正常等待迴圈，待延遲領單或頁面出現匹配任務編號即自動接軌完成（零重複送出）；若等滿期限仍無回應才結束並回傳專屬結束碼 `16`（`send_state_unknown`），與瀏覽器真斷線的 `12`（`cdp_unavailable`）徹底區隔。 | `src/delegate/mod.rs`、`src/delegate/watchdog.rs`、`src/delegate/batch.rs`、`src/delegate/report.rs`、`src/delegate/tests.rs`、`tests/delegate_e2e.rs`、`tests/swarm_e2e.rs` |
| 閘道內建提示詞補齊高速工具（P1） | 在委派觸發提示詞、唯讀交叉審查提示詞與多路併發 `task_id` 提醒中，補入 `batch_search`、`code_outline`（`skeleton` 模式）、`run_checks` 與 `shell_task`，讓網頁端 AI 主動使用新版工具並正確攜帶任務編號。 | `src/delegate/watchdog.rs`、`src/delegate/review.rs` |
| 自動驗收輸出壓縮與 PowerShell 進度標籤過濾（P2） | 過濾 Windows PowerShell 5.1 產生的 `#< CLIXML` 與 `<Objs ...><Obj S="progress">...</Objs>` 進度雜訊（同時保留真實錯誤／警告與穿插文字），並將輸出壓縮器接上委派自動驗收管線，嚴格維持「先執行敏感資料遮罩、再壓縮截斷至 UTF-8 安全上限」。 | `src/output_compactor.rs`、`src/tools/exec_delegate.rs`、`tests/exec_hardening.rs` |

### 第四波：品質審查安全與效能加固（PR #4、PR #5）

| 項目 | 個人版修復與優化內容 | 涉及檔案 |
|---|---|---|
| 批次搜尋沙盒溢位防護與權限檢查（PR #4） | 預設沙盒模式停用沙盒外暫存溢位寫檔並提示縮窄查詢條件（僅非沙盒模式寫入遮罩後溢位檔）；Unix 環境嚴格檢查暫存目錄權限與擁有狀態防共用目錄風險。 | `src/tools/batch_search.rs`、`tests/batch_search.rs` |
| 續接對話延遲回執嚴格核對與範本同步（PR #4） | 延遲頁面回執改為強制核對相符任務編號，杜絕續接舊對話畫面微調誤判送達；同步補齊中英文委派範例的結束碼 `16` 條目。 | `src/delegate/watchdog.rs`、`examples/delegation-rule.md`、`examples/delegation-rule.en.md` |
| 驗證快取共用指紋、背景計算與源碼過濾（PR #5） | `run_checks` 平行檢查改於背景執行緒計算一次共用工作區指紋（不阻塞非同步事件迴圈、不重複掃描），且被忽略檔案僅雜湊源碼與設定檔，避免大型日誌或備份檔使快取靜默失效。 | `src/verification_cache.rs`、`src/tools/run_checks.rs` |
| 背景終端任務改按啟動時間淘汰（PR #5） | 滿額淘汰已完成任務時改比對實際啟動時間，避免編號跨位數時字典序錯位淘汰新紀錄。 | `src/tools/shell_tasks.rs` |

### 共用接口與個人雲端打包設定

- **共用註冊與測試對齊**：`src/lib.rs`、`src/tools/args.rs`、`src/tools/mod.rs`、`src/tools/tests.rs`、`tests/{core_tools,delegate_bus,enhancements,snapshot_v065}.rs`、`tests/http_smoke.py`。
- **個人版專屬文件與手動編譯**：
  - `FORK_CHANGES.md` `[新增]`：本修改紀錄檔。
  - `.github/workflows/build-windows.yml` `[新增]`：獨立的手動觸發 Windows 正式版編譯腳本（不改動原版 `release.yml`，避免日後合併上游衝突）。
  - `.github/workflows/quality.yml`：移除個人環境不使用的 `macos-latest` 雲端測試，僅保留 `windows-latest`、`ubuntu-latest` 與格式／相容性／依賴檢查，避免免費蘋果機台排隊造成誤判紅叉。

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
