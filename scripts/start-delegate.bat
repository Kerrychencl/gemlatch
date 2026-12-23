@echo off
setlocal EnableExtensions
chcp 65001 >nul

rem GemLatch Windows double-click launcher (Mode 2: --enable-delegate).
rem Ships in the extraction root of the Windows release and calls scripts\start.ps1.

set "RUNTIME_DIR=%~dp0.runtime"
set "LAST_FILE=%RUNTIME_DIR%\last-workspace.txt"
set "WORKSPACE="
set "LAST_WS="
set "INPUT="

if exist "%LAST_FILE%" (
    for /f "usebackq delims=" %%A in ("%LAST_FILE%") do set "LAST_WS=%%A"
)

echo ============================================================
echo   GemLatch - Mode 2 Delegate Launcher (--enable-delegate)
echo ============================================================
echo.

if defined LAST_WS (
    echo 检测到上次使用的工作区:
    echo     %LAST_WS%
    echo.
    echo 直接按回车复用上次工作区，或粘贴 / 拖入新的项目目录路径后回车:
) else (
    echo 请粘贴或拖入要暴露给 Gemini 的项目目录路径，然后回车:
)
set /p "INPUT="

if defined INPUT (
    set "WORKSPACE=%INPUT%"
) else (
    set "WORKSPACE=%LAST_WS%"
)

rem 去掉路径两端可能存在的双引号（拖入目录时通常带引号）。
if defined WORKSPACE set "WORKSPACE=%WORKSPACE:"=%"

rem 安全剥离末尾多余的反斜杠 \（仅保留类似 C:\ 盘符根的 \），避免 "D:\repo\" 传入 PowerShell 时转义闭合引号。
:strip_trailing_bs
if not defined WORKSPACE goto after_strip_bs
if "%WORKSPACE:~-1%"=="\" (
    if not "%WORKSPACE:~1,2%"==":\" goto do_strip_bs
    if not "%WORKSPACE:~3,1%"=="" goto do_strip_bs
)
goto after_strip_bs
:do_strip_bs
set "WORKSPACE=%WORKSPACE:~0,-1%"
goto strip_trailing_bs
:after_strip_bs

if not defined WORKSPACE (
    echo.
    echo [错误] 未提供工作区目录，已退出。
    pause
    exit /b 1
)

if not exist "%~dp0scripts\start.ps1" (
    echo.
    echo [错误] 找不到 scripts\start.ps1，请确认压缩包已完整解压。
    pause
    exit /b 1
)

echo.
echo 正在以 Mode 2 (--enable-delegate) 启动 GemLatch，工作区:
echo     %WORKSPACE%
echo.
echo 启动成功后，Worker 私密 MCP URL 会写入 .runtime\current-mcp-url.txt 并复制到剪贴板。
echo Optional: pass -EnableWebLead to enable Web Lead mode; Lead URL is saved to .runtime\current-lead-mcp-url.txt.
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start.ps1" -Workspace "%WORKSPACE%" -EnableDelegate %*
set "RC=%ERRORLEVEL%"

echo.
if not "%RC%"=="0" (
    echo [失败] 启动脚本以退出码 %RC% 结束，请查看上方报错信息。
) else (
    echo [完成] 模式二网关已启动。
    if exist "%~dp0scripts\start-chrome.ps1" (
        echo.
        echo 正在检测并拉起调试版 Chrome ^(9222^)...
        powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start-chrome.ps1"
        if errorlevel 1 (
            echo [提示] 未能自动拉起调试版 Chrome，请手动运行 .\scripts\start-chrome.ps1 -ChromePath "<chrome.exe路径>"
        )
    )
    echo.
    echo [提示] 首次从模式一（9 工具）切换到模式二（17 工具；含可选工具最多 19 工具）时，请回 Gemini 网页端 Developer Mode 点一次编辑/保存刷新。
    echo [Tip] With -EnableWebLead, configure .runtime\current-lead-mcp-url.txt in a separate Lead chat; do not mix with the Worker URL.
    echo [提示] 可运行 .\gemlatch.exe doctor 一键核验全链路。
)
pause
endlocal
