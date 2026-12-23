#requires -Version 5.1
[CmdletBinding()]
param(
    # Path to the workspace directory exposed through the MCP sandbox.
    [string]$Workspace = $env:GEMINI_MCP_WORKSPACE,
    [int]$Port = 3006,
    # Used by rotate-key.ps1. The gateway rotates atomically during startup.
    [switch]$RotateKey,
    # For automated diagnostics only; normal interactive use prints the full URL.
    [switch]$RedactUrl,
    [ValidateSet('cloudflared', 'ngrok', 'auto')]
    [string]$Tunnel = 'auto',
    [string]$NgrokDomain = $env:GEMLATCH_NGROK_DOMAIN,
    [ValidateSet('auto', 'http2', 'quic')]
    [string]$TunnelProtocol = 'auto',
    # Keep precheck verification enabled by default; set this only if one
    # region fails precheck while another edge connection is registered.
    [switch]$AllowPartialPrecheck,
    # Opt into the unrestricted shell_exec tool (10 tools). Off by default:
    # the gateway then runs in safe mode with 9 tools and rejects shell_exec.
    [switch]$EnableShellExec,
    # Opt into delegation task bus tools (get_pending_task, report_task_done, batch_*, workspace_switch).
    [switch]$EnableDelegate,
    # Opt into Web Lead Mode (--enable-web-lead; requires -EnableDelegate). Off by default.
    [switch]$EnableWebLead,
    # Rotate lead.key atomically during startup (works with -EnableWebLead or standalone while keeping Web Lead off).
    [switch]$RotateLeadKey,
    # Optional custom path for lead.key (defaults to .runtime\lead.key).
    [string]$LeadKeyFile = '',
    # Maximum global concurrent delegate workers (1..8).
    [ValidateRange(1, 8)]
    [int]$MaxGlobalWorkers = 4
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$runtimeDir = Join-Path $repoRoot '.runtime'
# Resolve the gateway from either a source build (target\release) or a portable
# unzipped release where gemlatch.exe sits in the extraction root. The actual
# path is chosen below, after argument validation.
$sourceBuildExe = Join-Path $repoRoot 'target\release\gemlatch.exe'
$portableExe = Join-Path $repoRoot 'gemlatch.exe'
$gatewayExe = $null
$repoAllowlist = Join-Path $repoRoot 'allowlist.toml'
$keyFile = Join-Path $runtimeDir 'secret.key'
$urlFile = Join-Path $runtimeDir 'current-mcp-url.txt'
$leadKeyFile = if ([string]::IsNullOrWhiteSpace($LeadKeyFile)) { Join-Path $runtimeDir 'lead.key' } else { $LeadKeyFile }
$leadUrlFile = Join-Path $runtimeDir 'current-lead-mcp-url.txt'
$stateFile = Join-Path $runtimeDir 'processes.json'
$lastWorkspaceFile = Join-Path $runtimeDir 'last-workspace.txt'
$ngrokDomainFile = Join-Path $runtimeDir 'ngrok-domain.txt'
$gatewayLog = Join-Path $runtimeDir 'gateway.log'
$tunnelLog = Join-Path $runtimeDir 'tunnel.log'
$tunnelStderrLog = Join-Path $runtimeDir 'tunnel.stderr.log'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$mutex = New-Object System.Threading.Mutex($false, 'Local\GemLatchGateway')
$locked = $false
$gatewayProcess = $null
$tunnelProcess = $null
$cleanupNeeded = $false
$state = [ordered]@{
    Gateway = $null
    Tunnel = $null
    enable_delegate = [bool]$EnableDelegate
    enable_shell_exec = [bool]$EnableShellExec
    enable_web_lead = [bool]$EnableWebLead
}

function Format-RedactedProbeError {
    param([string]$Message, [string[]]$Secrets = @())
    if ([string]::IsNullOrWhiteSpace($Message)) { return 'unknown error' }
    $clean = $Message -replace '[\r\n]+', ' '
    foreach ($secret in $Secrets) {
        if (-not [string]::IsNullOrWhiteSpace($secret)) {
            $clean = $clean.Replace($secret, '<redacted>')
        }
    }
    $clean = $clean -replace '/mcp/lead/[^/\s"''?#]+', '/mcp/lead/<redacted>'
    $clean = $clean -replace '/mcp/[^/\s"''?#]+', '/mcp/<redacted>'
    if ($clean.Length -gt 240) { $clean = $clean.Substring(0, 240) + '...' }
    return $clean
}

function Wait-PublicMcpReady {
    param(
        [string]$Endpoint,
        [string]$Body,
        [string]$SecretKey,
        [System.Diagnostics.Process]$GatewayProcess,
        [System.Diagnostics.Process]$TunnelProcess,
        [string]$Label = 'HTTPS',
        [int]$TotalTimeoutSec = 60,
        [int]$RequestTimeoutSec = 15,
        [switch]$CheckRateLimit
    )
    $probeTimer = [Diagnostics.Stopwatch]::StartNew()
    $lastProbeError = $null
    while ($probeTimer.Elapsed.TotalSeconds -lt $TotalTimeoutSec) {
        if ($GatewayProcess.HasExited -or $TunnelProcess.HasExited) {
            throw "A gateway/tunnel process exited during $Label verification."
        }
        $remainingSec = [int][Math]::Ceiling($TotalTimeoutSec - $probeTimer.Elapsed.TotalSeconds)
        $perRequestSec = [Math]::Max(1, [Math]::Min($RequestTimeoutSec, $remainingSec))
        try {
            $reply = Invoke-RestMethod -Uri $Endpoint -Method Post -ContentType 'application/json' `
                -Headers @{ Accept = 'application/json, text/event-stream' } -Body $Body -TimeoutSec $perRequestSec
            if ($reply.jsonrpc -eq '2.0' -and $reply.id -eq 1 -and
                $reply.result.protocolVersion -eq '2025-11-25') {
                return
            }
            $lastProbeError = 'unexpected MCP initialize response payload'
        } catch {
            $lastProbeError = Format-RedactedProbeError $_.Exception.Message @($Endpoint, $SecretKey)
        }
        Start-Sleep -Milliseconds 250
    }
    if ($CheckRateLimit) {
        $tail = Read-TunnelLog
        if ($tail -match 'status 429') {
            throw 'Cloudflare refused to provision a Quick Tunnel (HTTP 429 rate limit). Wait before retrying; repeated restarts consume the quota. No usable URL was saved.'
        }
    }
    $detail = if ([string]::IsNullOrWhiteSpace($lastProbeError)) { 'unknown error' } else { $lastProbeError }
    $labelPrefix = if ($Label -eq 'HTTPS') { 'Public HTTPS MCP' } else { "Public HTTPS $Label MCP" }
    $savedHint = if ($Label -eq 'HTTPS') { 'no usable URL was saved.' } else { 'no usable lead URL was saved.' }
    throw "$labelPrefix initialize did not pass within $TotalTimeoutSec seconds (last error: $detail). Private endpoint redacted; $savedHint"
}

function Save-ProcessState {
    param(
        [string]$Role,
        [System.Diagnostics.Process]$Process,
        [string]$Provider = '',
        [string]$Domain = ''
    )
    $Process.Refresh()
    $entry = [ordered]@{
        Id = $Process.Id
        Executable = $Process.Path
        StartTimeUtcTicks = $Process.StartTime.ToUniversalTime().Ticks
    }
    if (-not [string]::IsNullOrWhiteSpace($Provider)) {$entry['Provider'] = $Provider}
    if (-not [string]::IsNullOrWhiteSpace($Domain)) {$entry['Domain'] = $Domain}
    $state[$Role] = $entry
    $temporary = "$stateFile.tmp"
    [IO.File]::WriteAllText($temporary, ($state | ConvertTo-Json -Depth 4), $utf8)
    Move-Item -LiteralPath $temporary -Destination $stateFile -Force
}

function Get-GatewayReadinessError {
    param($Health, [bool]$Shell, [bool]$Delegate, [bool]$WebLead)
    if ($null -eq $Health -or $Health.status -ne 'ok') { return 'status is not ok' }

    foreach ($capability in @{
        shell_exec = $Shell
        delegate = $Delegate
        web_lead = $WebLead
    }.GetEnumerator()) {
        $property = $Health.PSObject.Properties[$capability.Key]
        if ($null -eq $property -or $property.Value -isnot [bool] -or $property.Value -ne $capability.Value) {
            return "capability $($capability.Key) differs from requested value $($capability.Value)"
        }
    }
    $image = $Health.PSObject.Properties['read_image']
    $names = $Health.PSObject.Properties['tool_names']
    if ($null -eq $image -or $image.Value -isnot [bool]) { return 'missing read_image capability' }

    $required = @('workspace_snapshot', 'code_outline', 'code_search', 'code_context', 'batch_read', 'safe_patch', 'git_diff', 'scoped_exec', 'rollback_last')
    if ($Shell) { $required += 'shell_exec' }
    if ($Delegate) { $required += @('get_pending_task', 'report_task_done', 'batch_submit', 'batch_status', 'batch_wait', 'batch_cancel', 'batch_list', 'workspace_switch', 'batch_concurrency_advice') }
    if ($image.Value) { $required += 'read_image' }
    if ($null -eq $names) { return 'missing tool_names; rebuild or update the gateway binary' }
    $missing = @($required | Where-Object { $names.Value -cnotcontains $_ })
    if ($missing.Count -gt 0) { return "missing required tools: $($missing -join ', ')" }
}

function Get-PrivateKey {
    param([string]$Path = $keyFile, [string]$Label = 'secret.key')
    $value = [IO.File]::ReadAllText($Path).TrimEnd([char[]]"`r`n")
    if ($value -cnotmatch '^[A-Za-z0-9_-]{43}$') { throw "$Label is not a valid 256-bit base64url key." }
    $bytes = [Convert]::FromBase64String($value.Replace('-', '+').Replace('_', '/') + '=')
    $canonical = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    if ($bytes.Length -ne 32 -or $canonical -cne $value) { throw "$Label is not canonical base64url." }
    return $value
}

function Read-LogSafe {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        $reader = New-Object IO.StreamReader($stream)
        try { return $reader.ReadToEnd() }
        finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

function Read-TunnelLog {
    $outText = Read-LogSafe $tunnelLog
    $errText = Read-LogSafe $tunnelStderrLog
    if ([string]::IsNullOrEmpty($errText)) { return $outText }
    if ([string]::IsNullOrEmpty($outText)) { return $errText }
    return ($outText + "`n" + $errText)
}

function Get-TailLines {
    param([string]$Text, [int]$Count = 12)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $lines = @($Text -split '\r?\n' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($lines.Count -le $Count) { return ($lines -join "`n") }
    return (($lines[($lines.Count - $Count)..($lines.Count - 1)]) -join "`n")
}

function Find-TunnelBinary {
    param([string]$Name)
    $portable = Join-Path $repoRoot "$Name.exe"
    if (Test-Path -LiteralPath $portable -PathType Leaf) { return $portable }
    $cmd = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $cmd) { return $cmd.Source }
    return $null
}

function Validate-NgrokDomain {
    param([string]$Domain)
    if ([string]::IsNullOrWhiteSpace($Domain)) { return $null }
    if ($Domain -match '[\s\x00-\x1F\x7F]') { throw 'Invalid -NgrokDomain: whitespace and control characters are not allowed.' }
    if ($Domain.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
        $hostPart = $Domain.Substring(8)
        if ([string]::IsNullOrWhiteSpace($hostPart) -or $hostPart -match '[/?#@\\]') { throw "Invalid -NgrokDomain '$Domain': expected 'https://<domain>' without path or query." }
        return @{ Flag = "--url=$Domain"; Value = $Domain }
    }
    if ($Domain -match '[/?#@\\:]') { throw "Invalid -NgrokDomain '$Domain': pass a bare domain (e.g. my-app.ngrok-free.app) or https://<domain>." }
    return @{ Flag = "--domain=$Domain"; Value = $Domain }
}

try {
    try { $locked = $mutex.WaitOne(1000) }
    catch [System.Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Another gateway operation is running. Try again when it finishes.' }

    if ([string]::IsNullOrWhiteSpace($Workspace)) {
        throw 'Specify -Workspace <path> or set $env:GEMINI_MCP_WORKSPACE. Example: .\scripts\start.ps1 -Workspace "D:\path\to\your\project"'
    }
    if (-not (Test-Path -LiteralPath $Workspace -PathType Container)) {
        throw "Workspace directory does not exist: $Workspace"
    }
    $resolvedWorkspace = (Resolve-Path -LiteralPath $Workspace -ErrorAction Stop).ProviderPath
    # Prefer the source build output, then fall back to the portable layout
    # (gemlatch.exe next to this script's parent folder).
    if (Test-Path -LiteralPath $sourceBuildExe -PathType Leaf) {
        $gatewayExe = $sourceBuildExe
    } elseif (Test-Path -LiteralPath $portableExe -PathType Leaf) {
        $gatewayExe = $portableExe
    } else {
        throw ("Could not find the gemlatch executable. Looked for:`n" +
            "  - $sourceBuildExe (source build)`n" +
            "  - $portableExe (portable / unzipped release)`n" +
            "Build it with: cargo build --release`n" +
            "Or download a prebuilt release from https://github.com/DicSeek/gemlatch/releases/latest and unzip it here.")
    }
    if ($EnableWebLead -and -not $EnableDelegate) {
        throw '--enable-web-lead requires --enable-delegate'
    }
    if (-not (Test-Path -LiteralPath $repoAllowlist -PathType Leaf)) {
        throw "Missing allowlist.toml in repository root: $repoAllowlist"
    }

    if ([string]::IsNullOrWhiteSpace($NgrokDomain) -and (Test-Path -LiteralPath $ngrokDomainFile -PathType Leaf)) {
        $savedDomain = ([IO.File]::ReadAllText($ngrokDomainFile)).Trim()
        if (-not [string]::IsNullOrWhiteSpace($savedDomain)) {
            $NgrokDomain = $savedDomain
        }
    }
    $ngrokSpec = Validate-NgrokDomain $NgrokDomain
    $resolvedTunnel = $Tunnel
    $ngrokExe = Find-TunnelBinary 'ngrok'
    $cloudflaredExe = Find-TunnelBinary 'cloudflared'
    if ($resolvedTunnel -eq 'auto') {
        if ($null -ne $ngrokExe) { $resolvedTunnel = 'ngrok' }
        elseif ($null -ne $cloudflaredExe) { $resolvedTunnel = 'cloudflared' }
        else {
            throw ("Neither ngrok nor cloudflared was found in PATH or $repoRoot.`n" +
                "Choose one of two setup paths:`n" +
                "  - Quick 30s tryout (no signup): winget install Cloudflare.cloudflared`n" +
                "  - Long-term static URL (recommended): winget install Ngrok.Ngrok, then run 'ngrok config add-authtoken <your-token>' (free accounts include 1 permanent static domain; pass -NgrokDomain <domain> once and it is saved automatically).")
        }
    }
    if ($resolvedTunnel -eq 'ngrok') {
        if ($null -eq $ngrokExe) {
            throw ("ngrok was not found in PATH or the GemLatch root folder ($repoRoot).`n" +
                "Install it with: winget install Ngrok.Ngrok`n" +
                "Then configure your token: ngrok config add-authtoken <your-token>`n" +
                "Or place ngrok.exe in the GemLatch root folder and retry.")
        }
    } else {
        if ($null -eq $cloudflaredExe) {
            throw ("cloudflared was not found in PATH or the GemLatch root folder ($repoRoot).`n" +
                "On Windows, install it with: winget install Cloudflare.cloudflared`n" +
                "Or place cloudflared.exe in the GemLatch root folder and retry.")
        }
        if ((Test-Path "$env:USERPROFILE\.cloudflared\config.yml") -or (Test-Path "$env:USERPROFILE\.cloudflared\config.yaml")) {
            throw 'Quick Tunnel conflicts with a user .cloudflared/config.yml or config.yaml. Do not delete it; use a Named Tunnel or move it explicitly.'
        }
    }

    New-Item -ItemType Directory -Path $runtimeDir -Force | Out-Null
    if ($PSBoundParameters.ContainsKey('NgrokDomain') -and $null -ne $ngrokSpec) {
        $cleanDomain = $NgrokDomain.Trim()
        [IO.File]::WriteAllText($ngrokDomainFile, "$cleanDomain`r`n", $utf8)
        Write-Host "Saved static ngrok domain ($cleanDomain) to $ngrokDomainFile for future start.bat / start-delegate.bat runs." -ForegroundColor Cyan
    }
    $previousKey = if (Test-Path -LiteralPath $keyFile -PathType Leaf) { Get-PrivateKey } else { $null }
    $previousLeadKey = if (($EnableWebLead -or $RotateLeadKey) -and (Test-Path -LiteralPath $leadKeyFile -PathType Leaf)) { Get-PrivateKey -Path $leadKeyFile -Label 'lead.key' } else { $null }

    # Stop only this gateway/tunnel pair, never unrelated processes.
    & (Join-Path $PSScriptRoot 'stop.ps1') -Port $Port
    $cleanupNeeded = $true

    # Never load allowlist.toml from inside the sandboxed workspace itself.
    $resolvedRepoRoot = (Resolve-Path -LiteralPath $repoRoot).ProviderPath.TrimEnd('\')
    $workspacePrefix = $resolvedWorkspace.TrimEnd('\') + '\'
    $allowlistArg = $repoAllowlist
    if ($resolvedRepoRoot -ieq $resolvedWorkspace.TrimEnd('\') -or $repoAllowlist.StartsWith($workspacePrefix, [StringComparison]::OrdinalIgnoreCase)) {
        # Copy allowlist.toml to $env:TEMP so it stays strictly outside --root.
        $runtimeAllowlist = Join-Path $env:TEMP 'gemlatch-allowlist.toml'
        Copy-Item -LiteralPath $repoAllowlist -Destination $runtimeAllowlist -Force
        $allowlistArg = $runtimeAllowlist
    }

    [IO.File]::WriteAllText($lastWorkspaceFile, "$resolvedWorkspace`r`n", $utf8)
    $arguments = @(
        '--root', ('"{0}"' -f $resolvedWorkspace),
        '--host', '127.0.0.1',
        '--port', "$Port",
        '--allowlist', ('"{0}"' -f $allowlistArg),
        '--key-file', ('"{0}"' -f $keyFile)
    )
    if ($EnableShellExec) { $arguments += '--enable-shell-exec' }
    if ($EnableDelegate) { $arguments += '--enable-delegate' }
    if ($EnableWebLead) {
        $arguments += '--enable-web-lead'
    }
    if ($EnableWebLead -or $RotateLeadKey) {
        $arguments += @('--lead-key-file', ('"{0}"' -f $leadKeyFile))
        if ($RotateLeadKey) { $arguments += '--rotate-lead-key' }
    }
    if ($PSBoundParameters.ContainsKey('MaxGlobalWorkers')) {
        $arguments += @('--max-global-workers', "$MaxGlobalWorkers")
    }
    if ($RotateKey) { $arguments += '--rotate-key' }

    # Both programs log to stderr. Keep stdout separate because Start-Process cannot merge them.
    $gatewayProcess = Start-Process -FilePath $gatewayExe -ArgumentList $arguments -WorkingDirectory $repoRoot `
        -WindowStyle Hidden -RedirectStandardError $gatewayLog `
        -RedirectStandardOutput (Join-Path $runtimeDir 'gateway.stdout.log') -PassThru
    Save-ProcessState 'Gateway' $gatewayProcess

    $timer = [Diagnostics.Stopwatch]::StartNew()
    $ready = $false
    $readinessError = 'no health response'
    while ($timer.Elapsed.TotalSeconds -lt 5) {
        if ($gatewayProcess.HasExited) { throw "Gateway exited early. See $gatewayLog" }
        try {
            $health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 1 -Proxy $null
            $readinessError = Get-GatewayReadinessError $health ([bool]$EnableShellExec) ([bool]$EnableDelegate) ([bool]$EnableWebLead)
            if ($null -eq $readinessError) {
                $ready = $true
                break
            }
        } catch { $readinessError = $_.Exception.Message }
        Start-Sleep -Milliseconds 100
    }
    if (-not $ready) { throw "Gateway health was not ready within 5 seconds: $readinessError. See $gatewayLog" }
    $key = Get-PrivateKey
    if ($RotateKey -and $null -ne $previousKey -and $key -ceq $previousKey) { throw 'Key rotation did not change the key.' }
    $leadKey = $null
    if ($EnableWebLead -or $RotateLeadKey) {
        $leadKey = Get-PrivateKey -Path $leadKeyFile -Label 'lead.key'
        if ($leadKey -ceq $key) { throw 'lead.key must be distinct from secret.key.' }
        if ($RotateLeadKey -and $null -ne $previousLeadKey -and $leadKey -ceq $previousLeadKey) { throw 'Lead key rotation did not change lead.key.' }
    }
    Write-Host "Gateway ready on 127.0.0.1:$Port (PID $($gatewayProcess.Id))." -ForegroundColor Green

    $origin = $null
    if ($resolvedTunnel -eq 'ngrok') {
        $existingApi = $null
        try { $existingApi = Invoke-RestMethod -Uri 'http://127.0.0.1:4040/api/tunnels' -TimeoutSec 1 -Proxy $null } catch { }
        if ($null -ne $existingApi) { throw 'Port 4040 is already serving an ngrok local API. Stop the other ngrok instance before running start.ps1, or pass -Tunnel cloudflared.' }
        $ngrokArgs = @('http', "127.0.0.1:$Port", '--log=stdout', '--log-format=logfmt')
        if ($null -ne $ngrokSpec) { $ngrokArgs += $ngrokSpec.Flag }
        $domainVal = if ($null -ne $ngrokSpec) { $ngrokSpec.Value } else { '' }
        $tunnelProcess = Start-Process -FilePath $ngrokExe -ArgumentList $ngrokArgs -WorkingDirectory $repoRoot -WindowStyle Hidden -RedirectStandardOutput $tunnelLog -RedirectStandardError $tunnelStderrLog -PassThru
        Save-ProcessState 'Tunnel' $tunnelProcess 'ngrok' $domainVal
        $timer.Restart()
        while ($timer.Elapsed.TotalSeconds -lt 15) {
            if ($gatewayProcess.HasExited) { throw "Gateway stopped while starting ngrok. See $gatewayLog" }
            if ($tunnelProcess.HasExited) {
                $tail = Get-TailLines (Read-TunnelLog)
                $hint = ''
                if ($tail -match 'ERR_NGROK_4018|authtoken') { $hint = ' Run: ngrok config add-authtoken <your-token> (or pass -Tunnel cloudflared to use cloudflared instead).' }
                elseif ($tail -match 'ERR_NGROK_3200|ERR_NGROK_15013|domain') { $hint = ' Verify -NgrokDomain in your ngrok dashboard.' }
                elseif ($tail -match '4040|address already in use') { $hint = ' Port 4040 is in use by another ngrok process (or pass -Tunnel cloudflared).' }
                else { $hint = ' Check your ngrok setup (e.g. ngrok config add-authtoken <your-token>) or pass -Tunnel cloudflared.' }
                throw "ngrok exited early.$hint`nTunnel log tail:`n$tail"
            }
            try {
                $resp = Invoke-RestMethod -Uri 'http://127.0.0.1:4040/api/tunnels' -TimeoutSec 2 -Proxy $null
                if ($null -ne $resp -and $null -ne $resp.tunnels) {
                    $hit = @($resp.tunnels | Where-Object {
                        $_.proto -eq 'https' -and [string]$_.public_url -match '^https://' -and
                        ($null -eq $_.config -or [string]::IsNullOrWhiteSpace([string]$_.config.addr) -or [string]$_.config.addr -match "(?:127\.0\.0\.1|localhost):$Port/?$")
                    })
                    if ($hit.Count -gt 0) { $origin = ([string]$hit[0].public_url).TrimEnd('/'); break }
                }
            } catch { }
            Start-Sleep -Milliseconds 200
        }
        if ([string]::IsNullOrWhiteSpace($origin)) {
            $tail = Get-TailLines (Read-TunnelLog)
            throw "ngrok did not expose an HTTPS tunnel on 127.0.0.1:4040/api/tunnels within 15 seconds. Check your ngrok setup (e.g. ngrok config add-authtoken <your-token>) or pass -Tunnel cloudflared.`nTunnel log tail:`n$tail"
        }
        $gatewayProcess.Refresh(); $tunnelProcess.Refresh()
        if ($gatewayProcess.HasExited -or $tunnelProcess.HasExited) { throw 'A gateway/tunnel process exited before startup completed.' }
        Write-Host "ngrok tunnel ready ($origin)." -ForegroundColor Green
    } else {
        $tunnelProcess = Start-Process -FilePath $cloudflaredExe -ArgumentList @('tunnel', '--url', "http://127.0.0.1:$Port", '--no-autoupdate', '--protocol', $TunnelProtocol) -WorkingDirectory $repoRoot -WindowStyle Hidden -RedirectStandardError $tunnelLog -RedirectStandardOutput (Join-Path $runtimeDir 'tunnel.stdout.log') -PassThru
        Save-ProcessState 'Tunnel' $tunnelProcess 'cloudflared'
        $timer.Restart()
        while ($timer.Elapsed.TotalSeconds -lt 15) {
            if ($gatewayProcess.HasExited) { throw "Gateway stopped while starting the tunnel. See $gatewayLog" }
            if ($tunnelProcess.HasExited) { throw "cloudflared exited early. See $tunnelLog" }
            if (Test-Path -LiteralPath $tunnelLog) {
                $text = Read-TunnelLog
                if ($text -match 'status 429') { throw 'Cloudflare refused to provision a Quick Tunnel (HTTP 429 rate limit). Wait before retrying; repeated restarts consume the quota. No usable URL was saved.' }
                $match = [regex]::Match($text, 'https://[a-z0-9]+(?:-[a-z0-9]+)*\.trycloudflare\.com\b')
                if ($match.Success) { $origin = $match.Value; break }
            }
            Start-Sleep -Milliseconds 150
        }
        if ([string]::IsNullOrWhiteSpace($origin)) { throw "No Quick Tunnel URL was allocated within 15 seconds. See $tunnelLog" }
        $gatewayProcess.Refresh(); $tunnelProcess.Refresh()
        if ($gatewayProcess.HasExited -or $tunnelProcess.HasExited) { throw 'A gateway/tunnel process exited before startup completed.' }
        $timer.Restart(); $connected = $false; $precheckHardFail = $false
        while ($timer.Elapsed.TotalSeconds -lt 30) {
            if ($gatewayProcess.HasExited -or $tunnelProcess.HasExited) { throw 'A gateway/tunnel process exited before edge registration. See .runtime/tunnel.log and .runtime/gateway.log.' }
            $text = Read-TunnelLog
            if ($text -match 'precheck complete hard_fail=true') { $precheckHardFail = $true }
            if ($text -match 'Registered tunnel connection') { $connected = $true; break }
            Start-Sleep -Milliseconds 200
        }
        if (-not $connected) { throw "Cloudflare edge did not register within 30 seconds (protocol=$TunnelProtocol). Check outbound port 7844 and $tunnelLog. No usable URL was saved." }
        if ($precheckHardFail) {
            if (-not $AllowPartialPrecheck) { throw 'Cloudflare precheck reported hard_fail and partial-precheck override is off. No usable URL was saved. See .runtime/tunnel.log.' }
            Write-Warning 'Cloudflare precheck reported hard_fail for a region, but an edge connection registered; verifying public HTTPS next.'
        }
        Write-Host "Cloudflare edge connection registered (protocol=$TunnelProtocol)." -ForegroundColor Green
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    # Probe the actual HTTPS MCP endpoint without logging its secret.
    $endpoint = "$origin/mcp/$key"
    $initialize = @{
        jsonrpc = '2.0'; id = 1; method = 'initialize'
        params = @{
            protocolVersion = '2025-11-25'; capabilities = @{}
            clientInfo = @{ name = 'mcp-connectivity-check'; version = '1.0' }
        }
    } | ConvertTo-Json -Depth 5 -Compress
    Wait-PublicMcpReady -Endpoint $endpoint -Body $initialize -SecretKey $key `
        -GatewayProcess $gatewayProcess -TunnelProcess $tunnelProcess `
        -Label 'HTTPS' -TotalTimeoutSec 60 -RequestTimeoutSec 15 -CheckRateLimit
    Write-Host 'Public HTTPS MCP initialize -> 200; negotiated 2025-11-25.' -ForegroundColor Green

    $temporary = "$urlFile.tmp"
    [IO.File]::WriteAllText($temporary, "$endpoint`r`n", $utf8)
    Move-Item -LiteralPath $temporary -Destination $urlFile -Force
    $leadEndpoint = $null
    if ($EnableWebLead) {
        $leadEndpoint = "$origin/mcp/lead/$leadKey"
        Wait-PublicMcpReady -Endpoint $leadEndpoint -Body $initialize -SecretKey $leadKey `
            -GatewayProcess $gatewayProcess -TunnelProcess $tunnelProcess `
            -Label 'Web Lead' -TotalTimeoutSec 60 -RequestTimeoutSec 15
        Write-Host 'Public HTTPS Web Lead MCP initialize -> 200; negotiated 2025-11-25.' -ForegroundColor Green
        $leadTemp = "$leadUrlFile.tmp"
        [IO.File]::WriteAllText($leadTemp, "$leadEndpoint`r`n", $utf8)
        Move-Item -LiteralPath $leadTemp -Destination $leadUrlFile -Force
    } elseif (Test-Path -LiteralPath $leadUrlFile -PathType Leaf) {
        Remove-Item -LiteralPath $leadUrlFile -Force
    }
    Write-Host ''
    Write-Host '=== Private MCP endpoints (treat complete URLs as passwords) ===' -ForegroundColor Cyan
    if ($RedactUrl) { Write-Host "Worker MCP URL: $origin/mcp/<redacted>" -ForegroundColor Yellow }
    else { Write-Host "Worker MCP URL: $endpoint" -ForegroundColor Yellow }
    Write-Host "Saved locally: $urlFile"
    try {
        Set-Clipboard -Value $endpoint -ErrorAction Stop
        Write-Host 'Worker MCP URL copied to the Windows clipboard.' -ForegroundColor Green
    } catch {
        Write-Warning "Clipboard unavailable. The complete Worker endpoint is saved in $urlFile."
    }
    if ($EnableWebLead) {
        if ($RedactUrl) { Write-Host "Web Lead MCP URL: $origin/mcp/lead/<redacted>" -ForegroundColor Yellow }
        else { Write-Host "Web Lead MCP URL: $leadEndpoint" -ForegroundColor Yellow }
        Write-Host "Saved locally: $leadUrlFile"
    }
    Write-Host "$resolvedTunnel PID: $($tunnelProcess.Id). Public HTTPS MCP handshake verified."
    if ($resolvedTunnel -eq 'cloudflared') { Write-Host 'Quick Tunnel URLs change after restart; use -Tunnel ngrok or a Cloudflare Named Tunnel for a fixed URL.' } elseif ($null -eq $ngrokSpec) { Write-Host 'Tip: free ngrok accounts include 1 permanent static domain. Pass -NgrokDomain <your-domain> once to save it to .runtime\ngrok-domain.txt so restarts reuse the same URL without updating Gemini Web.' }
} catch {
    if ($cleanupNeeded) {
        foreach ($child in @($tunnelProcess, $gatewayProcess)) {
            if ($null -ne $child -and -not $child.HasExited) {
                Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue
                [void]$child.WaitForExit(5000)
            }
        }
        try { & (Join-Path $PSScriptRoot 'stop.ps1') -Port $Port }
        catch { Write-Warning 'Automatic cleanup was incomplete; run .\scripts\stop.ps1 before retrying.' }
    }
    throw
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
