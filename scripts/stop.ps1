#requires -Version 5.1
[CmdletBinding()]
param(
    [int]$Port = 3006
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$runtimeDir = Join-Path $repoRoot '.runtime'
$stateFile = Join-Path $runtimeDir 'processes.json'
$urlFile = Join-Path $runtimeDir 'current-mcp-url.txt'
$gatewayExe = Join-Path $repoRoot 'target\release\gemlatch.exe'
$portableExe = Join-Path $repoRoot 'gemlatch.exe'
$mutex = New-Object System.Threading.Mutex($false, 'Local\GemLatchGateway')
$locked = $false

function Stop-OwnedProcess {
    param([System.Diagnostics.Process]$Process)
    if ($null -eq $Process -or $Process.HasExited) { return }
    $processId = $Process.Id
    Stop-Process -Id $processId -Force -ErrorAction Stop
    if (-not $Process.WaitForExit(5000)) {
        throw "Process $processId did not stop within 5 seconds."
    }
    Write-Host "Stopped managed process $processId."
}

try {
    try { $locked = $mutex.WaitOne(1000) }
    catch [System.Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Another gateway operation is running. Try again when it finishes.' }

    # Check executable AND creation time so a recycled PID cannot kill an unrelated process.
    if (Test-Path -LiteralPath $stateFile -PathType Leaf) {
        try { $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json }
        catch { throw "Cannot read process state; inspect $stateFile before retrying." }
        foreach ($property in $state.PSObject.Properties) {
            if ($property.Name -notin @('Gateway', 'Tunnel')) { continue }
            $record = $property.Value
            if ($null -eq $record -or -not ($record -is [pscustomobject])) { continue }
            if (-not $record.PSObject.Properties['Id'] -or -not $record.PSObject.Properties['Executable'] -or -not $record.PSObject.Properties['StartTimeUtcTicks']) { continue }
            $process = Get-Process -Id ([int]$record.Id) -ErrorAction SilentlyContinue
            if ($null -eq $process) { continue }
            $expectedName = if ($property.Name -eq 'Gateway') {
                'gemlatch'
            } elseif ($record.PSObject.Properties['Provider'] -and ($record.Provider -in @('cloudflared', 'ngrok'))) {
                [string]$record.Provider
            } else {
                $baseName = [IO.Path]::GetFileNameWithoutExtension([string]$record.Executable)
                if ($baseName -in @('cloudflared', 'ngrok')) { $baseName } else { 'cloudflared' }
            }
            if ($process.ProcessName -ne $expectedName) { continue }
            if ($process.Path -ine [string]$record.Executable) { continue }
            if ($process.StartTime.ToUniversalTime().Ticks -ne [long]$record.StartTimeUtcTicks) { continue }
            Stop-OwnedProcess $process
        }
    }

    # Recover only when the state file is gone (a lost ledger), and only for a Quick
    # Tunnel start.ps1 itself would have launched. With a state file present we stop
    # exactly the recorded processes above and never touch a tunnel the user started.
    if (-not (Test-Path -LiteralPath $stateFile -PathType Leaf)) {
        $tunnels = @(Get-CimInstance Win32_Process -Filter "Name = 'cloudflared.exe'")
        foreach ($tunnel in $tunnels) {
            if ($tunnel.CommandLine -match '(?i)(?:^|\s)tunnel(?:\s|$)' -and
                $tunnel.CommandLine -match ("(?i)(?:^|\s)--url(?:\s+|=)`"?http://127\.0\.0\.1:$Port/?`"?(?=\s|$)")) {
                $process = Get-Process -Id $tunnel.ProcessId -ErrorAction SilentlyContinue
                if ($null -ne $process -and $process.ProcessName -eq 'cloudflared' -and
                    $process.Path -ieq $tunnel.ExecutablePath -and
                    [Math]::Abs(($process.StartTime.ToUniversalTime() - $tunnel.CreationDate.ToUniversalTime()).TotalMilliseconds) -lt 1) {
                    Stop-OwnedProcess $process
                }
            }
        }
        $ngrokTunnels = @(Get-CimInstance Win32_Process -Filter "Name = 'ngrok.exe'")
        foreach ($tunnel in $ngrokTunnels) {
            if ($tunnel.CommandLine -match '(?i)(?:^|\s)http(?:\s|$)' -and
                $tunnel.CommandLine -match ("(?i)(?:127\.0\.0\.1|localhost):$Port(?:\s|$)")) {
                $process = Get-Process -Id $tunnel.ProcessId -ErrorAction SilentlyContinue
                if ($null -ne $process -and $process.ProcessName -eq 'ngrok' -and
                    $process.Path -ieq $tunnel.ExecutablePath -and
                    [Math]::Abs(($process.StartTime.ToUniversalTime() - $tunnel.CreationDate.ToUniversalTime()).TotalMilliseconds) -lt 1) {
                    Stop-OwnedProcess $process
                }
            }
        }
    }

    $listeners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    foreach ($ownerId in @($listeners | Select-Object -ExpandProperty OwningProcess -Unique)) {
        $process = Get-Process -Id $ownerId -ErrorAction SilentlyContinue
        if ($null -eq $process) { continue }
        if ($process.ProcessName -eq 'gemlatch' -and ($process.Path -ieq $gatewayExe -or $process.Path -ieq $portableExe)) {
            Stop-OwnedProcess $process
        } else {
            throw "Port $Port is held by unrelated process $ownerId ($($process.ProcessName)); it was NOT stopped."
        }
    }
    $remaining = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    if ($remaining.Count -gt 0) { throw "Port $Port is still listening; stop was not complete." }

    if (Test-Path -LiteralPath $urlFile) { Remove-Item -LiteralPath $urlFile -Force }
    if (Test-Path -LiteralPath $stateFile) { Remove-Item -LiteralPath $stateFile -Force }
    Write-Host 'Gateway and tunnel stopped. Saved endpoint removed; secret.key retained.' -ForegroundColor Green
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
