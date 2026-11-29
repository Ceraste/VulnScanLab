<#
.SYNOPSIS
    停止 VulnScanLab 本地服务并释放端口。

.DESCRIPTION
    只终止属于本项目的进程，避免误杀机器上其它占用同端口的程序。

    归属判定会沿父进程链向上查找：venv 的 python.exe 会派生一个「裸」python 子进程，
    真正的监听套接字在子进程上，而项目路径只出现在父进程命令行里，
    因此不能只用监听进程自身的命令行做判断。

.PARAMETER Ports
    需要释放的端口，默认 5000,8010。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\stop_all.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\stop_all.ps1 -Ports 5000,8010,8020
#>
[CmdletBinding()]
param(
    [int[]]$Ports = @(5000, 8010)
)

$ErrorActionPreference = 'SilentlyContinue'
$ProjectTag = 'vuln-system'
$stopped = @()
$skipped = @()

function Get-ProcInfo([int]$procId) {
    Get-CimInstance Win32_Process -Filter "ProcessId=$procId"
}

# 判断进程是否属于本项目：自身或任一祖先进程的命令行包含项目目录标记
function Test-BelongsToProject([int]$procId) {
    $cur = $procId
    for ($i = 0; $i -lt 6 -and $cur -gt 0; $i++) {
        $info = Get-ProcInfo $cur
        if (-not $info) { break }
        if ($info.CommandLine -like "*$ProjectTag*") { return $true }
        if ($info.ExecutablePath -like "*$ProjectTag*") { return $true }
        $cur = [int]$info.ParentProcessId
    }
    return $false
}

function Stop-Tree([int]$procId, [string]$reason) {
    foreach ($child in (Get-CimInstance Win32_Process -Filter "ParentProcessId=$procId")) {
        Stop-Tree -procId $child.ProcessId -reason $reason
    }
    $info = Get-ProcInfo $procId
    if (-not $info) { return }
    Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 120
    $script:stopped += [pscustomobject]@{
        PID     = $procId
        Reason  = $reason
        Command = ($info.CommandLine -replace '\s+', ' ')
    }
    Write-Host ("  [stop] PID {0}  {1}" -f $procId, $reason)
}

# ---------------------------------------------------------------- 1) 按端口
Write-Host "== 释放端口: $($Ports -join ', ')"
foreach ($port in $Ports) {
    $listeners = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if (-not $listeners) {
        Write-Host "  [ok]  端口 $port 空闲"
        continue
    }
    foreach ($conn in $listeners) {
        $procId = [int]$conn.OwningProcess
        $info = Get-ProcInfo $procId
        if (-not $info) { continue }
        if (Test-BelongsToProject $procId) {
            Stop-Tree -procId $procId -reason "端口 $port"
        } else {
            $script:skipped += [pscustomobject]@{
                PID = $procId; Port = $port
                Command = ($info.CommandLine -replace '\s+', ' ')
            }
            Write-Warning ("  [skip] 端口 {0} 被其它程序占用（PID {1}），未处理" -f $port, $procId)
        }
    }
}

# ---------------------------------------------------------------- 2) Worker（无端口）
Write-Host "== 停止 Worker"
$workers = @()
foreach ($p in (Get-CimInstance Win32_Process -Filter "Name='python.exe'")) {
    if ($p.CommandLine -like '*app.worker*' -and (Test-BelongsToProject ([int]$p.ProcessId))) {
        $workers += $p
    }
}
if ($workers.Count -eq 0) {
    Write-Host "  [ok]  没有运行中的 Worker"
} else {
    foreach ($w in $workers) { Stop-Tree -procId ([int]$w.ProcessId) -reason "worker" }
}

# ---------------------------------------------------------------- 3) 复查端口
Write-Host "== 复查端口"
$deadline = (Get-Date).AddSeconds(10)
$pending = @()
do {
    $pending = @()
    foreach ($port in $Ports) {
        if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
            $pending += $port
        }
    }
    if ($pending.Count -gt 0) { Start-Sleep -Milliseconds 500 }
} while ($pending.Count -gt 0 -and (Get-Date) -lt $deadline)

foreach ($port in $Ports) {
    if ($pending -contains $port) {
        Write-Warning "  [warn] 端口 $port 仍被占用（可能属于其它程序）"
    } else {
        Write-Host "  [ok]  端口 $port 已释放"
    }
}

# ---------------------------------------------------------------- 汇总
Write-Host ""
if ($stopped.Count -eq 0) {
    Write-Host "没有需要停止的本项目进程。"
} else {
    Write-Host ("已停止 {0} 个进程：" -f $stopped.Count)
    foreach ($s in $stopped) {
        Write-Host ("  - PID {0,-6} {1,-10} {2}" -f $s.PID, $s.Reason, $s.Command)
    }
}
if ($skipped.Count -gt 0) {
    Write-Host ("另有 {0} 个同端口进程属于其它程序，未处理：" -f $skipped.Count)
    foreach ($s in $skipped) {
        Write-Host ("  - PID {0,-6} 端口 {1,-6} {2}" -f $s.PID, $s.Port, $s.Command)
    }
}

if ($pending.Count -gt 0) { exit 1 } else { exit 0 }
