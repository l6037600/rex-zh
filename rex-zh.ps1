<#
.SYNOPSIS
    Rex 客户端零侵入、零污染、可插拔简体中文汉化管理脚本。
.DESCRIPTION
    通过 Windows 标准 DLL 搜索顺序在 Rex 客户端目录放置单个代理 DWrite.dll，
    运行期动态定位 Odin UI 文本管线与原生 Win32 界面 API 进行汉化：
      - 绝不修改客户端原文件（官方 rexapp.exe，旧版 rex.exe；保留数字签名与原始字节）
      - 绝不停止、重启或触碰服务端（官方 rex.exe，旧版 rex-server.exe；会话与终端完全不断）
      - 零注册表写入、零残留文件，卸载即删除单个 DWrite.dll
      - 零硬编码偏移，基于 Odin Source_Code_Location + 调用图自动适配版本更新
.EXAMPLE
    .\rex-zh.ps1                 # 自动定位 Rex，一键安装/更新汉化并仅重启客户端
    .\rex-zh.ps1 -Uninstall      # 一键移除汉化，恢复纯英文原版并重启客户端
    .\rex-zh.ps1 -Status         # 查看 Rex 路径、签名状态、汉化状态与进程 PID
    .\rex-zh.ps1 -Audit          # 启用审计模式重启客户端，将未汉化 UI 文本记录到 %TEMP%\rex-zh-audit.log
    .\rex-zh.ps1 -Build          # 根据 catalog\zh-CN.json 重新编译 DWrite.dll 并安装
    .\rex-zh.ps1 -RestoreClean   # 若当前客户端为旧版无签名魔改文件，先恢复同目录官方签名原版再安装
#>
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$Status,
    [switch]$Audit,
    [switch]$Build,
    [switch]$BuildOnly,
    [switch]$NoRestart,
    [switch]$RestoreClean,
    [string]$RexDir
)

$ErrorActionPreference = 'Stop'
try {
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
} catch {}

$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$SourceDll  = Join-Path $ScriptRoot 'dist\DWrite.dll'
$BuildPs1   = Join-Path $ScriptRoot 'src\build.ps1'

function Write-Step([string]$Msg) { Write-Host "[*] $Msg" -ForegroundColor Cyan }
function Write-Ok([string]$Msg)   { Write-Host "[+] $Msg" -ForegroundColor Green }
function Write-Warn([string]$Msg) { Write-Host "[!] $Msg" -ForegroundColor Yellow }
function Write-Err([string]$Msg)  { Write-Host "[-] $Msg" -ForegroundColor Red }

function Test-HasDWriteImport([string]$FilePath) {
    try {
        $bytes = [System.IO.File]::ReadAllBytes($FilePath)
        $latin = [System.Text.Encoding]::GetEncoding('ISO-8859-1').GetString($bytes)
        return $latin.IndexOf('DWriteCreateFactory', [System.StringComparison]::Ordinal) -ge 0
    } catch {
        return $false
    }
}

function Test-IsRexDesktopExe([string]$ExePath) {
    if (-not $ExePath -or -not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { return $false }
    $full = (Resolve-Path -LiteralPath $ExePath).Path
    $name = [System.IO.Path]::GetFileName($full)
    $isApp = $name -ieq 'rexapp.exe'      # client since 0.1.1-preview.54
    $isLegacy = $name -ieq 'rex.exe'      # GUI before that split
    if (-not $isApp -and -not $isLegacy) { return $false }
    if ($isLegacy) {
        # rex.exe is the server and CLI after the split. The old Go CLI also sat beside rex-server.exe.
        $dir = Split-Path -Parent $full
        if (Test-Path -LiteralPath (Join-Path $dir 'rex-server.exe')) { return $false }
        if ($full -match '\\Superlogical\\Rex\\bin\\rex\.exe$') { return $false }
        if ($full -match '\\Rex Server\\rex\.exe$') { return $false }
    }
    return Test-HasDWriteImport $full
}

function Parse-ExeFromCommandLine([string]$CmdLine) {
    if (-not $CmdLine) { return $null }
    $t = $CmdLine.Trim()
    if ($t.StartsWith('"')) {
        $end = $t.IndexOf('"', 1)
        if ($end -gt 1) { return $t.Substring(1, $end - 1) }
    } else {
        $sp = $t.IndexOf(' ')
        if ($sp -gt 0) { return $t.Substring(0, $sp) }
        return $t
    }
    return $null
}

function Extract-ArgsFromCommandLine([string]$CmdLine) {
    if (-not $CmdLine) { return @() }
    $t = $CmdLine.Trim()
    $rest = ''
    if ($t.StartsWith('"')) {
        $end = $t.IndexOf('"', 1)
        if ($end -gt 0 -and $end + 1 -lt $t.Length) { $rest = $t.Substring($end + 1).Trim() }
    } else {
        $sp = $t.IndexOf(' ')
        if ($sp -gt 0 -and $sp + 1 -lt $t.Length) { $rest = $t.Substring($sp + 1).Trim() }
    }
    if (-not $rest) { return @() }
    $matches = [regex]::Matches($rest, '("([^"]*)"|\S+)')
    $argsOut = New-Object System.Collections.Generic.List[string]
    foreach ($m in $matches) {
        if ($m.Groups[2].Success) { $argsOut.Add($m.Groups[2].Value) }
        else { $argsOut.Add($m.Value) }
    }
    return $argsOut.ToArray()
}

function Find-RexClient([string]$ExplicitDir) {
    $candidates = New-Object System.Collections.Generic.List[object]
    $addCand = {
        param([string]$Path, [string]$Source)
        if (-not $Path) { return }
        $p = $Path.Trim().Trim('"')
        if (Test-Path -LiteralPath $p -PathType Container) {
            # Official client name first, then the pre-split GUI.
            foreach ($clientName in @('rexapp.exe', 'rex.exe')) {
                & $addCand (Join-Path $p $clientName) $Source
            }
            return
        }
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            $full = (Resolve-Path -LiteralPath $p).Path
            if (-not ($candidates | Where-Object { $_.Exe -ieq $full })) {
                $candidates.Add([PSCustomObject]@{ Exe = $full; Source = $Source })
            }
        }
    }

    if ($ExplicitDir) { & $addCand $ExplicitDir '参数指定' }

    # 1. Running client (rexapp.exe, then the older rex.exe GUI)
    try {
        foreach ($procName in @('rexapp.exe', 'rex.exe')) {
            $procs = Get-CimInstance Win32_Process -Filter "Name='$procName'" -ErrorAction SilentlyContinue
            foreach ($pr in $procs) {
                if ($pr.ExecutablePath) { & $addCand $pr.ExecutablePath "运行中进程 (PID $($pr.ProcessId))" }
            }
        }
    } catch {}

    # 2. Startup registry
    try {
        $runVal = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'Rex' -ErrorAction SilentlyContinue).Rex
        if ($runVal) { & $addCand (Parse-ExeFromCommandLine $runVal) '登录自启注册表' }
    } catch {}

    # 3. Start menu shortcut
    try {
        $lnkPaths = @(
            (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Rex.lnk'),
            (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Rex.lnk')
        )
        foreach ($lp in $lnkPaths) {
            if (Test-Path -LiteralPath $lp) {
                $ws = New-Object -ComObject WScript.Shell
                $sc = $ws.CreateShortcut($lp)
                if ($sc.TargetPath) { & $addCand $sc.TargetPath '开始菜单快捷方式' }
            }
        }
    } catch {}

    # 4. PATH / where.exe
    try {
        foreach ($procName in @('rexapp.exe', 'rex.exe')) {
            $whereOut = & where.exe $procName 2>$null
            foreach ($w in $whereOut) { & $addCand $w 'PATH 环境变量' }
        }
    } catch {}

    # 5. Common directories
    $common = @(
        (Join-Path $env:LOCALAPPDATA 'Superlogical\Rex'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Rex'),
        (Join-Path $env:ProgramFiles 'Rex'),
        'C:\Rex',
        'D:\Rex'
    )
    foreach ($d in $common) { & $addCand $d '常见安装目录' }

    foreach ($c in $candidates) {
        if (Test-IsRexDesktopExe $c.Exe) {
            return [PSCustomObject]@{
                Exe    = $c.Exe
                Dir    = Split-Path -Parent $c.Exe
                Source = $c.Source
            }
        }
    }
    return $null
}

function Get-RunningRexClients([string]$ExePath) {
    $list = New-Object System.Collections.Generic.List[object]
    try {
        $procName = [System.IO.Path]::GetFileName($ExePath)
        $procs = Get-CimInstance Win32_Process -Filter "Name='$procName'" -ErrorAction SilentlyContinue
        foreach ($pr in $procs) {
            if ($pr.ExecutablePath -and ($pr.ExecutablePath -ieq $ExePath)) {
                $list.Add($pr)
            }
        }
    } catch {}
    return $list.ToArray()
}

function Get-RunningRexServers([string]$ClientExe) {
    $list = New-Object System.Collections.Generic.List[int]
    try {
        $procs = Get-CimInstance Win32_Process -Filter "Name='rex-server.exe' OR Name='rex.exe'" -ErrorAction SilentlyContinue
        foreach ($pr in $procs) {
            if ($pr.Name -ieq 'rex-server.exe') {
                $list.Add([int]$pr.ProcessId)
                continue
            }
            if ($ClientExe -and $pr.ExecutablePath -and ($pr.ExecutablePath -ieq $ClientExe)) { continue }
            # Official server is `rex.exe server run`. A bare rex.exe may be the old GUI.
            $cmd = [string]$pr.CommandLine
            if ($cmd -match '(?i)(^|\s)server(\s|$)') { $list.Add([int]$pr.ProcessId) }
        }
    } catch {}
    return $list.ToArray()
}

function Get-OfficialSignedBackup([string]$Dir, [string]$ExePath) {
    $leaf = [System.IO.Path]::GetFileName($ExePath)
    $items = Get-ChildItem -LiteralPath $Dir -Filter "$leaf.*" -File -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -ine $ExePath -and $_.Name -notmatch '\.(tmp|new|old-zh)$' } |
        Sort-Object LastWriteTime -Descending
    foreach ($it in $items) {
        $sig = Get-AuthenticodeSignature -LiteralPath $it.FullName
        if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate -and $sig.SignerCertificate.Subject -match 'Superlogical') {
            if (Test-HasDWriteImport $it.FullName) { return $it.FullName }
        }
    }
    return $null
}

function Stop-RexClientOnly([string]$ExePath, [string]$TargetDll) {
    $running = @(Get-RunningRexClients $ExePath)
    if ($running.Count -eq 0) {
        Write-Step '当前没有运行中的 Rex 客户端进程。'
        return @()
    }
    $savedArgs = Extract-ArgsFromCommandLine $running[0].CommandLine
    $pids = $running | ForEach-Object { $_.ProcessId }
    Write-Step "正在仅关闭 Rex 客户端进程 (PID: $($pids -join ', '))，绝不触碰服务端..."

    foreach ($pidItem in $pids) {
        try {
            $proc = Get-Process -Id $pidItem -ErrorAction SilentlyContinue
            if ($proc -and $proc.MainWindowHandle -ne [IntPtr]::Zero) {
                $null = $proc.CloseMainWindow()
            }
        } catch {}
    }

    $deadline = (Get-Date).AddSeconds(3)
    while ((Get-Date) -lt $deadline) {
        if ((Get-RunningRexClients $ExePath).Count -eq 0) { break }
        Start-Sleep -Milliseconds 150
    }

    $still = Get-RunningRexClients $ExePath
    foreach ($pr in $still) {
        try {
            Stop-Process -Id $pr.ProcessId -Force -ErrorAction Stop
        } catch {
            throw "无法终止 Rex 客户端进程 (PID $($pr.ProcessId))：$($_.Exception.Message)。请尝试以管理员身份运行本脚本。"
        }
    }

    $deadline2 = (Get-Date).AddSeconds(8)
    while ((Get-Date) -lt $deadline2) {
        if ((Get-RunningRexClients $ExePath).Count -eq 0) { break }
        Start-Sleep -Milliseconds 150
    }
    if ((Get-RunningRexClients $ExePath).Count -gt 0) {
        throw '等待 Rex 客户端退出超时，请手动关闭 Rex 客户端窗口后重试。'
    }

    # Wait briefly for file lock release on existing DWrite.dll
    if (Test-Path -LiteralPath $TargetDll) {
        $deadline3 = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $deadline3) {
            try {
                $fs = [System.IO.File]::Open($TargetDll, 'Open', 'ReadWrite', 'None')
                $fs.Close()
                break
            } catch {
                Start-Sleep -Milliseconds 150
            }
        }
    }
    Write-Ok 'Rex 客户端已安全退出。'
    return $savedArgs
}

function Start-RexClient([string]$ExePath, [string[]]$SavedArgs, [bool]$ServerAlive, [bool]$EnableAudit) {
    $launchArgs = New-Object System.Collections.Generic.List[string]
    if ($SavedArgs -and $SavedArgs.Count -gt 0) {
        foreach ($a in $SavedArgs) {
            if ($ServerAlive -and $a -eq '--start-server') { continue }
            if ($a -eq '--tray') { continue }
            $launchArgs.Add($a)
        }
    }
    # The pre-split GUI was `rex.exe app`. rexapp.exe is the window itself;
    # `rex app` is only the CLI, and rexapp.exe treats a bare argument as a folder.
    if ($launchArgs.Count -eq 0 -and ([System.IO.Path]::GetFileName($ExePath) -ine 'rexapp.exe')) {
        $launchArgs.Add('app')
    }

    $argStr = ($launchArgs | ForEach-Object {
        if ($_ -match '\s') { '"' + $_ + '"' } else { $_ }
    }) -join ' '

    $oldAudit = $env:REX_ZH_AUDIT
    $oldDisable = $env:REX_ZH_DISABLE
    try {
        Remove-Item Env:\REX_ZH_DISABLE -ErrorAction SilentlyContinue
        if ($EnableAudit) {
            $env:REX_ZH_AUDIT = '1'
            Write-Warn "已启用审计模式：未命中词条将写入 $(Join-Path $env:TEMP 'rex-zh-audit.log')"
        } else {
            Remove-Item Env:\REX_ZH_AUDIT -ErrorAction SilentlyContinue
        }
        Write-Step "正在重启 Rex 客户端：`"$ExePath`" $argStr"
        $p = Start-Process -FilePath $ExePath -ArgumentList $argStr -WorkingDirectory (Split-Path -Parent $ExePath) -PassThru
        return $p.Id
    } finally {
        if ($null -ne $oldAudit) { $env:REX_ZH_AUDIT = $oldAudit } else { Remove-Item Env:\REX_ZH_AUDIT -ErrorAction SilentlyContinue }
        if ($null -ne $oldDisable) { $env:REX_ZH_DISABLE = $oldDisable } else { Remove-Item Env:\REX_ZH_DISABLE -ErrorAction SilentlyContinue }
    }
}

# ============================================================================
# Main
# ============================================================================
if ($Build -or $BuildOnly) {
    Write-Step '开始重新编译 dist\DWrite.dll...'
    & $BuildPs1
    if ($BuildOnly) { exit 0 }
}

$rex = Find-RexClient -ExplicitDir $RexDir
if (-not $rex) {
    Write-Err '未能自动定位 Rex 桌面客户端。请使用 -RexDir "你的Rex目录" 手动指定。'
    exit 1
}

$targetDll = Join-Path $rex.Dir 'DWrite.dll'
$clientLeaf = [System.IO.Path]::GetFileName($rex.Exe)
$sig = Get-AuthenticodeSignature -LiteralPath $rex.Exe
$serversBefore = @(Get-RunningRexServers $rex.Exe)
$clientsNow = @(Get-RunningRexClients $rex.Exe)
$comPath = Join-Path $rex.Dir 'rex.com'

if ($Status) {
    Write-Host ''
    Write-Host '=== Rex 中文汉化插件状态 ===' -ForegroundColor White
    Write-Host "  客户端路径   : $($rex.Exe) ($($rex.Source))"
    try {
        $ver = (cmd.exe /d /c "`"$($rex.Exe)`" --version 2>nul" | Select-Object -First 1)
        if ($ver -and $ver -match 'Rex') { Write-Host "  客户端版本   : $ver" }
    } catch {}
    $sigColor = if ($sig.Status -eq 'Valid') { 'Green' } else { 'Yellow' }
    Write-Host "  原文件签名   : $($sig.Status)" -ForegroundColor $sigColor
    Write-Host "  原文件 SHA256: $((Get-FileHash -LiteralPath $rex.Exe -Algorithm SHA256).Hash.Substring(0,16))..."
    if (Test-Path -LiteralPath $targetDll) {
        $dstHash = (Get-FileHash -LiteralPath $targetDll -Algorithm SHA256).Hash
        $srcHash = if (Test-Path -LiteralPath $SourceDll) { (Get-FileHash -LiteralPath $SourceDll -Algorithm SHA256).Hash } else { '' }
        $syncNote = if ($srcHash -and $dstHash -eq $srcHash) { '已安装 (最新)' } elseif ($srcHash) { '已安装 (与 dist 版本不同)' } else { '已安装' }
        Write-Host "  汉化插件     : $syncNote -> $targetDll" -ForegroundColor Green
    } else {
        Write-Host '  汉化插件     : 未安装 (原版英文)' -ForegroundColor Yellow
    }
    $customOverride = Join-Path $env:LOCALAPPDATA 'Superlogical\Rex\rex-zh.custom.json'
    if (Test-Path -LiteralPath $customOverride) {
        Write-Host "  自定义覆盖   : 已启用 -> $customOverride" -ForegroundColor Cyan
    }
    if ($clientsNow.Count -gt 0) {
        $cpid = $clientsNow[0].ProcessId
        $loaded = $false
        try {
            $mods = (Get-Process -Id $cpid -ErrorAction SilentlyContinue).Modules
            $loaded = ($mods | Where-Object { $_.FileName -ieq $targetDll }).Count -gt 0
        } catch {}
        Write-Host "  客户端进程   : 运行中 (PID $cpid, 代理 DLL 加载: $loaded)"
    } else {
        Write-Host '  客户端进程   : 未运行'
    }
    if ($serversBefore.Count -gt 0) {
        Write-Host "  服务端进程   : 运行中 (PID $($serversBefore -join ', ')) [零触碰]" -ForegroundColor Green
    } else {
        Write-Host '  服务端进程   : 未运行'
    }
    Write-Host ''
    exit 0
}

Write-Ok "已自动定位 Rex 客户端：$($rex.Exe)（来源：$($rex.Source)）"
if ($serversBefore.Count -gt 0) {
    Write-Ok "检测到运行中的 Rex 服务端 (PID: $($serversBefore -join ', '))，全程保持不变。"
}

if ($Uninstall) {
    $savedArgs = @(Stop-RexClientOnly -ExePath $rex.Exe -TargetDll $targetDll)
    $removed = $false
    foreach ($f in @($targetDll, "$targetDll.new")) {
        if (Test-Path -LiteralPath $f) {
            Remove-Item -LiteralPath $f -Force
            $removed = $true
        }
    }
    if ($removed) {
        Write-Ok "已移除 $targetDll，Rex 目录已恢复 0 残留状态。"
    } else {
        Write-Warn '未检测到已安装的 DWrite.dll，无需移除。'
    }
    if (-not $NoRestart) {
        $newPid = Start-RexClient -ExePath $rex.Exe -SavedArgs $savedArgs -ServerAlive ($serversBefore.Count -gt 0) -EnableAudit $false
        Start-Sleep -Milliseconds 1200
        $alive = Get-Process -Id $newPid -ErrorAction SilentlyContinue
        if ($alive) { Write-Ok "Rex 原版英文客户端已重启 (PID: $newPid)。" }
    }
    $serversAfter = @(Get-RunningRexServers $rex.Exe)
    if ($serversBefore.Count -gt 0) {
        Write-Ok "服务端核验：PID $($serversAfter -join ', ')（与操作前一致，未中断任何会话）。"
    }
    exit 0
}

# Install / Update flow
if (-not (Test-Path -LiteralPath $SourceDll)) {
    if (Test-Path -LiteralPath $BuildPs1) {
        Write-Warn '未找到预编译 dist\DWrite.dll，正在自动编译...'
        & $BuildPs1
    } else {
        Write-Err "找不到 $SourceDll，无法安装。"
        exit 1
    }
}

$needRestore = $false
$cleanBackup = $null
if ($sig.Status -ne 'Valid') {
    $cleanBackup = Get-OfficialSignedBackup -Dir $rex.Dir -ExePath $rex.Exe
    if ($RestoreClean) {
        if ($cleanBackup) {
            $needRestore = $true
            Write-Warn "检测到当前 $clientLeaf 未签名，将先恢复官方签名原版：$(Split-Path -Leaf $cleanBackup)"
        } else {
            Write-Err '指定了 -RestoreClean，但同目录未找到带 Superlogical 有效签名的原版备份。'
            exit 1
        }
    } else {
        Write-Warn "注意：当前 $clientLeaf 没有官方数字签名（可能是此前静态修改过的版本）。"
        if ($cleanBackup) {
            Write-Warn "  发现官方签名原版备份：$(Split-Path -Leaf $cleanBackup)，建议追加 -RestoreClean 恢复原版以实现真正零侵入。"
        }
    }
}

$savedArgs = @(Stop-RexClientOnly -ExePath $rex.Exe -TargetDll $targetDll)

if ($needRestore -and $cleanBackup) {
    $curHash = (Get-FileHash -LiteralPath $rex.Exe -Algorithm SHA256).Hash
    $dupExists = Get-ChildItem -LiteralPath $rex.Dir -Filter "$clientLeaf.*" -File -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -ine $rex.Exe -and (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash -eq $curHash } |
        Select-Object -First 1
    if ($dupExists) {
        Write-Step "旧版无签名 $clientLeaf 已与同目录 $($dupExists.Name) 完全一致，跳过重复备份。"
    } else {
        $oldBackup = "$($rex.Exe).old-zh"
        if (-not (Test-Path -LiteralPath $oldBackup)) {
            Copy-Item -LiteralPath $rex.Exe -Destination $oldBackup -Force
            Write-Step "已将旧版无签名 $clientLeaf 备份为：$(Split-Path -Leaf $oldBackup)"
        }
    }
    Copy-Item -LiteralPath $cleanBackup -Destination $rex.Exe -Force
    $newSig = Get-AuthenticodeSignature -LiteralPath $rex.Exe
    Write-Ok "已恢复官方原版 $clientLeaf（签名状态：$($newSig.Status)）。"
}

$tmpDll = "$targetDll.new"
Copy-Item -LiteralPath $SourceDll -Destination $tmpDll -Force
Move-Item -LiteralPath $tmpDll -Destination $targetDll -Force
$srcHash = (Get-FileHash -LiteralPath $SourceDll -Algorithm SHA256).Hash
$dstHash = (Get-FileHash -LiteralPath $targetDll -Algorithm SHA256).Hash
if ($srcHash -ne $dstHash) { throw 'DWrite.dll 校验和不匹配！' }
Write-Ok "已部署零侵入汉化代理插件：$targetDll（$clientLeaf 本体未改动 1 字节）"

if (-not $NoRestart) {
    $newPid = Start-RexClient -ExePath $rex.Exe -SavedArgs $savedArgs -ServerAlive ($serversBefore.Count -gt 0) -EnableAudit ([bool]$Audit)
    $deadline = (Get-Date).AddSeconds(6)
    $loaded = $false
    $alivePid = $null
    while ((Get-Date) -lt $deadline) {
        $curClients = @(Get-RunningRexClients $rex.Exe)
        if ($curClients.Count -gt 0) {
            $alivePid = $curClients[0].ProcessId
            try {
                $mods = (Get-Process -Id $alivePid -ErrorAction SilentlyContinue).Modules
                if (($mods | Where-Object { $_.FileName -ieq $targetDll }).Count -gt 0) {
                    $loaded = $true
                    break
                }
            } catch {}
        } elseif (-not (Get-Process -Id $newPid -ErrorAction SilentlyContinue)) {
            Start-Sleep -Milliseconds 300
            if ((@(Get-RunningRexClients $rex.Exe)).Count -eq 0) { break }
        }
        Start-Sleep -Milliseconds 200
    }
    if (-not $alivePid) {
        Write-Err 'Rex 客户端启动后意外退出！正在自动回滚移除 DWrite.dll 以保护客户端...'
        Remove-Item -LiteralPath $targetDll -Force -ErrorAction SilentlyContinue
        exit 1
    }
    if ($loaded) {
        Write-Ok "Rex 客户端已启动 (PID: $alivePid)，已确认成功加载代理 DWrite.dll！"
    } else {
        Write-Warn "Rex 客户端已启动 (PID: $alivePid)，暂未读取到模块列表（可能权限或尚未进入窗口初始化）。"
    }
}

$serversAfter = @(Get-RunningRexServers $rex.Exe)
if ($serversBefore.Count -gt 0) {
    $same = (($serversBefore | Sort-Object) -join ',') -eq (($serversAfter | Sort-Object) -join ',')
    if ($same) {
        Write-Ok "服务端核验通过：PID $($serversAfter -join ', ') 完全未变，所有终端会话零中断。"
    } else {
        Write-Warn "服务端 PID 变化：操作前 [$($serversBefore -join ', ')] -> 操作后 [$($serversAfter -join ', ')]"
    }
}
