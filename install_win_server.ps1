# 把 Windows 被控端設成登入後自動啟動，並在防火牆對同一個區網開放。
# 要用系統管理員身分執行：
#   powershell -ExecutionPolicy Bypass -File install_win_server.ps1 -PythonW "C:\...\pythonw.exe"
# 取消：
#   powershell -ExecutionPolicy Bypass -File install_win_server.ps1 -Remove
param(
    [string]$PythonW,
    [string]$User = "$env:USERDOMAIN\$env:USERNAME",
    [switch]$AllowScreen,   # 開放控制端看這台的即時畫面
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$TaskName = 'LAN KVM Server'
$Group = 'LAN KVM Server'

$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '請用系統管理員身分執行'
    exit 1
}

# 先清掉舊的設定，重複執行才不會越加越多
Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | ForEach-Object {
    Stop-ScheduledTask -InputObject $_
    Unregister-ScheduledTask -InputObject $_ -Confirm:$false
}
Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if ($Remove) {
    Write-Host '已取消自動啟動並移除防火牆規則'
    exit 0
}

$script = Join-Path $PSScriptRoot 'lan_kvm_win_server.py'
if (-not $PythonW -or -not (Test-Path $PythonW)) { throw '請用 -PythonW 指定 pythonw.exe 的完整路徑' }
if (-not (Test-Path $script)) { throw "找不到 $script" }

# 只開放給同一個區網的裝置，而且只給這個 pythonw。
# Profile 用 Any：很多家用網路被 Windows 歸類成「公用」，只開「私人」會連不進來。
$common = @{ Group = $Group; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any'
             RemoteAddress = 'LocalSubnet'; Program = $PythonW }
New-NetFirewallRule @common -DisplayName 'LAN KVM Server (TCP 24800)' -Protocol TCP -LocalPort 24800 | Out-Null
New-NetFirewallRule @common -DisplayName 'LAN KVM Server (UDP 24801)' -Protocol UDP -LocalPort 24801 | Out-Null

$arguments = "`"$script`""
if ($AllowScreen) { $arguments += ' --allow-screen' }
$action = New-ScheduledTaskAction -Execute $PythonW -Argument $arguments -WorkingDirectory $PSScriptRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $User
# 用一般權限執行（Limited）：程式放在使用者可以改的資料夾，用系統管理員權限跑等於開後門
$principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Limited
# Priority 4：工作排程器預設 7 是「低於標準」，電腦忙的時候滑鼠會頓
# ExecutionTimeLimit 0：預設跑 3 天就會被強制結束
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -Priority 4 `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Description 'LAN KVM 被控端：登入後自動啟動' | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host '已設定登入後自動啟動，並已啟動被控端'
