#Requires -Version 7.5
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$PurgeIdentity)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'scripts\Common.ps1')
$root = 'C:\ProgramData\TailRoute'
$inbox = 'C:\ProgramData\TailRouteInbox'
$backup = 'C:\ProgramData\TailRoute-identity-backup'
$widgetDir = Join-Path $env:LOCALAPPDATA 'TailRouteWidget'

function Assert-Tree([string]$Path) {
    foreach ($item in @((Get-Item -LiteralPath $Path -Force)) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are not valid installation content.' }
    }
}
function Remove-ProjectDirectory([string]$Path) {
    $absolute = [IO.Path]::GetFullPath($Path)
    if ($absolute -notin @($root,$inbox,$backup,$widgetDir)) { throw 'Uninstall path is outside the application directories.' }
    if (Test-Path -LiteralPath $absolute) { Assert-Tree $absolute; Remove-Item -LiteralPath $absolute -Recurse -Force }
}
function Assert-SavedIdentity([string]$Path,[string]$ExpectedId='') {
    Assert-Tree $Path
    foreach ($item in @((Get-Item -LiteralPath $Path -Force)) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force)) {
        $acl = Get-Acl -LiteralPath $item.FullName
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Saved identity owner does not match.' }
        foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Saved identity permissions do not match.' }
        }
    }
    $anchor = Join-Path $Path 'identity-anchor.json'
    if ((Get-Item -LiteralPath $anchor).Length -gt 4096) { throw 'Saved identity is invalid.' }
    $a = [IO.File]::ReadAllText($anchor) | ConvertFrom-Json
    $fingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('pair-aux-identity-v1:' + $a.AuxStableNodeID))).ToLowerInvariant()
    if ($a.SchemaVersion -ne 1 -or -not $a.AuxStableNodeID -or $a.Fingerprint -cne $fingerprint -or ($ExpectedId -and $a.AuxStableNodeID -cne $ExpectedId)) { throw 'Saved identity does not match.' }
}


if (-not (Test-Path -LiteralPath $root)) {
    if ($PurgeIdentity -and (Test-Path -LiteralPath $backup)) { Assert-SavedIdentity $backup; Remove-ProjectDirectory $backup }
    Write-Host 'TailRoute is not installed.'
    return
}
Assert-Tree $root
$m = [IO.File]::ReadAllText((Join-Path $root 'install-state.json')) | ConvertFrom-Json -AsHashtable
if ($m.Owner -cne 'TailRoute.Isolated.v1' -or $m.RootPath -ine $root) { throw 'Installation ownership does not match.' }
Assert-InstalledTree -RootDirectory $root -ReaderSid $m.ReadOnlyUserSid
$switch = Join-Path $root 'relay-switch.ps1'
if ((Get-FileHash -LiteralPath $switch).Hash -cne $m.SourceHashes['relay-switch.ps1']) { throw 'Installed switch checksum does not match.' }
if ($m.Status -in @('Installing','SetupPending')) {
    if (@(Get-NetAdapter -Name 'PeerRouteOnly' -ErrorAction SilentlyContinue).Count) { throw 'Close the existing dedicated interface before removing incomplete setup.' }
    Stop-PrivateSetupProcesses $root
} else {
    & (Join-Path $root 'runtime\pwsh.exe') -NoProfile -ExecutionPolicy Bypass -NonInteractive -File $switch -Mode Disable
    $state = [IO.File]::ReadAllText((Join-Path $root 'switch-state.json')) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $state.State -cne 'Disabled') { throw 'Complete channel shutdown before uninstalling.' }
}
$names = @('TailRoute-Isolated-Relay','TailRoute-Relay-Watchdog','TailRoute-Pair-Supervisor','TailRoute-Pair-Watchdog','TailRoute-Isolated-Relay-Enable','TailRoute-Isolated-Relay-Disable','TailRoute-Relay-Subscription','TailRoute-Relay-Configure','TailRoute-Route-Manager')
foreach ($name in $names) {
    $task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
    if (-not $task) { continue }
    $actions = @($task.Actions)
    if (-not $task.Description.Contains('install-id=' + $m.InstallId) -or $actions.Count -ne 1 -or $actions[0].Execute -ine $m.PowerShellPath -or $actions[0].WorkingDirectory -ine $root) { throw 'Task ownership does not match.' }
    Disable-ScheduledTask -InputObject $task | Out-Null
    if ([string]$task.State -ceq 'Running') { Stop-ScheduledTask -InputObject $task }
    Unregister-ScheduledTask -InputObject $task -Confirm:$false
}
$identity = Join-Path $root 'pair-node'
if (-not $PurgeIdentity -and (Test-Path -LiteralPath (Join-Path $identity 'identity-anchor.json'))) {
    Assert-SavedIdentity $identity $m.PairAuxStableNodeID
    if (Test-Path -LiteralPath $backup) { Assert-SavedIdentity $backup $m.PairAuxStableNodeID }
    [void][IO.Directory]::CreateDirectory($backup)
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow')) }
    Set-Acl -LiteralPath $backup -AclObject $acl
    foreach ($leaf in @('identity-anchor.json','identity-initialized.json','tsnet-state')) { Copy-Item -LiteralPath (Join-Path $identity $leaf) -Destination $backup -Recurse -Force }
    foreach ($item in Get-ChildItem -LiteralPath $backup -Recurse -Force) {
        $fileAcl = Get-Acl -LiteralPath $item.FullName
        $fileAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        Set-Acl -LiteralPath $item.FullName -AclObject $fileAcl
    }
}
$widget = Join-Path $widgetDir 'TailRouteWidget.exe'
foreach ($process in @(Get-Process -Name TailRouteWidget -ErrorAction SilentlyContinue | Where-Object Path -EQ $widget)) { $process.Kill($false); [void]$process.WaitForExit(3000) }
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name TailRouteWidget -ErrorAction SilentlyContinue
$shortcut = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'TailRoute.lnk'
if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut }
foreach ($path in @($root,$inbox,$widgetDir)) { Remove-ProjectDirectory $path }
if ($PurgeIdentity -and (Test-Path -LiteralPath $backup)) { Assert-SavedIdentity $backup; Remove-ProjectDirectory $backup }
Write-Host 'TailRoute uninstalled.'
