#Requires -Version 7.0
#Requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Enable','Disable')][string]$Mode)

# This entry point is called only by two fixed SYSTEM tasks. No caller-supplied
# paths, executable names, environment values, or task parameters are accepted.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = 'C:\ProgramData\TailRoute'
$ownerTag = 'TailRoute.Isolated.v1'
$taskName = 'TailRoute-Isolated-Relay'
$envPath = 'C:\ProgramData\Tailscale\tailscaled-env.txt'
$statePath = Join-Path $root 'install-state.json'
$uiPath = Join-Path $root 'switch-state.json'
$workerPath = Join-Path $root 'relay-worker.ps1'
$corePath = Join-Path $root 'relay-core.exe'
$pwshPath = Join-Path $root 'runtime\pwsh.exe'
$tsPath = 'C:\Program Files\Tailscale\tailscale.exe'
$stopPath = Join-Path $root 'stop.request'
$optimizeRequestPath = Join-Path $root 'optimize.request.json'
$watchdogTaskName = 'TailRoute-Relay-Watchdog'
$watchdogPath = Join-Path $root 'relay-watchdog.ps1'
$watchdogArguments = '-NoLogo -NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -File "' + $watchdogPath + '"'
$watchdogConfigured = $false
$state = $null
$backup = [byte[]]::new(0)
$installed = [byte[]]::new(0)
$apiSecret = $null
$validated = $false
$mutationStarted = $false
$watchdogRepairOnly = $false
$mutex = $null
$locked = $false
$stage = 'ValidationFailed'

function Assert-NoReparsePath([string]$Path) {
    $cursor = [IO.Path]::GetFullPath($Path)
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            if (((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Unsafe installation path.' }
        }
        $parent = [IO.Directory]::GetParent($cursor)
        if ($null -eq $parent) { break }
        $cursor = $parent.FullName
    }
}

function Assert-ProtectedItem([string]$Path, [switch]$RootDirectory) {
    Assert-NoReparsePath $Path
    $acl = Get-Acl -LiteralPath $Path
    if ($RootDirectory -and -not $acl.AreAccessRulesProtected) { throw 'Unprotected root ACL.' }
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Unexpected payload owner.' }
    $readMask = [int64]([Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::Synchronize)
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or $rule.IdentityReference.Value -in @('S-1-5-18','S-1-5-32-544')) { continue }
        if ($rule.IdentityReference.Value -ne $state.ReadOnlyUserSid -or (([int64]$rule.FileSystemRights -band (-bnot $readMask)) -ne 0)) { throw 'Writable or unexpected payload ACL.' }
    }
}

function Get-BytesHash([AllowEmptyCollection()][byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToHexString($sha.ComputeHash($Bytes)) } finally { $sha.Dispose() }
}

function Write-AtomicBytes([string]$Path,[AllowEmptyCollection()][byte[]]$Bytes) {
    Assert-NoReparsePath $Path
    $temp = Join-Path ([IO.Path]::GetDirectoryName($Path)) ('.relay-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $stream = [IO.FileStream]::new($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $stream.Write($Bytes,0,$Bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        if ($temp.StartsWith($root + '\',[StringComparison]::OrdinalIgnoreCase)) {
            $acl = Get-Acl -LiteralPath $temp
            $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
            Set-Acl -LiteralPath $temp -AclObject $acl
        }
        [IO.File]::Move($temp,$Path,$true)
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}

function Save-State {
    $state.UpdatedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    Write-AtomicBytes $statePath ([Text.UTF8Encoding]::new($false).GetBytes(($state | ConvertTo-Json -Depth 12)))
}

function Save-Ui([ValidateSet('Enabled','Disabled','Enabling','Disabling','Error')][string]$Value,[bool]$Enabled,[string]$Message) {
    $ui = [ordered]@{SchemaVersion=1;State=$Value;Enabled=$Enabled;Message=$Message;UpdatedUtc=[DateTimeOffset]::UtcNow.ToString('o')}
    Write-AtomicBytes $uiPath ([Text.UTF8Encoding]::new($false).GetBytes(($ui | ConvertTo-Json)))
}

function Write-SafeLog([string]$Message) {
    try {
        if ($validated) {
            $log = Join-Path $root 'switch.log'
            if ([IO.File]::Exists($log) -and ([IO.FileInfo]$log).Length -gt 1MB) { [IO.File]::Move($log,$log + '.1',$true) }
            [IO.File]::AppendAllText($log,([DateTimeOffset]::UtcNow.ToString('o') + ' ' + $Message + "`r`n"),[Text.UTF8Encoding]::new($false))
            $acl = Get-Acl -LiteralPath $log; $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')); Set-Acl -LiteralPath $log -AclObject $acl
        }
    } catch { }
}

function Clear-OptimizeRequest {
    Assert-NoReparsePath $optimizeRequestPath
    if ([IO.File]::Exists($optimizeRequestPath)) {
        Assert-ProtectedItem $optimizeRequestPath
        [IO.File]::Delete($optimizeRequestPath)
    }
}

function Request-RouteOptimization {
    Assert-NoReparsePath $optimizeRequestPath
    if ([IO.File]::Exists($optimizeRequestPath)) {
        Assert-ProtectedItem $optimizeRequestPath
        $existing=[IO.File]::ReadAllText($optimizeRequestPath)|ConvertFrom-Json
        $existingId=[guid]::Empty
        if($existing.SchemaVersion-eq1-and$existing.Reason-ceq'UserEnabled'-and[guid]::TryParse([string]$existing.RequestId,[ref]$existingId)-and$existingId-ne[guid]::Empty){return}
    }
    $request = [ordered]@{
        SchemaVersion = 1
        RequestId = [Guid]::NewGuid().ToString('D')
        RequestedUtc = [DateTimeOffset]::UtcNow.ToString('o')
        Reason = 'UserEnabled'
    }
    Write-AtomicBytes $optimizeRequestPath ([Text.UTF8Encoding]::new($false).GetBytes(($request | ConvertTo-Json)))
}

function Get-OwnTask { return Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue }

function Assert-OwnTask($Task) {
    if ($null -eq $Task) { throw 'The worker task is missing.' }
    $actions = @($Task.Actions)
    if ($Task.Description -cne $state.TaskDescription -or $actions.Count -ne 1 -or
        $actions[0].Execute -ine $pwshPath -or $actions[0].Arguments -cne $state.TaskArguments -or
        $actions[0].WorkingDirectory -ine $root -or $Task.Principal.UserId -notin @('SYSTEM','S-1-5-18') -or
        [string]$Task.Principal.LogonType -ne 'ServiceAccount') { throw 'The worker task ownership check failed.' }
}

function Initialize-Watchdog {
    $script:watchdogConfigured = $false
    $fields = @('WatchdogTaskName','WatchdogPath','WatchdogDescription')
    $present = @($fields | Where-Object { $null -ne $state.PSObject.Properties[$_] })
    $hashesProperty = $state.PSObject.Properties['SourceHashes']
    $hashProperty = $null
    if ($null -ne $hashesProperty -and $null -ne $hashesProperty.Value) {
        $hashProperty = $hashesProperty.Value.PSObject.Properties['relay-watchdog.ps1']
    }
    # Legacy installations do not own a watchdog, even if an unrelated task
    # happens to have the same name. Partial manifests must fail closed.
    if ($present.Count -eq 0 -and $null -eq $hashProperty) { return }
    if ($present.Count -ne $fields.Count -or $null -eq $hashProperty -or
        $state.WatchdogTaskName -cne $watchdogTaskName -or $state.WatchdogPath -ine $watchdogPath -or
        $state.WatchdogDescription -cne ('TailRoute isolated Tailscale relay watchdog; install-id=' + $state.InstallId) -or
        [string]$hashProperty.Value -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Invalid watchdog installation marker.' }
    $script:watchdogConfigured = $true
    $task = Get-OwnWatchdogTask
    Assert-OwnWatchdogTask $task
}

function Get-OwnWatchdogTask {
    if (-not $watchdogConfigured) { return $null }
    return Get-ScheduledTask -TaskName $watchdogTaskName -TaskPath '\' -ErrorAction SilentlyContinue
}

function Assert-OwnWatchdogTask($Task) {
    if (-not $watchdogConfigured) { throw 'This installation does not own a watchdog.' }
    if ($null -eq $Task) { throw 'The watchdog task is missing.' }
    Assert-ProtectedItem $watchdogPath
    $expectedHash = [string]$state.SourceHashes.PSObject.Properties['relay-watchdog.ps1'].Value
    if ((Get-BytesHash ([IO.File]::ReadAllBytes($watchdogPath))) -ine $expectedHash) { throw 'Watchdog payload hash mismatch.' }
    $actions = @($Task.Actions | Where-Object { $null -ne $_ })
    if ($Task.TaskName -cne $watchdogTaskName -or $Task.TaskPath -cne '\' -or
        $Task.Description -cne $state.WatchdogDescription -or $actions.Count -ne 1 -or
        $actions[0].Execute -ine $pwshPath -or $actions[0].Arguments -cne $watchdogArguments -or
        $actions[0].WorkingDirectory -ine $root -or $Task.Principal.UserId -notin @('SYSTEM','S-1-5-18') -or
        [string]$Task.Principal.LogonType -cne 'ServiceAccount' -or
        [string]$Task.Principal.RunLevel -cne 'Highest' -or
        [string]$Task.Settings.ExecutionTimeLimit -cne 'PT45S' -or
        [string]$Task.Settings.MultipleInstances -cne 'IgnoreNew') { throw 'The watchdog task ownership check failed.' }
}

function Set-WatchdogDisabled {
    if (-not $watchdogConfigured) { return }
    $task = Get-OwnWatchdogTask; Assert-OwnWatchdogTask $task
    if ($task.Settings.Enabled -ne $false) { Disable-ScheduledTask -InputObject $task | Out-Null }
    $task = Get-OwnWatchdogTask; Assert-OwnWatchdogTask $task
    # A running invocation can remain Running after its triggers are disabled.
    # It is serialized by Install and must observe the persisted OFF/UI guard.
    if ($task.Settings.Enabled -ne $false) { throw 'The watchdog task did not stay disabled.' }
}

function Get-OwnWorkers {
    $pattern = '(?i)(?:^|\s)-File\s+(?:"' + [regex]::Escape($workerPath) + '"|' + [regex]::Escape($workerPath) + ')(?:\s|$)'
    foreach ($proc in @(Get-CimInstance Win32_Process -Filter "Name='pwsh.exe'" -ErrorAction Stop)) {
        if ($proc.ExecutablePath -ieq $pwshPath -and $proc.CommandLine -match $pattern) { $proc }
    }
}

function Stop-OwnWorker {
    $task = Get-OwnTask; Assert-OwnTask $task
    Disable-ScheduledTask -InputObject $task | Out-Null
    Write-AtomicBytes $stopPath ([byte[]]::new(0))
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while (@(Get-OwnWorkers).Count -gt 0 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 250 }
    # Do not terminate an unrelated task/process even if a PID has been reused.
    $task = Get-OwnTask; Assert-OwnTask $task
    if ([string]$task.State -eq 'Running') { Stop-ScheduledTask -InputObject $task }
    foreach ($proc in @(Get-OwnWorkers)) {
        $again = Get-CimInstance Win32_Process -Filter "ProcessId=$($proc.ProcessId)" -ErrorAction SilentlyContinue
        if ($null -ne $again -and $again.CreationDate -eq $proc.CreationDate -and $again.ExecutablePath -ieq $pwshPath -and $again.CommandLine -ceq $proc.CommandLine) { Stop-Process -Id $again.ProcessId -Force }
    }
    if (@(Get-OwnWorkers).Count -ne 0) { throw 'The owned worker did not stop.' }
}

function Get-OwnCores {
    foreach ($proc in @(Get-CimInstance Win32_Process -Filter "Name='relay-core.exe'" -ErrorAction Stop)) {
        if ($proc.ExecutablePath -ieq $corePath) { $proc }
    }
}

function Stop-OwnCore {
    foreach ($proc in @(Get-OwnCores)) {
        $again = Get-CimInstance Win32_Process -Filter "ProcessId=$($proc.ProcessId)" -ErrorAction SilentlyContinue
        if ($null -ne $again -and $again.ExecutablePath -ieq $corePath -and $again.CreationDate -eq $proc.CreationDate) {
            Stop-Process -Id $again.ProcessId -Force
            Wait-Process -Id $again.ProcessId -Timeout 5 -ErrorAction SilentlyContinue
        }
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(3)
    while (@(Get-OwnCores).Count -gt 0 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
    if (@(Get-OwnCores).Count -ne 0) { throw 'The owned core did not stop.' }
}

function Get-EnvironmentKind {
    Assert-NoReparsePath $envPath
    if (-not [IO.File]::Exists($envPath)) {
        if (-not $state.EnvOriginalExists) { return 'Original' }
        throw 'EnvironmentConflict'
    }
    $hash = Get-BytesHash ([IO.File]::ReadAllBytes($envPath))
    if ($state.EnvOriginalExists -and $hash -ceq $state.EnvOriginalSha256) { return 'Original' }
    if ($hash -ceq $state.EnvInstalledSha256) { return 'Installed' }
    throw 'EnvironmentConflict'
}
function Request-StrictDisablePreemption {
    # Enable releases Install while waiting for transport. Record OFF under
    # that same transaction lock before waiting for the operation to finish.
    $intentMutex=[Threading.Mutex]::new($false,'Global\TailRoute.Install');$intentHeld=$false
    try{
        try{$intentHeld=$intentMutex.WaitOne(60000)}catch [Threading.AbandonedMutexException]{$intentHeld=$true}
        if(-not$intentHeld){throw 'StrictSwitchBusy'}
        Assert-NoReparsePath $statePath;$intentState=[IO.File]::ReadAllText($statePath)|ConvertFrom-Json -DateKind String
        if($intentState.Owner-cne'TailRoute.Isolated.v1'-or$intentState.InstallId-cne'@@INSTALL_ID@@'-or$intentState.RootPath-ine$root-or$intentState.PowerShellPath-ine$pwshPath-or$intentState.WorkerPath-ine$workerPath-or$intentState.CorePath-ine$corePath-or$intentState.PairStrictInstalled-ne$true){throw 'StrictInstallInvalid'}
        $script:state=$intentState;Assert-ProtectedItem $root -RootDirectory;Assert-ProtectedItem $statePath
        foreach($relative in @('relay-switch.ps1','pair-switch-functions.ps1')){
            $payload=Join-Path $root $relative;Assert-ProtectedItem $payload
            $expected=$intentState.SourceHashes.PSObject.Properties[$relative]
            if(-not$expected-or(Get-FileHash -LiteralPath $payload).Hash-cne$expected.Value){throw 'StrictSwitchIntegrityInvalid'}
        }
        Write-AtomicBytes $stopPath ([byte[]]::new(0))
        Write-AtomicBytes (Join-Path $root 'pair-supervisor.stop.request') ([byte[]]::new(0))
        Save-Ui 'Disabling' $false '正在关闭设备路线优化'
    }finally{if($intentHeld){$intentMutex.ReleaseMutex()};$intentMutex.Dispose()}
}
 $operationMutex=$null;$operationLocked=$false
try{
    $operationMutex=[Threading.Mutex]::new($false,'Global\TailRoute.SwitchOperation')
    try{$operationLocked=$operationMutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$operationLocked=$true}
    if(-not$operationLocked-and$Mode-ceq'Disable'){
        Request-StrictDisablePreemption
        try{$operationLocked=$operationMutex.WaitOne(60000)}catch [Threading.AbandonedMutexException]{$operationLocked=$true}
    }
    if(-not$operationLocked){throw 'StrictSwitchBusy'}
    $mutex=[Threading.Mutex]::new($false,'Global\TailRoute.Install')
    try{$locked=$mutex.WaitOne(120000)}catch [Threading.AbandonedMutexException]{$locked=$true}
    if(-not$locked){throw 'StrictSwitchBusy'}
    Assert-NoReparsePath $statePath;$state=[IO.File]::ReadAllText($statePath)|ConvertFrom-Json -DateKind String
    if($state.Owner-cne'TailRoute.Isolated.v1'-or$state.InstallId-cne'@@INSTALL_ID@@'-or$state.RootPath-ine$root-or$state.PowerShellPath-ine$pwshPath-or$state.WorkerPath-ine$workerPath-or$state.CorePath-ine$corePath){throw 'StrictInstallInvalid'}
    Assert-ProtectedItem $root -RootDirectory;Assert-ProtectedItem $statePath
    $validated=$true
    $flag=$state.PSObject.Properties['PairStrictInstalled']
    if(-not$flag-or$flag.Value-isnot[bool]-or-not$flag.Value){throw 'StrictInstallNotEnabled'}
    $task=Get-OwnTask;Assert-OwnTask $task;Initialize-Watchdog
    $strictPath=Join-Path $root 'pair-switch-functions.ps1';Assert-ProtectedItem $strictPath
    $hash=$state.SourceHashes.PSObject.Properties['pair-switch-functions.ps1']
    $selfHash=$state.SourceHashes.PSObject.Properties['relay-switch.ps1']
    if(-not$hash-or-not$selfHash-or(Get-FileHash -LiteralPath $strictPath).Hash-cne$hash.Value-or(Get-FileHash -LiteralPath (Join-Path $root 'relay-switch.ps1')).Hash-cne$selfHash.Value){throw 'StrictSwitchIntegrityInvalid'}
    . $strictPath
    Invoke-StrictPairSwitch
}catch{
    if($validated){try{Save-Ui 'Error' $false '隔离通道配置验证失败，未修改原 Tailscale 线路'}catch{}}
    throw 'Strict device route switch could not be completed; original Tailscale configuration was not written.'
}finally{
    if($locked){$mutex.ReleaseMutex()};if($mutex){$mutex.Dispose()}
    if($operationLocked){$operationMutex.ReleaseMutex()};if($operationMutex){$operationMutex.Dispose()}
}
