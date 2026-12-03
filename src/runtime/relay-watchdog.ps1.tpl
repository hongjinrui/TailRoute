#Requires -Version 7.0
#Requires -RunAsAdministrator
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$script:WatchdogRoot='C:\ProgramData\TailRoute'
$script:WatchdogPath=Join-Path $script:WatchdogRoot 'relay-watchdog.ps1'
$script:WatchdogManifestPath=Join-Path $script:WatchdogRoot 'install-state.json'
$script:WatchdogTaskName='TailRoute-Relay-Watchdog'
$script:WatchdogMainTaskName='TailRoute-Isolated-Relay'

function Convert-WatchdogUtc {
    param($Value)
    if($Value -is [datetimeoffset]){return $Value.ToUniversalTime()}
    if($Value -is [datetime]){return ([datetimeoffset]$Value).ToUniversalTime()}
    $parsed=[datetimeoffset]::MinValue
    if(-not [datetimeoffset]::TryParse([string]$Value,[ref]$parsed)){throw 'Invalid timestamp'}
    return $parsed.ToUniversalTime()
}

function Assert-WatchdogProtectedItem {
    param([string]$Path,[string]$ReadOnlySid,[switch]$RootDirectory)
    $absolute=[IO.Path]::GetFullPath($Path)
    if($absolute -ine $script:WatchdogRoot -and -not $absolute.StartsWith($script:WatchdogRoot+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Unexpected installation path'}
    $cursor=$absolute
    while($cursor){
        $item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse path rejected'}
        $parent=[IO.Directory]::GetParent($cursor)
        if(-not $parent){break}
        $cursor=$parent.FullName
    }
    $acl=Get-Acl -LiteralPath $absolute
    if($RootDirectory -and -not $acl.AreAccessRulesProtected){throw 'Unprotected installation root'}
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')){throw 'Untrusted installation owner'}
    $readMask=[int64]([Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::Synchronize)
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in @('S-1-5-18','S-1-5-32-544')){continue}
        if($rule.IdentityReference.Value -ne $ReadOnlySid -or (([int64]$rule.FileSystemRights -band (-bnot $readMask)) -ne 0)){throw 'Untrusted installation access'}
    }
}

function Test-WatchdogManifest {
    param($Manifest)
    $id=[guid]::Empty
    if(-not $Manifest -or $Manifest.SchemaVersion -ne 1 -or $Manifest.Owner -cne 'TailRoute.Isolated.v1' -or
        -not [guid]::TryParse([string]$Manifest.InstallId,[ref]$id)){return $false}
    $worker=Join-Path $script:WatchdogRoot 'relay-worker.ps1'
    $pwsh=Join-Path $script:WatchdogRoot 'runtime\pwsh.exe'
    return $Manifest.RootPath -ieq $script:WatchdogRoot -and $Manifest.WorkerPath -ieq $worker -and
        $Manifest.PowerShellPath -ieq $pwsh -and $Manifest.CorePath -ieq (Join-Path $script:WatchdogRoot 'relay-core.exe') -and
        $Manifest.TaskName -ceq $script:WatchdogMainTaskName -and $Manifest.TaskPath -ceq '\' -and
        $Manifest.TaskArguments -ceq ('-NoLogo -NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -File "'+$worker+'"') -and
        $Manifest.TaskDescription -ceq ('TailRoute isolated Tailscale relay; install-id='+$Manifest.InstallId) -and
        $Manifest.WatchdogTaskName -ceq $script:WatchdogTaskName -and $Manifest.WatchdogPath -ieq $script:WatchdogPath -and
        $Manifest.WatchdogDescription -ceq ('TailRoute isolated Tailscale relay watchdog; install-id='+$Manifest.InstallId) -and
        $Manifest.SourceHashes -is [System.Collections.IDictionary] -and $Manifest.ReadOnlyUserSid -match '^S-1-(?:5-21-(?:[0-9]+-){3}[0-9]+|12-1-(?:[0-9]+-){3}[0-9]+)$'
}

function Get-WatchdogExpectedHash {
    param($Manifest,[string]$RelativePath)
    $alternate=$RelativePath.Replace('\','/')
    $hash=if($Manifest.SourceHashes.Contains($RelativePath)){$Manifest.SourceHashes[$RelativePath]}elseif($Manifest.SourceHashes.Contains($alternate)){$Manifest.SourceHashes[$alternate]}else{''}
    if($hash -notmatch '^[a-fA-F0-9]{64}$'){throw 'Missing trusted source hash'}
    return [string]$hash
}

function Assert-WatchdogPayload {
    param($Manifest,[string]$RelativePath)
    $path=Join-Path $script:WatchdogRoot $RelativePath
    Assert-WatchdogProtectedItem $path $Manifest.ReadOnlyUserSid
    if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine (Get-WatchdogExpectedHash $Manifest $RelativePath)){throw 'Trusted source hash changed'}
}

function Test-WatchdogTaskIdentity {
    param($Task,$Manifest,[bool]$Watchdog)
    if(-not $Task){return $false}
    if($Watchdog -and [string]$Task.Settings.ExecutionTimeLimit -ne 'PT45S'){return $false}
    $actions=@($Task.Actions)
    $expectedDescription=if($Watchdog){$Manifest.WatchdogDescription}else{$Manifest.TaskDescription}
    $expectedArguments=if($Watchdog){'-NoLogo -NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -File "'+$script:WatchdogPath+'"'}else{$Manifest.TaskArguments}
    $expectedName=if($Watchdog){$script:WatchdogTaskName}else{$script:WatchdogMainTaskName}
    return $Task.TaskName -ceq $expectedName -and $Task.TaskPath -ceq '\' -and $Task.Description -ceq $expectedDescription -and
        $actions.Count -eq 1 -and $actions[0].Execute -ieq $Manifest.PowerShellPath -and
        $actions[0].Arguments -ceq $expectedArguments -and $actions[0].WorkingDirectory -ieq $script:WatchdogRoot -and
        $Task.Principal.UserId -in @('SYSTEM','S-1-5-18') -and [string]$Task.Principal.LogonType -eq 'ServiceAccount' -and
        [string]$Task.Principal.RunLevel -eq 'Highest' -and [string]$Task.Settings.MultipleInstances -eq 'IgnoreNew'
}

function Get-WatchdogContext {
    # Every recovery mutation calls this again. OFF always wins, including while
    # this process was waiting outside the installation mutex after a stale read.
    if([IO.File]::Exists((Join-Path $script:WatchdogRoot 'stop.request'))){return @{Enabled=$false;Reason='StoppedByRequest'}}
    $manifest=[IO.File]::ReadAllText($script:WatchdogManifestPath)|ConvertFrom-Json -AsHashtable
    if(-not (Test-WatchdogManifest $manifest)){throw 'Invalid installation manifest'}
    Assert-WatchdogProtectedItem $script:WatchdogRoot $manifest.ReadOnlyUserSid -RootDirectory
    Assert-WatchdogProtectedItem $script:WatchdogManifestPath $manifest.ReadOnlyUserSid
    Assert-WatchdogProtectedItem (Join-Path $script:WatchdogRoot 'runtime') $manifest.ReadOnlyUserSid
    $uiPath=Join-Path $script:WatchdogRoot 'switch-state.json'
    Assert-WatchdogProtectedItem $uiPath $manifest.ReadOnlyUserSid
    $ui=[IO.File]::ReadAllText($uiPath)|ConvertFrom-Json -AsHashtable
    if($manifest.Status -cne 'Active' -or $ui.State -cne 'Enabled' -or $ui.Enabled -ne $true){return @{Enabled=$false;Reason='SwitchNotEnabled'}}
    foreach($relative in @('relay-worker.ps1','runtime\pwsh.exe','relay-watchdog.ps1')){Assert-WatchdogPayload $manifest $relative}
    $task=Get-ScheduledTask -TaskName $script:WatchdogMainTaskName -TaskPath '\' -ErrorAction Stop
    $watchTask=Get-ScheduledTask -TaskName $script:WatchdogTaskName -TaskPath '\' -ErrorAction Stop
    if(-not (Test-WatchdogTaskIdentity $task $manifest $false) -or -not (Test-WatchdogTaskIdentity $watchTask $manifest $true)){throw 'Task ownership changed'}
    if($task.Settings.Enabled -ne $true -or [string]$task.State -eq 'Disabled' -or $watchTask.Settings.Enabled -ne $true -or [string]$watchTask.State -eq 'Disabled'){
        return @{Enabled=$false;Reason='TaskDisabled'}
    }
    return @{Enabled=$true;Reason='Enabled';Manifest=$manifest;Task=$task}
}

function Test-WatchdogProcessCommand {
    param($Process,$Manifest,[ValidateSet('Worker','Helper')][string]$Kind)
    if(-not $Process -or -not $Process.CommandLine -or -not $Process.ExecutablePath -or -not $Process.CreationDate){return $false}
    $exe=if($Kind -eq 'Worker'){$Manifest.PowerShellPath}else{Join-Path $script:WatchdogRoot 'runtime\node.exe'}
    if($Process.ExecutablePath -ine $exe){return $false}
    $exePattern='(?:"'+[regex]::Escape($exe)+'"|'+[regex]::Escape($exe)+')'
    $argsPattern=if($Kind -eq 'Worker'){[regex]::Escape($Manifest.TaskArguments)}else{
        $helper=[regex]::Escape((Join-Path $script:WatchdogRoot 'download-probe.cjs'))
        '(?:"'+$helper+'"|'+$helper+')'
    }
    return [regex]::IsMatch([string]$Process.CommandLine,'^'+$exePattern+'\s+'+$argsPattern+'\s*$', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
}

function Get-WatchdogProcessSnapshot {
    param($CimProcess,$Manifest,[ValidateSet('Worker','Helper')][string]$Kind)
    if(-not (Test-WatchdogProcessCommand $CimProcess $Manifest $Kind)){return $null}
    $process=Get-Process -Id $CimProcess.ProcessId -ErrorAction SilentlyContinue
    if(-not $process){return $null}
    try{
        if($process.HasExited -or $process.MainModule.FileName -ine $CimProcess.ExecutablePath){return $null}
        return @{Id=[int]$CimProcess.ProcessId;ParentId=[int]$CimProcess.ParentProcessId;
            StartedUtc=([datetimeoffset]$process.StartTime).ToUniversalTime();
            CimStartedUtc=(Convert-WatchdogUtc $CimProcess.CreationDate);
            ExecutablePath=[string]$CimProcess.ExecutablePath;CommandLine=[string]$CimProcess.CommandLine;Kind=$Kind}
    }finally{$process.Dispose()}
}

function Get-WatchdogWorkers {
    param($Manifest)
    foreach($process in @(Get-CimInstance Win32_Process -Filter "Name='pwsh.exe'" -ErrorAction Stop)){
        $snapshot=Get-WatchdogProcessSnapshot $process $Manifest 'Worker'
        if($snapshot){$snapshot}
    }
}

function Read-WatchdogStatus {
    try{
        $path=Join-Path $script:WatchdogRoot 'status.json'
        $file=Get-Item -LiteralPath $path -ErrorAction Stop
        if($file.Length -gt 1MB -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){return $null}
        return ([IO.File]::ReadAllText($path)|ConvertFrom-Json -AsHashtable)
    }catch{return $null}
}

function Get-WatchdogHealth {
    param($Worker,$Status,[datetimeoffset]$Now)
    $age=($Now-(Convert-WatchdogUtc $Worker.StartedUtc)).TotalSeconds
    if($age -lt 120){return @{Healthy=$false;Recover=$false;Reason='WorkerStartupGrace'}}
    if($Status -and -not $Status.Contains('WorkerStartedUtc')){
        # A recognizable legacy heartbeat is deliberately not a kill signal.
        # An empty/malformed JSON object is not evidence of a legacy worker.
        try{
            if($Status.Contains('WorkerPid') -and $Status.WorkerPid -eq $Worker.Id -and $Status.Contains('UpdatedUtc')){
                $null=Convert-WatchdogUtc $Status.UpdatedUtc
                return @{Healthy=$false;Recover=$false;Reason='LegacyStartUnknown'}
            }
        }catch{}
    }
    if($Status){
        try{
            $same=$Status.WorkerPid -eq $Worker.Id -and (Convert-WatchdogUtc $Status.WorkerStartedUtc).UtcTicks -eq (Convert-WatchdogUtc $Worker.StartedUtc).UtcTicks
            $heartbeatAge=($Now-(Convert-WatchdogUtc $Status.UpdatedUtc)).TotalSeconds
            if($same -and $heartbeatAge -ge 0 -and $heartbeatAge -lt 120){return @{Healthy=$true;Recover=$false;Reason='Healthy'}}
        }catch{}
    }
    return @{Healthy=$false;Recover=$true;Reason='StaleOrInvalidHeartbeat'}
}

function Test-WatchdogSameProcess {
    param($Before,$After)
    if(-not $Before -or -not $After){return $false}
    return $Before.Id -eq $After.Id -and $Before.ParentId -eq $After.ParentId -and
        (Convert-WatchdogUtc $Before.StartedUtc).UtcTicks -eq (Convert-WatchdogUtc $After.StartedUtc).UtcTicks -and
        (Convert-WatchdogUtc $Before.CimStartedUtc).UtcTicks -eq (Convert-WatchdogUtc $After.CimStartedUtc).UtcTicks -and
        $Before.ExecutablePath -ieq $After.ExecutablePath -and $Before.CommandLine -ceq $After.CommandLine -and $Before.Kind -ceq $After.Kind
}

function Stop-WatchdogExactProcess {
    param($Expected,[bool]$Tree)
    $context=Get-WatchdogContext
    if(-not $context.Enabled){return $false}
    if($Expected.Kind -eq 'Helper'){
        Assert-WatchdogPayload $context.Manifest 'runtime\node.exe'
        Assert-WatchdogPayload $context.Manifest 'download-probe.cjs'
    }elseif($Tree){throw 'Worker tree termination is forbidden'}
    $cim=Get-CimInstance Win32_Process -Filter ('ProcessId={0}' -f [int]$Expected.Id) -ErrorAction SilentlyContinue
    $actual=Get-WatchdogProcessSnapshot $cim $context.Manifest $Expected.Kind
    if(-not (Test-WatchdogSameProcess $Expected $actual)){return $false}
    $process=Get-Process -Id $Expected.Id -ErrorAction SilentlyContinue
    if(-not $process){return $false}
    try{
        if($process.HasExited -or ([datetimeoffset]$process.StartTime).ToUniversalTime().UtcTicks -ne $Expected.StartedUtc.UtcTicks -or
            $process.MainModule.FileName -ine $Expected.ExecutablePath){return $false}
        # The fixed Process object is revalidated immediately before termination.
        # Only Node's own helper tree is stopped; never kill the worker's tree/core.
        $process.Kill($Tree)
        [void]$process.WaitForExit(1500)
        return $process.HasExited
    }finally{$process.Dispose()}
}

function Start-WatchdogMainTask {
    # Scheduler may need a few seconds to notice an exited worker. Never call
    # Stop-ScheduledTask: it could terminate the retained private core as well.
    $deadline=[datetimeoffset]::UtcNow.AddSeconds(3)
    do{
        $context=Get-WatchdogContext
        if(-not $context.Enabled){return 'DisabledBeforeStart'}
        $workers=@(Get-WatchdogWorkers $context.Manifest)
        if($workers.Count -gt 0){return 'WorkerAlreadyPresent'}
        if([string]$context.Task.State -ne 'Running'){
            # Get-WatchdogContext has just verified switch, task action/principal,
            # installation ACLs and executable/script hashes for this mutation.
            Start-ScheduledTask -TaskName $script:WatchdogMainTaskName -TaskPath '\' -ErrorAction Stop
            return 'WorkerStartRequested'
        }
        Start-Sleep -Milliseconds 250
    }while([datetimeoffset]::UtcNow -lt $deadline)
    return 'SchedulerStillRunningRetryLater'
}

function Write-WatchdogResult {
    param([string]$Result,[bool]$Recovered,[Nullable[int]]$WorkerPid=$null)
    try{
        $manifest=[IO.File]::ReadAllText($script:WatchdogManifestPath)|ConvertFrom-Json -AsHashtable
        if(-not (Test-WatchdogManifest $manifest)){return}
        Assert-WatchdogProtectedItem $script:WatchdogRoot $manifest.ReadOnlyUserSid -RootDirectory
        $path=Join-Path $script:WatchdogRoot 'watchdog-state.json'
        $lastRecovery=$null
        if([IO.File]::Exists($path)){
            Assert-WatchdogProtectedItem $path $manifest.ReadOnlyUserSid
            try{$prior=[IO.File]::ReadAllText($path)|ConvertFrom-Json -AsHashtable;$lastRecovery=$prior.LastRecoveryUtc}catch{}
        }
        $now=[datetimeoffset]::UtcNow.ToString('o')
        if($Recovered){$lastRecovery=$now}
        $value=@{SchemaVersion=1;LastCheckUtc=$now;LastRecoveryUtc=$lastRecovery;Result=$Result;WorkerPid=$WorkerPid}
        $temporary=Join-Path $script:WatchdogRoot ('watchdog-'+[guid]::NewGuid().ToString('N')+'.tmp.json')
        [IO.File]::WriteAllText($temporary,($value|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
        [IO.File]::Move($temporary,$path,$true)
        $log=Join-Path $script:WatchdogRoot 'watchdog.log'
        if([IO.File]::Exists($log)){
            Assert-WatchdogProtectedItem $log $manifest.ReadOnlyUserSid
            if((Get-Item -LiteralPath $log).Length -ge 1MB){
                $old=$log+'.1';if([IO.File]::Exists($old)){Assert-WatchdogProtectedItem $old $manifest.ReadOnlyUserSid}
                [IO.File]::Move($log,$old,$true)
            }
        }
        [IO.File]::AppendAllText($log,($now+' '+$Result+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
    }catch{
        # Sanitized diagnostics are optional; never fall back to another path.
    }
}

function New-WatchdogOperationMutex {
    return [Threading.Mutex]::new($false,'Global\TailRoute.Install')
}

function Invoke-RelayWatchdog {
    $mutex=New-WatchdogOperationMutex
    $held=$false;$result='CheckFailed';$recovered=$false;$workerId=$null
    try{
        try{$held=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not $held){$result='ConcurrentOperationSkipped';return}
        $context=Get-WatchdogContext
        if(-not $context.Enabled){$result=$context.Reason;return}
        $workers=@(Get-WatchdogWorkers $context.Manifest)
        if($workers.Count -gt 1){$result='MultipleOwnedWorkersNoAction';return}
        if($workers.Count -eq 0){$result=Start-WatchdogMainTask;$recovered=$result -eq 'WorkerStartRequested';return}
        $before=$workers[0];$workerId=$before.Id
        $health=Get-WatchdogHealth $before (Read-WatchdogStatus) ([datetimeoffset]::UtcNow)
        if(-not $health.Recover){$result=$health.Reason;return}
        # Give a freshly resumed worker time to refresh its heartbeat. Do not
        # hold Install while waiting: OFF or deployment can take priority.
        $mutex.ReleaseMutex();$held=$false
        Start-Sleep -Seconds 5
        try{$held=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not $held){$result='ConcurrentOperationSkipped';return}
        $context=Get-WatchdogContext
        if(-not $context.Enabled){$result=$context.Reason;return}
        $workers=@(Get-WatchdogWorkers $context.Manifest)
        if($workers.Count -ne 1 -or -not (Test-WatchdogSameProcess $before $workers[0])){$result='WorkerChangedDuringRecheck';return}
        $health=Get-WatchdogHealth $workers[0] (Read-WatchdogStatus) ([datetimeoffset]::UtcNow)
        if(-not $health.Recover){$result='HeartbeatRecoveredDuringRecheck';return}
        foreach($node in @(Get-CimInstance Win32_Process -Filter "Name='node.exe'" -ErrorAction Stop)){
            if([int]$node.ParentProcessId -ne $before.Id){continue}
            $helper=Get-WatchdogProcessSnapshot $node $context.Manifest 'Helper'
            if(-not $helper -or $helper.StartedUtc -lt $before.StartedUtc){continue}
            if(-not (Stop-WatchdogExactProcess $helper $true)){$result='HelperChangedOrStopFailed';return}
        }
        # A heartbeat that recovered while helper cleanup was under way is also
        # sufficient; it is unnecessary to terminate a now-responsive worker.
        if(-not (Get-WatchdogHealth $before (Read-WatchdogStatus) ([datetimeoffset]::UtcNow)).Recover){$result='HeartbeatRecoveredBeforeStop';return}
        if(-not (Stop-WatchdogExactProcess $before $false)){$result='WorkerChangedOrStopFailed';return}
        $result=Start-WatchdogMainTask
        $recovered=$result -eq 'WorkerStartRequested'
    }catch{$result='GuardOrRecoveryFailed'}finally{
        if($held){$mutex.ReleaseMutex()}
        $mutex.Dispose()
        Write-WatchdogResult $result $recovered $workerId
    }
}

# No caller-supplied paths/commands, network clients or service operations.
if([IO.Path]::GetFullPath($PSCommandPath) -ine $script:WatchdogPath){throw 'Watchdog must run from the protected installation'}
Invoke-RelayWatchdog
