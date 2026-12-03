# Function-only strict-mode implementation, imported only after a protected
# manifest/hash check by the existing fixed Enable/Disable tasks.
function Assert-StrictSwitchPayload([string]$Relative){
    $p=Join-Path $root $Relative;Assert-ProtectedItem $p
    $property=$state.SourceHashes.PSObject.Properties[$Relative]
    if(-not$property){$property=$state.SourceHashes.PSObject.Properties[$Relative.Replace('\','/')]}
    if(-not$property-or$property.Value-cnotmatch'^[A-F0-9]{64}$'-or(Get-FileHash -LiteralPath $p).Hash-cne$property.Value){throw 'StrictPayloadIntegrityInvalid'}
}
function Get-StrictPairTask([ValidateSet('Supervisor','Watchdog')][string]$Kind){
    $name=if($Kind-eq'Supervisor'){'TailRoute-Pair-Supervisor'}else{'TailRoute-Pair-Watchdog'}
    $scriptName=if($Kind-eq'Supervisor'){'pair-supervisor.ps1'}else{'pair-watchdog.ps1'}
    $description='TailRoute strict Tailscale pair '+$Kind.ToLowerInvariant()+'; install-id='+$state.InstallId
    $args='-NoLogo -NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -File "'+(Join-Path $root $scriptName)+'"'+$(if($Kind-eq'Supervisor'){' -Mode Run'}else{''})
    $task=Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop;$a=@($task.Actions)
    $limit=if($Kind-eq'Supervisor'){'PT0S'}else{'PT45S'}
    if($task.Description-cne$description-or$a.Count-ne1-or$a[0].Execute-ine$pwshPath-or$a[0].Arguments-cne$args-or$a[0].WorkingDirectory-ine$root-or$task.Principal.UserId-notin@('SYSTEM','S-1-5-18')-or[string]$task.Principal.RunLevel-ne'Highest'-or[string]$task.Principal.LogonType-ne'ServiceAccount'-or[string]$task.Settings.ExecutionTimeLimit-cne$limit-or[string]$task.Settings.MultipleInstances-ne'IgnoreNew'){throw 'StrictTaskIdentityInvalid'}
    return $task
}
function Invoke-StrictTunStop {
    Assert-StrictSwitchPayload 'pair-tun.ps1'
    $p=Start-Process -FilePath $pwshPath -ArgumentList ('-NoLogo -NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -File "'+(Join-Path $root 'pair-tun.ps1')+'" -Mode Stop') -WorkingDirectory $root -WindowStyle Hidden -PassThru
    if(-not$p.WaitForExit(15000)-or$p.ExitCode-ne0){throw 'StrictTunStopPending'}
}
function Get-StrictPairSupervisors {
    $script=Join-Path $root 'pair-supervisor.ps1'
    $pattern='(?i)(?:^|\s)-File\s+"?'+[regex]::Escape($script)+'"?\s+-Mode\s+Run(?:\s|$)'
    return @(Get-CimInstance Win32_Process -Filter "Name='pwsh.exe'"|Where-Object{$_.ExecutablePath-ieq$pwshPath-and$_.CommandLine-match$pattern})
}
function Stop-StrictAuxiliary {
    $directory=Join-Path $root 'pair-node';$binary=Join-Path $directory 'route-pair-node.exe'
    $snapshot=$null
    try{
        $path=Join-Path $directory 'status.json';Assert-ProtectedItem $path
        $snapshot=[IO.File]::ReadAllText($path)|ConvertFrom-Json -DateKind String
        $p=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$snapshot.Pid)
        if($p.ExecutablePath-ine$binary-or-not$p.CommandLine.Contains($directory)){throw 'StrictAuxiliaryUnverified'}
        if($snapshot.HttpAddress-cnotmatch'^127\.0\.0\.1:([1-9][0-9]{0,4})$'-or[int]$Matches[1]-gt65535){throw 'StrictAuxiliaryListenerInvalid'}
        $port=[int]$Matches[1];$listeners=@(Get-NetTCPConnection -State Listen -LocalAddress '127.0.0.1' -LocalPort $port)
        if($listeners.Count-ne1-or$listeners[0].OwningProcess-ne$snapshot.Pid){throw 'StrictAuxiliaryListenerInvalid'}
        $path=Join-Path $directory 'local-access.json';Assert-ProtectedItem $path;$access=[IO.File]::ReadAllText($path)|ConvertFrom-Json
        if($access.Pid-ne$snapshot.Pid-or$access.SessionId-cne$snapshot.SessionId){throw 'StrictAuxiliarySessionChanged'}
        $auth=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$access.Username+':'+[string]$access.Password))
        $null=Invoke-WebRequest -Uri ('http://127.0.0.1:'+$port+'/_pair/stop') -Method Post -Headers @{Authorization='Basic '+$auth} -NoProxy -TimeoutSec 3
        $process=Get-Process -Id ([int]$snapshot.Pid) -ErrorAction SilentlyContinue;if($process){[void]$process.WaitForExit(4000)}
    }catch{}
    foreach($p in @(Get-CimInstance Win32_Process -Filter "Name='route-pair-node.exe'"|Where-Object{$_.ExecutablePath-ieq$binary-and$_.CommandLine-and$_.CommandLine.Contains('--state-dir')-and$_.CommandLine.Contains($directory)})){
        $again=Get-CimInstance Win32_Process -Filter ('ProcessId='+$p.ProcessId) -ErrorAction SilentlyContinue
        if($again-and$again.CreationDate-eq$p.CreationDate-and$again.ExecutablePath-ieq$p.ExecutablePath-and$again.CommandLine-ceq$p.CommandLine){Stop-Process -Id $p.ProcessId -Force}
    }
}
function Assert-StrictNativeEnvironment {
    if((Get-EnvironmentKind)-cne'Original'-or-not$state.PairNativeDaemonOriginalConfirmed){throw 'StrictNativeEnvironmentUnconfirmed'}
}
function Disable-StrictPair {
    Save-Ui 'Disabling' $false '正在关闭设备路线优化'
    Write-AtomicBytes (Join-Path $root 'pair-supervisor.stop.request') ([byte[]]::new(0))
    $pairWatch=Get-StrictPairTask Watchdog;$pair=Get-StrictPairTask Supervisor
    Disable-ScheduledTask -InputObject $pairWatch|Out-Null;Disable-ScheduledTask -InputObject $pair|Out-Null
    Set-WatchdogDisabled
    Clear-OptimizeRequest
    # Stop marker gates the worker and supervisor; the TUN has its independent
    # marker and leased route, so neither can revive an OFF connection.
    Write-AtomicBytes $stopPath ([byte[]]::new(0))
    Invoke-StrictTunStop
    $remaining=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop|Where-Object{$_.DestinationPrefix-ceq'@@TARGET_IP@@/32'-and$_.InterfaceAlias-ceq'PeerRouteOnly'})
    if($remaining.Count){throw 'StrictOwnedRouteStillPresent'}
    $deadline=[datetimeoffset]::UtcNow.AddSeconds(15)
    while(@(Get-StrictPairSupervisors).Count-and[datetimeoffset]::UtcNow-lt$deadline){Start-Sleep -Milliseconds 200}
    foreach($p in @(Get-StrictPairSupervisors)){
        $again=Get-CimInstance Win32_Process -Filter ('ProcessId='+$p.ProcessId) -ErrorAction SilentlyContinue
        if($again-and$again.CreationDate-eq$p.CreationDate-and$again.ExecutablePath-ieq$p.ExecutablePath-and$again.CommandLine-ceq$p.CommandLine){Stop-Process -Id $p.ProcessId -Force}
    }
    Stop-StrictAuxiliary
    Stop-OwnWorker
    # The independent TUN has already removed its exact /32 before either core
    # is stopped. Stop-OwnCore here affects only installed product executables.
    Stop-OwnCore
    Assert-StrictNativeEnvironment
    $remaining=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop|Where-Object{$_.DestinationPrefix-ceq'@@TARGET_IP@@/32'-and$_.InterfaceAlias-ceq'PeerRouteOnly'})
    if($remaining.Count){throw 'StrictOwnedRouteStillPresent'}
    $state.Status='Disabled';Save-State
    Save-Ui 'Disabled' $false '设备路线优化已关闭'
}
function Enable-StrictPair {
    Assert-StrictNativeEnvironment
    foreach($relative in @('pair-switch-functions.ps1','pair-supervisor.ps1','pair-watchdog.ps1','pair-tun.ps1','pair-node/route-pair-node.exe','relay-worker.ps1','download-probe.cjs')){Assert-StrictSwitchPayload $relative}
    $pair=Get-StrictPairTask Supervisor;$pairWatch=Get-StrictPairTask Watchdog
    if([IO.File]::Exists($stopPath)){Assert-NoReparsePath $stopPath;[IO.File]::Delete($stopPath)}
    $pairStop=Join-Path $root 'pair-supervisor.stop.request'
    if([IO.File]::Exists($pairStop)){Assert-NoReparsePath $pairStop;[IO.File]::Delete($pairStop)}
    Save-Ui 'Enabling' $true '正在建立指定设备通道'
    $task=Get-OwnTask;Assert-OwnTask $task
    Enable-ScheduledTask -InputObject $task|Out-Null;Enable-ScheduledTask -InputObject $pair|Out-Null
    if(@(Get-OwnWorkers).Count-eq0){Start-ScheduledTask -InputObject $task}
    if(@(Get-StrictPairSupervisors).Count-eq0){Start-ScheduledTask -InputObject $pair}
    # Cold auxiliary login, transport establishment and worker health confirmation
    # share this bounded window. The PT5M task still leaves time for safe OFF.
    $deadline=[datetimeoffset]::UtcNow.AddSeconds(180);$ready=$false
    $expectedAux=[string]$state.PairAuxStableNodeID;$expectedTarget=[string]$state.PairTargetNodeID
    $expectedModuleHash=[string]$state.SourceHashes.'pair-switch-functions.ps1'
    # The separate operation mutex serializes ON/OFF. Do not hold the install
    # transaction lock while waiting for a worker that needs that same lock to
    # reconnect a failed route or persist its quarantine.
    if(-not$script:locked){throw 'StrictSwitchLockMissing'}
    $mutex.ReleaseMutex();$script:locked=$false
    try{
    do{
        if([IO.File]::Exists($stopPath)-or[IO.File]::Exists($pairStop)){break}
        try{
            $path=Join-Path $root 'strict-pair-status.json';Assert-ProtectedItem $path
            $proof=[IO.File]::ReadAllText($path)|ConvertFrom-Json -DateKind String
            $worker=[IO.File]::ReadAllText((Join-Path $root 'status.json'))|ConvertFrom-Json -DateKind String
            $fresh=[datetimeoffset]::UtcNow-[datetimeoffset]::Parse([string]$proof.UpdatedUtc)
            if($proof.RouteInstalled-eq$true-and$proof.AuxStableNodeID-ceq$expectedAux-and$proof.TargetNodeID-ceq$expectedTarget-and$fresh.TotalSeconds-ge-2-and$fresh.TotalSeconds-le10-and$worker.State-ceq'Running'-and$worker.AccelerationState-ceq'Accelerated'-and$worker.TailscaleRouteConfirmed-eq$true){$ready=$true;break}
        }catch{}
        Start-Sleep -Milliseconds 500
    }while([datetimeoffset]::UtcNow-lt$deadline)
    }finally{
        try{$script:locked=$mutex.WaitOne(60000)}catch [Threading.AbandonedMutexException]{$script:locked=$true}
        if(-not$script:locked){throw 'StrictSwitchResumeBusy'}
    }
    Assert-ProtectedItem $statePath
    $latest=[IO.File]::ReadAllText($statePath)|ConvertFrom-Json -DateKind String
    if($latest.Owner-cne'TailRoute.Isolated.v1'-or$latest.InstallId-cne$state.InstallId-or$latest.RootPath-ine$root-or$latest.PairStrictInstalled-ne$true-or$latest.PairAuxStableNodeID-cne$expectedAux-or$latest.PairTargetNodeID-cne$expectedTarget-or$latest.SourceHashes.'pair-switch-functions.ps1'-cne$expectedModuleHash){throw 'StrictInstallChangedDuringEnable'}
    $script:state=$latest;Assert-StrictNativeEnvironment
    $currentUi=[IO.File]::ReadAllText((Join-Path $root 'switch-state.json'))|ConvertFrom-Json
    if($currentUi.Enabled-eq$false-and$currentUi.State-in@('Disabling','Disabled')){throw 'StrictEnableCancelled'}
    if($currentUi.State-cne'Enabling'-or$currentUi.Enabled-ne$true-or[IO.File]::Exists($stopPath)-or[IO.File]::Exists($pairStop)){throw 'StrictEnableStateChanged'}
    if(-not$ready){throw 'StrictConnectionNotReady'}
    Request-RouteOptimization
    $state.Status='Active';Save-State;Save-Ui 'Enabled' $true '设备通道已连接；本轮优化结果由后台确认'
    $watch=Get-OwnWatchdogTask;Assert-OwnWatchdogTask $watch
    Enable-ScheduledTask -InputObject $watch|Out-Null;Enable-ScheduledTask -InputObject $pairWatch|Out-Null
}
function Invoke-StrictPairSwitch {
    try{
        if($Mode-ceq'Enable'){Enable-StrictPair}else{Disable-StrictPair}
        Write-SafeLog ('Strict pair '+$Mode+' completed; original Tailscale environment and service retained.')
    }catch{
        $code=$_.Exception.Message;if($code-cnotmatch'^[A-Za-z]{1,80}$'){$code='StrictOperationFailed'}
        if(-not$script:locked){try{Save-Ui 'Error' $false '隔离通道事务繁忙，已暂停指定设备优化；可重新开启'}catch{};Write-SafeLog 'Strict operation could not resume install transaction';return}
        if($Mode-ceq'Enable'-and$code-ceq'StrictEnableCancelled'){
            try{Disable-StrictPair;Write-SafeLog 'Strict Enable cancelled by OFF request.'}
            catch{try{Save-Ui 'Error' $false '通道关闭尚未确认，请重试关闭'}catch{}}
            return
        }
        if($Mode-ceq'Enable'){
            try{Disable-StrictPair;Save-Ui 'Error' $false ('隔离通道未开启，已恢复普通 Tailscale：'+$code)}
            catch{try{Save-Ui 'Error' $false '隔离通道恢复尚未确认，请重试关闭'}catch{}}
        }else{try{Save-Ui 'Error' $false ('通道关闭尚未确认，请重试：'+$code)}catch{}}
        Write-SafeLog ('Strict operation incomplete: '+$code)
    }
}
