param([Parameter(Mandatory)][string]$Project,[Parameter(Mandatory)][string]$RenderDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$checks=0
function Check([bool]$Value,[string]$Message){if(-not$Value){throw $Message};$script:checks++}
function Import-TestFunction([string]$Name,[string]$FileName='relay-worker.ps1'){
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $RenderDirectory ('runtime\'+$FileName)),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw 'Rendered worker did not parse.'}
    $fn=$ast.Find({param($a)$a-is[Management.Automation.Language.FunctionDefinitionAst]-and$a.Name-ceq$Name},$true)
    if(-not$fn){throw ('Missing function '+$Name)}
    . ([scriptblock]::Create($fn.Extent.Text.Replace(('function '+$Name),('function script:'+$Name))))
}
foreach($name in @('New-DownloadPersistentState','Test-PendingEnableOptimization','Get-DownloadDayBudget','Test-EnableOptimizationComparison','Complete-EnableOptimizationIfApplied')){Import-TestFunction $name}
$request=[guid]::NewGuid().ToString('D')
$script:DownloadState=New-DownloadPersistentState
$script:DownloadState.PendingOptimizeRequestId=$request
$script:Settings=@{downloadRouteRoundBudgetBytes=12MB};$script:UsageReady=$true;$script:SelectedProxy='Current'
function Test-StrictPeerMode{return $true}
function Get-WorkerSubscriptionId([string]$Name){return 'fixture'}
function Get-RelayUsageSummary{param($RootDirectory,$SubscriptionId,$At);return @{AccountingState='Ready';SubscriptionId=$SubscriptionId;AutomaticProbe=@{DayRemainingBytes=0L;MonthRemainingBytes=0L}}}
$script:Root=$RenderDirectory
Check ((Get-DownloadDayBudget ([datetimeoffset]::UtcNow))-eq12MB) 'A manual enable was blocked by exhausted automatic budgets.'
$script:DownloadState.PendingOptimizeRequestId=$null
Check ((Get-DownloadDayBudget ([datetimeoffset]::UtcNow))-eq0) 'An automatic round bypassed its budgets.'
$script:DownloadState.PendingOptimizeRequestId=$request
$run=@{OptimizeRequestId=$request;OriginalSelection='Current';CandidateNames=@('Current','Alternative')}
$result=@{State='Completed';Metadata=@{BaselineQualified=$true};Samples=@(
    @{Name='Alternative';Phase='Confirm1';Valid=$true;HttpComplete=$true;Bytes=1048576},
    @{Name='Alternative';Phase='Confirm2';Valid=$true;HttpComplete=$true;Bytes=1048576})}
Check (Test-EnableOptimizationComparison $result $run) 'A full comparison was not recognized.'
$result.Samples=$result.Samples[0..0]
Check (-not(Test-EnableOptimizationComparison $result $run)) 'One confirmation was falsely reported as complete.'
$result.Samples=@(@{Name='Alternative';Phase='Confirm1';Valid=$true;HttpComplete=$true;Bytes=1048576},@{Name='Alternative';Phase='Confirm2';Valid=$true;HttpComplete=$true;Bytes=1048576})
$result.Metadata.BaselineQualified=$false
Check (-not(Test-EnableOptimizationComparison $result $run)) 'An unqualified baseline was falsely reported as complete.'
$result.Metadata.RecoveryAfterRepeatedDownloadDeadline=$true
Check (Test-EnableOptimizationComparison $result $run) 'A verified recovery comparison was rejected.'
$result.State='Cancelled'
Check (-not(Test-EnableOptimizationComparison $result $run)) 'A cancelled run was falsely reported as complete.'

$script:HealthEpochUtc=[datetimeoffset]::UtcNow
$script:DownloadState.EnableOptimizationState='Applying'
$script:DownloadState.MeasuredOptimizeRequestId=$request
$script:DownloadState.EnableOptimizationSelection='Alternative'
$script:DownloadState.EnableOptimizationNetworkId='network-fixture'
$script:DownloadState.EnableOptimizationEpoch=$script:HealthEpochUtc.ToString('o')
$script:DownloadState.LastMeasuredUtc=$script:HealthEpochUtc.ToString('o')
$script:SelectedProxy='Alternative';$script:SelectedProxyHealthy=$true;$script:TailscaleRouteConfirmed=$true
$script:RouteDataPathVerdict='Unknown';$script:ProofChecks=0;$script:Saved=0
function Get-DownloadNetworkId{return 'network-fixture'}
function Get-PairTargetRouteProof{$script:ProofChecks++;return @{Verified=$true}}
function Save-DownloadRouteState{$script:Saved++}
function Write-WorkerLog{param($Code,$Message)}
$script:Quarantined=$false
function Test-RouteQuarantined{param($Name);return $script:Quarantined}
function Convert-DownloadUtc($Value){return [datetimeoffset]::Parse([string]$Value)}
Complete-EnableOptimizationIfApplied
Check ($script:DownloadState.PendingOptimizeRequestId-ceq$request) 'An unconfirmed data path was falsely marked optimized.'
$script:RouteDataPathVerdict='KnownAvailable';$script:SelectedProxy='Current'
Complete-EnableOptimizationIfApplied
Check ($script:DownloadState.PendingOptimizeRequestId-ceq$request) 'A measured but unapplied selection was falsely marked optimized.'
$script:SelectedProxy='Alternative'
Complete-EnableOptimizationIfApplied
Check ($null-eq$script:DownloadState.PendingOptimizeRequestId) 'An applied verified selection did not complete.'
Check ($script:DownloadState.CompletedOptimizeRequestId-ceq$request-and$script:DownloadState.EnableOptimizationState-ceq'Completed') 'Completion was not bound to its enable request.'
Check ($script:ProofChecks-eq1-and$script:Saved-eq1) 'The real route proof was skipped.'
$script:DownloadState.PendingOptimizeRequestId=[guid]::NewGuid().ToString('D')
Complete-EnableOptimizationIfApplied
Check ($null-ne$script:DownloadState.PendingOptimizeRequestId) 'An older result completed a new enable request.'
$script:DownloadState.MeasuredOptimizeRequestId=$script:DownloadState.PendingOptimizeRequestId
$script:DownloadState.EnableOptimizationState='Applying';$script:Quarantined=$true
Complete-EnableOptimizationIfApplied
Check ($script:DownloadState.EnableOptimizationState-ceq'Retrying'-and$null-ne$script:DownloadState.PendingOptimizeRequestId) 'A failed applied route remained stuck or was falsely completed.'
$script:Quarantined=$false;$script:DownloadState.MeasuredOptimizeRequestId=$script:DownloadState.PendingOptimizeRequestId
$script:DownloadState.EnableOptimizationState='Applying';$script:DownloadState.LastMeasuredUtc=$script:HealthEpochUtc.AddMinutes(-2).ToString('o')
Complete-EnableOptimizationIfApplied
Check ($script:DownloadState.EnableOptimizationState-ceq'Retrying') 'An expired application attempt remained stuck indefinitely.'
Import-TestFunction 'Update-DiscoveryProgress'
$pending=$script:DownloadState.PendingOptimizeRequestId
$script:DownloadState.Pool=@{Fingerprint=('a'*64);Cursor=0;Members=@('Current','Alternative');Visited=@();Scores=@();CycleComplete=$false}
$progressRun=@{PoolFingerprint=('a'*64);BatchCursor=0;NextBatchCursor=1;CandidateNames=@('Current','Alternative');OptimizeRequestId=$pending}
$progress=@{Samples=@(@{Name='Alternative';Phase='Screen';Valid=$false});Ranking=@()}
Check (Update-DiscoveryProgress $progress $progressRun $true ([datetimeoffset]::UtcNow)) 'A failed candidate did not advance discovery.'
Check ($script:DownloadState.PendingOptimizeRequestId-ceq$pending) 'Candidate discovery cleared an unfinished enable request.'

Import-TestFunction 'Request-RouteOptimization' 'relay-switch.ps1'
Import-TestFunction 'Clear-OptimizeRequest' 'relay-switch.ps1'
$optimizeRequestPath=Join-Path $RenderDirectory ('enable-request-fixture-'+[guid]::NewGuid().ToString('N')+'.json')
function Assert-NoReparsePath([string]$Path){if($Path-cne$script:optimizeRequestPath){throw 'Unexpected fixture path.'}}
function Assert-ProtectedItem([string]$Path){Assert-NoReparsePath $Path}
function Write-AtomicBytes([string]$Path,[byte[]]$Bytes){Assert-NoReparsePath $Path;[IO.File]::WriteAllBytes($Path,$Bytes)}
try{
    Request-RouteOptimization
    $first=[IO.File]::ReadAllText($optimizeRequestPath)|ConvertFrom-Json
    Request-RouteOptimization
    $resumed=[IO.File]::ReadAllText($optimizeRequestPath)|ConvertFrom-Json
    Check ($first.RequestId-ceq$resumed.RequestId) 'Resuming ON manufactured another manual request.'
    Clear-OptimizeRequest
    Check (-not[IO.File]::Exists($optimizeRequestPath)) 'OFF did not clear its request.'
    Request-RouteOptimization
    $next=[IO.File]::ReadAllText($optimizeRequestPath)|ConvertFrom-Json
    Check ($next.RequestId-cne$first.RequestId) 'A genuine OFF-to-ON reused an old completed request.'
}finally{if([IO.File]::Exists($optimizeRequestPath)){[IO.File]::Delete($optimizeRequestPath)}}
Import-TestFunction 'Reset-ProxySelectionState'
function Stop-BootstrapRequests{}
function Request-DownloadProbeAbort([string]$Reason){}
$script:RouteDataPathMonitor=$null;$script:DownloadRequestedEnabled=$true
$script:Settings.downloadRouteInitialDelaySeconds=60
Reset-ProxySelectionState
Check ($script:DownloadNextDueUtc-eq$script:HealthEpochUtc) 'Restarting a pending manual request added an extra idle delay.'
$script:DownloadState.PendingOptimizeRequestId=$null
Reset-ProxySelectionState
Check (($script:DownloadNextDueUtc-$script:HealthEpochUtc).TotalSeconds-eq60) 'Automatic startup delay was removed.'
[pscustomobject]@{Suite='MandatoryEnableOptimization';State='Passed';Assertions=$checks;SystemChanges=0;ExternalNetworkCalls=0}|ConvertTo-Json -Compress
