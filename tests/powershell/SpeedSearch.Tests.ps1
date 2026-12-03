param([Parameter(Mandatory)][string]$Project,[Parameter(Mandatory)][string]$RenderDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop';$checks=0
function Check([bool]$Value,[string]$Message){if(-not$Value){throw $Message};$script:checks++}
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $RenderDirectory 'runtime\relay-worker.ps1'),[ref]$tokens,[ref]$errors)
foreach($name in @('New-DownloadPersistentState','Get-DownloadSpeedFloor','Test-ExpandedSpeedSearch','Update-SpeedSearchResult','Test-EnableOptimizationComparison','Get-DiscoveryBatchPlan','Test-DownloadManagedRouteLost')){
    $fn=$ast.Find({param($a)$a-is[Management.Automation.Language.FunctionDefinitionAst]-and$a.Name-ceq$name},$true)
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Test-RouteQuarantined{param($Name,$Now);return $Name-ceq'Quarantined'}
$script:Settings=@{downloadRouteMinimumSpeedBytesPerSecond=131072}
$script:DownloadState=New-DownloadPersistentState
$members=@('Current','Slow','Deferred','Good','Failed','Quarantined')
$script:DownloadState.Pool=@{Fingerprint=('a'*64);Members=$members;Cursor=0;Visited=@()}
$run=@{PoolFingerprint=('a'*64);NetworkId=('b'*64);OriginalSelection='Current';OptimizeRequestId=[guid]::NewGuid().ToString();CandidateNames=$members}
$now=[datetimeoffset]::UtcNow
function Report([bool]$Low,[bool]$Enough){return @{State='Completed';Error=$null;Metadata=@{BaselineFloorKnown=$true;BaselineBelowFloor=$Low;SelectedStableMeetsFloor=$Enough;BaselineQualified=$true};
    DeferredCandidateNames=@('Deferred');Ranking=@(@{Name='Current';CompleteSamples=2;MinBytesPerSecond=100000;MedianBytesPerSecond=110000;MaxBytesPerSecond=120000});Samples=@(
        @{Name='Current';Phase='BaselineBefore';Valid=$true},@{Name='Slow';Phase='Confirm1';Valid=$true;HttpComplete=$true;Bytes=861670},
        @{Name='Slow';Phase='Confirm2';Valid=$true;HttpComplete=$true;Bytes=861670},@{Name='Deferred';Phase='Screen';Valid=$true})}}
Update-SpeedSearchResult (Report $false $true) $run $true $true $now
Check (-not(Test-ExpandedSpeedSearch)) 'A fast current route triggered global search.'
Update-SpeedSearchResult (Report $false $false) $run $true $true $now
Check (-not(Test-ExpandedSpeedSearch)) 'An inconclusive floor triggered global search.'
Update-SpeedSearchResult (Report $true $false) $run $false $true $now
Check (-not(Test-ExpandedSpeedSearch)) 'An untrusted result triggered global search.'
Update-SpeedSearchResult (Report $true $false) $run $true $true $now
Check (Test-ExpandedSpeedSearch) 'Repeated low baselines did not expand search.'
Check ($script:DownloadState.SpeedSearch.HasComparison) 'The full comparison was lost between batches.'
Check (@($script:DownloadState.SpeedSearch.Attempted).Count-eq3) 'Unattempted nodes were falsely counted.'
$search=$script:DownloadState.SpeedSearch
$scan=@{Fingerprint=('a'*64);Members=$members;Cursor=0;Visited=$search.Attempted}
$batch=Get-DiscoveryBatchPlan $scan 'Current' $search.Deferred
Check ($batch.CandidateNames[1]-ceq'Deferred') 'An unconfirmed screened candidate was skipped forever.'
Check ('Good'-cin$batch.CandidateNames-and'Slow'-cnotin$batch.CandidateNames) 'Expanded search repeated finished nodes or skipped untested ones.'
$before=$search|ConvertTo-Json -Depth 8
Update-SpeedSearchResult (Report $true $false) $run $false $false $now
Check (($search|ConvertTo-Json -Depth 8)-ceq$before) 'An interrupted comparison advanced global coverage.'
$enough=Report $false $true
$enough.Ranking+=@{Name='Good';CompleteSamples=2;MinBytesPerSecond=160000}
$enough.Samples+=@{Name='Good';Phase='Confirm1';Valid=$true;HttpComplete=$true;Bytes=861670}
$enough.Samples+=@{Name='Good';Phase='Confirm2';Valid=$true;HttpComplete=$true;Bytes=861670}
Update-SpeedSearchResult $enough $run $true $true $now
Check ($search.State-ceq'TargetMet') 'Stable adequate speed did not stop expanded search.'
Check ('Good'-cin$search.Qualified-and'Good'-cin$search.Attempted) 'The successful final batch disappeared from search coverage.'
Update-SpeedSearchResult (Report $true $false) $run $true $true $now
$finish=Report $true $false
$finish.DeferredCandidateNames=@();$finish.Samples=@(@{Name='Deferred';Phase='Confirm1';Valid=$false},@{Name='Good';Phase='Screen';Valid=$false},@{Name='Failed';Phase='Screen';Valid=$false})
Update-SpeedSearchResult $finish $run $true $true $now
Check ($script:DownloadState.SpeedSearch.State-ceq'Exhausted') 'Exhausted candidates caused an unbounded search loop.'
Check (@($script:DownloadState.SpeedSearch.Failed).Count-eq3) 'Failed nodes were reported as fully qualified.'
Check (@($script:DownloadState.SpeedSearch.Qualified).Count-eq1) 'Short reads were counted as full confirmation.'
$many=@('Current')+@(1..40|ForEach-Object{'Node'+$_})
$bounded=Get-DiscoveryBatchPlan @{Fingerprint=('a'*64);Members=$many;Cursor=0;Visited=@()} 'Current' @()
Check ($bounded.CandidateNames.Count-eq12) 'Normal candidate count is not bounded to twelve.'
Check ((Get-DownloadSpeedFloor)-eq131072) 'Default floor changed.'
$script:Settings.downloadRouteMinimumSpeedBytesPerSecond=262144
Check ((Get-DownloadSpeedFloor)-eq262144) 'The configured speed floor was ignored.'
Check (-not(Test-DownloadManagedRouteLost 'Current' $run @{Failures=1;Ready=$false})) 'One failed generic health sample cancelled a valid owned-path comparison.'
Check (-not(Test-DownloadManagedRouteLost 'Current' $run @{Failures=2;Ready=$false})) 'Two transient generic failures bypassed the existing three-failure policy.'
Check (Test-DownloadManagedRouteLost 'Current' $run @{Failures=3;Ready=$false}) 'Repeated failures did not cancel the measurement.'
Check (Test-DownloadManagedRouteLost 'Other' $run @{Failures=0;Ready=$true}) 'A managed selector change did not cancel the measurement.'
Check (Test-DownloadManagedRouteLost 'Current' $run $null) 'Missing managed route observation was silently accepted.'

# Exercise the real completion scheduler: a partial pool must no longer make
# a healthy comparison scan the remaining subscription every five minutes.
foreach($name in @('Complete-DownloadProbeResult','Update-DiscoveryProgress')){
    $fn=$ast.Find({param($a)$a-is[Management.Automation.Language.FunctionDefinitionAst]-and$a.Name-ceq$name},$true)
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Test-DownloadResultIdentity{param($Result,$Run);return $true}
function Complete-WorkerDownloadUsage{param($Result,$Run,$Matched)}
function Get-DownloadNetworkId{return ('b'*64)}
function Test-ProxyObservationFresh{param($Health,$Now);return $true}
function Save-DownloadRouteState{}
function Test-PendingEnableOptimization{return [bool]$script:DownloadState.PendingOptimizeRequestId}
function Convert-DownloadUtc($Value){return [datetimeoffset]::Parse([string]$Value)}
$script:Settings=@{downloadRouteMinimumSpeedBytesPerSecond=131072;downloadRouteRetrySeconds=300;downloadRouteIntervalSeconds=7200;downloadRouteResultMaxAgeSeconds=21600}
$script:ConfigPath=Join-Path $RenderDirectory 'completion-fixture.txt'
[IO.File]::WriteAllText($script:ConfigPath,'fixture only')
$script:HealthEpochUtc=$now
$script:ProxyHealth=@{Current=@{Ready=$true;LastAlive=$true}}
$script:DownloadState=New-DownloadPersistentState
$script:DownloadState.Pool=@{Fingerprint=('a'*64);Members=$members;Cursor=0;Visited=@();Scores=@();CycleComplete=$false}
$run.ConfigHash=(Get-FileHash -LiteralPath $script:ConfigPath).Hash
$run.HealthEpochUtc=$now.ToString('o');$run.StartedUtc=$now.AddMinutes(-1).ToString('o');$run.BatchCursor=0;$run.NextBatchCursor=1
$run.OptimizeRequestId=$null
$healthy=Report $false $true
$healthy.CompletedUtc=$now.ToString('o');$healthy.Restore=@{Succeeded=$true};$healthy.Recommendation=$null
Complete-DownloadProbeResult $healthy $run $true $now $members
Check (($script:DownloadNextDueUtc-$now).TotalSeconds-eq7200) 'Healthy speed still triggered a subscription-wide follow-up scan.'
Check (-not(Test-ExpandedSpeedSearch)) 'Healthy completion opened expanded search.'
$run.BatchCursor=1;$run.NextBatchCursor=2;$run.OptimizeRequestId=[guid]::NewGuid().ToString()
$script:DownloadState.PendingOptimizeRequestId=$run.OptimizeRequestId
$low=Report $true $false
$low.CompletedUtc=$now.ToString('o');$low.Restore=@{Succeeded=$true};$low.Recommendation=$null
Complete-DownloadProbeResult $low $run $true $now $members
Check (($script:DownloadNextDueUtc-$now).TotalSeconds-eq15) 'Low speed did not promptly schedule another idle-protected batch.'
Check ($script:DownloadState.EnableOptimizationState-ceq'Searching') 'A low-speed partial search was falsely marked complete.'
$run.BatchCursor=2;$run.NextBatchCursor=3
Complete-DownloadProbeResult $healthy $run $true $now $members
Check ($script:DownloadState.EnableOptimizationState-ceq'Applying') 'An adequate result skipped application verification or stayed in global search.'
Check ($null-ne$script:DownloadState.PendingOptimizeRequestId) 'A measured result was marked complete before actual route application.'
$script:DownloadState=New-DownloadPersistentState
$script:DownloadState.Pool=@{Fingerprint=('a'*64);Members=$members;Cursor=0;Visited=@();Scores=@();CycleComplete=$false}
$script:DownloadState.PendingOptimizeRequestId=$run.OptimizeRequestId
$run.BatchCursor=0;$run.NextBatchCursor=1
$incomplete=Report $false $true
$incomplete.CompletedUtc=$now.ToString('o');$incomplete.Restore=@{Succeeded=$true};$incomplete.Recommendation=$null
$incomplete.Samples=@(@{Name='Current';Phase='BaselineBefore';Valid=$true},@{Name='Failed';Phase='Screen';Valid=$false})
Complete-DownloadProbeResult $incomplete $run $true $now $members
Check ($script:DownloadState.EnableOptimizationState-ceq'Retrying') 'A current-route-only result falsely completed the manual comparison.'
Check (($script:DownloadNextDueUtc-$now).TotalSeconds-eq300) 'An unfinished manual comparison was delayed for the normal two-hour interval.'
[pscustomobject]@{Suite='ConditionalSpeedSearch';State='Passed';Assertions=$checks;ExternalNetworkCalls=0;SystemChanges=0}|ConvertTo-Json -Compress
