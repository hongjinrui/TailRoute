param([Parameter(Mandatory)][string]$Project,[Parameter(Mandatory)][string]$RenderDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$checks=0
function Check([bool]$Value,[string]$Message){if(-not$Value){throw $Message};$script:checks++}
function Import-TestFunction([string]$Name){
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $RenderDirectory 'runtime\relay-worker.ps1'),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw 'Rendered worker did not parse.'}
    $fn=$ast.Find({param($a)$a-is[Management.Automation.Language.FunctionDefinitionAst]-and$a.Name-ceq$Name},$true)
    if(-not$fn){throw ('Missing function '+$Name)}
    . ([scriptblock]::Create($fn.Extent.Text.Replace(('function '+$Name),('function script:'+$Name))))
}
Import-TestFunction 'Get-DownloadRoundBudget'
Check ((Get-DownloadRoundBudget 6619838 12MB)-eq6619838) 'A usable partial budget was rejected.'
Check ((Get-DownloadRoundBudget 64MB 12MB)-eq12MB) 'Per-round limit was exceeded.'
Check ((Get-DownloadRoundBudget 64MB 4MB)-eq4MB) 'Configured per-round limit was exceeded.'
Check ((Get-DownloadRoundBudget 0 12MB)-eq0) 'Exhausted budget was accepted.'
Check ((Get-DownloadRoundBudget (-1) 12MB)-eq0) 'Negative budget was accepted.'
Check ((Get-DownloadRoundBudget 512KB 12MB)-eq0) 'A budget below the minimum useful round was accepted.'

Import-TestFunction 'Update-StartupHealthChecks'
$script:HealthEpochUtc=[datetimeoffset]::UtcNow
$now=$script:HealthEpochUtc
$script:Settings=@{healthCheckUrl='https://derp20b.tailscale.com/derp/probe'}
$script:RelayConfig=@{secret='fixture-only'};$script:ApiBase='http://127.0.0.1:1'
$script:SelectedProxy='Current';$script:SelectedProxyHealthy=$false
$script:BoundedHealthNames=@('Other-1','Other-2','Other-3','Current')
$script:BoundedHealthSchedule=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$script:BoundedHealthSchedule['Current']=@{Epoch=$script:HealthEpochUtc.ToString('o');Attempts=2;Completed=2L;NextUtc=$now}
$script:RecoveryHealthBatch=$null;$script:BootstrapRequests=@();$script:DownloadNextDueUtc=$now.AddHours(1)
$script:SentHealthNames=[Collections.Generic.List[string]]::new()
function Record-WorkerHealthEstimate([string]$Name){}
function Write-WorkerLog([string]$Code,[string]$Message){throw 'Unexpected health request failure.'}
$script:BootstrapHttp=[pscustomobject]@{}
$script:BootstrapHttp|Add-Member ScriptMethod SendAsync {
    param($Message,$Cancellation)
    $name=[uri]::UnescapeDataString(($Message.RequestUri.AbsolutePath-split'/')[2])
    $script:SentHealthNames.Add($name)
    return [Threading.Tasks.Task]::FromResult([Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK))
}
Update-StartupHealthChecks $now
Check ($script:SentHealthNames[0]-ceq'Current') 'The active route was queued behind unrelated candidates.'
Check (($script:BoundedHealthSchedule['Current'].NextUtc-$now).TotalSeconds-eq3) 'The third active-route confirmation was deferred for one minute.'
Check ($script:BootstrapRequests.Count-eq4) 'Health concurrency limit changed.'
Update-StartupHealthChecks ($now.AddSeconds(3))
Check (($script:BoundedHealthSchedule['Current'].NextUtc-$now.AddSeconds(3)).TotalSeconds-eq60) 'Fast retries were not bounded.'
$script:SelectedProxyHealthy=$true
$script:BoundedHealthSchedule['Current'].NextUtc=$now.AddSeconds(70)
$script:SentHealthNames.Clear()
Update-StartupHealthChecks ($now.AddSeconds(70))
Check (@($script:SentHealthNames|Where-Object{$_-cne'Current'}).Count-eq0) 'Healthy steady state restarted unrelated candidate probes.'
foreach($request in @($script:BootstrapRequests)){
    try{$response=$request.Task.GetAwaiter().GetResult();$response.Dispose()}catch{}
    $request.Message.Dispose();$request.Cancellation.Dispose()
}
[pscustomobject]@{Suite='RouteScheduling';State='Passed';Assertions=$checks;ExternalNetworkCalls=0;SystemChanges=0}|ConvertTo-Json -Compress
