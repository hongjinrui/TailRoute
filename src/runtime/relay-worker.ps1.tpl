#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$RootDirectory = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script:Root = [System.IO.Path]::GetFullPath($RootDirectory).TrimEnd('\')
$script:ConfigPath = Join-Path $script:Root 'config.json'
$script:CorePath = Join-Path $script:Root 'relay-core.exe'
$script:SettingsPath = Join-Path $script:Root 'worker-settings.json'
$script:StopPath = Join-Path $script:Root 'stop.request'
$script:LogPath = Join-Path $script:Root 'worker.log'
$script:StatusPath = Join-Path $script:Root 'status.json'
$script:CoreProcess = $null
$script:CoreOwned = $false
$script:CoreStartTime = $null
$script:DrainTasks = @()
$script:Http = $null
$script:BootstrapHttp = $null
$script:BootstrapRequests = @()
$script:BootstrapRounds = 0
$script:NextBootstrapUtc = [datetimeoffset]::MinValue
$script:LockHandle = $null
$script:RecentError = $null
$script:RecentErrorUtc = $null
$script:LastLogKey = ''
$script:LastStatusText = ''
$script:LastStatusWrite = [datetime]::MinValue
$script:LastPreferenceSignature = ''
$script:LastAppliedRegion = $null
$script:LastRequestedRegion = $null
$script:DesiredDerpRegion = 0
$script:ObservedSelfRelay = $null
$script:ObservedSelfOnline = $null
$script:ObservedTargetPeerOnline = $null
$script:RouteDataPathMonitor = $null
$script:RouteDataPathVerdict = 'Unknown'
$script:RouteDataPathReason = 'Initial'
$script:PairControlProof = $null
$script:RouteRecovery = $null
$script:RouteRecoveryState = 'Idle'
$script:RouteQuarantine = [Collections.Generic.Dictionary[string,datetimeoffset]]::new([StringComparer]::Ordinal)
$script:RouteIsolationPersistencePending = $false
$script:TailscaleRouteConfirmed = $false
$script:NextRouteObservation = [datetime]::MinValue
$script:ObservedDaemonSignature = ''
$script:PreferenceRetryCount = 0
$script:PreferenceRetrySignature = ''
$script:NextPreferenceAttempt = [datetime]::MinValue
$script:NextCoreStart = [datetime]::MinValue
$script:ActiveNetwork = $null
$script:PendingNetworkKey = ''
$script:PendingNetworkSamples = 0
$script:SelectedProxy = $null
$script:SelectedProxyHealthy = $false
$script:AccelerationState = 'WaitingForHealthyProxy'
$script:ProxyHealth = @{}
$script:HealthEpochUtc = [datetimeoffset]::UtcNow
$script:SelectionInitialized = $false
$script:ConnectionsResetPending = $false
$script:LastProxySwitchUtc = [datetime]::MinValue
$script:CoreUnhealthySamples = 0
$script:State = 'Starting'
$script:DownloadProcess = $null
$script:DownloadRun = $null
$script:DownloadMutex = $null
$script:DownloadMutexHeld = $false
$script:DownloadDrains = @()
$script:DownloadAbortUtc = $null
$script:DownloadProbeState = 'Disabled'
$script:DownloadNextDueUtc = [datetimeoffset]::MaxValue
$script:DownloadState = $null
$script:DownloadRecoveryPending = $true
$script:DownloadAdoptionGraceUtc = [datetimeoffset]::MinValue
$script:DownloadScheduleNetworkId = ''
$script:DownloadRequestedEnabled = $false
$script:DownloadDependenciesReady = $false
$script:DownloadDependencyRetryUtc = [datetimeoffset]::MinValue
$script:ProviderContentFingerprint = ''
$script:NetworkHasBeenInitialized = $false
$script:CoreHasBeenInitialized = $false
$script:PhysicalProfileKeyCache = @{}
$script:BoundedHealthNames = @()
$script:BoundedHealthSchedule = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$script:DiscoveryBatch = $null
$script:RecoveryHealthBatch = $null
$workerSelf = [Diagnostics.Process]::GetCurrentProcess()
try { $script:WorkerStartedUtc = $workerSelf.StartTime.ToUniversalTime().ToString('o') } finally { $workerSelf.Dispose() }

# Worker process, route and probe coordination.
function Test-StrictPeerMode {
    return $script:Settings -is [Collections.IDictionary] -and $script:Settings.Contains('strictPeerMode') -and
        $script:Settings['strictPeerMode'] -is [bool] -and $script:Settings['strictPeerMode']
}
function Convert-PairControlUtc($Value) {
    if($Value-is[datetimeoffset]){return $Value.ToUniversalTime()}
    if($Value-is[datetime]){
        if($Value.Kind-eq[DateTimeKind]::Unspecified){throw 'PairTimestampAmbiguous'}
        return ([datetimeoffset]$Value).ToUniversalTime()
    }
    $parsed=[datetimeoffset]::MinValue
    if($Value-isnot[string]-or-not[datetimeoffset]::TryParse($Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind,[ref]$parsed)){throw 'PairTimestampInvalid'}
    return $parsed.ToUniversalTime()
}
function Assert-ProtectedPairItem([string]$Path,$Manifest,[switch]$RootDirectory) {
    $cursor=[IO.Path]::GetFullPath($Path)
    while($cursor){
        $item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
        if($item.Attributes-band[IO.FileAttributes]::ReparsePoint){throw 'PairReparsePath'}
        $parent=[IO.Directory]::GetParent($cursor);if($null-eq$parent){break};$cursor=$parent.FullName
    }
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    if($RootDirectory-and-not$acl.AreAccessRulesProtected){throw 'PairUnprotectedRoot'}
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value-notin@('S-1-5-18','S-1-5-32-544')){throw 'PairOwnerInvalid'}
    $readMask=[int64]([Security.AccessControl.FileSystemRights]::ReadAndExecute-bor[Security.AccessControl.FileSystemRights]::Synchronize)
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType-ne[Security.AccessControl.AccessControlType]::Allow-or$rule.IdentityReference.Value-in@('S-1-5-18','S-1-5-32-544')){continue}
        if($rule.IdentityReference.Value-cne$Manifest.ReadOnlyUserSid-or(([int64]$rule.FileSystemRights-band(-bnot$readMask))-ne0)){throw 'PairAclInvalid'}
    }
}
function Get-PairControlIdentity {
    if(-not(Test-StrictPeerMode)-or$script:Root-ine'C:\ProgramData\TailRoute'){throw 'PairModeUnavailable'}
    $manifestPath=Join-Path $script:Root 'install-state.json'
    $manifest=[IO.File]::ReadAllText($manifestPath)|ConvertFrom-Json -AsHashtable -DateKind String
    if($manifest.Owner-cne'TailRoute.Isolated.v1'-or$manifest.RootPath-ine$script:Root-or
        $manifest.InstallId-cne'@@INSTALL_ID@@'){throw 'PairInstallInvalid'}
    Assert-ProtectedPairItem $script:Root $manifest -RootDirectory
    Assert-ProtectedPairItem $manifestPath $manifest
    $pairRoot=Join-Path $script:Root 'pair-node';$accessPath=Join-Path $pairRoot 'control-access.json'
    $statusPath=Join-Path $pairRoot 'status.json';$exePath=Join-Path $pairRoot 'route-pair-node.exe'
    foreach($path in @($pairRoot,$accessPath,$statusPath,$exePath)){Assert-ProtectedPairItem $path $manifest}
    if((Get-Item -LiteralPath $accessPath).Length-gt16384-or(Get-Item -LiteralPath $statusPath).Length-gt65536){throw 'PairStateTooLarge'}
    $access=[IO.File]::ReadAllText($accessPath)|ConvertFrom-Json -AsHashtable -DateKind String
    $status=[IO.File]::ReadAllText($statusPath)|ConvertFrom-Json -AsHashtable -DateKind String
    $expectedHash=$manifest.SourceHashes['pair-node/route-pair-node.exe']
    if($expectedHash-cnotmatch'^[A-F0-9]{64}$'-or(Get-FileHash -LiteralPath $exePath).Hash-cne$expectedHash){throw 'PairExecutableIntegrityInvalid'}
    if($access.SchemaVersion-ne1-or$access.Host-cne'127.0.0.1'-or$access.Port-isnot[long]-and$access.Port-isnot[int]-or
        $access.Port-lt1024-or$access.Port-gt65535-or$access.Pid-isnot[long]-and$access.Pid-isnot[int]-or$access.Pid-le0-or
        $access.Secret-isnot[string]-or$access.Secret.Length-lt32-or$access.Secret.Length-gt512-or$access.Secret-match'[\x00-\x20\x7f]'-or
        $access.SessionId-cnotmatch'^[a-fA-F0-9]{32}$'-or$access.Pid-ne$status.Pid-or$access.SessionId-cne$status.SessionId){throw 'PairAccessInvalid'}
    $started=Convert-PairControlUtc $access.StartedUtc
    if($started.UtcTicks-ne(Convert-PairControlUtc $status.ProcessStartedUtc).UtcTicks){throw 'PairEpochInvalid'}
    $listeners=@(Get-NetTCPConnection -LocalPort ([int]$access.Port) -State Listen -ErrorAction Stop)
    if($listeners.Count-ne1-or$listeners[0].LocalAddress-cne'127.0.0.1'-or$listeners[0].OwningProcess-ne$access.Pid){throw 'PairListenerInvalid'}
    $process=Get-Process -Id ([int]$access.Pid) -ErrorAction Stop
    try {
        if($process.Path-ine$exePath-or$process.StartTime.ToUniversalTime().Ticks-ne$started.UtcTicks){throw 'PairProcessInvalid'}
    }finally{$process.Dispose()}
    $script:PairControlProof=@{Pid=[int]$access.Pid;StartedUtc=[string]$access.StartedUtc;SessionId=[string]$access.SessionId;VerifiedUtc=[datetimeoffset]::UtcNow.ToString('o')}
    return @{Host='127.0.0.1';Port=[int]$access.Port;Secret=[string]$access.Secret;Pid=[int]$access.Pid;
        StartedUtc=[string]$access.StartedUtc;SessionId=[string]$access.SessionId;TargetNodeID=[string]$status.TargetNodeID}
}
function Test-PairResponseIdentity($Response,$Identity) {
    try {
        return $Response-is[Collections.IDictionary]-and$Response.Pid-eq$Identity.Pid-and
            $Response.SessionId-ceq$Identity.SessionId-and
            (Convert-PairControlUtc $Response.StartedUtc).UtcTicks-eq(Convert-PairControlUtc $Identity.StartedUtc).UtcTicks
    }catch{return $false}
}
function Assert-PairTargetRouteSelection($Receipt,$Adapters,$Routes,$Interfaces,[datetimeoffset]$Now=[datetimeoffset]::UtcNow) {
    if($Receipt.TargetIP-cne'@@TARGET_IP@@'-or$Receipt.TargetPrefix-cne'@@TARGET_IP@@/32'-or$Receipt.InterfaceIndex-le0-or$Receipt.AdapterName-cne'PeerRouteOnly'){throw 'PairRouteTargetInvalid'}
    $adapters=@($Adapters|Where-Object{[int]$_.ifIndex-eq[int]$Receipt.InterfaceIndex})
    if($adapters.Count-ne1-or$adapters[0].Name-cne'PeerRouteOnly'-or
        ([guid]$adapters[0].InterfaceGuid).ToString('D')-cne([guid]$Receipt.InterfaceGuid).ToString('D')-or[string]$adapters[0].Status-cne'Up'){throw 'PairRouteAdapterInvalid'}
    $own=@($Routes|Where-Object{$_.DestinationPrefix-ceq$Receipt.TargetPrefix-and[int]$_.InterfaceIndex-eq[int]$Receipt.InterfaceIndex})
    if($own.Count-ne1-or$own[0].InterfaceAlias-cne'PeerRouteOnly'-or$own[0].NextHop-cne'0.0.0.0'-or$own[0].RouteMetric-ne0-or[string]$own[0].Protocol-cne'NetMgmt'){throw 'PairRouteMissingOrChanged'}
    foreach($field in @('ValidLifetime','PreferredLifetime')){
        $seconds=$own[0].$field.TotalSeconds
        if(-not[double]::IsFinite($seconds)-or$seconds-le2-or$seconds-gt31){throw 'PairRouteLeaseUnavailable'}
    }
    if($own[0].PSObject.Properties['Immortal']-and$own[0].Immortal){throw 'PairRouteLeaseUnavailable'}
    $iface=@($Interfaces|Where-Object{[int]$_.InterfaceIndex-eq[int]$Receipt.InterfaceIndex})
    if($iface.Count-ne1-or$iface[0].InterfaceMetric-ne1){throw 'PairRouteMetricInvalid'}
    foreach($route in @($Routes|Where-Object{$_.DestinationPrefix-ceq$Receipt.TargetPrefix-and[int]$_.InterfaceIndex-ne[int]$Receipt.InterfaceIndex})){
        $other=@($Interfaces|Where-Object{[int]$_.InterfaceIndex-eq[int]$route.InterfaceIndex})
        if($other.Count-ne1-or$route.RouteMetric-lt0-or$other[0].InterfaceMetric-lt0-or
            ([long]$route.RouteMetric+[long]$other[0].InterfaceMetric)-le1){throw 'PairRouteNotPreferred'}
    }
    $leaseAge=($Now-(Convert-PairControlUtc $Receipt.LastLeaseUtc)).TotalSeconds
    if($leaseAge-lt-2-or$leaseAge-gt30){throw 'PairRouteReceiptStale'}
    return [double]$own[0].ValidLifetime.TotalSeconds
}
function Assert-PairTargetBinding($Receipt,$Settings,$ControlIdentity,$Manifest) {
    if($Receipt.SchemaVersion-ne1-or$Receipt.Owner-cne'TailRoute.PeerTun.v1'-or$Receipt.InstallId-cne$Manifest.InstallId-or
        $Receipt.State-cne'Active'-or$Receipt.RouteInstalled-isnot[bool]-or-not$Receipt.RouteInstalled-or
        $Settings.SchemaVersion-ne1-or$Settings.TargetPeerIp-cne'@@TARGET_IP@@'-or$Receipt.TargetIP-cne$Settings.TargetPeerIp-or
        $Receipt.TargetNodeID-cne$Settings.TargetPeerId-or$Receipt.TargetNodeID-cne$ControlIdentity.TargetNodeID-or
        $Receipt.HelperPid-ne$ControlIdentity.Pid-or$Receipt.HelperSessionId-cne$ControlIdentity.SessionId-or
        (Convert-PairControlUtc $Receipt.HelperCreatedUtc).UtcTicks-ne(Convert-PairControlUtc $ControlIdentity.StartedUtc).UtcTicks){throw 'PairRouteBindingInvalid'}
}
function Get-PairTargetRouteProof($ControlIdentity=$null) {
    if(-not(Test-StrictPeerMode)-or$script:Root-ine'C:\ProgramData\TailRoute'){throw 'PairModeUnavailable'}
    if(-not$ControlIdentity){$ControlIdentity=Get-PairControlIdentity}
    $manifestPath=Join-Path $script:Root 'install-state.json'
    $manifest=[IO.File]::ReadAllText($manifestPath)|ConvertFrom-Json -AsHashtable -DateKind String
    Assert-ProtectedPairItem $script:Root $manifest -RootDirectory;Assert-ProtectedPairItem $manifestPath $manifest
    if($manifest.Owner-cne'TailRoute.Isolated.v1'-or$manifest.RootPath-ine$script:Root-or
        $manifest.InstallId-cne'@@INSTALL_ID@@'-or
        $manifest.PairNativeDaemonOriginalConfirmed-isnot[bool]-or-not$manifest.PairNativeDaemonOriginalConfirmed-or
        $manifest.EnvOriginalExists-isnot[bool]){throw 'PairNativeDaemonUnconfirmed'}
    $envPath='C:\ProgramData\Tailscale\tailscaled-env.txt'
    if($manifest.EnvOriginalExists){
        if($manifest.EnvOriginalSha256-cnotmatch'^[A-F0-9]{64}$'-or-not[IO.File]::Exists($envPath)-or(Get-FileHash -LiteralPath $envPath).Hash-cne$manifest.EnvOriginalSha256){throw 'PairNativeEnvironmentChanged'}
    }elseif([IO.File]::Exists($envPath)){throw 'PairNativeEnvironmentChanged'}
    $directory=Join-Path $script:Root 'pair-tun';$receiptPath=Join-Path $directory 'receipt.json'
    $settingsPath=Join-Path $script:Root 'route-settings.json';$corePath=Join-Path $script:Root 'relay-core.exe'
    foreach($path in @($directory,$receiptPath,$settingsPath)){Assert-ProtectedPairItem $path $manifest}
    foreach($name in @('pair-tun.ps1','relay-core.exe','wintun.dll')){
        $path=Join-Path $script:Root $name;Assert-ProtectedPairItem $path $manifest
        $expected=$manifest.SourceHashes[$name]
        if($expected-cnotmatch'^[A-F0-9]{64}$'-or(Get-FileHash -LiteralPath $path).Hash-cne$expected){throw 'PairRoutePayloadIntegrityInvalid'}
    }
    if((Get-Item -LiteralPath $receiptPath).Length-gt65536-or(Get-Item -LiteralPath $settingsPath).Length-gt16384){throw 'PairRouteStateTooLarge'}
    $receipt=[IO.File]::ReadAllText($receiptPath)|ConvertFrom-Json -AsHashtable -DateKind String
    $settings=[IO.File]::ReadAllText($settingsPath)|ConvertFrom-Json -AsHashtable -DateKind String
    Assert-PairTargetBinding $receipt $settings $ControlIdentity $manifest
    $configPath=Join-Path $directory 'config.json'
    if($receipt.CorePath-ine$corePath-or$receipt.ConfigPath-ine$configPath-or$receipt.CorePid-le0-or$receipt.CoreCommandHash-cnotmatch'^[A-F0-9]{64}$'){throw 'PairTunCoreInvalid'}
    $process=Get-Process -Id ([int]$receipt.CorePid) -ErrorAction Stop
    try{if($process.Path-ine$corePath-or$process.StartTime.ToUniversalTime().Ticks-ne(Convert-PairControlUtc $receipt.CoreCreatedUtc).UtcTicks){throw 'PairTunCoreIdentityChanged'}}finally{$process.Dispose()}
    $native=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$receipt.CorePid) -ErrorAction Stop
    $command=[string]$native.CommandLine
    $pattern='^\s*(?:"'+[regex]::Escape($corePath)+'"|'+[regex]::Escape($corePath)+')\s+-d\s+(?:"'+[regex]::Escape($directory)+'"|'+[regex]::Escape($directory)+')\s+-f\s+(?:"'+[regex]::Escape($configPath)+'"|'+[regex]::Escape($configPath)+')\s*$'
    if($native.ExecutablePath-ine$corePath-or$command-notmatch$pattern-or
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($command)))-cne$receipt.CoreCommandHash){throw 'PairTunCoreCommandChanged'}
    $adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop|Where-Object{[int]$_.ifIndex-eq[int]$receipt.InterfaceIndex})
    $routes=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -DestinationPrefix '@@TARGET_IP@@/32' -ErrorAction Stop)
    $interfaces=@(foreach($index in @($routes.InterfaceIndex|Sort-Object -Unique)){Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $index -ErrorAction Stop})
    $lease=Assert-PairTargetRouteSelection $receipt $adapters $routes $interfaces
    return @{SchemaVersion=1;TargetIP=$receipt.TargetIP;TargetNodeID=$receipt.TargetNodeID;HelperPid=$ControlIdentity.Pid;
        HelperStartedUtc=$ControlIdentity.StartedUtc;HelperSessionId=$ControlIdentity.SessionId;InterfaceIndex=[int]$receipt.InterfaceIndex;
        InterfaceGuid=([guid]$receipt.InterfaceGuid).ToString('D');CorePid=[int]$receipt.CorePid;CoreStartedUtc=(Convert-PairControlUtc $receipt.CoreCreatedUtc).ToString('o');
        RouteMetric=0;InterfaceMetric=1;LeaseRemainingSeconds=$lease;VerifiedUtc=[datetimeoffset]::UtcNow.ToString('o')}
}
function Invoke-PairControlApi([string]$Method,[string]$Path) {
    if(($Method-ceq'GET'-and$Path-cne'/status')-or($Method-ceq'POST'-and$Path-cnotin@('/ping','/prefer-hkg'))-or$Method-cnotin@('GET','POST')){throw 'PairOperationRejected'}
    $identity=Get-PairControlIdentity
    $handler=[Net.Http.HttpClientHandler]::new();$handler.UseProxy=$false;$handler.AllowAutoRedirect=$false
    $client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[timespan]::FromSeconds(6);$client.MaxResponseContentBufferSize=65536
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Method),('http://127.0.0.1:'+$identity.Port+$Path))
    $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$identity.Secret)
    $response=$null
    try {
        $response=$client.SendAsync($request).GetAwaiter().GetResult()
        if(-not$response.IsSuccessStatusCode){throw 'PairRequestUnavailable'}
        $text=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if($text.Length-gt65536){throw 'PairResponseTooLarge'}
        $data=$text|ConvertFrom-Json -AsHashtable -DateKind String
        if(-not(Test-PairResponseIdentity $data $identity)){throw 'PairResponseIdentityChanged'}
        if($Path-ceq'/status'-and$identity.TargetNodeID-and$data.TargetNodeID-cne$identity.TargetNodeID){throw 'PairTargetIdentityChanged'}
        $after=Get-PairControlIdentity
        if($after.Pid-ne$identity.Pid-or$after.SessionId-cne$identity.SessionId-or$after.StartedUtc-cne$identity.StartedUtc){throw 'PairInstanceChanged'}
        return $data
    }finally{if($response){$response.Dispose()};$request.Dispose();$client.Dispose()}
}
function ConvertFrom-PairStatus($Data) {
    $unknown=@{BackendState='NoState';Self=@{Online=$null;Relay=$null};Peer=@{}}
    if($Data-isnot[Collections.IDictionary]-or-not$Data.Contains('IdentityVerified')-or$Data.IdentityVerified-isnot[bool]-or-not$Data.IdentityVerified-or
        -not$Data.Contains('TargetVerified')-or$Data.TargetVerified-isnot[bool]-or-not$Data.TargetVerified-or
        -not$Data.Contains('TargetIP')-or$Data.TargetIP-cne'@@TARGET_IP@@'-or-not$Data.Contains('TargetNodeID')-or
        $Data.TargetNodeID-isnot[string]-or-not$Data.TargetNodeID){return $unknown}
    foreach($key in @('BackendState','SelfOnline','SelfRelay','TargetOnline','TargetRelay','TargetDirect','TargetRxBytes','TargetTxBytes')){
        if(-not$Data.Contains($key)){return $unknown}
    }
    return @{BackendState=$Data.BackendState;Self=@{Online=$Data.SelfOnline;Relay=$Data.SelfRelay};Peer=@{
        Target=@{ID=$Data.TargetNodeID;TailscaleIPs=@('@@TARGET_IP@@');Online=$Data.TargetOnline;Relay=$Data.TargetRelay;
            CurAddr=$(if($Data.TargetDirect-eq$true){'direct'}else{''});RxBytes=$Data.TargetRxBytes;TxBytes=$Data.TargetTxBytes}}}
}
function Initialize-PairProbeType {
    if('TailRouteHttpProbe'-as[type]){return}
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
public sealed class TailRouteHttpProbe : IDisposable {
 sealed class Result {public string Outcome="Unknown",Reason="PairUnavailable";public DateTimeOffset CompletedUtc;}
 readonly CancellationTokenSource cancel=new CancellationTokenSource(); readonly HttpClient client; readonly Task<Result> work;
 TailRouteHttpProbe(int port,string secret,int pid,string started,string session) {
  var handler=new HttpClientHandler {UseProxy=false,AllowAutoRedirect=false};client=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(6)};
  cancel.CancelAfter(6000);work=Run(port,secret,pid,started,session);
 }
 public static string Classify(string text,int pid,string started,string session) {
  try {using(var document=JsonDocument.Parse(text)) {
   var j=document.RootElement;
   if(j.GetProperty("Pid").GetInt32()!=pid||j.GetProperty("SessionId").GetString()!=session||
      DateTimeOffset.Parse(j.GetProperty("StartedUtc").GetString()).UtcTicks!=DateTimeOffset.Parse(started).UtcTicks)return "Unknown";
   string outcome=j.GetProperty("Outcome").GetString();
   return outcome=="KnownSuccess"?"Success":outcome=="KnownFailure"?"Failure":"Unknown";
  }}catch{return "Unknown";}
 }
 async Task<Result> Run(int port,string secret,int pid,string started,string session) {
  var r=new Result();try {
   using(var request=new HttpRequestMessage(HttpMethod.Post,"http://127.0.0.1:"+port+"/ping")) {
    request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",secret);
    using(var response=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,cancel.Token).ConfigureAwait(false)) {
     if(!response.IsSuccessStatusCode)return r;
     using(var stream=await response.Content.ReadAsStreamAsync(cancel.Token).ConfigureAwait(false))using(var output=new MemoryStream()) {
      var buffer=new byte[1024];int n;while((n=await stream.ReadAsync(buffer,0,buffer.Length,cancel.Token).ConfigureAwait(false))>0){if(output.Length+n>8192)return r;output.Write(buffer,0,n);}
      r.Outcome=Classify(Encoding.UTF8.GetString(output.ToArray()),pid,started,session);
      r.Reason=r.Outcome=="Success"?"Pong":r.Outcome=="Failure"?"NoReply":"PairUnavailable";
     }
    }
   }
  }catch {r.Outcome="Unknown";r.Reason="PairUnavailable";}finally {r.CompletedUtc=DateTimeOffset.UtcNow;}return r;
 }
 public static TailRouteHttpProbe Start(int port,string secret,int pid,string started,string session){return new TailRouteHttpProbe(port,secret,pid,started,session);}
 public bool IsCompleted {get{return work.IsCompleted;}}
 public string Outcome {get{return work.IsCompletedSuccessfully?work.Result.Outcome:"Unknown";}}
 public string Reason {get{return work.IsCompletedSuccessfully?work.Result.Reason:"PairUnavailable";}}
 public DateTimeOffset CompletedUtc {get{return work.IsCompletedSuccessfully?work.Result.CompletedUtc:DateTimeOffset.UtcNow;}}
 public void Cancel(){cancel.Cancel();}
 public void Dispose(){cancel.Cancel();client.Dispose();cancel.Dispose();}
}
'@
}
function Start-PairDataPathProbe {
    $identity=Get-PairControlIdentity
    Initialize-PairProbeType
    return [TailRouteHttpProbe]::Start($identity.Port,$identity.Secret,$identity.Pid,$identity.StartedUtc,$identity.SessionId)
}

function Get-WorkerSubscriptionId([string]$Name) {
    try {
        if(-not $script:UsageNodeMap-or[datetimeoffset]::UtcNow-ge$script:UsageMapNextUtc){
            $map=@{};$providers=(Invoke-RelayApi GET '/providers/proxies').providers
            foreach($entry in $script:RelayConfig['proxy-providers'].GetEnumerator()){
                if(-not$entry.Value.url){continue}
                $id=Get-RelayUsageSubscriptionId -Url ([string]$entry.Value.url)
                $provider=$providers[$entry.Key]
                foreach($node in @($provider.proxies)){if($node.name){$map[[string]$node.name]=$id}}
            }
            $script:UsageNodeMap=$map;$script:UsageMapNextUtc=[datetimeoffset]::UtcNow.AddSeconds(60)
        }
        return [string]$script:UsageNodeMap[$Name]
    }catch{return ''}
}
function Initialize-WorkerUsage {
    $script:UsageReady=$false;$script:UsageNodeMap=@{};$script:UsageMapNextUtc=[datetimeoffset]::MinValue
    $script:UsageHealthCounters=@{};$script:UsageHealthEpoch=[string]$PID+':'+[string]$script:WorkerStartedUtc.Replace('-','').Replace('T','').Replace('Z','').Replace('.','').Replace('+','')
    try{
        $manifest=[IO.File]::ReadAllText((Join-Path $script:Root 'install-state.json'))|ConvertFrom-Json -AsHashtable
        $path=Join-Path $script:Root 'relay-usage.ps1'
        if((Get-FileHash -LiteralPath $path).Hash-cne$manifest.SourceHashes['relay-usage.ps1']){throw 'UsageModuleIntegrityInvalid'}
        # Functions are imported by the script before this routine. A valid
        # existing ledger is mandatory; missing/corrupt state grants no budget.
        $probeId=Get-RelayUsageSubscriptionId -Url 'https://accounting.invalid/unknown'
        $null=Get-RelayUsageSummary -RootDirectory $script:Root -SubscriptionId $probeId
        $script:UsageReady=$true
    }catch{Write-WorkerLog 'usage-accounting-unavailable' 'Automatic download tests paused; active route retained'}
}
function Reserve-WorkerDownloadUsage($Run,[long]$Bytes) {
    if(-not $script:UsageReady){return $false}
    try{
        $id=Get-WorkerSubscriptionId $script:SelectedProxy
        if(-not$id){return $false}
        $cfgPath=Join-Path $script:Root 'route-settings.json'
        if([IO.File]::Exists($cfgPath)){
            $cfg=[IO.File]::ReadAllText($cfgPath)|ConvertFrom-Json -AsHashtable
            Set-RelayUsageBudgets -RootDirectory $script:Root -DailyBytes ([long]$cfg.DailyBudgetBytes) -MonthlyBytes ([long]$cfg.MonthlyBudgetBytes)|Out-Null
        }
        $arguments=@{RootDirectory=$script:Root;SubscriptionId=$id;RequestId=([guid]$Run.RunId);Bytes=$Bytes}
        if($Run.ContainsKey('OptimizeRequestId')-and$Run.OptimizeRequestId){
            if(-not(Test-PendingEnableOptimization)-or$Run.OptimizeRequestId-cne$script:DownloadState.PendingOptimizeRequestId){return $false}
            $arguments.BudgetClass='ManualEnable';$arguments.EnableRequestId=[guid]$Run.OptimizeRequestId
        }
        $result=Reserve-RelayUsageProbe @arguments
        if($result.Allowed){$Run.UsageSubscriptionId=$id;return $true}
        return $false
    }catch{return $false}
}
function Record-WorkerHealthEstimate([string]$Name) {
    if(-not $script:UsageReady){return}
    try {
        $id=Get-WorkerSubscriptionId $Name
        if(-not$id){return}
        if(-not$script:UsageHealthCounters.ContainsKey($id)){
            $script:UsageHealthCounters[$id]=0L
            Add-RelayUsageEstimatedCounter -RootDirectory $script:Root -SubscriptionId $id -Source ('health-'+$id.Substring(0,16)) -CounterEpoch $script:UsageHealthEpoch -CounterBytes 0 -Scope HealthEstimated | Out-Null
        }
        $script:UsageHealthCounters[$id]=[long]$script:UsageHealthCounters[$id]+8192L
        Add-RelayUsageEstimatedCounter -RootDirectory $script:Root -SubscriptionId $id -Source ('health-'+$id.Substring(0,16)) -CounterEpoch $script:UsageHealthEpoch -CounterBytes $script:UsageHealthCounters[$id] -Scope HealthEstimated | Out-Null
    }catch{}
}
function Complete-WorkerDownloadUsage($Result,$Run,[bool]$Matched) {
    if(-not $Run.ContainsKey('UsageSubscriptionId')){return}
    try{
        if($Matched-and$null-ne$Result.CountedTrafficBytes-and[long]$Result.CountedTrafficBytes-ge0){
            $outcome=if($Result.State-eq'Completed'){'Completed'}elseif($Result.State-eq'Cancelled'){'Cancelled'}else{'Failed'}
            Settle-RelayUsageProbe -RootDirectory $script:Root -SubscriptionId $Run.UsageSubscriptionId -RequestId ([guid]$Run.RunId) -MeasurementKind Estimated -Bytes ([long]$Result.CountedTrafficBytes) -Outcome $outcome|Out-Null
        }else{
            Settle-RelayUsageProbe -RootDirectory $script:Root -SubscriptionId $Run.UsageSubscriptionId -RequestId ([guid]$Run.RunId) -MeasurementKind Unknown -Outcome Interrupted|Out-Null
        }
    }catch{Write-WorkerLog 'usage-settlement-pending' 'Reserved allowance retained'}
}

function Write-WorkerLog {
    param([string]$Event, [string]$Detail = '')
    # Callers only pass fixed messages, interface names, node names or exception types.
    # Never append HTTP bodies, command output, complete configurations or URLs.
    $safeDetail = $Detail -replace '[\r\n\x00-\x1f]', ' '
    if ($safeDetail.Length -gt 250) { $safeDetail = $safeDetail.Substring(0, 250) }
    try {
        if ([System.IO.File]::Exists($script:LogPath) -and
            ([System.IO.FileInfo]$script:LogPath).Length -gt 1MB) {
            $one = Join-Path $script:Root 'worker.log.1'
            $two = Join-Path $script:Root 'worker.log.2'
            if ([System.IO.File]::Exists($one)) { [System.IO.File]::Move($one, $two, $true) }
            [System.IO.File]::Move($script:LogPath, $one, $true)
        }
        $line = '{0:o} {1} {2}{3}' -f [datetime]::UtcNow, $Event, $safeDetail, [Environment]::NewLine
        [System.IO.File]::AppendAllText($script:LogPath, $line, [System.Text.UTF8Encoding]::new($false))
    } catch {
        # A diagnostic write must not interrupt the proxy supervisor.
    }
}

function Set-WorkerError {
    param([string]$Code, [System.Exception]$Exception)
    $summary = $Code
    if ($Exception) { $summary += ':' + $Exception.GetType().Name }
    $script:RecentError = $summary
    $script:RecentErrorUtc = [datetime]::UtcNow.ToString('o')
    if ($summary -ne $script:LastLogKey) {
        Write-WorkerLog 'warning' $summary
        $script:LastLogKey = $summary
    }
}

function Save-WorkerStatus {
    param([switch]$Force)
    $coreId = $null
    try { if ($script:CoreProcess -and -not $script:CoreProcess.HasExited) { $coreId = $script:CoreProcess.Id } } catch { }
    $interfaceName = $null
    $interfaceIndex = $null
    if ($script:ActiveNetwork) {
        $interfaceName = $script:ActiveNetwork.Name
        $interfaceIndex = $script:ActiveNetwork.Index
    }
    $value = [ordered]@{
        State = $script:State
        WorkerPid = $PID
        WorkerStartedUtc = $script:WorkerStartedUtc
        CorePid = $coreId
        CoreStartedByThisWorker = $script:CoreOwned
        InterfaceName = $interfaceName
        InterfaceIndex = $interfaceIndex
        SelectedProxy = $script:SelectedProxy
        AccelerationState = $(if ($script:State -eq 'Running' -and $coreId) { $script:AccelerationState } else { 'Unavailable' })
        AppliedDerpRegion = $script:LastAppliedRegion
        DesiredDerpRegion = $script:DesiredDerpRegion
        RequestedDerpRegion = $script:LastRequestedRegion
        ObservedSelfRelay = $script:ObservedSelfRelay
        ObservedSelfOnline = $script:ObservedSelfOnline
        ObservedTargetPeerOnline = $script:ObservedTargetPeerOnline
        RouteDataPathVerdict = $script:RouteDataPathVerdict
        RouteDataPathReason = $script:RouteDataPathReason
        RouteRecoveryState = $script:RouteRecoveryState
        RouteRecoveryFailureSeconds = $(if($script:RouteRecovery){[int]$script:RouteRecovery.FailureSeconds}else{0})
        RouteQuarantinedCount = $(if($script:RouteQuarantine){@($script:RouteQuarantine.Values|Where-Object{$_ -gt [datetimeoffset]::UtcNow}).Count}else{0})
        RouteIsolationPersistencePending = $script:RouteIsolationPersistencePending
        TailscaleRouteConfirmed = $script:TailscaleRouteConfirmed
        StrictPeerMode = (Test-StrictPeerMode)
        PairControlProof = $script:PairControlProof
        HealthEpochUtc = $script:HealthEpochUtc.ToString('o')
        DownloadRoutePolicy = 'CandidateFirstExpandOnlyAfterRepeatedLowSpeed'
        DownloadRouteEnabled = ($script:Settings.downloadRouteEnabled -eq $true)
        DownloadRouteRequestedEnabled = $script:DownloadRequestedEnabled
        DownloadRouteProbeState = $script:DownloadProbeState
        DownloadRouteNextDueUtc = $(if ($script:DownloadNextDueUtc -ne [datetimeoffset]::MaxValue) { $script:DownloadNextDueUtc.ToString('o') } else { $null })
        DownloadRouteLastResult = $(if ($script:DownloadState) { $script:DownloadState.LastResult } else { $null })
        DownloadRouteMeasuredSpeedBytesPerSecond = $(if ($script:DownloadState) { $script:DownloadState.MeasuredSpeedBytesPerSecond } else { $null })
        DownloadRouteRecommendation = $(if ($script:DownloadState) { $script:DownloadState.Recommendation } else { $null })
        DownloadRouteMeasuredNetworkId = $(if ($script:DownloadState) { $script:DownloadState.NetworkId } else { $null })
        DownloadRouteBudgetIsSoftCap = $true
        DownloadRoutePoolCount = $(if($script:DownloadState -and $script:DownloadState.Pool){@($script:DownloadState.Pool.Members).Count}else{0})
        DownloadRoutePoolVisitedCount = $(if($script:DownloadState -and $script:DownloadState.Pool){@($script:DownloadState.Pool.Visited).Count}else{0})
        DownloadRouteMinimumSpeedBytesPerSecond = (Get-DownloadSpeedFloor)
        DownloadRouteSpeedSearchState = $(if($script:DownloadState -and $script:DownloadState.SpeedSearch){$script:DownloadState.SpeedSearch.State}else{'CandidateOnly'})
        DownloadRouteSpeedSearchAttemptedCount = $(if($script:DownloadState -and $script:DownloadState.SpeedSearch){@($script:DownloadState.SpeedSearch.Attempted).Count}else{0})
        DownloadRouteSpeedSearchQualifiedCount = $(if($script:DownloadState -and $script:DownloadState.SpeedSearch){@($script:DownloadState.SpeedSearch.Qualified).Count}else{0})
        DownloadRouteSpeedSearchFailedCount = $(if($script:DownloadState -and $script:DownloadState.SpeedSearch){@($script:DownloadState.SpeedSearch.Failed).Count}else{0})
        DownloadRoutePoolCursor = $(if($script:DownloadState -and $script:DownloadState.Pool){$script:DownloadState.Pool.Cursor}else{0})
        DownloadRoutePendingOptimizeRequestId = $(if($script:DownloadState){$script:DownloadState.PendingOptimizeRequestId}else{$null})
        DownloadRouteCompletedOptimizeRequestId = $(if($script:DownloadState){$script:DownloadState.CompletedOptimizeRequestId}else{$null})
        DownloadRouteEnableOptimizationState = $(if($script:DownloadState){$script:DownloadState.EnableOptimizationState}else{'Pending'})
        DownloadRouteEnableOptimizationSelection = $(if($script:DownloadState){$script:DownloadState.EnableOptimizationSelection}else{$null})
        DownloadRouteEnableOptimizationChanged = $(if($script:DownloadState){$script:DownloadState.EnableOptimizationChanged}else{$false})
        DownloadRouteEnableOptimizationCompletedUtc = $(if($script:DownloadState){$script:DownloadState.EnableOptimizationCompletedUtc}else{$null})
        LastError = $script:RecentError
        LastErrorUtc = $script:RecentErrorUtc
    }
    $comparison = $value | ConvertTo-Json -Compress
    if (-not $Force -and $comparison -eq $script:LastStatusText -and
        ([datetime]::UtcNow - $script:LastStatusWrite).TotalSeconds -lt 15) { return }
    $value['UpdatedUtc'] = [datetime]::UtcNow.ToString('o')
    try {
        $temporaryPath = Join-Path $script:Root 'status.tmp.json'
        [System.IO.File]::WriteAllText($temporaryPath, ($value | ConvertTo-Json), [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::Move($temporaryPath, $script:StatusPath, $true)
        $script:LastStatusText = $comparison
        $script:LastStatusWrite = [datetime]::UtcNow
    } catch { Set-WorkerError 'StatusWriteFailed' $_.Exception }
}

function Get-ProtectedProviderFingerprints {
    $directory=Get-Item -LiteralPath (Join-Path $script:Root 'providers') -ErrorAction Stop
    if(-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid protected provider directory'}
    $fingerprints=@()
    foreach($file in @(Get-ChildItem -LiteralPath $directory.FullName -File -ErrorAction Stop | Sort-Object Name)) {
        if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Provider must not be a reparse point'}
        $fingerprints+=($file.Name+':'+(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash)
    }
    return $fingerprints
}

function Get-ProviderContentFingerprint {
    $identity=@(Get-ProtectedProviderFingerprints) -join '|'
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($identity)))
}

function Get-DownloadNetworkId {
    if (-not $script:ActiveNetwork -or [string]::IsNullOrEmpty([string]$script:ActiveNetwork.Key)) { return '' }
    $fingerprints=@((Get-FileHash -LiteralPath $script:ConfigPath -Algorithm SHA256).Hash)+@(Get-ProtectedProviderFingerprints)
    $identity=([string]$script:ActiveNetwork.Key)+'|'+($fingerprints -join '|')
    if(Test-StrictPeerMode){$identity+='|StrictPair:@@TARGET_IP@@'}
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($identity)))
}

function Convert-DownloadUtc {
    param($Value)
    if ($Value -is [datetimeoffset]) { return $Value }
    if ($Value -is [datetime]) { return [datetimeoffset]$Value }
    $parsed=[datetimeoffset]::MinValue
    if (-not [datetimeoffset]::TryParse([string]$Value,[ref]$parsed)) { throw 'Invalid download timestamp' }
    return $parsed
}

function Get-ValidDownloadRecommendation {
    param([string[]]$Members, [datetimeoffset]$Now)
    if (-not $script:Settings.downloadRouteEnabled -or -not $script:DownloadState) { return '' }
    $state = $script:DownloadState
    try{$networkId=Get-DownloadNetworkId}catch{return ''}
    if ($state.NetworkId -cne $networkId -or $state.Recommendation -eq 'DIRECT' -or
        [string]::IsNullOrEmpty([string]$state.Recommendation) -or $state.Recommendation -notin $Members -or
        (Test-RouteQuarantined ([string]$state.Recommendation) $Now)) { return '' }
    try { $measured=Convert-DownloadUtc $state.LastMeasuredUtc } catch { return '' }
    if ($measured -gt $Now -or ($Now - $measured).TotalSeconds -gt $script:Settings.downloadRouteResultMaxAgeSeconds) { return '' }
    return [string]$state.Recommendation
}

function Test-DownloadSwitchEnabled {
    if ([IO.File]::Exists($script:StopPath)) { return $false }
    try {
        $value = [IO.File]::ReadAllText((Join-Path $script:Root 'switch-state.json')) | ConvertFrom-Json -AsHashtable
        return $value.State -ceq 'Enabled' -and $value.Enabled -eq $true
    } catch { return $false }
}

function Test-RelayRuntimeRequested {
    # Cold strict ON keeps the public switch at Enabling until route health is
    # confirmed. Permit only startup recovery/initialization through that gate;
    # the download scheduler and all measurement guards still require Enabled.
    if(-not(Test-StrictPeerMode)){return Test-DownloadSwitchEnabled}
    if([IO.File]::Exists($script:StopPath)){return $false}
    try{
        $value=[IO.File]::ReadAllText((Join-Path $script:Root 'switch-state.json'))|ConvertFrom-Json -AsHashtable -DateKind String
        return $value.State-cin@('Enabled','Enabling')-and$value.Enabled-is[bool]-and$value.Enabled
    }catch{return $false}
}

function Assert-ProtectedDownloadFile {
    param([string]$Path)
    if (-not [IO.Path]::IsPathFullyQualified($Path)) { throw 'Probe path must be absolute' }
    $allowed=@((Join-Path $script:Root 'download-probe.cjs'),(Join-Path $script:Root 'runtime\node.exe'))
    if([IO.Path]::GetFullPath($Path) -notin $allowed){throw 'Unexpected protected probe path'}
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item.PSIsContainer) { throw 'Probe path must be a file' }
    $unsafeRights = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
    while ($item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Probe path must not traverse a reparse point' }
        foreach ($rule in (Get-Acl -LiteralPath $item.FullName).Access) {
            $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            if ($rule.AccessControlType -eq 'Allow' -and $sid -notin @('S-1-5-18','S-1-5-32-544','S-1-3-0','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') -and
                ($rule.FileSystemRights -band $unsafeRights)) { throw 'Probe interpreter/helper is writable outside administrators or SYSTEM' }
        }
        if($item.FullName -ieq $script:Root){break}
        if ($item -is [IO.FileInfo]) { $item = $item.Directory } else { $item = $item.Parent }
    }
    $expected=if($Path -ieq $allowed[0]){$script:Settings.downloadRouteHelperSha256}else{$script:Settings.downloadRouteNodeSha256}
    if($expected -notmatch '^[A-Fa-f0-9]{64}$' -or (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $expected){throw 'Probe executable hash mismatch'}
}

function Save-DownloadRouteState {
    if (-not $script:DownloadState) { return }
    $path = Join-Path $script:Root 'download-route-state.json'
    $temporary = Join-Path $script:Root 'download-route-state.tmp.json'
    [IO.File]::WriteAllText($temporary, ($script:DownloadState | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false))
    [IO.File]::Move($temporary, $path, $true)
}

function Get-ManagedLeafNames {
    param($Snapshot)
    $proxies=$Snapshot.proxies
    $group=$proxies[$script:Settings.proxyGroup]
    if(-not $group -or $group.type -ne 'Selector'){return @()}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $excluded=@('direct','reject','rejectdrop','pass','selector','urltest','fallback','loadbalance','relay','compatible')
    foreach($name in @($group.all)){
        if($name -isnot [string] -or $name.Length -eq 0 -or $name.Length -gt 200 -or $name -match '[\x00-\x1f\x7f]' -or $name -cin @('DIRECT','REJECT','PASS','GLOBAL','TS-DownloadProbe')){continue}
        $proxy=$proxies[$name]
        if(-not $proxy -or -not $proxy.type -or ([string]$proxy.type).ToLowerInvariant() -cin $excluded -or $proxy.ContainsKey('all')){continue}
        [void]$seen.Add($name)
    }
    [string[]]$names=@($seen)
    [Array]::Sort($names,[StringComparer]::Ordinal)
    return $names
}

function Get-DiscoveryPoolFingerprint {
    param([string]$NetworkId,[string[]]$Members)
    $text=[ordered]@{NetworkId=$NetworkId;Members=@($Members)}|ConvertTo-Json -Depth 3 -Compress
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($text)))
}

function Clear-DiscoveryMeasurements {
    $script:DownloadState.NetworkId='';$script:DownloadState.Recommendation=$null
    $script:DownloadState.LastMeasuredUtc=$null;$script:DownloadState.Ranking=@()
    $script:DownloadState.MeasuredSpeedBytesPerSecond=$null;$script:DownloadState.LastRunQualified=$false
}

function Sync-DiscoveryPool {
    param([string[]]$Members,[string]$NetworkId,[datetimeoffset]$Now)
    if(-not $script:DownloadState -or -not $NetworkId){return}
    $fingerprint=Get-DiscoveryPoolFingerprint $NetworkId $Members
    $pool=$script:DownloadState.Pool
    if($pool -isnot [Collections.IDictionary] -or $pool.Fingerprint -cne $fingerprint -or $pool.NetworkId -cne $NetworkId){
        $script:DownloadState.Pool=@{Fingerprint=$fingerprint;NetworkId=$NetworkId;Members=@($Members);Cursor=0;HealthCursor=0;Visited=@();Scores=@();
            CycleStartedUtc=$Now.ToString('o');LastCycleCompletedUtc=$null;CycleComplete=$false}
        $script:DownloadState.SpeedSearch=$null
        Clear-DiscoveryMeasurements
        $script:DownloadNextDueUtc=$Now.AddSeconds($script:Settings.downloadRouteInitialDelaySeconds)
        Save-DownloadRouteState
    }
}

function Get-DiscoveryBatchPlan {
    param($Pool,[string]$Current,[string[]]$PriorityNames=@(),[int]$Limit=12,[int]$PriorityLimit=4)
    $members=@($Pool.Members)
    if($members.Count -eq 0 -or $Current -cnotin $members -or (Test-RouteQuarantined $Current)){return $null}
    $cursor=[Math]::Max(0,[int]$Pool.Cursor)%$members.Count
    $picked=[Collections.Generic.List[string]]::new();$picked.Add($Current)
    # Preferred routes may keep fresh health while remaining part of the same
    # bounded batch. Reserve at least one slot for round-robin progress.
    foreach($name in $PriorityNames){
        if($picked.Count -ge $PriorityLimit){break}
        if($name -and $name -cin $members -and -not $picked.Contains($name) -and -not (Test-RouteQuarantined $name)){$picked.Add($name)}
    }
    $next=$cursor
    for($step=0;$step -lt $members.Count -and $picked.Count -lt $Limit;$step++){
        $index=($cursor+$step)%$members.Count;$name=$members[$index];$next=($index+1)%$members.Count
        if($name -cnotin @($Pool.Visited) -and -not $picked.Contains($name) -and -not (Test-RouteQuarantined $name)){$picked.Add($name)}
    }
    return @{PoolFingerprint=[string]$Pool.Fingerprint;BatchCursor=$cursor;NextCursor=$next;CandidateNames=@($picked)}
}

function Update-DiscoveryPlan {
    param($Snapshot,[string]$Current,[datetimeoffset]$Now)
    $members=@(Get-ManagedLeafNames $Snapshot)
    $anchor=$Current
    if($anchor -cnotin $members -or (Test-RouteQuarantined $anchor $Now)){
        $eligible=@($members|Where-Object{-not (Test-RouteQuarantined $_ $Now)})
        $anchor=if($script:Settings.preferredThroughputProxy -cin $eligible){[string]$script:Settings.preferredThroughputProxy}elseif($eligible.Count){$eligible[0]}else{''}
    }
    if((-not $script:DownloadRequestedEnabled-and-not(Test-PendingEnableOptimization)) -or -not $script:DownloadState){
        $script:BoundedHealthNames=@($anchor)+@($members|Where-Object{$_ -cne $anchor}|Select-Object -First 7)
        return
    }
    try{
        $networkId=Get-DownloadNetworkId
        Sync-DiscoveryPool $members $networkId $Now
        $pool=$script:DownloadState.Pool
        if($pool -and $pool.CycleComplete -and $Now -ge $script:DownloadNextDueUtc -and -not $script:DownloadProcess){
            $pool.Visited=@();$pool.CycleComplete=$false;$pool.CycleStartedUtc=$Now.ToString('o')
            Save-DownloadRouteState
        }
        $preferred=Get-ValidDownloadRecommendation $members $Now
        $priorities=@($preferred,[string]$script:Settings.preferredThroughputProxy)
        # Recent full-body results outrank geography; geography only orders
        # inexpensive candidate screening and never decides the winner.
        $priorities+=@($pool.Scores|Where-Object{
            try{($Now-(Convert-DownloadUtc $_.MeasuredUtc)).TotalSeconds -le $script:Settings.downloadRouteResultMaxAgeSeconds}catch{$false}
        }|Sort-Object MinBytesPerSecond -Descending|Select-Object -First 3 -ExpandProperty Name)
        $nearby=@($members|Where-Object{$_ -match '(?i:香港|hong.?kong|\bhk\b|hkg|🇭🇰)'})
        if($nearby.Count){
            $offset=[int]$pool.Cursor%$nearby.Count
            $priorities+=@($nearby[$offset],$nearby[($offset+1)%$nearby.Count])
        }
        if(Test-ExpandedSpeedSearch){
            $search=$script:DownloadState.SpeedSearch
            $scan=@{Fingerprint=$pool.Fingerprint;Members=@($members);Cursor=$pool.Cursor;Visited=@($search.Attempted)}
            $script:DiscoveryBatch=Get-DiscoveryBatchPlan $scan $anchor @($search.Deferred) 12 5
        }else{$script:DiscoveryBatch=Get-DiscoveryBatchPlan $pool $anchor $priorities}
        $script:BoundedHealthNames=if($script:DiscoveryBatch){@($script:DiscoveryBatch.CandidateNames)}else{@()}
        $currentHealth=$script:ProxyHealth[$Current]
        if($Current -ceq 'DIRECT' -or -not (Test-ProxyObservationFresh $currentHealth $Now) -or -not $currentHealth.Ready -or -not $currentHealth.LastAlive){
            $script:BoundedHealthNames=@(Get-RecoveryHealthNames $pool $anchor @($preferred,[string]$script:Settings.preferredThroughputProxy) $Now)
        }else{$script:RecoveryHealthBatch=$null}
    }catch{
        # Unavailable pool metadata must not block current-route failure checks.
        $script:DiscoveryBatch=$null
        $script:BoundedHealthNames=@($anchor)+@($members|Where-Object{$_ -cne $anchor}|Select-Object -First 7)
        Write-WorkerLog 'discovery-pool-unavailable' $_.Exception.GetType().Name
    }
}

function Get-RecoveryHealthNames {
    param($Pool,[string]$Anchor,[string[]]$PriorityNames,[datetimeoffset]$Now)
    if(-not $Pool -or @($Pool.Members).Count -eq 0){return @()}
    $epoch=$script:HealthEpochUtc.ToString('o')
    $batch=$script:RecoveryHealthBatch
    if($batch -and ($batch.PoolFingerprint -cne $Pool.Fingerprint -or $batch.Epoch -cne $epoch -or
        ($Anchor -and $Anchor -cnotin $batch.CandidateNames) -or
        @($batch.CandidateNames|Where-Object{Test-RouteQuarantined $_ $Now}).Count)){$batch=$null}
    if($batch){
        $finished=$true
        foreach($name in $batch.CandidateNames){
            $record=if($script:BoundedHealthSchedule.ContainsKey($name)){$script:BoundedHealthSchedule[$name]}else{$null}
            if(-not $record -or $record.Epoch -cne $epoch -or [long]$record.Completed -lt [long]$batch.TargetCompletions[$name] -or
                @($script:BootstrapRequests|Where-Object{$_.Name -ceq $name -and -not $_.Task.IsCompleted}).Count){$finished=$false;break}
        }
        if($finished -and ($Now-$batch.StartedUtc).TotalSeconds -ge 3){
            # Connectivity discovery must advance even while DIRECT/no usable
            # baseline prevents the download helper from starting. This cursor
            # never fabricates throughput samples or marks names as visited.
            $Pool.HealthCursor=[int]$batch.NextCursor
            Save-DownloadRouteState
            $batch=$null
        }
    }
    if(-not $batch){
        $cursor=if($Pool.ContainsKey('HealthCursor')){[int]$Pool.HealthCursor}else{0}
        $scan=@{Fingerprint=$Pool.Fingerprint;Members=@($Pool.Members);Cursor=$cursor;Visited=@()}
        $batch=Get-DiscoveryBatchPlan $scan $Anchor $PriorityNames
        if($batch){
            $batch.Epoch=$epoch;$batch.StartedUtc=$Now
            $batch.TargetCompletions=[Collections.Generic.Dictionary[string,long]]::new([StringComparer]::Ordinal)
            foreach($name in $batch.CandidateNames){
                $record=if($script:BoundedHealthSchedule.ContainsKey($name)){$script:BoundedHealthSchedule[$name]}else{$null}
                $completed=if($record -and $record.Epoch -ceq $epoch){[long]$record.Completed}else{0L}
                $batch.TargetCompletions[$name]=$completed+2
                # Active no-route recovery gets a fresh bounded pair, even if
                # this epoch tested the node before. Steady health stays 60s.
                if($record -and $record.Epoch -ceq $epoch){$record.NextUtc=$Now}
            }
        }
    }
    $script:RecoveryHealthBatch=$batch
    if($batch){return @($batch.CandidateNames)}
    return @()
}

function Enter-DownloadLaunchTransaction {
    $mutex=[Threading.Mutex]::new($false,'Global\TailRoute.Install')
    $held=$false
    try{
        try{$held=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
        if($held){return $mutex}
        $mutex.Dispose();return $null
    }catch{$mutex.Dispose();throw}
}

function Test-OptimizeRequest {
    param($Request,[datetimeoffset]$Now)
    $id=[guid]::Empty
    if(-not $Request -or $Request.SchemaVersion -ne 1 -or $Request.Reason -cne 'UserEnabled' -or
        -not [guid]::TryParse([string]$Request.RequestId,[ref]$id) -or $id -eq [guid]::Empty){return $false}
    try{$requested=Convert-DownloadUtc $Request.RequestedUtc}catch{return $false}
    return $requested -le $Now.AddSeconds(30)
}

function Accept-OptimizeRequest {
    param($Request,[datetimeoffset]$Now)
    if(-not (Test-OptimizeRequest $Request $Now)){return $false}
    $requestId=([guid]$Request.RequestId).ToString()
    if($requestId -ieq $script:DownloadState.LastOptimizeRequestId){return $false}
    $prior=$script:DownloadState|ConvertTo-Json -Depth 12
    try{
        $script:DownloadState.LastOptimizeRequestId=$requestId
        $script:DownloadState.LastOptimizeRequestedUtc=(Convert-DownloadUtc $Request.RequestedUtc).ToString('o')
        $script:DownloadState.SpeedSearch=$null
        $script:DownloadState.PendingOptimizeRequestId=$requestId
        $script:DownloadState.EnableOptimizationState='Pending'
        $script:DownloadState.EnableOptimizationSelection=$null
        $script:DownloadState.MeasuredOptimizeRequestId=$null
        $script:DownloadState.EnableOptimizationChanged=$false
        if($script:DownloadState.Pool){
            # Retain the cursor: repeated real OFF/ON must not starve later nodes.
            $script:DownloadState.Pool.Visited=@();$script:DownloadState.Pool.CycleComplete=$false
            $script:DownloadState.Pool.CycleStartedUtc=$Now.ToString('o')
        }
        Save-DownloadRouteState
    }catch{$script:DownloadState=$prior|ConvertFrom-Json -AsHashtable;throw}
    # The child still enforces a full 60-second idle gate. This only overrides
    # the old two-hour schedule, never health, ownership or traffic limits.
    $script:DownloadNextDueUtc=$Now
    return $true
}

function Consume-OptimizeRequest {
    if(-not $script:DownloadState -or $script:DownloadProcess -or -not (Test-DownloadSwitchEnabled)){return}
    $path=Join-Path $script:Root 'optimize.request.json'
    if(-not [IO.File]::Exists($path)){return}
    try{
        foreach($check in @($script:Root,$path)){
            $item=Get-Item -LiteralPath $check -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (-not $item.PSIsContainer -and $item.Length -gt 4096)){throw 'Unsafe optimization request'}
            $acl=Get-Acl -LiteralPath $check
            if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin @('S-1-5-18','S-1-5-32-544')){throw 'Untrusted optimization request owner'}
            $readMask=[int64]([Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::Synchronize)
            foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
                if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -cnotin @('S-1-5-18','S-1-5-32-544') -and
                    (([int64]$rule.FileSystemRights -band (-bnot $readMask)) -ne 0)){throw 'Writable optimization request'}
            }
        }
        $request=[IO.File]::ReadAllText($path)|ConvertFrom-Json -AsHashtable
        if(Accept-OptimizeRequest $request ([datetimeoffset]::UtcNow)){Write-WorkerLog 'optimization-request-accepted' 'New protected OFF-to-ON request'}
        # Keep the latest tiny request file; durable RequestId acknowledgement
        # avoids both replay and a delete racing the next atomic switch request.
    }catch{Write-WorkerLog 'optimization-request-unavailable' $_.Exception.GetType().Name}
}

function Update-DiscoveryProgress {
    param($Result,$Run,[bool]$AcceptedResult,[datetimeoffset]$Now)
    $pool=$script:DownloadState.Pool
    if(-not $AcceptedResult -or -not $pool -or $pool.Fingerprint -cne $Run.PoolFingerprint -or
        [int]$pool.Cursor -ne [int]$Run.BatchCursor){return $false}
    $attempted=@($Result.Samples|Where-Object{$_.Name -cin $Run.CandidateNames -and $_.Name -cin $pool.Members}|Select-Object -ExpandProperty Name -Unique)
    if($attempted.Count -eq 0){return $false}
    $pool.Cursor=[int]$Run.NextBatchCursor
    $visited=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($name in @($pool.Visited)+$attempted){if($name -cin $pool.Members){[void]$visited.Add([string]$name)}}
    $pool.Visited=@($pool.Members|Where-Object{$visited.Contains($_)})
    $scores=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($row in @($pool.Scores)){
        try{if($row.Name -cin $pool.Members -and ($Now-(Convert-DownloadUtc $row.MeasuredUtc)).TotalSeconds -le $script:Settings.downloadRouteResultMaxAgeSeconds){$scores[$row.Name]=$row}}catch{}
    }
    foreach($row in @($Result.Ranking)){
        if($row.Name -cin $Run.CandidateNames -and $row.CompleteSamples -ge 2 -and $row.MinBytesPerSecond -gt 0 -and $row.MedianBytesPerSecond -gt 0){
            $scores[$row.Name]=@{Name=[string]$row.Name;CompleteSamples=[int]$row.CompleteSamples;MinBytesPerSecond=[long]$row.MinBytesPerSecond;
                MedianBytesPerSecond=[long]$row.MedianBytesPerSecond;MaxBytesPerSecond=[long]$row.MaxBytesPerSecond;MeasuredUtc=$Now.ToString('o')}
        }
    }
    $pool.Scores=@($pool.Members|Where-Object{$scores.ContainsKey($_)}|ForEach-Object{$scores[$_]})
    $pool.CycleComplete=@($pool.Visited).Count -eq @($pool.Members).Count
    if($pool.CycleComplete){$pool.LastCycleCompletedUtc=$Now.ToString('o')}
    return $true
}

function Test-PendingEnableOptimization {
    if(-not$script:DownloadState){return $false}
    $id=[guid]::Empty
    return [guid]::TryParse([string]$script:DownloadState.PendingOptimizeRequestId,[ref]$id)-and$id-ne[guid]::Empty
}

function Test-EnableOptimizationComparison {
    param($Result,$Run)
    if(-not$Result-or-not$Run-or-not$Run.ContainsKey('OptimizeRequestId')-or-not$Run.OptimizeRequestId-or$Result.State-cne'Completed'-or-not$Result['Metadata']){return $false}
    if($Result.Metadata['BaselineQualified']-ne$true-and$Result.Metadata['RecoveryAfterRepeatedDownloadDeadline']-ne$true){return $false}
    foreach($name in @($Run.CandidateNames|Where-Object{$_-cne$Run.OriginalSelection})){
        $confirm=@($Result.Samples|Where-Object{$_.Name-ceq$name-and$_.Phase-in@('Confirm1','Confirm2')-and$_.Valid-eq$true-and$_.HttpComplete-eq$true-and$_.Bytes-gt0})
        if($confirm.Count-eq2-and@($confirm.Phase|Select-Object -Unique).Count-eq2){return $true}
    }
    return $false
}

function Complete-EnableOptimizationIfApplied {
    if(-not(Test-PendingEnableOptimization)-or$script:DownloadState.EnableOptimizationState-cne'Applying'){return}
    if($script:DownloadState.MeasuredOptimizeRequestId-cne$script:DownloadState.PendingOptimizeRequestId){return}
    if($script:DownloadState.EnableOptimizationNetworkId-cne(Get-DownloadNetworkId)-or$script:DownloadState.EnableOptimizationEpoch-cne$script:HealthEpochUtc.ToString('o')){
        $script:DownloadState.EnableOptimizationState='Retrying';$script:DownloadState.MeasuredOptimizeRequestId=$null
        $script:DownloadNextDueUtc=[datetimeoffset]::UtcNow;Save-DownloadRouteState;return
    }
    $applyExpired=$false
    try{$applyExpired=([datetimeoffset]::UtcNow-(Convert-DownloadUtc $script:DownloadState.LastMeasuredUtc)).TotalSeconds-gt90}catch{$applyExpired=$true}
    if((Test-RouteQuarantined $script:DownloadState.EnableOptimizationSelection)-or$applyExpired){
        $script:DownloadState.EnableOptimizationState='Retrying';$script:DownloadState.MeasuredOptimizeRequestId=$null
        $script:DownloadNextDueUtc=[datetimeoffset]::UtcNow.AddSeconds(15);Save-DownloadRouteState;return
    }
    if($script:SelectedProxy-cne$script:DownloadState.EnableOptimizationSelection-or-not$script:SelectedProxyHealthy-or-not$script:TailscaleRouteConfirmed-or$script:RouteDataPathVerdict-cne'KnownAvailable'){return}
    if(Test-StrictPeerMode){try{$null=Get-PairTargetRouteProof}catch{return}}
    $script:DownloadState.CompletedOptimizeRequestId=$script:DownloadState.PendingOptimizeRequestId
    $script:DownloadState.PendingOptimizeRequestId=$null;$script:DownloadState.EnableOptimizationState='Completed'
    $script:DownloadState.EnableOptimizationCompletedUtc=[datetimeoffset]::UtcNow.ToString('o')
    Save-DownloadRouteState
    Write-WorkerLog 'enable-optimization-completed' 'The requested comparison completed and its selected target route is confirmed active'
}

function Get-DownloadSpeedFloor {
    $value=$script:Settings.downloadRouteMinimumSpeedBytesPerSecond
    if($null-eq$value){return 131072L}
    return [long][Math]::Max(32768,[Math]::Min(4194304,[long]$value))
}

function Test-ExpandedSpeedSearch {
    return $script:DownloadState-and$script:DownloadState.SpeedSearch-and$script:DownloadState.SpeedSearch.State-ceq'Searching'
}

function Update-SpeedSearchResult {
    param($Result,$Run,[bool]$Accepted,[bool]$MeasurementAccepted,[datetimeoffset]$Now)
    if(-not$Accepted-or-not$Result.Metadata-or-not$Result.Metadata.BaselineFloorKnown){return}
    $pool=$script:DownloadState.Pool
    if(-not$pool-or$pool.Fingerprint-cne$Run.PoolFingerprint){return}
    $search=$script:DownloadState.SpeedSearch
    $floor=Get-DownloadSpeedFloor
    if($search-and($search.PoolFingerprint-cne$pool.Fingerprint-or$search.NetworkId-cne$Run.NetworkId-or$search.Floor-ne$floor)){
        $search=$null;$script:DownloadState.SpeedSearch=$null
    }
    $targetMet=$Result.Metadata.SelectedStableMeetsFloor-and$MeasurementAccepted
    if($targetMet-and-not$search){return}
    if(-not$search-or$search.State-cne'Searching'){
        if($targetMet){$search.State='TargetMet';$search.CompletedUtc=$Now.ToString('o');return}
        # Exhausted rounds cool down; a genuinely new manual ON explicitly
        # resets the search. The next scheduled check can start another cycle.
        if(-not$Result.Metadata.BaselineBelowFloor){return}
        $search=@{State='Searching';PoolFingerprint=$pool.Fingerprint;NetworkId=$Run.NetworkId;Floor=$floor;
            StartedUtc=$Now.ToString('o');CompletedUtc=$null;Attempted=@();Deferred=@();Qualified=@();Failed=@();HasComparison=$false}
        $script:DownloadState.SpeedSearch=$search
    }
    $search.HasComparison=$search.HasComparison-or(Test-EnableOptimizationComparison $Result $Run)
    $attempted=@($search.Attempted)+@($Result.Samples|Where-Object{$_.Name-cin$Run.CandidateNames}|ForEach-Object{$_.Name})
    $attempted=@($attempted|Where-Object{$_-cin$pool.Members}|Select-Object -Unique)
    $confirmed=@($Result.Samples|Where-Object{$_.Name-cin$Run.CandidateNames-and$_.Phase-cmatch'^Confirm[12]$'}|ForEach-Object{$_.Name}|Select-Object -Unique)
    $deferred=@($search.Deferred)+@($Result.DeferredCandidateNames)
    $search.Deferred=@($deferred|Where-Object{$_-cin$pool.Members-and$_-cnotin$confirmed}|Select-Object -Unique)
    $search.Attempted=$attempted
    $search.Qualified=@((@($search.Qualified)+@($Result.Ranking|Where-Object{$_.CompleteSamples-ge2-and$_.MinBytesPerSecond-gt0}|ForEach-Object{$_.Name}))|Where-Object{$_-cin$pool.Members}|Select-Object -Unique)
    $search.Failed=@((@($search.Failed)+@($Result.Samples|Where-Object{-not$_.Valid-and$_.Name-cne$Run.OriginalSelection}|ForEach-Object{$_.Name}))|Where-Object{$_-cin$pool.Members-and$_-cnotin$search.Qualified}|Select-Object -Unique)
    $remaining=@($pool.Members|Where-Object{($_-cnotin$attempted-or$_-cin$search.Deferred)-and-not(Test-RouteQuarantined $_ $Now)})
    if($targetMet){$search.State='TargetMet';$search.CompletedUtc=$Now.ToString('o')}
    elseif(-not$remaining.Count){$search.State='Exhausted';$search.CompletedUtc=$Now.ToString('o')}
}

function Get-DownloadRoundBudget {
    param([long]$Remaining,[long]$ConfiguredMaximum)
    # Reserve only what is available. The child sizes its candidate screening
    # against the actual HTTP asset before changing any managed selection.
    if($Remaining -lt 1MB -or $ConfiguredMaximum -lt 1MB){return 0L}
    return [long][Math]::Min(12MB,[Math]::Min($Remaining,$ConfiguredMaximum))
}

function Get-DownloadDayBudget {
    param([datetimeoffset]$Now)
    if(Test-StrictPeerMode){
        # The managed ledger is authoritative in strict mode. Legacy UTC
        # DayBytes remains crash-accounting history, not a second spending cap.
        if(-not $script:UsageReady){return 0L}
        try{
            $id=Get-WorkerSubscriptionId $script:SelectedProxy
            if(-not$id){return 0L}
            $usage=Get-RelayUsageSummary -RootDirectory $script:Root -SubscriptionId $id -At $Now
            if($usage.AccountingState-cne'Ready'-or$usage.SubscriptionId-cne$id){return 0L}
            if(Test-PendingEnableOptimization){return [long][Math]::Min(12MB,[long]$script:Settings.downloadRouteRoundBudgetBytes)}
            $dayRemaining=$usage.AutomaticProbe.DayRemainingBytes
            $monthRemaining=$usage.AutomaticProbe.MonthRemainingBytes
            foreach($value in @($dayRemaining,$monthRemaining)){
                if(($value-isnot[long]-and$value-isnot[int])-or$value-lt0){return 0L}
            }
            if($dayRemaining-gt128MB-or$monthRemaining-gt4GB){return 0L}
            return [long][Math]::Min([long]$dayRemaining,[long]$monthRemaining)
        }catch{return 0L}
    }
    if(Test-PendingEnableOptimization){return [long][Math]::Min(12MB,[long]$script:Settings.downloadRouteRoundBudgetBytes)}
    $day = $Now.UtcDateTime.ToString('yyyy-MM-dd')
    if (-not $script:DownloadState.DayBytes.ContainsKey($day)) { $script:DownloadState.DayBytes[$day] = 0L }
    return [long][Math]::Max(0, [long]$script:Settings.downloadRouteDailyBudgetBytes - [long]$script:DownloadState.DayBytes[$day])
}

function Update-DownloadDependencyAvailability {
    param([datetimeoffset]$Now=[datetimeoffset]::UtcNow,[switch]$Force)
    if(-not $script:DownloadRequestedEnabled-and-not(Test-PendingEnableOptimization)){$script:Settings.downloadRouteEnabled=$false;return $false}
    if(-not $Force -and $script:DownloadDependenciesReady){return $true}
    if(-not $Force -and $Now -lt $script:DownloadDependencyRetryUtc){return $false}
    try {
        if($script:Root -ine 'C:\ProgramData\TailRoute'){throw 'Download probing requires the protected installation root'}
        Assert-ProtectedDownloadFile (Join-Path $script:Root 'download-probe.cjs')
        Assert-ProtectedDownloadFile ([string]$script:Settings.downloadRouteNodePath)
        $wasReady=$script:DownloadDependenciesReady
        $script:DownloadDependenciesReady=$true;$script:Settings.downloadRouteEnabled=$true
        $script:DownloadDependencyRetryUtc=[datetimeoffset]::MinValue
        if(-not $wasReady){
            $due=$Now.AddSeconds($script:Settings.downloadRouteInitialDelaySeconds)
            if($script:DownloadNextDueUtc -eq [datetimeoffset]::MaxValue -or $script:DownloadProbeState -eq 'ConfigurationInvalid'){$script:DownloadNextDueUtc=$due}
            $script:DownloadProbeState='Scheduled'
        }
        return $true
    } catch {
        $script:DownloadDependenciesReady=$false;$script:Settings.downloadRouteEnabled=$false
        $script:DownloadDependencyRetryUtc=$Now.AddSeconds($script:Settings.downloadRouteRetrySeconds)
        $script:DownloadProbeState='ConfigurationInvalid'
        Write-WorkerLog 'download-probe-dependencies-unavailable' $_.Exception.GetType().Name
        return $false
    }
}

function Test-LastDownloadRunQualified {
    param($State)
    return $State -and $State.LastResult -eq 'Completed' -and $State.LastRunQualified -eq $true -and
        $State.LastMeasuredUtc -and $State.LastRunUtc -and $State.MeasuredSpeedBytesPerSecond -gt 0 -and
        @($State.Ranking|Where-Object{$_.Name -ceq $State.Recommendation -and $_.CompleteSamples -ge 2 -and $_.MinBytesPerSecond -gt 0}).Count -eq 1
}

function New-DownloadPersistentState {
    return @{SchemaVersion=1;NetworkId='';Recommendation=$null;LastMeasuredUtc=$null;Ranking=@();
        MeasuredSpeedBytesPerSecond=$null;LastRunUtc=$null;LastResult='NeverRun';LastRunQualified=$false;DayBytes=@{};PendingReservation=$null;BudgetIsSoftCap=$true;
        Pool=$null;SpeedSearch=$null;LastOptimizeRequestId=$null;LastOptimizeRequestedUtc=$null;PendingOptimizeRequestId=$null;RouteIsolation=$null;
        CompletedOptimizeRequestId=$null;MeasuredOptimizeRequestId=$null;EnableOptimizationState='Pending';EnableOptimizationSelection=$null;
        EnableOptimizationNetworkId='';EnableOptimizationEpoch='';EnableOptimizationChanged=$false;EnableOptimizationCompletedUtc=$null}
}

function Restore-DownloadPersistentState {
    param($Stored)
    $restored=New-DownloadPersistentState
    if($Stored.SchemaVersion -ne 1 -or $Stored.DayBytes -isnot [Collections.IDictionary]){throw 'Invalid state schema'}
    foreach($day in @($Stored.DayBytes.Keys)){
        if($day -notmatch '^\d{4}-\d{2}-\d{2}$' -or [long]$Stored.DayBytes[$day] -lt 0){throw 'Invalid budget record'}
    }
    foreach($key in @($restored.Keys)){if($Stored.ContainsKey($key)){$restored[$key]=$Stored[$key]}}
    if($restored.RouteIsolation){$restored.RouteIsolation=ConvertTo-ValidatedRouteIsolation $restored.RouteIsolation ([datetimeoffset]::UtcNow)}
    if($restored.PendingReservation){$restored.LastResult='InterruptedReservationRetained';$restored.PendingReservation=$null}
    return $restored
}

function Get-DownloadInitialDueUtc {
    param($State,[datetimeoffset]$Now)
    if($State.PendingOptimizeRequestId){return $Now}
    $due=$Now.AddSeconds($script:Settings.downloadRouteInitialDelaySeconds)
    if((Test-LastDownloadRunQualified $State) -and -not(Test-ExpandedSpeedSearch)){
        try{$previous=(Convert-DownloadUtc $State.LastRunUtc).AddSeconds($script:Settings.downloadRouteIntervalSeconds);if($previous -gt $due){$due=$previous}}catch{}
    }
    return $due
}

function Initialize-DownloadRoute {
    $script:DownloadState = New-DownloadPersistentState
    $statePath = Join-Path $script:Root 'download-route-state.json'
    if ([IO.File]::Exists($statePath)) {
        try {
            $file = Get-Item -LiteralPath $statePath
            if ($file.Length -gt 4MB -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid state file' }
            $stored = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -AsHashtable
            $script:DownloadState=Restore-DownloadPersistentState $stored
        } catch {
            # Corrupt accounting must not silently grant a fresh daily allowance.
            $script:DownloadState.DayBytes[[datetime]::UtcNow.ToString('yyyy-MM-dd')] = [long]$script:Settings.downloadRouteDailyBudgetBytes
            $script:DownloadState.LastResult='InvalidStateBudgetBlockedToday'
        }
    }
    if (-not $script:DownloadRequestedEnabled-and-not(Test-PendingEnableOptimization)) { $script:DownloadProbeState='Disabled'; return }
    $script:DownloadNextDueUtc=Get-DownloadInitialDueUtc $script:DownloadState ([datetimeoffset]::UtcNow)
    $script:DownloadProbeState='Scheduled'
    [void](Update-DownloadDependencyAvailability -Force)
    Save-DownloadRouteState
}

function Request-DownloadProbeAbort {
    param([string]$Reason)
    if (-not $script:DownloadProcess -or $script:DownloadAbortUtc) { return }
    $script:DownloadAbortUtc=[datetimeoffset]::UtcNow
    $script:DownloadProbeState='Cancelling'
    try { $script:DownloadProcess.StandardInput.WriteLine('{"action":"abort"}'); $script:DownloadProcess.StandardInput.Flush() } catch { }
    Write-WorkerLog 'download-probe-abort' $Reason
}

function Get-DownloadRecoveryPlan {
    param($Group, [bool]$Enabled, [bool]$IdentityValid)
    if (-not $Enabled) { return @{Skip=$true} }
    if (-not $IdentityValid -or -not $Group -or $Group.type -ne 'Selector' -or
        [string]::IsNullOrEmpty([string]$Group.now) -or $Group.now -notin $Group.all) { throw 'Invalid probe recovery identity or selection' }
    # Recovery always retains the live managed choice, including DIRECT; never
    # resurrect a choice cached before a physical network/health epoch changed.
    return @{Skip=$false;Target=[string]$Group.now}
}

function Restore-DownloadProbeRuntime {
    if (-not (Test-RelayRuntimeRequested)) { return $false }
    if (-not $script:CoreOwned -or -not (Test-CoreIdentity $script:CoreProcess)) { return $false }
    $expectedPid=$script:CoreProcess.Id; $expectedStart=$script:CoreStartTime; $expectedEpoch=$script:HealthEpochUtc
    $snapshot=Invoke-RelayApi 'GET' '/proxies'
    $rules=(Invoke-RelayApi 'GET' '/rules').rules
    if (-not $snapshot.proxies['TS-DownloadProbe'] -and @($rules | Where-Object {$_.proxy -ceq 'TS-DownloadProbe'}).Count -eq 0) { return $true }
    $plan=Get-DownloadRecoveryPlan $snapshot.proxies[$script:Settings.proxyGroup] (Test-RelayRuntimeRequested) ($script:CoreProcess.StartTime -eq $expectedStart)
    if ($plan.Skip) { return $false }
    $diskText=[IO.File]::ReadAllText($script:ConfigPath)
    $disk=$diskText | ConvertFrom-Json -AsHashtable
    if ($disk.secret -cne $script:RelayConfig.secret -or $disk.'external-controller' -ne '127.0.0.1:@@API_PORT@@' -or
        $disk.port -ne @@PROXY_PORT@@ -or $disk.'bind-address' -ne '127.0.0.1' -or $disk.'allow-lan' -or $disk.tun.enable -or
        $disk.'mixed-port' -or $disk.'redir-port' -or $disk.'tproxy-port' -or
        $disk.'external-controller-pipe' -or $disk.'external-controller-unix' -or
        @($disk.'proxy-groups' | Where-Object {$_.name -eq 'TS-DownloadProbe'}).Count) { throw 'Invalid protected recovery configuration' }
    foreach ($port in @(@@PROXY_PORT@@,@@API_PORT@@)) {
        $listeners=@(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction Stop)
        if ($listeners.Count -ne 1 -or $listeners[0].LocalAddress -ne '127.0.0.1' -or $listeners[0].OwningProcess -ne $expectedPid) { throw 'Recovery port ownership changed' }
    }
    $guard = {
        if (-not (Test-RelayRuntimeRequested) -or -not (Test-CoreIdentity $script:CoreProcess) -or
            $script:CoreProcess.Id -ne $expectedPid -or $script:CoreProcess.StartTime -ne $expectedStart -or
            $script:HealthEpochUtc -ne $expectedEpoch) { throw 'Probe recovery interrupted' }
    }
    & $guard
    [void](Invoke-RelayApi 'PUT' '/configs?force=true' @{payload=$diskText})
    $groupPath='/proxies/'+[uri]::EscapeDataString($script:Settings.proxyGroup)
    $after=Invoke-RelayApi 'GET' $groupPath
    if ($plan.Target -notin $after.all) { throw 'Recovery member removed' }
    if ($after.now -cne $plan.Target) { & $guard; [void](Invoke-RelayApi 'PUT' $groupPath @{name=$plan.Target}) }
    foreach ($connection in @((Invoke-RelayApi 'GET' '/connections').connections)) {
        if ($connection.metadata.host -cmatch '^derp20[bcd]\.tailscale\.com$') {
            & $guard; [void](Invoke-RelayApi 'DELETE' ('/connections/'+[uri]::EscapeDataString($connection.id)))
        }
    }
    $verified=Invoke-RelayApi 'GET' '/proxies'
    $verifiedRules=(Invoke-RelayApi 'GET' '/rules').rules
    if ($verified.proxies['TS-DownloadProbe'] -or @($verifiedRules|Where-Object{$_.proxy -ceq 'TS-DownloadProbe'}).Count -or
        $verified.proxies[$script:Settings.proxyGroup].now -cne $plan.Target) { throw 'Probe recovery verification failed' }
    Write-WorkerLog 'download-probe-recovered' 'Temporary runtime group removed; live managed selection preserved'
    return $true
}

function Test-DownloadResultIdentity {
    param($Result, $Run)
    if (-not $Result -or -not $Run) { return $false }
    if($Run.ContainsKey('StrictPeerMode')-and$Run.StrictPeerMode-eq$true-and
        (-not$Result.Contains('StrictPeerMode')-or$Result.StrictPeerMode-isnot[bool]-or-not$Result.StrictPeerMode)){return $false}
    if($Run.ContainsKey('PoolFingerprint')){
        if($Run.PoolFingerprint -cnotmatch '^[A-F0-9]{64}$' -or $Result.PoolFingerprint -cne $Run.PoolFingerprint -or
            $Result.BatchCursor -ne $Run.BatchCursor -or
            (@($Result.CandidateNames)|ConvertTo-Json -Compress) -cne (@($Run.CandidateNames)|ConvertTo-Json -Compress)){return $false}
    }
    try{$sameEpoch=(Convert-DownloadUtc $Result.HealthEpochUtc) -eq (Convert-DownloadUtc $Run.HealthEpochUtc)}catch{return $false}
    return $Result.SchemaVersion -eq 1 -and $Result.RunId -ceq $Run.RunId -and $Result.ParentPid -eq $Run.ParentPid -and
        $Result.WorkerPid -eq $Run.WorkerPid -and $Result.CorePid -eq $Run.CorePid -and
        $Result.NetworkId -ceq $Run.NetworkId -and $sameEpoch -and
        $Run.ConfigHash -cmatch '^[A-F0-9]{64}$' -and $Result.ConfigHash -ceq $Run.ConfigHash -and
        $Result.OriginalSelection -ceq $Run.OriginalSelection
}

function Complete-DownloadProbeResult {
    param($Result, $Run, [bool]$Recovered, [datetimeoffset]$Now, [string[]]$Members)
    $matched=Test-DownloadResultIdentity $Result $Run
    Complete-WorkerDownloadUsage $Result $Run $matched
    $reservation=$script:DownloadState.PendingReservation
    if ($matched -and $Result.State -in @('Completed','Deferred','Cancelled','Failed') -and $reservation -and $reservation.RunId -ceq $Run.RunId -and
        $null -ne $Result.CountedTrafficBytes -and [long]$Result.CountedTrafficBytes -ge 0) {
        $day=[string]$reservation.DayUtc
        $actual=[long]$Result.CountedTrafficBytes
        $script:DownloadState.DayBytes[$day]=[Math]::Max(0L,[long]$script:DownloadState.DayBytes[$day]-[long]$reservation.Bytes+$actual)
    }
    $script:DownloadState.PendingReservation=$null
    $script:DownloadState.LastRunUtc=$Now.ToString('o')
    $script:DownloadState.LastResult=if ($matched) {[string]$Result.State} else {'MissingOrMismatchedResult'}
    $script:DownloadState.LastRunQualified=$false
    $measurementAccepted=$false
    $currentEpoch=$Run.HealthEpochUtc -ceq $script:HealthEpochUtc.ToString('o')
    $currentConfigMatches=$false
    try{$currentConfigMatches=(Get-FileHash -LiteralPath $script:ConfigPath -Algorithm SHA256).Hash -ceq $Run.ConfigHash}catch{}
    $timeValid=$false
    try{$resultTime=Convert-DownloadUtc $Result.CompletedUtc;$timeValid=$matched -and $resultTime -le $Now.AddSeconds(5) -and $resultTime -ge (Convert-DownloadUtc $Run.StartedUtc)}catch{}
    $recommended=if($Result.Recommendation){[string]$Result.Recommendation}else{[string]$Run.OriginalSelection}
    $poolCurrent=-not $Run.ContainsKey('PoolFingerprint') -or ($script:DownloadState.Pool -and
        $script:DownloadState.Pool.Fingerprint -ceq $Run.PoolFingerprint -and [int]$script:DownloadState.Pool.Cursor -eq [int]$Run.BatchCursor)
    if ($matched -and $Result.State -eq 'Completed' -and $Result.Restore.Succeeded -eq $true -and $Recovered -and
        $currentEpoch -and $currentConfigMatches -and $poolCurrent -and $Run.NetworkId -ceq (Get-DownloadNetworkId) -and $timeValid -and
        $recommended -ne 'DIRECT' -and $recommended -cin $Members -and
        (-not $Run.ContainsKey('CandidateNames') -or $recommended -cin $Run.CandidateNames)) {
        $row=@($Result.Ranking | Where-Object {$_.Name -ceq $recommended -and $_.CompleteSamples -ge 2 -and
            $_.MedianBytesPerSecond -gt 0 -and $_.MinBytesPerSecond -gt 0})
        $health=$script:ProxyHealth[$recommended]
        if ($row.Count -eq 1 -and (Test-ProxyObservationFresh $health $Now) -and $health.Ready -and $health.LastAlive) {
            $script:DownloadState.NetworkId=$Run.NetworkId
            $script:DownloadState.Recommendation=$recommended
            $script:DownloadState.LastMeasuredUtc=$resultTime.ToString('o')
            $script:DownloadState.Ranking=@($Result.Ranking | Where-Object {$_.Name -in $Members} | ForEach-Object {
                @{Name=[string]$_.Name;CompleteSamples=[int]$_.CompleteSamples;MedianBytesPerSecond=[long]$_.MedianBytesPerSecond;
                    MinBytesPerSecond=[long]$_.MinBytesPerSecond;MaxBytesPerSecond=[long]$_.MaxBytesPerSecond}
            })
            $script:DownloadState.MeasuredSpeedBytesPerSecond=[long]$row[0].MedianBytesPerSecond
            $script:DownloadState.LastRunQualified=$true
            $measurementAccepted=$true
        }
    }
    if($matched -and $Result.State -eq 'Completed' -and -not $measurementAccepted){$script:DownloadState.LastResult='CompletedWithoutQualifiedMeasurement'}
    $progressEligible=$matched -and $Recovered -and $Result.Restore.Succeeded -eq $true -and $currentEpoch -and $currentConfigMatches -and
        $poolCurrent -and $timeValid -and $Run.NetworkId -ceq (Get-DownloadNetworkId) -and $Result.State -in @('Completed','Failed','Cancelled')
    if($Run.ContainsKey('PoolFingerprint')){[void](Update-DiscoveryProgress $Result $Run $progressEligible $Now)}
    $searchAccepted=$progressEligible-and$Result.State-ceq'Completed'
    Update-SpeedSearchResult $Result $Run $searchAccepted $measurementAccepted $Now
    if($Run.OptimizeRequestId-and$Run.OptimizeRequestId-ceq$script:DownloadState.PendingOptimizeRequestId){
        $compared=(Test-EnableOptimizationComparison $Result $Run)-or
            ($script:DownloadState.SpeedSearch-and$script:DownloadState.SpeedSearch.HasComparison)
        if($measurementAccepted-and$compared-and-not(Test-ExpandedSpeedSearch)){
            $script:DownloadState.MeasuredOptimizeRequestId=$Run.OptimizeRequestId
            $script:DownloadState.EnableOptimizationState='Applying';$script:DownloadState.EnableOptimizationSelection=$recommended
            $script:DownloadState.EnableOptimizationNetworkId=$Run.NetworkId;$script:DownloadState.EnableOptimizationEpoch=$Run.HealthEpochUtc
            $script:DownloadState.EnableOptimizationChanged=$recommended-cne$Run.OriginalSelection
        }else{$script:DownloadState.EnableOptimizationState=$(if(Test-ExpandedSpeedSearch){'Searching'}else{'Retrying'})}
    }
    # A healthy candidate comparison ends this scheduled round; ordinary
    # discovery does not churn through the whole subscription every 5 minutes.
    $manualIncomplete=(Test-PendingEnableOptimization)-and$Run.OptimizeRequestId-ceq$script:DownloadState.PendingOptimizeRequestId-and
        $script:DownloadState.EnableOptimizationState-cne'Applying'
    $retry=$manualIncomplete -or -not $measurementAccepted -or -not $matched -or $Result.State -ne 'Completed' -or -not $Recovered -or
        $Result.Restore.Succeeded -ne $true -or -not $currentEpoch -or -not $currentConfigMatches -or -not $timeValid -or $Run.NetworkId -cne (Get-DownloadNetworkId)
    $waitingForIdle=(Test-PendingEnableOptimization)-and$matched-and$Result.Error-ceq'UserNotIdle'
    $search=$script:DownloadState.SpeedSearch
    $exhausted=$search-and$search.State-ceq'Exhausted'
    $script:DownloadNextDueUtc=$Now.AddSeconds($(if($waitingForIdle){15}elseif(Test-ExpandedSpeedSearch){15}elseif($exhausted){$script:Settings.downloadRouteIntervalSeconds}elseif($retry){$script:Settings.downloadRouteRetrySeconds}else{$script:Settings.downloadRouteIntervalSeconds}))
    $script:DownloadProbeState=if($Recovered){'Scheduled'}else{'RecoveryPending'}
    Save-DownloadRouteState
}

function Release-DownloadProbe {
    if ($script:DownloadProcess) { $script:DownloadProcess.Dispose() }
    $script:DownloadProcess=$null; $script:DownloadRun=$null; $script:DownloadDrains=@(); $script:DownloadAbortUtc=$null
    if ($script:DownloadMutexHeld) { $script:DownloadMutex.ReleaseMutex(); $script:DownloadMutexHeld=$false }
    if ($script:DownloadMutex) { $script:DownloadMutex.Dispose(); $script:DownloadMutex=$null }
}

function Update-DownloadProbeSupervisor {
    if (-not $script:DownloadProcess) { return }
    $now=[datetimeoffset]::UtcNow
    try {
        $progressPath=Join-Path $script:Root 'download-route-result.json'
        if([IO.File]::Exists($progressPath) -and (Get-Item -LiteralPath $progressPath).Length -le 2MB){
            $progress=[IO.File]::ReadAllText($progressPath)|ConvertFrom-Json -AsHashtable
            if((Test-DownloadResultIdentity $progress $script:DownloadRun) -and $progress.State -in @('WaitingForIdle','Measuring','Restoring') -and -not $script:DownloadAbortUtc){$script:DownloadProbeState=[string]$progress.State}
        }
    } catch { }
    $sameNetwork=$false
    try{$sameNetwork=$script:DownloadRun.NetworkId -ceq (Get-DownloadNetworkId)}catch{}
    if (-not (Test-DownloadSwitchEnabled) -or -not $sameNetwork -or
        $script:DownloadRun.HealthEpochUtc -cne $script:HealthEpochUtc.ToString('o') -or
        -not $script:CoreOwned -or -not (Test-CoreIdentity $script:CoreProcess) -or
        ($now-[datetimeoffset]$script:DownloadRun.StartedUtc).TotalSeconds -ge $script:Settings.downloadRouteMaxWallSeconds) {
        Request-DownloadProbeAbort 'SupervisionGuardChanged'
    }
    if (-not $script:DownloadProcess.HasExited -and $script:DownloadAbortUtc -and ($now-$script:DownloadAbortUtc).TotalSeconds -ge 2) {
        # This Process instance was created by this worker; never discover/kill by name.
        $script:DownloadProcess.Kill($true)
    }
    if (-not $script:DownloadProcess.HasExited) {
        try{
            $progressPath=Join-Path $script:Root 'download-route-result.json'
            if([IO.File]::Exists($progressPath)-and(Get-Item -LiteralPath $progressPath).Length-le2MB){
                $progress=[IO.File]::ReadAllText($progressPath)|ConvertFrom-Json -AsHashtable
                if((Test-DownloadResultIdentity $progress $script:DownloadRun)-and$progress.State-in@('WaitingForIdle','Measuring')){
                    $script:DownloadProbeState=if($progress.State-ceq'Measuring'){'Measuring'}else{'WaitingForIdle'}
                }
            }
        }catch{}
        return
    }
    $run=$script:DownloadRun; $result=$null; $recovered=$false; $members=@()
    try {
        $resultPath=Join-Path $script:Root 'download-route-result.json'
        if ([IO.File]::Exists($resultPath) -and (Get-Item -LiteralPath $resultPath).Length -le 2MB) {
            $result=[IO.File]::ReadAllText($resultPath) | ConvertFrom-Json -AsHashtable
        }
        if (Test-DownloadSwitchEnabled) {
            $recovered=Restore-DownloadProbeRuntime
            $members=@((Invoke-RelayApi 'GET' ('/proxies/'+[uri]::EscapeDataString($script:Settings.proxyGroup))).all)
        }
        $script:DownloadRecoveryPending=-not $recovered
        Complete-DownloadProbeResult $result $run $recovered $now $members
    } catch {
        $script:DownloadRecoveryPending=$true; $script:DownloadProbeState='RecoveryPending'
        $script:DownloadNextDueUtc=$now.AddSeconds($script:Settings.downloadRouteRetrySeconds)
        Write-WorkerLog 'download-probe-recovery-needed' $_.Exception.GetType().Name
    } finally { Release-DownloadProbe }
}

function Start-DownloadProbeIfDue {
    if((Test-PendingEnableOptimization)-and$script:DownloadState.EnableOptimizationState-ceq'Applying'){return}
    if (-not $script:Settings.downloadRouteEnabled -or $script:DownloadProcess) { return }
    if((Test-StrictPeerMode)-and[datetimeoffset]::UtcNow-ge$script:DownloadNextDueUtc){
        try{$null=Get-PairTargetRouteProof}catch{
            $script:DownloadProbeState='DeferredPairTargetRoute';$script:DownloadNextDueUtc=[datetimeoffset]::UtcNow.AddSeconds(15);return
        }
    }
    $networkId=Get-DownloadNetworkId
    if($networkId -and $networkId -cne $script:DownloadScheduleNetworkId){
        if($script:DownloadScheduleNetworkId -or ($script:DownloadState.NetworkId -and $script:DownloadState.NetworkId -cne $networkId)){
            $script:DownloadNextDueUtc=[datetimeoffset]::UtcNow.AddSeconds($script:Settings.downloadRouteInitialDelaySeconds)
        }
        $script:DownloadScheduleNetworkId=$networkId
    }
    if ($script:DownloadRecoveryPending -or
        [datetimeoffset]::UtcNow -lt $script:DownloadNextDueUtc -or $script:State -ne 'Running' -or
        -not $script:CoreOwned -or -not $script:TailscaleRouteConfirmed -or -not $script:SelectedProxyHealthy -or
        -not (Test-DownloadSwitchEnabled) -or (Test-RouteQuarantined $script:SelectedProxy) -or
        ($script:RouteRecovery -and $script:RouteRecovery.FailureSeconds -gt 0)) { return }
    $batch=$script:DiscoveryBatch
    if(-not $batch -or $script:SelectedProxy -cnotin $batch.CandidateNames -or @($batch.CandidateNames).Count -gt 12 -or
        -not $script:DownloadState.Pool -or $batch.PoolFingerprint -cne $script:DownloadState.Pool.Fingerprint -or
        $script:DownloadState.Pool.NetworkId -cne $networkId){$script:DownloadProbeState='WaitingForCandidatePool';return}
    $now=[datetimeoffset]::UtcNow
    $remaining=Get-DownloadDayBudget $now
    $round=Get-DownloadRoundBudget $remaining ([long]$script:Settings.downloadRouteRoundBudgetBytes)
    if ($round -eq 0) {
        if(Test-StrictPeerMode){
            $script:DownloadProbeState='ManagedProbeBudgetReachedOrAccountingUnavailable'
            $script:DownloadNextDueUtc=$now.AddSeconds(7200)
        }else{
            $script:DownloadProbeState='DailyBudgetReached'
            $script:DownloadNextDueUtc=[datetimeoffset]::new($now.UtcDateTime.Date.AddDays(1)).AddSeconds($script:Settings.downloadRouteInitialDelaySeconds)
        }
        return
    }
    $installMutex=Enter-DownloadLaunchTransaction
    if(-not $installMutex){return}
    try {
    # Serialize only launch with install/subscription/ON/OFF transactions. The
    # long-running child retains Benchmark alone; never retain Install for it.
    if(-not (Test-DownloadSwitchEnabled) -or -not (Test-CoreIdentity $script:CoreProcess) -or
        $networkId -cne (Get-DownloadNetworkId)){return}
    $script:DownloadMutex=[Threading.Mutex]::new($false,'Global\TailRoute.Benchmark')
    try { $script:DownloadMutexHeld=$script:DownloadMutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $script:DownloadMutexHeld=$true }
    if (-not $script:DownloadMutexHeld) {
        Release-DownloadProbe; $script:DownloadProbeState='DeferredBusy'
        $script:DownloadNextDueUtc=$now.AddSeconds($script:Settings.downloadRouteRetrySeconds); return
    }
    try {
        if(-not (Update-DownloadDependencyAvailability -Force)){Release-DownloadProbe;return}
        if(Test-StrictPeerMode){$null=Get-PairTargetRouteProof}
        $run=@{SchemaVersion=1;RunId=[guid]::NewGuid().ToString();ParentPid=$PID;WorkerPid=$PID;CorePid=$script:CoreProcess.Id;
            StrictPeerMode=(Test-StrictPeerMode);
            PoolFingerprint=$batch.PoolFingerprint;BatchCursor=[int]$batch.BatchCursor;NextBatchCursor=[int]$batch.NextCursor;
            CandidateNames=@($batch.CandidateNames);ExpandedSearch=(Test-ExpandedSpeedSearch);OptimizeRequestId=$script:DownloadState.PendingOptimizeRequestId;
            ConfigHash=(Get-FileHash -LiteralPath $script:ConfigPath -Algorithm SHA256).Hash;
            HealthEpochUtc=$script:HealthEpochUtc.ToString('o');NetworkId=$networkId;OriginalSelection=$script:SelectedProxy;
            StartedUtc=$now.ToString('o');DailyRemainingBytes=$remaining;Policy=@{
                IdleSeconds=60;IdleSampleSeconds=10;IdleTrafficBytesPerSample=8192;MaxMeasurementSeconds=300;MaxRunBytes=$round;
                ScreenBytes=131072;ScreenTimeoutMs=5000;FullTimeoutMs=12000;ProofTimeoutMs=5000;MaxCandidates=12;MaxValidScreens=4;MaxFinalists=2;MinimumSpeedBytesPerSecond=(Get-DownloadSpeedFloor);
                MinImprovementRatio=1.25;MinImprovementBytesPerSecond=32768}}
        if(-not(Reserve-WorkerDownloadUsage $run $round)){
            $script:DownloadProbeState='ManagedProbeBudgetReachedOrAccountingUnavailable'
            $script:DownloadNextDueUtc=$now.AddSeconds(7200)
            Release-DownloadProbe
            return
        }
        $day=$now.UtcDateTime.ToString('yyyy-MM-dd')
        $script:DownloadState.DayBytes[$day]=[long]$script:DownloadState.DayBytes[$day]+$round
        $script:DownloadState.PendingReservation=@{RunId=$run.RunId;DayUtc=$day;Bytes=$round}
        Save-DownloadRouteState
        Save-WorkerStatus -Force
        $start=[Diagnostics.ProcessStartInfo]::new()
        $start.FileName=[string]$script:Settings.downloadRouteNodePath
        $start.ArgumentList.Add((Join-Path $script:Root 'download-probe.cjs'))
        $start.WorkingDirectory=$script:Root; $start.UseShellExecute=$false; $start.CreateNoWindow=$true
        $start.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
        $start.RedirectStandardInput=$true; $start.RedirectStandardOutput=$true; $start.RedirectStandardError=$true
        $start.StandardInputEncoding=[Text.UTF8Encoding]::new($false)
        foreach($key in @($start.Environment.Keys)) { if($key -match '^(?i:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|NODE_OPTIONS|NODE_PATH|NODE_EXTRA_CA_CERTS)$'){[void]$start.Environment.Remove($key)} }
        $process=[Diagnostics.Process]::new(); $process.StartInfo=$start
        if(-not $process.Start()){throw 'Download helper did not start'}
        $script:DownloadProcess=$process; $script:DownloadRun=$run
        $script:DownloadDrains=@($process.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null),$process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null))
        $process.StandardInput.WriteLine(($run|ConvertTo-Json -Depth 8 -Compress)); $process.StandardInput.Flush()
        $script:DownloadProbeState='WaitingForIdle'
        if($run.OptimizeRequestId){$script:DownloadState.EnableOptimizationState='Measuring';Save-DownloadRouteState}
        Write-WorkerLog 'download-probe-started' $run.RunId
    } catch {
        if($script:DownloadProcess){Request-DownloadProbeAbort 'StartFailed'}else{Release-DownloadProbe}
        $script:DownloadNextDueUtc=$now.AddSeconds($script:Settings.downloadRouteRetrySeconds)
        Write-WorkerLog 'download-probe-start-failed' $_.Exception.GetType().Name
    }
    } finally { $installMutex.ReleaseMutex();$installMutex.Dispose() }
}

function Get-PhysicalNetworkIdentityKey {
    param([int]$InterfaceIndex,[string[]]$Addresses,[string]$NextHop,[object[]]$Profiles)
    $profileKeys=@($Profiles|ForEach-Object{[ordered]@{InstanceId=[string]$_.InstanceId;Name=[string]$_.Name}}|
        Sort-Object { $_.InstanceId },{ $_.Name })
    $identity=[ordered]@{InterfaceIndex=$InterfaceIndex;Addresses=@($Addresses|Sort-Object);NextHop=$NextHop;Profiles=$profileKeys}|ConvertTo-Json -Depth 4 -Compress
    # Profile names/identifiers participate only in this one-way key; never put an SSID in status or logs.
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($identity)))
}

function Resolve-PhysicalNetworkIdentityKey {
    param([int]$InterfaceIndex,[string[]]$Addresses,[string]$NextHop,[object[]]$Profiles,[bool]$ProfileReadSucceeded)
    $baseKey=Get-PhysicalNetworkIdentityKey $InterfaceIndex $Addresses $NextHop @()
    if($ProfileReadSucceeded -and @($Profiles).Count -gt 0){
        $key=Get-PhysicalNetworkIdentityKey $InterfaceIndex $Addresses $NextHop $Profiles
        $script:PhysicalProfileKeyCache[$baseKey]=$key
        return $key
    }
    if($script:PhysicalProfileKeyCache.ContainsKey($baseKey)){return $script:PhysicalProfileKeyCache[$baseKey]}
    # NLA enriches identity; its temporary failure must not stop physical/core supervision.
    # Both the cache key and value are hashes; unknown profiles have a stable explicit domain marker.
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('UnknownProfile|'+$baseKey)))
}

function Get-PreferredPhysicalNetwork {
    $profiles=@();$profilesLoaded=$false;$profileReadSucceeded=$false
    $adapters = @{}
    foreach ($adapter in @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)) {
        if ($adapter.Status -eq 'Up') { $adapters[[int]$adapter.ifIndex] = $adapter }
    }
    $candidates = foreach ($route in @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore -ErrorAction Stop)) {
        $index = [int]$route.InterfaceIndex
        if (-not $adapters.ContainsKey($index) -or [string]$route.State -eq 'Dead') { continue }
        $adapter = $adapters[$index]
        $description = '{0} {1}' -f $adapter.Name, $adapter.InterfaceDescription
        if ($description -match '(?i)(tailscale|(^|\s)meta(\s|$)|clash|mihomo|wintun|wireguard|loopback|\bTAP\b|\btunnel\b|Sangfor|aTrust)') { continue }
        $ipInterface = Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1
        if (-not $ipInterface -or $ipInterface.ConnectionState -ne 'Connected') { continue }
        $addresses = @(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -Type Unicast -ErrorAction Stop |
            Where-Object { $_.AddressState -eq 'Preferred' -and -not $_.SkipAsSource -and
                $_.IPAddress -notmatch '^(127\.|169\.254\.|198\.(18|19)\.|0\.)' } |
            Sort-Object IPAddress | Select-Object -ExpandProperty IPAddress)
        if ($addresses.Count -eq 0) { continue }
        if(-not $profilesLoaded){
            try{$profiles=@(Get-NetConnectionProfile -ErrorAction Stop);$profileReadSucceeded=$true}catch{$profiles=@()}
            $profilesLoaded=$true
        }
        $metric = [long]$route.RouteMetric + [long]$ipInterface.InterfaceMetric
        [pscustomobject]@{
            Name = [string]$adapter.Name
            Index = $index
            HardwarePriority = $(if ($adapter.HardwareInterface) { 0 } else { 1 })
            Metric = $metric
            Key = Resolve-PhysicalNetworkIdentityKey $index $addresses ([string]$route.NextHop) @($profiles|Where-Object{$_.InterfaceIndex -eq $index}) $profileReadSucceeded
        }
    }
    return ($candidates | Sort-Object HardwarePriority, Metric, Index | Select-Object -First 1)
}

function Invoke-RelayApi {
    param([string]$Method, [string]$Path, $Body = $null)
    if (-not $Path.StartsWith('/') -or $Path.StartsWith('//')) { throw 'Invalid local API path' }
    $message = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($Method), ($script:ApiBase + $Path))
    $message.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $script:RelayConfig['secret'])
    if ($null -ne $Body) {
        $message.Content = [System.Net.Http.StringContent]::new(($Body | ConvertTo-Json -Depth 30 -Compress), [System.Text.Encoding]::UTF8, 'application/json')
    }
    $response = $null
    try {
        $response = $script:Http.SendAsync($message).GetAwaiter().GetResult()
        if (-not $response.IsSuccessStatusCode) { throw [System.InvalidOperationException]::new('Local relay API request failed') }
        $content = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if ([string]::IsNullOrWhiteSpace($content)) { return $null }
        return ($content | ConvertFrom-Json -AsHashtable)
    } finally {
        if ($response) { $response.Dispose() }
        $message.Dispose()
    }
}

function Write-RelayInterface {
    param([string]$InterfaceName)
    $script:RelayConfig['interface-name'] = $InterfaceName
    $temporaryPath = Join-Path $script:Root 'config.tmp.json'
    [System.IO.File]::WriteAllText($temporaryPath, ($script:RelayConfig | ConvertTo-Json -Depth 100), [System.Text.UTF8Encoding]::new($false))
    [System.IO.File]::Move($temporaryPath, $script:ConfigPath, $true)
}

function Test-CoreIdentity {
    param([System.Diagnostics.Process]$Process)
    try {
        if (-not $Process -or $Process.HasExited) { return $false }
        return [string]::Equals($Process.MainModule.FileName, $script:CorePath, [StringComparison]::OrdinalIgnoreCase)
    } catch { return $false }
}

function Stop-OwnedCore {
    Request-DownloadProbeAbort 'OwnedCoreStopping'
    if($script:RouteDataPathMonitor){Stop-RouteDataPathMonitor $script:RouteDataPathMonitor}
    $script:RouteDataPathVerdict='Unknown';$script:RouteDataPathReason='OwnedCoreStopping'
    Stop-BootstrapRequests
    if ($script:CoreOwned -and (Test-CoreIdentity $script:CoreProcess)) {
        try {
            if ($script:CoreProcess.StartTime -eq $script:CoreStartTime) {
                $script:CoreProcess.Kill($false)
                [void]$script:CoreProcess.WaitForExit(3000)
                Write-WorkerLog 'core-stopped' 'Owned relay process stopped'
            }
        } catch { Set-WorkerError 'OwnedCoreStopFailed' $_.Exception }
    }
    if ($script:CoreProcess) { $script:CoreProcess.Dispose() }
    $script:CoreProcess = $null
    $script:CoreOwned = $false
    $script:CoreStartTime = $null
    $script:DrainTasks = @()
}

function Start-OrFindCore {
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop |
        Where-Object { $_.LocalPort -in @($script:Settings.proxyPort, $script:Settings.apiPort) })
    if ($listeners.Count -gt 0) {
        $owners = @($listeners.OwningProcess | Sort-Object -Unique)
        $ports = @($listeners.LocalPort | Sort-Object -Unique)
        if ($owners.Count -ne 1 -or $ports.Count -ne 2 -or
            @($listeners | Where-Object { $_.LocalAddress -notin @('127.0.0.1', '::1') }).Count -gt 0) {
            throw [System.InvalidOperationException]::new('Relay port conflict')
        }
        $existing = Get-Process -Id $owners[0] -ErrorAction Stop
        if (-not (Test-CoreIdentity $existing)) { throw [System.InvalidOperationException]::new('Relay port conflict') }
        $processInfo = Get-CimInstance Win32_Process -Filter ('ProcessId={0}' -f $existing.Id) -ErrorAction Stop
        # An earlier supervisor may have exited while its private core survived.
        # This protected installation also owns a surviving core when both loopback
        # ports, executable and config match. Keep its StartTime for verified recovery.
        $escapedConfig = [regex]::Escape($script:ConfigPath)
        $configArgument = '(?i)(?:^|\s)-f\s+(?:"' + $escapedConfig + '"(?:\s|$)|' + $escapedConfig + '(?:\s|$))'
        if (-not $processInfo.CommandLine -or $processInfo.CommandLine -notmatch $configArgument) {
            throw [System.InvalidOperationException]::new('Relay process ownership unverified')
        }
        $script:CoreProcess = $existing
        $script:CoreOwned = $true
        $script:CoreStartTime = $existing.StartTime
        Reset-ProxySelectionState -PreserveDownloadSchedule:(-not $script:CoreHasBeenInitialized)
        $script:CoreHasBeenInitialized=$true
        $script:DownloadRecoveryPending = $true
        $script:DownloadAdoptionGraceUtc = [datetimeoffset]::UtcNow.AddSeconds(60)
        Write-WorkerLog 'core-adopted' 'Recovered ownership of the verified private relay'
        return
    }
    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $script:CorePath
    $start.WorkingDirectory = $script:Root
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.ArgumentList.Add('-d')
    $start.ArgumentList.Add($script:Root)
    $start.ArgumentList.Add('-f')
    $start.ArgumentList.Add($script:ConfigPath)
    foreach ($key in @($start.Environment.Keys)) {
        if ($key -match '^(?i:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)$') { [void]$start.Environment.Remove($key) }
    }
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $start
    if (-not $process.Start()) { throw [System.InvalidOperationException]::new('Private relay did not start') }
    $script:CoreProcess = $process
    $script:CoreOwned = $true
    $script:CoreStartTime = $process.StartTime
    # Drain without retaining raw diagnostics: config/parser errors can contain credentials.
    $script:DrainTasks = @(
        $process.StandardOutput.BaseStream.CopyToAsync([System.IO.Stream]::Null),
        $process.StandardError.BaseStream.CopyToAsync([System.IO.Stream]::Null)
    )
    $script:CoreUnhealthySamples = 0
    $script:LastPreferenceSignature = ''
    Reset-ProxySelectionState -PreserveDownloadSchedule:(-not $script:CoreHasBeenInitialized)
    $script:CoreHasBeenInitialized=$true
    $script:DownloadRecoveryPending = $true
    Write-WorkerLog 'core-started' ('PID {0}' -f $process.Id)
}

function Invoke-TailscalePreference {
    param([int]$Region)
    if(Test-StrictPeerMode){
        if($Region-ne20){return $false}
        try{return (Invoke-PairControlApi 'POST' '/prefer-hkg').Requested-eq$true}catch{return $false}
    }
    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $script:Settings.tailscaleExe
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in @('debug', 'force-prefer-derp', [string]$Region)) { $start.ArgumentList.Add($argument) }
    foreach ($key in @($start.Environment.Keys)) {
        if ($key -match '^(?i:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)$') { [void]$start.Environment.Remove($key) }
    }
    $command = [System.Diagnostics.Process]::new()
    $command.StartInfo = $start
    try {
        if (-not $command.Start()) { return $false }
        $stdout = $command.StandardOutput.BaseStream.CopyToAsync([System.IO.Stream]::Null)
        $stderr = $command.StandardError.BaseStream.CopyToAsync([System.IO.Stream]::Null)
        if (-not $command.WaitForExit(5000)) {
            # This object was just started by this worker; never target the daemon itself.
            $command.Kill($false)
            return $false
        }
        return ($command.ExitCode -eq 0)
    } finally { $command.Dispose() }
}

function Reset-ProxySelectionState {
    param([switch]$PreserveDownloadSchedule)
    # Never reuse health observations from a different physical network/core.
    Stop-BootstrapRequests
    Request-DownloadProbeAbort 'HealthEpochReset'
    $script:DownloadAdoptionGraceUtc = [datetimeoffset]::MinValue
    $script:ProxyHealth = @{}
    $script:HealthEpochUtc = [datetimeoffset]::UtcNow
    $script:BootstrapRounds = 0
    $script:NextBootstrapUtc = $script:HealthEpochUtc
    $script:ObservedSelfRelay = $null
    $script:ObservedSelfOnline = $null
    $script:ObservedTargetPeerOnline = $null
    if($script:RouteDataPathMonitor){Stop-RouteDataPathMonitor $script:RouteDataPathMonitor}
    $script:RouteDataPathVerdict='Unknown';$script:RouteDataPathReason='HealthEpochReset'
    $script:RouteRecovery = $null
    $script:RouteRecoveryState = 'Idle'
    $script:RouteQuarantine = [Collections.Generic.Dictionary[string,datetimeoffset]]::new([StringComparer]::Ordinal)
    $script:TailscaleRouteConfirmed = $false
    $script:LastAppliedRegion = $null
    $script:NextRouteObservation = [datetime]::MinValue
    $script:ObservedDaemonSignature = ''
    $script:NextPreferenceAttempt = [datetime]::MinValue
    $script:PreferenceRetryCount = 0
    $script:PreferenceRetrySignature = ''
    $script:SelectionInitialized = $false
    $script:SelectedProxyHealthy = $false
    $script:AccelerationState = 'WaitingForHealthyProxy'
    if(Test-PendingEnableOptimization){
        $script:DownloadNextDueUtc=$script:HealthEpochUtc
    }elseif(-not $PreserveDownloadSchedule -and $script:DownloadRequestedEnabled){
        $script:DownloadNextDueUtc=$script:HealthEpochUtc.AddSeconds($script:Settings.downloadRouteInitialDelaySeconds)
    }
}

function Update-ProviderHealthEpoch {
    param([datetimeoffset]$Now=[datetimeoffset]::UtcNow)
    try{$current=Get-ProviderContentFingerprint}catch{
        Request-DownloadProbeAbort 'ProviderFingerprintUnavailable'
        Set-WorkerError 'ProviderFingerprintUnavailable' $_.Exception
        return $false
    }
    if([string]::IsNullOrEmpty($script:ProviderContentFingerprint)){$script:ProviderContentFingerprint=$current;return $true}
    if($current -ceq $script:ProviderContentFingerprint){return $true}
    if($script:DownloadProcess){Request-DownloadProbeAbort 'ProviderContentChanged';return $false}
    # Supervisor recovery must remove any old-epoch marker before we discard its health context.
    if($script:DownloadRecoveryPending){return $false}
    Reset-ProxySelectionState
    $script:ProviderContentFingerprint=$current
    $script:DownloadAdoptionGraceUtc=$Now.AddSeconds(60)
    Write-WorkerLog 'provider-health-epoch-reset' 'Protected provider content changed; current route retained during bounded health refresh'
    return $true
}

function Update-RelayMaintenance {
    param([bool]$ProviderReady)
    # A temporarily unreadable fingerprint blocks measurement, never ordinary health/failover.
    Update-RelaySelection
    Update-StartupHealthChecks
    Update-TailscalePreference
    Complete-EnableOptimizationIfApplied
    if($ProviderReady){
        try{Start-DownloadProbeIfDue}catch{
            $script:DownloadProbeState='ConfigurationUnavailable'
            $script:DownloadNextDueUtc=[datetimeoffset]::UtcNow.AddSeconds($script:Settings.downloadRouteRetrySeconds)
            Write-WorkerLog 'download-probe-deferred' $_.Exception.GetType().Name
        }
    }
}

function Stop-BootstrapRequests {
    # Cancellation affects only this worker's loopback HTTP requests. Keep them
    # until the pump observes completion so response objects are disposed too.
    foreach ($request in @($script:BootstrapRequests)) {
        try { $request.Cancellation.Cancel() } catch { }
    }
}

function Update-StartupHealthChecks {
    param([datetimeoffset]$Now = [datetimeoffset]::UtcNow)
    # Only the current managed batch is health-tested. Native provider-wide
    # health checks are disabled by the deployment; never call /providers here.
    if(-not $script:BoundedHealthSchedule){$script:BoundedHealthSchedule=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)}
    $epoch=$script:HealthEpochUtc.ToString('o')
    $names=[Collections.Generic.List[string]]::new()
    foreach($name in @($script:SelectedProxy)+@($script:BoundedHealthNames)){
        if($name -and $name -cnotin @('DIRECT','REJECT','PASS') -and -not $names.Contains([string]$name)){$names.Add([string]$name)}
        if($names.Count -ge 12){break}
    }
    $pending=@()
    foreach($request in @($script:BootstrapRequests)){
        if($request.Epoch -cne $epoch -or -not $names.Contains([string]$request.Name)){
            try{$request.Cancellation.Cancel()}catch{}
        }
        if(-not $request.Task.IsCompleted){$pending+=$request;continue}
        $response=$null
        try{$response=$request.Task.GetAwaiter().GetResult()}catch{
            # URL-keyed API history, not this response, decides health/failover.
        }finally{
            if($response){$response.Dispose()}
            $request.Message.Dispose();$request.Cancellation.Dispose()
        }
        if($request.Epoch -ceq $epoch -and $names.Contains([string]$request.Name) -and -not $request.Task.IsCanceled -and
            $script:BoundedHealthSchedule.ContainsKey([string]$request.Name)){
            $record=$script:BoundedHealthSchedule[[string]$request.Name]
            if($record.Epoch -ceq $epoch){$record.Completed=[long]$record.Completed+1}
        }
    }
    $script:BootstrapRequests=@($pending)
    if(-not $script:BootstrapHttp){return}
    foreach($name in $names){
        if($script:BootstrapRequests.Count -ge 4){break}
        # Healthy steady state probes only the selected route. Candidates are checked
        # while a throughput round is due or during explicit recovery.
        if($script:SelectedProxyHealthy -and $name -cne $script:SelectedProxy -and
           -not $script:RecoveryHealthBatch -and $Now -lt $script:DownloadNextDueUtc){continue}
        $record=if($script:BoundedHealthSchedule.ContainsKey($name)){$script:BoundedHealthSchedule[$name]}else{$null}
        if(-not $record -or $record.Epoch -cne $epoch){
            $record=@{Epoch=$epoch;Attempts=0;Completed=0L;NextUtc=$Now}
            $script:BoundedHealthSchedule[$name]=$record
        }
        if($Now -lt $record.NextUtc -or @($script:BootstrapRequests|Where-Object{$_.Name -ceq $name -and $_.Epoch -ceq $epoch}).Count){continue}
        $path='/proxies/'+[uri]::EscapeDataString($name)+'/delay?url='+[uri]::EscapeDataString([string]$script:Settings.healthCheckUrl)+'&timeout=5000&expected=200'
        $message=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,($script:ApiBase+$path))
        $message.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$script:RelayConfig['secret'])
        $cancellation=[Threading.CancellationTokenSource]::new();$cancellation.CancelAfter(6500)
        $record.Attempts=[Math]::Min(1000,[int]$record.Attempts+1)
        $needsRecoveryPair=$script:RecoveryHealthBatch -and $script:RecoveryHealthBatch.Epoch -ceq $epoch -and
            $script:RecoveryHealthBatch.TargetCompletions.ContainsKey($name) -and
            [long]$record.Completed -lt ([long]$script:RecoveryHealthBatch.TargetCompletions[$name]-1)
        # A failed first pair must not put the active route on a 60-second
        # wait while its third confirmation could complete activation. Bound
        # these prompt retries to the first four attempts in this health epoch.
        $needsCurrentConfirmation=$name -ceq $script:SelectedProxy -and
            -not $script:SelectedProxyHealthy -and $record.Attempts -lt 4
        $record.NextUtc=$Now.AddSeconds($(if($record.Attempts -lt 2 -or $needsRecoveryPair -or $needsCurrentConfirmation){3}else{60}))
        try{
            $task=$script:BootstrapHttp.SendAsync($message,$cancellation.Token)
            Record-WorkerHealthEstimate $name
            $script:BootstrapRequests+=@{Name=$name;Epoch=$epoch;Task=$task;Message=$message;Cancellation=$cancellation}
        }catch{
            $message.Dispose();$cancellation.Dispose()
            Write-WorkerLog 'bounded-health-request-unavailable' 'Private per-node health request could not be started'
        }
    }
}

function Update-ProxyObservation {
    param([string]$Name, $Proxy, [datetimeoffset]$Now)
    if (-not $script:ProxyHealth.ContainsKey($Name)) {
        $script:ProxyHealth[$Name] = @{
            LastTime = [datetimeoffset]::MinValue; LastAlive = $false
            Successes = 0; Failures = 0; Ready = $false; Delays = @()
        }
    }
    $entry = $script:ProxyHealth[$Name]
    if (-not $Proxy) { return }
    # The generic alive/history fields can belong to a dashboard's unrelated
    # delay test. Only consume this exact configured URL's keyed history.
    $extra = $Proxy['extra']
    if (-not $extra -or -not $extra.ContainsKey($script:Settings.healthCheckUrl)) { return }
    $health = $extra[$script:Settings.healthCheckUrl]
    $observations = @(foreach ($record in @($health['history'])) {
        $time = [datetimeoffset]::MinValue
        $rawTime = $record['time']
        # ConvertFrom-Json may already materialize ISO timestamps as DateTime.
        # Stringifying that object loses Kind/offset and can shift UTC by 8h.
        if ($rawTime -is [datetimeoffset]) { $time = $rawTime; $validTime = $true }
        elseif ($rawTime -is [datetime]) { $time = [datetimeoffset]$rawTime; $validTime = $true }
        else { $validTime = [datetimeoffset]::TryParse([string]$rawTime, [ref]$time) }
        if ($validTime -and
            $time -gt $entry.LastTime -and $time -ge $script:HealthEpochUtc -and
            $time -le $Now.AddSeconds(10)) {
            [pscustomobject]@{Time=$time; Delay=[int]$record['delay']}
        }
    })
    foreach ($record in @($observations | Sort-Object Time)) {
        # Duplicate timestamps must not count twice, even within one response.
        if ($record.Time -le $entry.LastTime) { continue }
        $entry.LastTime = $record.Time
        $entry.LastAlive = $record.Delay -gt 0
        if ($entry.LastAlive) {
            $entry.Successes = [Math]::Min(1000, $entry.Successes + 1)
            $entry.Failures = 0
            $entry.Delays = @(@($entry.Delays) + $record.Delay | Select-Object -Last 3)
            if ($entry.Successes -ge 2) { $entry.Ready = $true }
        } else {
            $entry.Successes = 0
            $entry.Failures = [Math]::Min(1000, $entry.Failures + 1)
            if ($entry.Failures -ge 3) { $entry.Ready = $false; $entry.Delays = @() }
        }
    }
    # For the newest record, also require the URL-specific alive flag. A
    # different expected-status test can record a delay yet mark it unavailable.
    if ($observations.Count -gt 0 -and $health['alive'] -eq $false) {
        $entry.LastAlive = $false
    }
}

function Test-ProxyObservationFresh {
    param($Entry, [datetimeoffset]$Now)
    return ($Entry -and $Entry.LastTime -ne [datetimeoffset]::MinValue -and
        ($Now - $Entry.LastTime).TotalSeconds -le $script:Settings.healthStaleAfterSeconds)
}

# Function-only module for inclusion in the protected worker; no top-level work.
function Initialize-RouteDataPathProbeType {
    if('TailRouteTsmpProbe'-as[type]){return}
    Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
public sealed class TailRouteTsmpProbe : IDisposable {
 readonly object gate=new object(); readonly Process process; readonly Task<string> output,errors;
 Timer timer; bool done,disposed; string outcome="Unknown",reason="Running"; DateTimeOffset completed;
 static async Task<string> Drain(StreamReader reader) {
  var text=new StringBuilder();var buffer=new char[256];
  try { int n;while((n=await reader.ReadAsync(buffer,0,buffer.Length).ConfigureAwait(false))>0){if(text.Length<2048)text.Append(buffer,0,Math.Min(n,2048-text.Length));} } catch {}
  return text.ToString();
 }
 TailRouteTsmpProbe() {
  var si=new ProcessStartInfo { FileName=@"C:\Program Files\Tailscale\tailscale.exe",UseShellExecute=false,CreateNoWindow=true,
   RedirectStandardOutput=true,RedirectStandardError=true,StandardOutputEncoding=new UTF8Encoding(false),StandardErrorEncoding=new UTF8Encoding(false) };
  foreach(var arg in new[]{"ping","--tsmp","--c=1","--timeout=2s","--until-direct=false","@@TARGET_IP@@"})si.ArgumentList.Add(arg);
  foreach(var key in new[]{"HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY"})si.Environment.Remove(key);
  process=new Process { StartInfo=si };
  try { if(!process.Start())throw new InvalidOperationException("Probe start failed");output=Drain(process.StandardOutput);errors=Drain(process.StandardError);
   timer=new Timer(OnDeadline,null,4000,Timeout.Infinite);
  } catch {process.Dispose();throw;}
 }
 public static TailRouteTsmpProbe Start(){return new TailRouteTsmpProbe();}
 public static string Classify(int exitCode,string stdout,string stderr) {
  bool pong=stdout.IndexOf("pong from ",StringComparison.Ordinal)>=0&&stdout.IndexOf("@@TARGET_IP@@",StringComparison.Ordinal)>=0;
  bool noReply=stdout.IndexOf("ping \"@@TARGET_IP@@\" timed out",StringComparison.Ordinal)>=0&&stderr.IndexOf("no reply",StringComparison.Ordinal)>=0;
  if(exitCode==0&&pong)return "Success";
  if(exitCode!=0&&noReply)return "Failure";
  return "Unknown";
 }
 void KillOwn(){try{if(!process.HasExited)process.Kill(false);}catch{}}
 void Refresh(){
  if(done||disposed)return;
  try {
   if(!process.HasExited||!output.IsCompleted||!errors.IsCompleted)return;
   var stdout=output.GetAwaiter().GetResult();var stderr=errors.GetAwaiter().GetResult();
   outcome=Classify(process.ExitCode,stdout,stderr);
   reason=outcome=="Success"?"Pong":outcome=="Failure"?"NoReply":"LocalProbeError";
   completed=new DateTimeOffset(process.ExitTime.ToUniversalTime());done=true;timer?.Dispose();
  }catch{outcome="Unknown";reason="LocalProbeError";completed=DateTimeOffset.UtcNow;done=true;timer?.Dispose();}
 }
 void OnDeadline(object ignored){lock(gate){if(done||disposed)return;Refresh();if(done)return;KillOwn();outcome="Unknown";reason="LocalTimeout";completed=DateTimeOffset.UtcNow;done=true;}}
 public bool IsCompleted {get{lock(gate){Refresh();return done;}}}
 public string Outcome {get{lock(gate){Refresh();return outcome;}}}
 public string Reason {get{lock(gate){Refresh();return reason;}}}
 public DateTimeOffset CompletedUtc {get{lock(gate){Refresh();return completed;}}}
 public void Cancel(){lock(gate){if(disposed)return;KillOwn();outcome="Unknown";reason="Cancelled";completed=DateTimeOffset.UtcNow;done=true;timer?.Dispose();}}
 public void Dispose(){lock(gate){if(disposed)return;KillOwn();timer?.Dispose();process.Dispose();disposed=true;}}
}
'@
}

function Start-RouteDataPathProbe {
    if(Test-StrictPeerMode){return Start-PairDataPathProbe}
    Initialize-RouteDataPathProbeType
    return [TailRouteTsmpProbe]::Start()
}

function New-RouteDataPathMonitor {
    param([datetimeoffset]$Now=[datetimeoffset]::UtcNow,[ValidateRange(15,30)][int]$IntervalSeconds=20,[ValidateRange(2,3)][int]$FailureThreshold=3)
    return @{Selection='';Epoch='';NetworkKey='';Probe=$null;NextDueUtc=$Now;IntervalSeconds=$IntervalSeconds;FailureThreshold=$FailureThreshold;
        ConsecutiveFailures=0;Verdict='Unknown';Reason='Initial';LastResultUtc=$null;LastSuccessUtc=$null}
}

function Stop-RouteDataPathMonitor {
    param($Monitor)
    if(-not$Monitor){return}
    if($Monitor.Probe){try{$Monitor.Probe.Cancel()}catch{};try{$Monitor.Probe.Dispose()}catch{};$Monitor.Probe=$null}
    $Monitor.ConsecutiveFailures=0;$Monitor.Verdict='Unknown';$Monitor.Reason='Stopped';$Monitor.LastResultUtc=$null
}

function Get-RouteDataPathVerdict {
    param($Monitor,[datetimeoffset]$Now)
    $verdict=[string]$Monitor.Verdict
    if($Monitor.LastResultUtc){
        $age=($Now-([datetimeoffset]$Monitor.LastResultUtc)).TotalSeconds
        if($age-lt0-or$age-gt($Monitor.IntervalSeconds*3)){$verdict='Unknown'}
    }elseif($verdict-ne'Unknown'){$verdict='Unknown'}
    return @{Verdict=$verdict;Reason=[string]$Monitor.Reason;ConsecutiveFailures=[int]$Monitor.ConsecutiveFailures;
        ProbeRunning=($null-ne$Monitor.Probe);LastResultUtc=$Monitor.LastResultUtc;LastSuccessUtc=$Monitor.LastSuccessUtc;NextDueUtc=$Monitor.NextDueUtc}
}

function Update-RouteDataPathMonitor {
    param($Monitor,[string]$Selection,[string]$Epoch,[string]$NetworkKey,$SelfOnline,[string]$SelfRelay,$PeerOnline,
        [bool]$HelperActive,[bool]$PhysicalReady,[datetimeoffset]$Now=[datetimeoffset]::UtcNow)
    if(-not$Monitor){throw 'A route data-path monitor is required'}
    $bindingChanged=$Monitor.Selection-cne$Selection-or$Monitor.Epoch-cne$Epoch-or$Monitor.NetworkKey-cne$NetworkKey
    if($bindingChanged){
        Stop-RouteDataPathMonitor $Monitor
        $Monitor.Selection=$Selection;$Monitor.Epoch=$Epoch;$Monitor.NetworkKey=$NetworkKey;$Monitor.NextDueUtc=$Now
        $Monitor.LastSuccessUtc=$null;$Monitor.Reason='BindingChanged'
    }
    $blocked=''
    if(-not$Selection-or$Selection-ceq'DIRECT'-or-not$Epoch-or-not$NetworkKey){$blocked='NoManagedRoute'}
    elseif(-not$PhysicalReady){$blocked='PhysicalUnavailable'}
    elseif($HelperActive){$blocked='MeasurementActive'}
    elseif($SelfOnline-isnot[bool]-or$PeerOnline-isnot[bool]){$blocked='ObservationUnknown'}
    elseif(-not$PeerOnline){$blocked='PeerOffline'}
    elseif(-not$SelfOnline-or$SelfRelay-cne'hkg'){$blocked='SelfRouteNotReady'}
    if($blocked){
        Stop-RouteDataPathMonitor $Monitor;$Monitor.Reason=$blocked;$Monitor.NextDueUtc=$Now
        return Get-RouteDataPathVerdict $Monitor $Now
    }
    if($Monitor.Probe-and$Monitor.Probe.IsCompleted){
        $probe=$Monitor.Probe;$Monitor.Probe=$null
        try{
            $finished=[datetimeoffset]$probe.CompletedUtc;$age=($Now-$finished).TotalSeconds
            $Monitor.LastResultUtc=$finished
            if($age-lt0-or$age-gt($Monitor.IntervalSeconds*3)){
                $Monitor.ConsecutiveFailures=0;$Monitor.Verdict='Unknown';$Monitor.Reason='StaleProbeResult'
            }elseif($probe.Outcome-ceq'Success'){
                $Monitor.ConsecutiveFailures=0;$Monitor.Verdict='KnownAvailable';$Monitor.Reason='Pong';$Monitor.LastSuccessUtc=$finished
            }elseif($probe.Outcome-ceq'Failure'){
                $Monitor.ConsecutiveFailures=[Math]::Min(1000,[int]$Monitor.ConsecutiveFailures+1)
                $Monitor.Verdict=if($Monitor.ConsecutiveFailures-ge$Monitor.FailureThreshold){'KnownUnavailable'}else{'Unknown'}
                $Monitor.Reason='NoReply'
            }else{
                $Monitor.ConsecutiveFailures=0;$Monitor.Verdict='Unknown';$Monitor.Reason='LocalProbeUnavailable'
            }
        }catch{$Monitor.ConsecutiveFailures=0;$Monitor.Verdict='Unknown';$Monitor.Reason='LocalProbeUnavailable'}
        finally{try{$probe.Dispose()}catch{}}
    }
    if(-not$Monitor.Probe-and$Now-ge$Monitor.NextDueUtc){
        $Monitor.NextDueUtc=$Now.AddSeconds($Monitor.IntervalSeconds)
        try{$Monitor.Probe=Start-RouteDataPathProbe;$Monitor.Reason='ProbeRunning'}
        catch{$Monitor.ConsecutiveFailures=0;$Monitor.Verdict='Unknown';$Monitor.Reason='ProbeStartFailed';$Monitor.LastResultUtc=$Now}
    }
    return Get-RouteDataPathVerdict $Monitor $Now
}

function Test-RouteQuarantined {
    param([string]$Name,[datetimeoffset]$Now=[datetimeoffset]::UtcNow)
    return $script:RouteQuarantine -and $script:RouteQuarantine.ContainsKey($Name) -and $script:RouteQuarantine[$Name] -gt $Now
}

function ConvertTo-ValidatedRouteIsolation {
    param($Isolation,[datetimeoffset]$Now)
    if($null -eq $Isolation){return $null}
    if($Isolation -isnot [Collections.IDictionary] -or $Isolation.SchemaVersion -ne 1 -or
        $Isolation.NetworkId -isnot [string] -or $Isolation.NetworkId -cnotmatch '^[A-F0-9]{64}$' -or
        -not $Isolation.Contains('Entries') -or $Isolation.Entries -is [string] -or @($Isolation.Entries).Count -gt 1024){throw 'Invalid route isolation state'}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $entries=@(foreach($row in @($Isolation.Entries)){
        if($row -isnot [Collections.IDictionary] -or $row.Name -isnot [string] -or [string]::IsNullOrEmpty($row.Name) -or
            $row.Name.Length -gt 200 -or $row.Name -match '[\x00-\x1f\x7f]' -or $row.Name -ceq 'DIRECT' -or -not $seen.Add($row.Name)){throw 'Invalid isolated route entry'}
        $created=Convert-DownloadUtc $row.CreatedUtc;$until=Convert-DownloadUtc $row.UntilUtc
        if($created -gt $Now.AddSeconds(30) -or $until -le $created -or ($until-$created).TotalSeconds -gt 300){throw 'Invalid isolated route lifetime'}
        if($until -gt $Now){[ordered]@{Name=[string]$row.Name;CreatedUtc=$created.ToString('o');UntilUtc=$until.ToString('o')}}
    })
    return [ordered]@{SchemaVersion=1;NetworkId=[string]$Isolation.NetworkId;Entries=$entries}
}

function Remove-CachedRouteMeasurement {
    param([string]$Name)
    if(-not $script:DownloadState){return}
    if($script:DownloadState.Recommendation -ceq $Name){
        $script:DownloadState.Recommendation=$null;$script:DownloadState.LastRunQualified=$false
        $script:DownloadState.MeasuredSpeedBytesPerSecond=$null;$script:DownloadState.LastMeasuredUtc=$null
    }
    $script:DownloadState.Ranking=@($script:DownloadState.Ranking|Where-Object{$_.Name -cne $Name})
    if($script:DownloadState.Pool){$script:DownloadState.Pool.Scores=@($script:DownloadState.Pool.Scores|Where-Object{$_.Name -cne $Name})}
}

function Save-RouteIsolationState {
    if(-not $script:DownloadState){return}
    $script:RouteIsolationPersistencePending=$true
    try{Save-DownloadRouteState;$script:RouteIsolationPersistencePending=$false}
    catch{Write-WorkerLog 'route-isolation-save-pending' $_.Exception.GetType().Name}
}

function Sync-PersistentRouteIsolation {
    param([string]$NetworkId,[datetimeoffset]$Now,[string[]]$Members)
    if(-not $script:DownloadState){return}
    if($NetworkId -cnotmatch '^[A-F0-9]{64}$'){throw 'Route isolation identity is unavailable'}
    $before=$script:DownloadState|ConvertTo-Json -Depth 12 -Compress
    $isolation=ConvertTo-ValidatedRouteIsolation $script:DownloadState.RouteIsolation $Now
    if($isolation -and $isolation.NetworkId -cne $NetworkId){$isolation=$null}
    if($isolation){$isolation.Entries=@($isolation.Entries|Where-Object{$_.Name -cin $Members})}
    $script:DownloadState.RouteIsolation=$isolation
    $script:RouteQuarantine=[Collections.Generic.Dictionary[string,datetimeoffset]]::new([StringComparer]::Ordinal)
    if($isolation){
        foreach($entry in $isolation.Entries){
            $script:RouteQuarantine[$entry.Name]=Convert-DownloadUtc $entry.UntilUtc
            Remove-CachedRouteMeasurement $entry.Name
        }
    }
    # Original absolute UTC expiry survives process/core restarts. Only a
    # physical/config/provider fingerprint change invalidates this namespace.
    if($script:RouteIsolationPersistencePending -or $before -cne ($script:DownloadState|ConvertTo-Json -Depth 12 -Compress)){Save-RouteIsolationState}
}

function Set-PersistentRouteQuarantine {
    param([string]$Name,[datetimeoffset]$Now)
    if(-not $script:RouteQuarantine){$script:RouteQuarantine=[Collections.Generic.Dictionary[string,datetimeoffset]]::new([StringComparer]::Ordinal)}
    $until=$Now.AddMinutes(5);$script:RouteQuarantine[$Name]=$until
    if(-not $script:DownloadState){return}
    # Evict the failed recommendation and its throughput rows in the same
    # atomic state replacement as isolation; retain budgets and scan progress.
    Remove-CachedRouteMeasurement $Name
    try{
        $networkId=Get-DownloadNetworkId
        if($networkId -cnotmatch '^[A-F0-9]{64}$'){throw 'Route isolation identity is unavailable'}
        $isolation=ConvertTo-ValidatedRouteIsolation $script:DownloadState.RouteIsolation $Now
        if(-not $isolation -or $isolation.NetworkId -cne $networkId){$isolation=[ordered]@{SchemaVersion=1;NetworkId=$networkId;Entries=@()}}
        $isolation.Entries=@($isolation.Entries|Where-Object{$_.Name -cne $Name})+@([ordered]@{Name=$Name;CreatedUtc=$Now.ToString('o');UntilUtc=$until.ToString('o')})
        $script:DownloadState.RouteIsolation=$isolation
    }catch{
        # An unreadable provider fingerprint must not resurrect the measured
        # preference: its eviction is still saved, and live quarantine remains.
        Write-WorkerLog 'route-isolation-identity-unavailable' $_.Exception.GetType().Name
    }
    Save-RouteIsolationState
}

function ConvertTo-TailscaleRouteObservation {
    param($Status)
    $unknown=@{Relay=$null;Online=$null}
    if(-not $Status -or $Status.BackendState -cne 'Running' -or -not $Status.Self -or $Status.Self.Online -isnot [bool]){return $unknown}
    if($null -ne $Status.Self.Relay -and $Status.Self.Relay -isnot [string]){return $unknown}
    $relay=[string]$Status.Self.Relay
    if($relay -ne '' -and $relay -cnotmatch '^[a-z0-9-]{1,24}$'){return $unknown}
    return @{Relay=$relay;Online=[bool]$Status.Self.Online}
}

function Get-TargetPeerOnlineObservation {
    param($Status)
    if($Status -isnot [Collections.IDictionary] -or -not $Status.Contains('BackendState') -or
        $Status['BackendState'] -cne 'Running' -or -not $Status.Contains('Peer') -or $Status['Peer'] -isnot [Collections.IDictionary]){return $null}
    $matches=@(foreach($peer in $Status['Peer'].Values){
        if($peer -isnot [Collections.IDictionary] -or -not $peer.Contains('TailscaleIPs')){continue}
        if(@($peer['TailscaleIPs']) -ccontains '@@TARGET_IP@@'){$peer}
    })
    if($matches.Count -ne 1 -or -not $matches[0].Contains('Online') -or $matches[0]['Online'] -isnot [bool]){return $null}
    return [bool]$matches[0]['Online']
}

function Get-RouteRecoveryAction {
    param([string]$Selection,[string]$Epoch,$Online,[string]$Relay,[datetimeoffset]$Now,[bool]$HelperActive)
    if(-not $Selection -or $Selection -ceq 'DIRECT'){$script:RouteRecovery=$null;$script:RouteRecoveryState='Idle';return 'None'}
    $state=$script:RouteRecovery
    if(-not $state -or $state.Selection -cne $Selection -or $state.Epoch -cne $Epoch){
        $state=@{Selection=$Selection;Epoch=$Epoch;FailureSeconds=0.0;LastSampleUtc=$null;LastFailed=$false;ConfirmedSince=$null;ReconnectFailureSeconds=$null}
        $script:RouteRecovery=$state
    }
    # A measured candidate can temporarily use another home DERP. Do not blame
    # the retained route for that; sustained control-plane offline is distinct.
    if($HelperActive -and $Online -is [bool] -and $Online -eq $true -and $Relay -cne $script:Settings.hongKongRegionCode){$Online=$null}
    if($Online -isnot [bool] -or ($Relay -ne '' -and $Relay -cnotmatch '^[a-z0-9-]{1,24}$')){
        $state.LastFailed=$false;$state.LastSampleUtc=$Now;$state.ConfirmedSince=$null
        $script:RouteRecoveryState='ObservationUnavailable';return 'None'
    }
    $good=$Online -eq $true -and $Relay -ceq $script:Settings.hongKongRegionCode
    if($good){
        if(-not $state.ConfirmedSince -or -not $state.LastSampleUtc -or ($Now-$state.LastSampleUtc).TotalSeconds -gt 15){$state.ConfirmedSince=$Now}
        $state.LastFailed=$false;$state.LastSampleUtc=$Now
        if(($Now-$state.ConfirmedSince).TotalSeconds -ge 10){
            $state.FailureSeconds=0.0;$state.ReconnectFailureSeconds=$null;$script:RouteRecoveryState='Idle'
        }else{$script:RouteRecoveryState='ConfirmingStableRoute'}
        return 'None'
    }
    $state.ConfirmedSince=$null
    if($state.LastFailed -and $state.LastSampleUtc){
        $elapsed=($Now-$state.LastSampleUtc).TotalSeconds
        # Sleep/resume, CLI errors or a stalled worker are not outage evidence.
        if($elapsed -ge 0 -and $elapsed -le 15){$state.FailureSeconds+=$elapsed}
    }
    $state.LastFailed=$true;$state.LastSampleUtc=$Now;$script:RouteRecoveryState='WaitingForActualRoute'
    if($state.FailureSeconds -lt 45){return 'None'}
    if($HelperActive){return 'CancelProbe'}
    if($null -eq $state.ReconnectFailureSeconds){return 'Reconnect'}
    if($state.FailureSeconds-[double]$state.ReconnectFailureSeconds -ge 15){return 'Quarantine'}
    return 'None'
}

function Reset-PrivateTailscaleConnections {
    param([string]$ExpectedSelection,[switch]$IncludeControl)
    if($script:DownloadProcess -or $script:DownloadRecoveryPending -or -not $script:CoreOwned -or
        -not (Test-RelayRuntimeRequested) -or -not (Test-CoreIdentity $script:CoreProcess)){return $false}
    $installMutex=Enter-DownloadLaunchTransaction
    if(-not $installMutex){return $false}
    try{
        $expectedPid=$script:CoreProcess.Id;$expectedStart=$script:CoreStartTime;$epoch=$script:HealthEpochUtc
        $guard={
            if($script:DownloadProcess -or $script:DownloadRecoveryPending -or -not (Test-RelayRuntimeRequested) -or
                -not (Test-CoreIdentity $script:CoreProcess) -or $script:CoreProcess.Id -ne $expectedPid -or
                $script:CoreStartTime -ne $expectedStart -or $script:HealthEpochUtc -ne $epoch){throw 'Private route recovery identity changed'}
            $group=Invoke-RelayApi 'GET' ('/proxies/'+[uri]::EscapeDataString($script:Settings.proxyGroup))
            if($group.now -cne $ExpectedSelection){throw 'Private route recovery selection changed'}
        }
        & $guard
        foreach($connection in @((Invoke-RelayApi 'GET' '/connections').connections)){
            $hostName=[string]$connection.metadata.host
            $isDerp=$hostName -cmatch '^derp[0-9]+[a-z]?\.tailscale\.com$'
            $isControl=$IncludeControl -and $hostName -ceq 'controlplane.tailscale.com'
            if(($isDerp -or $isControl) -and $script:Settings.proxyGroup -cin @($connection.chains)){
                & $guard
                [void](Invoke-RelayApi 'DELETE' ('/connections/'+[uri]::EscapeDataString([string]$connection.id)))
            }
        }
        return $true
    }finally{$installMutex.ReleaseMutex();$installMutex.Dispose()}
}

function Update-RouteRecovery {
    param([datetimeoffset]$Now=[datetimeoffset]::UtcNow)
    $effectiveOnline=$script:ObservedSelfOnline
    if($effectiveOnline -is [bool] -and $effectiveOnline -eq $true -and $script:ObservedSelfRelay -ceq $script:Settings.hongKongRegionCode){
        if($script:RouteDataPathVerdict -ceq 'KnownUnavailable'){$effectiveOnline=$false}
        elseif($script:RouteDataPathVerdict -cne 'KnownAvailable'){$effectiveOnline=$null}
    }
    $action=Get-RouteRecoveryAction $script:SelectedProxy $script:HealthEpochUtc.ToString('o') $effectiveOnline $script:ObservedSelfRelay $Now ([bool]$script:DownloadProcess)
    if($action -eq 'None'){return}
    if($action -eq 'CancelProbe'){Request-DownloadProbeAbort 'ActualTailscaleRouteUnavailable';return}
    if($script:DownloadRecoveryPending -or -not (Test-RelayRuntimeRequested)){return}
    if($action -eq 'Reconnect'){
        try{
            if(Reset-PrivateTailscaleConnections $script:SelectedProxy -IncludeControl){
                $script:RouteRecovery.ReconnectFailureSeconds=$script:RouteRecovery.FailureSeconds
                $script:RouteRecoveryState='ReconnectingActualRoute'
                $script:LastPreferenceSignature='';$script:NextPreferenceAttempt=[datetime]::MinValue
                Write-WorkerLog 'route-recovery-reconnect' 'Reopened only owned Tailscale control/DERP sockets after sustained actual-route failure'
            }
        }catch{Write-WorkerLog 'route-recovery-deferred' $_.Exception.GetType().Name}
        return
    }
    if($action -eq 'Quarantine'){
        Set-PersistentRouteQuarantine $script:SelectedProxy $Now
        $script:RouteRecoveryState='QuarantinedActualRoute';$script:SelectedProxyHealthy=$false;$script:TailscaleRouteConfirmed=$false
        $script:RecoveryHealthBatch=$null
        Write-WorkerLog 'route-recovery-quarantine' 'Current route excluded for five minutes after actual-route reconnect failed'
    }
}

function Get-ProxyScore {
    param($Entry)
    $delays = @($Entry.Delays | Sort-Object)
    if ($delays.Count -eq 0) { return [double]::PositiveInfinity }
    $middle = [int][Math]::Floor($delays.Count / 2)
    if ($delays.Count % 2 -eq 0) { return ([double]$delays[$middle - 1] + [double]$delays[$middle]) / 2 }
    return [double]$delays[$middle]
}

function Get-DesiredRelayProxy {
    param([string[]]$Members, [string]$Current, [datetimeoffset]$Now)
    if ($Current -ne 'DIRECT' -and $Current -in $Members -and -not (Test-RouteQuarantined $Current $Now) -and
        $Now -lt $script:DownloadAdoptionGraceUtc) {
        $adoptedHealth=$script:ProxyHealth[$Current]
        if (-not $adoptedHealth -or ($adoptedHealth.Failures -lt 3 -and
            (-not $adoptedHealth.Ready -or -not (Test-ProxyObservationFresh $adoptedHealth $Now)))) { return $Current }
    }
    if (-not $script:SelectionInitialized) {
        return 'DIRECT'
    }
    $candidates = @(for ($index = 0; $index -lt $Members.Count; $index++) {
        $name = $Members[$index]
        if ($name -eq 'DIRECT' -or (Test-RouteQuarantined $name $Now)) { continue }
        $entry = $script:ProxyHealth[$name]
        if ((Test-ProxyObservationFresh $entry $Now) -and $entry.Ready -and $entry.LastAlive) {
            [pscustomobject]@{Name=$name; Score=(Get-ProxyScore $entry); Order=$index}
        }
    })
    # A recent, same-network complete download result outranks latency. A07 is
    # only the bootstrap fallback when selecting from an unusable/DIRECT route.
    $measuredName = Get-ValidDownloadRecommendation $Members $Now
    $preferredName = if ($measuredName) { $measuredName } else { [string]$script:Settings.preferredThroughputProxy }
    $best = $candidates | Where-Object { $_.Name -ceq $preferredName } | Select-Object -First 1
    if (-not $best) { $best = $candidates | Sort-Object Score, Order | Select-Object -First 1 }
    if ($Current -eq 'DIRECT' -or $Current -notin $Members -or (Test-RouteQuarantined $Current $Now)) {
        if ($best) { return [string]$best.Name }
        return 'DIRECT'
    }
    $currentHealth = $script:ProxyHealth[$Current]
    if (-not (Test-ProxyObservationFresh $currentHealth $Now) -or -not $currentHealth.Ready -or $currentHealth.Failures -ge 3) {
        if ($best) { return [string]$best.Name }
        return 'DIRECT'
    }
    # A recovered throughput-qualified preference may reclaim the route once
    # after the existing cooldown. This is not latency-based opportunistic
    # switching: all ordinary healthy routes retain the stable behavior below.
    if ($measuredName -and $best -and $best.Name -ceq $measuredName -and $Current -cne $measuredName -and
        ((Test-PendingEnableOptimization)-and$script:DownloadState.EnableOptimizationState-cin@('Applying','Searching')-or
         ($Now.UtcDateTime - $script:LastProxySwitchUtc).TotalSeconds -ge $script:Settings.proxySwitchCooldownSeconds)) {
        return [string]$best.Name
    }
    # Retain a qualified current route while it remains usable. A small HTTPS
    # probe's latency does not predict application throughput. Replacing a good
    # route also tears down the private core's long-lived DERP/control sockets,
    # so opportunistic "faster" switching interrupts the user's active work.
    # Continue measuring alternatives, but use them only for initial selection,
    # membership removal, expired health or the existing three-failure failover.
    return $Current
}

function Test-DownloadManagedRouteLost {
    param([string]$Actual,$Run,$Observation)
    # One failed HTTPS health sample is not proof that the measured target
    # path is broken. The child still checks the real owned path throughout;
    # sustained route loss, user activity and identity changes remain guarded.
    return -not$Run-or$Actual-cne$Run.OriginalSelection-or-not$Observation-or[long]$Observation.Failures-ge3
}

function Update-RelaySelection {
    # One local snapshot includes static AND provider proxies, avoiding an
    # unbounded sequence of per-node HTTP timeouts on a large subscription.
    $snapshot = Invoke-RelayApi 'GET' '/proxies'
    $proxies = $snapshot['proxies']
    $group = $proxies[$script:Settings.proxyGroup]
    if (-not $group -or $group['type'] -ne 'Selector') { throw 'The managed relay group must be select' }
    $members = @($group['all'] | Select-Object -Unique)
    if ('DIRECT' -notin $members) { throw 'The managed relay group requires DIRECT' }
    $now = [datetimeoffset]::UtcNow
    try{Sync-PersistentRouteIsolation (Get-DownloadNetworkId) $now $members}
    catch{Write-WorkerLog 'route-isolation-sync-deferred' $_.Exception.GetType().Name}
    foreach ($name in @($script:ProxyHealth.Keys)) {
        if ($name -notin $members) { $script:ProxyHealth.Remove($name) }
    }
    foreach ($name in $members) {
        if ($name -ne 'DIRECT') { Update-ProxyObservation $name $proxies[$name] $now }
    }
    $actual = [string]$group['now']
    if($script:DownloadProcess){$script:BoundedHealthNames=@($script:DownloadRun.CandidateNames)}
    else{Update-DiscoveryPlan $snapshot $actual $now}
    # The probe changes a separate temporary selector. Keep observing managed
    # health, but do not race its measurement with selector/socket mutations.
    if ($script:DownloadProcess) {
        $entry = $script:ProxyHealth[$actual]
        $script:SelectedProxyHealthy = $actual -ne 'DIRECT' -and
            (Test-ProxyObservationFresh $entry $now) -and $entry.Ready -and $entry.LastAlive
        if (Test-DownloadManagedRouteLost $actual $script:DownloadRun $entry) {
            Request-DownloadProbeAbort 'ManagedRouteChangedOrUnhealthy'
        }
        $script:SelectedProxy = $actual
        return
    }
    if ($script:SelectedProxy -and $actual -ne $script:SelectedProxy) {
        $script:ConnectionsResetPending = $true
        $script:LastProxySwitchUtc = $now.UtcDateTime
    }
    $desired = Get-DesiredRelayProxy $members $actual $now
    $groupPath = '/proxies/' + [uri]::EscapeDataString($script:Settings.proxyGroup)
    if ($actual -ne $desired) {
        [void](Invoke-RelayApi 'PUT' $groupPath @{name=$desired})
        $verified = Invoke-RelayApi 'GET' $groupPath
        if ([string]$verified['now'] -ne $desired) { throw 'The private selector did not retain the requested member' }
        $actual = $desired
        $script:ConnectionsResetPending = $true
        $script:LastProxySwitchUtc = $now.UtcDateTime
        Write-WorkerLog 'proxy-selected' $actual
    }
    $script:SelectedProxy = $actual
    $script:SelectionInitialized = $true
    # Keep this pending until DELETE succeeds. A retry must not strand old
    # DIRECT DERP sockets after the selector has already moved to a proxy.
    if ($script:ConnectionsResetPending) {
        if(Reset-PrivateTailscaleConnections $actual){$script:ConnectionsResetPending = $false}
    }
    $entry = $script:ProxyHealth[$actual]
    $script:SelectedProxyHealthy = $actual -ne 'DIRECT' -and
        (Test-ProxyObservationFresh $entry $now) -and $entry.Ready -and $entry.LastAlive
    if ($script:SelectedProxyHealthy) { $script:AccelerationState = 'Accelerated' }
    elseif ($actual -ne 'DIRECT') { $script:AccelerationState = 'WaitingForHealthyProxy' }
    elseif (@($script:ProxyHealth.Values | Where-Object {
        (Test-ProxyObservationFresh $_ $now) -and $_.LastAlive -and -not $_.Ready
    }).Count -gt 0 -or @($script:ProxyHealth.Values | Where-Object { $_.LastTime -ne [datetimeoffset]::MinValue }).Count -eq 0) {
        $script:AccelerationState = 'WaitingForHealthyProxy'
    } else { $script:AccelerationState = 'DirectFallback' }
}

function Invoke-TailscaleRestun {
    if(Test-StrictPeerMode){try{return (Invoke-PairControlApi 'POST' '/prefer-hkg').Requested-eq$true}catch{return $false}}
    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $script:Settings.tailscaleExe
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in @('debug', 'restun')) { $start.ArgumentList.Add($argument) }
    foreach ($key in @($start.Environment.Keys)) {
        if ($key -match '^(?i:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)$') { [void]$start.Environment.Remove($key) }
    }
    $command = [System.Diagnostics.Process]::new()
    $command.StartInfo = $start
    try {
        if (-not $command.Start()) { return $false }
        $stdout = $command.StandardOutput.BaseStream.CopyToAsync([System.IO.Stream]::Null)
        $stderr = $command.StandardError.BaseStream.CopyToAsync([System.IO.Stream]::Null)
        if (-not $command.WaitForExit(5000)) { $command.Kill($false); return $false }
        return ($command.ExitCode -eq 0)
    } finally { $command.Dispose() }
}

function Get-TailscaleSelfRelay {
    # Read only the local node, never log account/peer JSON. CLI success is not
    # evidence that a requested preference has become the active DERP region.
    $script:ObservedSelfOnline=$null
    $script:ObservedTargetPeerOnline=$null
    if(Test-StrictPeerMode){
        try{
            $status=ConvertFrom-PairStatus (Invoke-PairControlApi 'GET' '/status')
            $observation=ConvertTo-TailscaleRouteObservation $status
            $script:ObservedSelfOnline=$observation.Online
            $script:ObservedTargetPeerOnline=Get-TargetPeerOnlineObservation $status
            return $observation.Relay
        }catch{return $null}
    }
    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $script:Settings.tailscaleExe
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    # Tailscale emits UTF-8 JSON. SYSTEM's default Windows code page can decode
    # non-ASCII account/device names incorrectly and make otherwise valid JSON
    # fail parsing; do not inherit that code page for this structured output.
    $start.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $start.StandardErrorEncoding = [System.Text.UTF8Encoding]::new($false)
    foreach ($argument in @('status', '--json')) { $start.ArgumentList.Add($argument) }
    foreach ($key in @($start.Environment.Keys)) {
        if ($key -match '^(?i:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)$') { [void]$start.Environment.Remove($key) }
    }
    $command = [System.Diagnostics.Process]::new()
    $command.StartInfo = $start
    try {
        if (-not $command.Start()) { return $null }
        $stdout = $command.StandardOutput.ReadToEndAsync()
        $stderr = $command.StandardError.BaseStream.CopyToAsync([System.IO.Stream]::Null)
        if (-not $command.WaitForExit(5000)) { $command.Kill($false); return $null }
        if ($command.ExitCode -ne 0) { return $null }
        $content = $stdout.GetAwaiter().GetResult()
        if ($content.Length -gt 1MB) { return $null }
        $status = $content | ConvertFrom-Json -AsHashtable
        $observation=ConvertTo-TailscaleRouteObservation $status
        $script:ObservedSelfOnline=$observation.Online
        $script:ObservedTargetPeerOnline=Get-TargetPeerOnlineObservation $status
        return $observation.Relay
    } catch { return $null } finally { $command.Dispose() }
}

function Invoke-HongKongPeerProbe {
    if(Test-StrictPeerMode){try{return (Invoke-PairControlApi 'POST' '/ping').Outcome-ceq'KnownSuccess'}catch{return $false}}
    # One bounded packet to the user's existing Hong Kong device can establish
    # recent activity on DERP 20, which netcheck requires before honoring force.
    # Do not enumerate/ping other peers or rely on a different application's VPN.
    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $script:Settings.tailscaleExe
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in @('ping', '--c=1', '--timeout=2s', '--until-direct=false', '@@TARGET_IP@@')) {
        $start.ArgumentList.Add($argument)
    }
    foreach ($key in @($start.Environment.Keys)) {
        if ($key -match '^(?i:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)$') { [void]$start.Environment.Remove($key) }
    }
    $command = [System.Diagnostics.Process]::new()
    $command.StartInfo = $start
    try {
        if (-not $command.Start()) { return $false }
        $stdout = $command.StandardOutput.BaseStream.CopyToAsync([System.IO.Stream]::Null)
        $stderr = $command.StandardError.BaseStream.CopyToAsync([System.IO.Stream]::Null)
        if (-not $command.WaitForExit(4000)) { $command.Kill($false); return $false }
        return ($command.ExitCode -eq 0)
    } finally { $command.Dispose() }
}

function Update-TailscalePreference {
    if (-not $script:Settings.forceHongKongWhenProxy) { return }
    # Keep the retained route through isolated failed node probes, but expose
    # intent separately from the actual observed home DERP.
    $region = if ($script:SelectedProxy -and $script:SelectedProxy -ne 'DIRECT') { [int]$script:Settings.hongKongRegionId } else { 0 }
    $script:DesiredDerpRegion = $region
    $now = [datetime]::UtcNow
    if(Test-StrictPeerMode){
        try{$pairIdentity=Get-PairControlIdentity;$daemonIds=@([string]$pairIdentity.Pid+':'+$pairIdentity.StartedUtc+':'+$pairIdentity.SessionId)}catch{$daemonIds=@()}
    }else{
        $expectedDaemon = Join-Path (Split-Path -Parent $script:Settings.tailscaleExe) 'tailscaled.exe'
        $daemonIds = @(Get-Process -Name 'tailscaled' -ErrorAction SilentlyContinue | Where-Object {
            try { [string]::Equals($_.Path, $expectedDaemon, [StringComparison]::OrdinalIgnoreCase) } catch { $false }
        } | Sort-Object Id | Select-Object -ExpandProperty Id)
    }
    if ($daemonIds.Count -eq 0) {
        if(Test-StrictPeerMode){$script:PairControlProof=$null}
        $script:ObservedSelfOnline=$null
        $script:ObservedTargetPeerOnline=$null
        if($script:RouteDataPathMonitor){Stop-RouteDataPathMonitor $script:RouteDataPathMonitor}
        $script:RouteDataPathVerdict='Unknown';$script:RouteDataPathReason='DaemonUnavailable'
        $script:TailscaleRouteConfirmed = $false
        $script:LastAppliedRegion = $null
        if ($script:SelectedProxyHealthy) { $script:AccelerationState = 'WaitingForTailscaleRoute' }
        return
    }
    $daemonSignature = $daemonIds -join ','
    $wasConfirmed = $script:TailscaleRouteConfirmed
    if ($daemonSignature -ne $script:ObservedDaemonSignature) {
        $script:ObservedDaemonSignature = $daemonSignature
        $script:ObservedSelfRelay = $null
        $script:ObservedSelfOnline = $null
        $script:ObservedTargetPeerOnline = $null
        $script:NextRouteObservation = [datetime]::MinValue
    }
    if ($now -ge $script:NextRouteObservation) {
        $script:ObservedSelfRelay = Get-TailscaleSelfRelay
        $script:NextRouteObservation = $now.AddSeconds(5)
    }
    if(-not $script:RouteDataPathMonitor){$script:RouteDataPathMonitor=New-RouteDataPathMonitor -Now ([datetimeoffset]$now)}
    $networkKey=if($script:ActiveNetwork){[string]$script:ActiveNetwork.Key}else{''}
    $dataPath=Update-RouteDataPathMonitor -Monitor $script:RouteDataPathMonitor -Selection $script:SelectedProxy -Epoch $script:HealthEpochUtc.ToString('o') -NetworkKey $networkKey -SelfOnline $script:ObservedSelfOnline -SelfRelay $script:ObservedSelfRelay -PeerOnline $script:ObservedTargetPeerOnline -HelperActive ([bool]$script:DownloadProcess) -PhysicalReady ([bool]$script:ActiveNetwork) -Now ([datetimeoffset]$now)
    $script:RouteDataPathVerdict=$dataPath.Verdict;$script:RouteDataPathReason=$dataPath.Reason
    $script:TailscaleRouteConfirmed = $region -gt 0 -and
        $script:ObservedSelfRelay -eq $script:Settings.hongKongRegionCode -and
        $script:ObservedSelfOnline -is [bool] -and $script:ObservedSelfOnline -eq $true -and
        $script:RouteDataPathVerdict -cne 'KnownUnavailable'
    Update-RouteRecovery ([datetimeoffset]$now)
    # Observe during measurement so persistent control failure can cancel the
    # owned helper; do not race its sockets, force/netcheck, or cleanup.
    if($script:DownloadProcess){return}
    if ($wasConfirmed -and -not $script:TailscaleRouteConfirmed) {
        $script:PreferenceRetryCount = 0
        $script:NextPreferenceAttempt = [datetime]::MinValue
    }
    if ($region -gt 0) {
        $script:LastAppliedRegion = $(if ($script:TailscaleRouteConfirmed) { $region } else { $null })
        if ($script:SelectedProxyHealthy -and -not $script:TailscaleRouteConfirmed) {
            $script:AccelerationState = 'WaitingForTailscaleRoute'
        }
    }
    $signature = '{0}|{1}' -f $region, ($daemonIds -join ',')
    if ($signature -ne $script:PreferenceRetrySignature) {
        $script:PreferenceRetrySignature = $signature
        $script:PreferenceRetryCount = 0
        $script:NextPreferenceAttempt = [datetime]::MinValue
    }
    if ($signature -eq $script:LastPreferenceSignature -and
        ($region -eq 0 -or $script:TailscaleRouteConfirmed)) { return }
    if((Test-StrictPeerMode)-and$region-eq0){
        # Auxiliary preference teardown belongs to its supervisor; region zero
        # must never reach the stock daemon or broaden the fixed control API.
        $script:LastPreferenceSignature=$signature;$script:LastRequestedRegion=0;$script:LastAppliedRegion=0;return
    }
    if ($now -lt $script:NextPreferenceAttempt) { return }
    $script:PreferenceRetryCount++
    # Retry promptly while bringing the route up, then back off if Hong Kong
    # remains unreachable. Never restart the daemon or break unrelated sockets.
    $retrySeconds = if ($script:PreferenceRetryCount -le 4) { 15 } else { 60 }
    $script:NextPreferenceAttempt = $now.AddSeconds($retrySeconds)
    if (Invoke-TailscalePreference $region) {
        $script:LastPreferenceSignature = $signature
        $script:LastRequestedRegion = $region
        if ($region -eq 0) { $script:LastAppliedRegion = 0 }
        else {
            # force-prefer-derp sets a netcheck preference only; it does not
            # initiate a report or switch the active DERP connection itself.
            if (-not $script:TailscaleRouteConfirmed) {
                [void](Invoke-HongKongPeerProbe)
            }
            if(-not(Test-StrictPeerMode)){[void](Invoke-TailscaleRestun)}
            $script:NextRouteObservation = [datetime]::MinValue
        }
        Write-WorkerLog 'derp-preference-requested' ('Region {0}; observed {1}' -f $region, $script:ObservedSelfRelay)
    } else { Set-WorkerError 'TailscalePreferenceUnavailable' $null }
}

try {
    if (-not [System.IO.Directory]::Exists($script:Root)) { throw 'Private relay directory does not exist' }
    if ((Get-Item -LiteralPath $script:Root).Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw 'Private relay directory must not be a reparse point' }
    $script:LockHandle = [System.IO.File]::Open((Join-Path $script:Root 'worker.lock'), [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    [System.IO.File]::WriteAllText((Join-Path $script:Root 'worker.pid'), [string]$PID)
    $script:Settings = @{
        pollSeconds = 3; stableSamples = 2; proxyGroup = 'TS-Relay'; proxyPort = @@PROXY_PORT@@; apiPort = @@API_PORT@@
        forceHongKongWhenProxy = $false; hongKongRegionId = 20; hongKongRegionCode = 'hkg'; strictPeerMode = $false
        healthCheckUrl = 'https://derp20b.tailscale.com/derp/probe'; healthStaleAfterSeconds = 180
        proxySwitchCooldownSeconds = 180; fasterSwitchMinImprovementMs = 80; fasterSwitchRatio = 0.75
        preferredThroughputProxy = ''
        downloadRouteEnabled = $false; downloadRouteNodePath = ''; downloadRouteNodeSha256 = ''; downloadRouteHelperSha256 = ''
        downloadRouteIntervalSeconds = 7200; downloadRouteRetrySeconds = 300; downloadRouteInitialDelaySeconds = 60
        downloadRouteRoundBudgetBytes = 12582912; downloadRouteDailyBudgetBytes = 134217728
        downloadRouteResultMaxAgeSeconds = 21600; downloadRouteMaxWallSeconds = 390
        downloadRouteMinimumSpeedBytesPerSecond = 131072
        tailscaleExe = (Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe')
    }
    if ([System.IO.File]::Exists($script:SettingsPath)) {
        $provided = [System.IO.File]::ReadAllText($script:SettingsPath) | ConvertFrom-Json -AsHashtable
        foreach ($key in @($script:Settings.Keys)) { if ($provided.ContainsKey($key)) { $script:Settings[$key] = $provided[$key] } }
        # Accept the field names already used by the parent's trial configuration.
        if ($provided.ContainsKey('hongKongDerpRegion')) { $script:Settings.hongKongRegionId = $provided['hongKongDerpRegion'] }
        if ($provided.ContainsKey('tailscalePath')) { $script:Settings.tailscaleExe = $provided['tailscalePath'] }
    }
    if($script:Settings.strictPeerMode-isnot[bool]-or-not$script:Settings.strictPeerMode){throw 'Strict peer mode is required'}
    $script:Settings.pollSeconds = [Math]::Max(2, [Math]::Min(30, [int]$script:Settings.pollSeconds))
    $script:Settings.stableSamples = [Math]::Max(2, [Math]::Min(5, [int]$script:Settings.stableSamples))
    $script:Settings.healthStaleAfterSeconds = [Math]::Max(30, [Math]::Min(1800, [int]$script:Settings.healthStaleAfterSeconds))
    $script:Settings.proxySwitchCooldownSeconds = [Math]::Max(30, [Math]::Min(3600, [int]$script:Settings.proxySwitchCooldownSeconds))
    $script:Settings.fasterSwitchMinImprovementMs = [Math]::Max(10, [int]$script:Settings.fasterSwitchMinImprovementMs)
    $script:Settings.fasterSwitchRatio = [Math]::Max(0.1, [Math]::Min(0.95, [double]$script:Settings.fasterSwitchRatio))
    $script:Settings.downloadRouteEnabled = $script:Settings.downloadRouteEnabled -eq $true
    $script:DownloadRequestedEnabled = $script:Settings.downloadRouteEnabled
    $script:Settings.downloadRouteIntervalSeconds = [Math]::Max(7200,[int]$script:Settings.downloadRouteIntervalSeconds)
    $script:Settings.downloadRouteRetrySeconds = [Math]::Max(300,[int]$script:Settings.downloadRouteRetrySeconds)
    $script:Settings.downloadRouteInitialDelaySeconds = [Math]::Max(60,[int]$script:Settings.downloadRouteInitialDelaySeconds)
    $script:Settings.downloadRouteRoundBudgetBytes = [Math]::Max(1MB,[Math]::Min(12MB,[long]$script:Settings.downloadRouteRoundBudgetBytes))
    $script:Settings.downloadRouteDailyBudgetBytes = [Math]::Max(0,[Math]::Min(128MB,[long]$script:Settings.downloadRouteDailyBudgetBytes))
    $script:Settings.downloadRouteResultMaxAgeSeconds = [Math]::Max(60,[Math]::Min(21600,[int]$script:Settings.downloadRouteResultMaxAgeSeconds))
    $script:Settings.downloadRouteMaxWallSeconds = [Math]::Max(375,[Math]::Min(390,[int]$script:Settings.downloadRouteMaxWallSeconds))
    if ($script:Settings.preferredThroughputProxy -isnot [string] -or
        $script:Settings.preferredThroughputProxy.Length -gt 200 -or
        $script:Settings.preferredThroughputProxy -match '[\x00-\x1f\x7f]') {
        throw 'Invalid protected throughput preference'
    }
    $healthUri = $null
    if (-not [uri]::TryCreate([string]$script:Settings.healthCheckUrl, [UriKind]::Absolute, [ref]$healthUri) -or
        $healthUri.Scheme -ne 'https' -or $healthUri.UserInfo) { throw 'A credential-free HTTPS health check URL is required' }
    $script:RelayConfig = [System.IO.File]::ReadAllText($script:ConfigPath) | ConvertFrom-Json -AsHashtable
    $expectedController = '127.0.0.1:{0}' -f [int]$script:Settings.apiPort
    if ($script:RelayConfig['external-controller'] -ne $expectedController -or
        [string]::IsNullOrWhiteSpace([string]$script:RelayConfig['secret'])) { throw 'Private loopback API configuration is invalid' }
    $configuredProxyPorts = @($script:RelayConfig['port'], $script:RelayConfig['mixed-port'])
    if ([int]$script:Settings.proxyPort -notin $configuredProxyPorts -or $script:RelayConfig['allow-lan'] -eq $true -or
        ($script:RelayConfig['tun'] -and $script:RelayConfig['tun']['enable'] -eq $true) -or
        [int]$script:RelayConfig['redir-port'] -gt 0 -or [int]$script:RelayConfig['tproxy-port'] -gt 0 -or
        $script:RelayConfig['external-controller-pipe'] -or $script:RelayConfig['external-controller-unix']) {
        throw 'Private relay must be loopback-only and must not install network interception'
    }
    if (-not [System.IO.File]::Exists($script:CorePath)) { throw 'Private relay executable does not exist' }
    $script:ApiBase = 'http://' + $expectedController
    $httpHandler = [System.Net.Http.HttpClientHandler]::new()
    $httpHandler.UseProxy = $false
    $script:Http = [System.Net.Http.HttpClient]::new($httpHandler)
    $script:Http.Timeout = [timespan]::FromSeconds(2)
    $bootstrapHandler = [System.Net.Http.HttpClientHandler]::new()
    $bootstrapHandler.UseProxy = $false
    $script:BootstrapHttp = [System.Net.Http.HttpClient]::new($bootstrapHandler)
    $script:BootstrapHttp.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
    try { Initialize-DownloadRoute } catch {
        # A missing/mismatched helper disables measurement, not the data plane.
        $script:Settings.downloadRouteEnabled=$false
        $script:DownloadDependenciesReady=$false
        $script:DownloadDependencyRetryUtc=[datetimeoffset]::UtcNow.AddSeconds($script:Settings.downloadRouteRetrySeconds)
        $script:DownloadProbeState='ConfigurationInvalid'
        Write-WorkerLog 'download-probe-disabled' $_.Exception.GetType().Name
    }
    # This protected module has no network/system side effects when imported.
    try {
        $usageImportPath=Join-Path $script:Root 'relay-usage.ps1'
        $usageImportManifest=[IO.File]::ReadAllText((Join-Path $script:Root 'install-state.json'))|ConvertFrom-Json -AsHashtable
        if((Get-FileHash -LiteralPath $usageImportPath).Hash-cne$usageImportManifest.SourceHashes['relay-usage.ps1']){throw 'UsageModuleIntegrityInvalid'}
        . $usageImportPath
    } catch { }
    Initialize-WorkerUsage
    Write-WorkerLog 'worker-started' ('PID {0}' -f $PID)

    while (-not [System.IO.File]::Exists($script:StopPath)) {
        try {
            [void](Update-DownloadDependencyAvailability)
            Consume-OptimizeRequest
            Update-DownloadProbeSupervisor
            $network = Get-PreferredPhysicalNetwork
            if (-not $network) {
                Request-DownloadProbeAbort 'PhysicalNetworkUnavailable'
                if($script:RouteDataPathMonitor){Stop-RouteDataPathMonitor $script:RouteDataPathMonitor}
                $script:RouteDataPathVerdict='Unknown';$script:RouteDataPathReason='PhysicalUnavailable'
                $script:State = 'WaitingForPhysicalNetwork'
                $script:AccelerationState = 'Unavailable'
                # Returning to the same adapter/address/gateway must still rebuild
                # stale sockets after a full disconnect.
                $script:ActiveNetwork = $null
                $script:PendingNetworkKey = ''
                $script:PendingNetworkSamples = 0
            } else {
                if ($network.Key -eq $script:PendingNetworkKey) { $script:PendingNetworkSamples++ }
                else { $script:PendingNetworkKey = $network.Key; $script:PendingNetworkSamples = 1 }
                $networkChanged = -not $script:ActiveNetwork -or $network.Key -ne $script:ActiveNetwork.Key
                if ($networkChanged -and $script:DownloadProcess) {
                    Request-DownloadProbeAbort 'PhysicalNetworkChanging'
                    $script:State = 'WaitingForProbeStop'
                } elseif ($networkChanged -and $script:PendingNetworkSamples -lt $script:Settings.stableSamples) {
                    $script:State = 'WaitingForStableNetwork'
                } else {
                    if ($script:CoreProcess -and $script:CoreProcess.HasExited) {
                        Write-WorkerLog 'core-exited' ('Exit code {0}' -f $script:CoreProcess.ExitCode)
                        Stop-OwnedCore
                        $script:NextCoreStart = [datetime]::UtcNow.AddSeconds(5)
                    }
                    if ($networkChanged) {
                        Write-RelayInterface $network.Name
                        if ($script:CoreProcess) {
                            try {
                                [void](Invoke-RelayApi 'PATCH' '/configs' @{ 'interface-name' = $network.Name })
                                [void](Invoke-RelayApi 'DELETE' '/connections')
                                $script:CoreUnhealthySamples = 0
                            } catch {
                                # A failed rebind must also advance recovery. Otherwise a
                                # changed network keeps bypassing the normal API health check.
                                $script:CoreUnhealthySamples++
                                Set-WorkerError 'PrivateRelayRebindFailed' $_.Exception
                                if ($script:CoreOwned -and $script:CoreUnhealthySamples -ge 4) {
                                    Stop-OwnedCore
                                    $script:NextCoreStart = [datetime]::UtcNow.AddSeconds(5)
                                }
                                throw
                            }
                        }
                        $script:ActiveNetwork = $network
                        $script:LastPreferenceSignature = ''
                        Reset-ProxySelectionState -PreserveDownloadSchedule:(-not $script:NetworkHasBeenInitialized)
                        $script:NetworkHasBeenInitialized=$true
                        Write-WorkerLog 'physical-network' ('Interface {0}: {1}' -f $network.Index, $network.Name)
                    }
                    if (-not $script:CoreProcess -and -not $script:DownloadProcess -and [datetime]::UtcNow -ge $script:NextCoreStart) { Start-OrFindCore }
                    if ($script:CoreProcess) {
                        try {
                            [void](Invoke-RelayApi 'GET' '/version')
                            $script:State = 'Running'
                            if ($script:DownloadRecoveryPending -and -not $script:DownloadProcess) {
                                $recoveryMutex=[Threading.Mutex]::new($false,'Global\TailRoute.Benchmark')
                                $recoveryHeld=$false
                                try {
                                    try {$recoveryHeld=$recoveryMutex.WaitOne(0)} catch [Threading.AbandonedMutexException] {$recoveryHeld=$true}
                                    if($recoveryHeld){
                                        $script:DownloadRecoveryPending=-not (Restore-DownloadProbeRuntime)
                                        if(-not $script:DownloadRecoveryPending -and $script:DownloadProbeState -eq 'RecoveryPending'){$script:DownloadProbeState='Scheduled'}
                                    }
                                } finally {if($recoveryHeld){$recoveryMutex.ReleaseMutex()};$recoveryMutex.Dispose()}
                            }
                            if (-not $script:DownloadRecoveryPending) {
                                $providerReady=Update-ProviderHealthEpoch
                                Update-RelayMaintenance $providerReady
                            }
                            $script:CoreUnhealthySamples = 0
                        } catch {
                            $script:CoreUnhealthySamples++
                            $script:State = 'RelayApiUnavailable'
                            $script:AccelerationState = 'Unavailable'
                            Set-WorkerError 'PrivateRelayApiUnavailable' $_.Exception
                            if ($script:CoreOwned -and $script:CoreUnhealthySamples -ge 4) {
                                Stop-OwnedCore
                                $script:NextCoreStart = [datetime]::UtcNow.AddSeconds(5)
                            }
                        }
                    } else { $script:State = 'WaitingToStartRelay' }
                }
            }
        } catch {
            $script:State = 'WaitingAfterError'
            $script:AccelerationState = 'Unavailable'
            Set-WorkerError 'WorkerIterationFailed' $_.Exception
            $script:NextCoreStart = [datetime]::UtcNow.AddSeconds(5)
        }
        Save-WorkerStatus
        Start-Sleep -Seconds $script:Settings.pollSeconds
    }
    $script:State = 'StoppedByRequest'
} catch {
    $script:State = 'Failed'
    Set-WorkerError 'WorkerStartupFailed' $_.Exception
    Save-WorkerStatus -Force
    throw [System.InvalidOperationException]::new('Private relay worker failed; see its sanitized status.json')
} finally {
    if($script:RouteDataPathMonitor){Stop-RouteDataPathMonitor $script:RouteDataPathMonitor}
    # OFF/uninstall waits for this worker. Bound our own helper shutdown to two
    # seconds before killing only its process tree; never revive a disabled core.
    if ($script:DownloadProcess) {
        Request-DownloadProbeAbort 'WorkerStopping'
        try { if(-not $script:DownloadProcess.WaitForExit(2000)){$script:DownloadProcess.Kill($true)} } catch { }
        if(Test-DownloadSwitchEnabled){try{[void](Restore-DownloadProbeRuntime)}catch{}}
        Release-DownloadProbe
    }
    if (-not(Test-StrictPeerMode) -and ($script:DesiredDerpRegion -gt 0 -or $script:LastRequestedRegion -gt 0 -or $script:LastAppliedRegion -gt 0) -and $script:Settings -and
        [System.IO.File]::Exists([string]$script:Settings.tailscaleExe)) {
        try {
            if (Invoke-TailscalePreference 0) {
                $script:DesiredDerpRegion = 0
                $script:LastRequestedRegion = 0
                $script:LastAppliedRegion = 0
                $script:TailscaleRouteConfirmed = $false
            }
        } catch { }
    }
    # An uninstall request quiesces the worker but leaves the data-plane proxy up.
    # The uninstaller must restore the TS environment/restart TS before stopping that core.
    if (-not [System.IO.File]::Exists($script:StopPath)) { Stop-OwnedCore }
    Save-WorkerStatus -Force
    Stop-BootstrapRequests
    if ($script:BootstrapHttp) { $script:BootstrapHttp.Dispose() }
    if ($script:Http) { $script:Http.Dispose() }
    if ($script:LockHandle) { $script:LockHandle.Dispose() }
}
