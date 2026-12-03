#Requires -Version 7.0
#Requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateSet('Configure','Refresh')][string]$Mode='Refresh')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$root='C:\ProgramData\TailRoute'
$inbox='C:\ProgramData\TailRouteInbox'
$requestPath=Join-Path $inbox 'route-settings.request.json'
$statePath=Join-Path $root 'install-state.json'
$state=$null;$devices=$null;$cfg=$null
function Assert-NoReparsePath([string]$Path) {
    $cursor=[IO.Path]::GetFullPath($Path)
    while($cursor){
        if((Test-Path -LiteralPath $cursor)-and(((Get-Item -LiteralPath $cursor -Force).Attributes-band[IO.FileAttributes]::ReparsePoint)-ne0)){throw 'Unsafe installation path'}
        $parent=[IO.Directory]::GetParent($cursor);if($null-eq$parent){break};$cursor=$parent.FullName
    }
}

function Assert-ProtectedItem([string]$Path,[switch]$RootDirectory) {
    Assert-NoReparsePath $Path
    $acl=Get-Acl -LiteralPath $Path
    if($RootDirectory-and-not$acl.AreAccessRulesProtected){throw 'Unprotected root ACL'}
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value-notin@('S-1-5-18','S-1-5-32-544')){throw 'Unexpected protected owner'}
    $readMask=[int64]([Security.AccessControl.FileSystemRights]::ReadAndExecute-bor[Security.AccessControl.FileSystemRights]::Synchronize)
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType-ne[Security.AccessControl.AccessControlType]::Allow-or$rule.IdentityReference.Value-in@('S-1-5-18','S-1-5-32-544')){continue}
        if($rule.IdentityReference.Value-ne$state.ReadOnlyUserSid-or(([int64]$rule.FileSystemRights-band(-bnot$readMask))-ne0)){throw 'Unexpected protected ACL'}
    }
}

function Get-BytesHash([AllowEmptyCollection()][byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return [Convert]::ToHexString($sha.ComputeHash($Bytes))}finally{$sha.Dispose()}
}

function Write-ProtectedBytes([string]$Path,[AllowEmptyCollection()][byte[]]$Bytes) {
    Assert-NoReparsePath $Path
    $parent=[IO.Path]::GetDirectoryName($Path);Assert-ProtectedItem $parent
    $temporary=Join-Path $parent ('.throughput-update-'+[guid]::NewGuid().ToString('N')+'.tmp')
    try{
        $stream=[IO.FileStream]::new($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
        $acl=Get-Acl -LiteralPath $temporary;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $temporary -AclObject $acl
        [IO.File]::Move($temporary,$Path,$true);Assert-ProtectedItem $Path
        if((Get-BytesHash ([IO.File]::ReadAllBytes($Path)))-cne(Get-BytesHash $Bytes)){throw 'Protected write verification failed'}
    }finally{if([IO.File]::Exists($temporary)){[IO.File]::Delete($temporary)}}
}

function Write-ProtectedJson([string]$Path,$Value) {
    Write-ProtectedBytes $Path ([Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 100)))
}

function Get-TrustedHash($Manifest,[string]$Name) {
    foreach($key in @($Name,$Name.Replace('\','/'))){if($Manifest.SourceHashes.Contains($key)){return [string]$Manifest.SourceHashes[$key]}}
    throw 'Missing trusted source hash'
}

function Assert-InboxDescriptor([byte[]]$Descriptor,[string]$UserSid) {
    $sd=[Security.AccessControl.RawSecurityDescriptor]::new($Descriptor,0)
    $allowed=@('S-1-5-18','S-1-5-32-544',$UserSid)
    if($sd.Owner.Value-notin$allowed-or$null-eq$sd.DiscretionaryAcl){throw 'Untrusted inbox owner or ACL'}
    foreach($ace in $sd.DiscretionaryAcl){
        if($ace-is[Security.AccessControl.QualifiedAce]-and$ace.AceQualifier-eq[Security.AccessControl.AceQualifier]::AccessAllowed-and
           $ace.SecurityIdentifier.Value-notin$allowed){throw 'Unexpected inbox access'}
    }
}

function Read-SubscriptionInbox {
    Assert-NoReparsePath $inbox;Assert-NoReparsePath $requestPath
    Assert-InboxDescriptor (Get-Acl -LiteralPath $inbox).GetSecurityDescriptorBinaryForm() $state.ReadOnlyUserSid
    if(-not('RelaySubscriptionInboxNative'-as[type])){
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public sealed class RelayInboxData { public byte[] Bytes; public byte[] Descriptor; }
public static class RelaySubscriptionInboxNative {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFile(string p,uint a,uint s,IntPtr z,uint d,uint f,IntPtr t);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandle(SafeFileHandle h,StringBuilder p,uint n,uint f);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int k,out TagInfo b,uint n);
 [StructLayout(LayoutKind.Sequential)] struct TagInfo { public uint Attributes; public uint Tag; }
 [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(SafeFileHandle h,int t,uint i,out IntPtr o,out IntPtr g,out IntPtr d,out IntPtr s,out IntPtr sd);
 [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr p);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
 public static RelayInboxData Read(string expected) {
  using(var h=CreateFile(expected,0x80000000,1,IntPtr.Zero,3,0x00200000,IntPtr.Zero)) {
   if(h.IsInvalid) throw new IOException("Inbox open failed");
   TagInfo ti; if(!GetFileInformationByHandleEx(h,9,out ti,8)||(ti.Attributes&0x410)!=0) throw new IOException("Inbox reparse/directory rejected");
   var p=new StringBuilder(32768); uint n=GetFinalPathNameByHandle(h,p,(uint)p.Capacity,0);
   if(n==0||n>=p.Capacity||!String.Equals(p.ToString(),"\\\\?\\"+expected,StringComparison.OrdinalIgnoreCase)) throw new IOException("Inbox final path changed");
   IntPtr o,g,d,s,sd; if(GetSecurityInfo(h,1,5,out o,out g,out d,out s,out sd)!=0) throw new IOException("Inbox security unavailable");
   byte[] descriptor;
   try { uint len=GetSecurityDescriptorLength(sd); if(len==0||len>65536) throw new IOException("Inbox security invalid"); descriptor=new byte[len];Marshal.Copy(sd,descriptor,0,(int)len); }
   finally { LocalFree(sd); }
   using(var stream=new FileStream(h,FileAccess.Read)) {
    if(stream.Length<1||stream.Length>16384) throw new IOException("Inbox size rejected");
    byte[] bytes=new byte[(int)stream.Length];int offset=0;while(offset<bytes.Length){int k=stream.Read(bytes,offset,bytes.Length-offset);if(k==0)throw new IOException("Inbox truncated");offset+=k;}
    if(stream.ReadByte()!=-1)throw new IOException("Inbox changed");return new RelayInboxData{Bytes=bytes,Descriptor=descriptor};
   }
  }
 }
}
'@
    }
    $data=[RelaySubscriptionInboxNative]::Read($requestPath)
    Assert-InboxDescriptor $data.Descriptor $state.ReadOnlyUserSid
    return ,$data.Bytes
}
function Invoke-ManagerCoreApi([string]$Path) {
    if($Path-cnotin@('/providers/proxies','/connections','/proxies/TS-Relay')){throw 'InvalidPrivateRead'}
    $configPath=Join-Path $root 'config.json';Assert-ProtectedItem $configPath
    $config=[IO.File]::ReadAllText($configPath)|ConvertFrom-Json -AsHashtable
    if($config['external-controller']-cne'127.0.0.1:@@API_PORT@@'-or$config['allow-lan']-or$config.tun.enable){throw 'PrivateCoreConfigInvalid'}
    $listeners=@(Get-NetTCPConnection -LocalPort @@API_PORT@@ -State Listen -ErrorAction Stop)
    if($listeners.Count-ne1-or$listeners[0].LocalAddress-ne'127.0.0.1'){throw 'PrivateCoreListenerInvalid'}
    $p=Get-CimInstance Win32_Process -Filter ('ProcessId='+$listeners[0].OwningProcess)
    if($p.ExecutablePath-ine(Join-Path $root 'relay-core.exe')){throw 'PrivateCoreOwnerInvalid'}
    return Invoke-RestMethod -Uri ('http://127.0.0.1:@@API_PORT@@'+$Path) -Headers @{Authorization='Bearer '+$config.secret} -Method Get -NoProxy -TimeoutSec 3
}
function Update-ManagerUsage($Configuration) {
    . (Join-Path $root 'relay-usage.ps1')
    Set-RelayUsageBudgets -RootDirectory $root -DailyBytes ([long]$Configuration.DailyBudgetBytes) -MonthlyBytes ([long]$Configuration.MonthlyBudgetBytes) | Out-Null
    $selection='';$selectedId=$null;$metadata=@();$providerMap=@{};$observationAvailable=$false
    $previousPath=Join-Path $root 'usage-status.json'
    $previous=$null
    try{if([IO.File]::Exists($previousPath)){Assert-ProtectedItem $previousPath;$previous=[IO.File]::ReadAllText($previousPath)|ConvertFrom-Json -AsHashtable}}catch{}
    try {
        $config=[IO.File]::ReadAllText((Join-Path $root 'config.json'))|ConvertFrom-Json -AsHashtable
        $providers=(Invoke-ManagerCoreApi '/providers/proxies').providers
        $selection=[string](Invoke-ManagerCoreApi '/proxies/TS-Relay').now
        foreach($entry in $config['proxy-providers'].GetEnumerator()) {
            if(-not$entry.Value.url){continue}
            $subId=Get-RelayUsageSubscriptionId -Url ([string]$entry.Value.url)
            $hostName=([uri]$entry.Value.url).DnsSafeHost
            $providerProperty=$providers.PSObject.Properties[[string]$entry.Key]
            $provider=if($providerProperty){$providerProperty.Value}else{$null}
            $isCurrent=$provider-and$selection-cin@($provider.proxies|ForEach-Object{$_.name})
            $metadata+=@{SubscriptionId=$subId;Name=$hostName+' · '+$subId.Substring(0,8);SourceHost=$hostName;IsCurrent=[bool]$isCurrent}
            if($provider){foreach($node in @($provider.proxies)){if($node.name){$providerMap[[string]$node.name]=$subId}}}
            if($isCurrent){if($selectedId){$selectedId='Unknown'}else{$selectedId=$subId}}
            $infoProperty=if($provider){$provider.PSObject.Properties['subscriptionInfo']}else{$null}
            if($infoProperty-and$infoProperty.Value){
                $info=$infoProperty.Value
                Add-RelayUsageProviderSnapshot -RootDirectory $root -SubscriptionId $subId -Upload ([long]$info.Upload) -Download ([long]$info.Download) -Total ([long]$info.Total) -Expire ([long]$info.Expire) | Out-Null
            }
        }
        $counts=Invoke-ManagerCoreApi '/connections'
        $owner=@(Get-NetTCPConnection -State Listen -LocalPort @@API_PORT@@)[0].OwningProcess
        $proc=Get-Process -Id $owner
        $epoch=[string]$owner+':'+$proc.StartTime.ToUniversalTime().Ticks
        if($selectedId-eq'Unknown'){$selectedId=$null}
        $uncertain=$false
        foreach($connection in @($counts.connections)){
            $mapped=@($connection.chains|Where-Object{$providerMap.ContainsKey([string]$_)}|ForEach-Object{$providerMap[[string]$_]}|Sort-Object -Unique)
            if($mapped.Count-ne1-or$mapped[0]-cne$selectedId){$uncertain=$true}
        }
        Record-RelayUsageCumulative -RootDirectory $root -Source 'private-core-tracked-total' -CoreEpoch $epoch -SubscriptionId $selectedId -CounterBytes ([long]$counts.downloadTotal+[long]$counts.uploadTotal) -AttributionUncertain:$uncertain | Out-Null
        $observationAvailable=$true
    } catch {
        # Offline/core restart retains the last counters. Never infer zero use.
    }
    if(-not$selectedId-and$previous-and$previous.SubscriptionId-cmatch'^[A-F0-9]{64}$'){$selectedId=[string]$previous.SubscriptionId}
    if(-not$selectedId-and$metadata.Count){$selectedId=[string]$metadata[0].SubscriptionId}
    if(-not$selectedId){return}
    $summary=Publish-RelayUsageStatus -RootDirectory $root -SubscriptionId $selectedId
    if($previous-and$previous.Contains('Subscriptions')){
        foreach($old in @($previous.Subscriptions)){
            if($old.SubscriptionId-cnotmatch'^[A-F0-9]{64}$'){continue}
            if($old.SubscriptionId-cnotin@($metadata|ForEach-Object{$_.SubscriptionId})){
                $metadata+=@{SubscriptionId=$old.SubscriptionId;Name=$old.Name;SourceHost=$old.SourceHost;IsCurrent=$false}
            }
        }
    }
    $summary.Subscriptions=$metadata
    $summary.TransportObservationAvailable=$observationAvailable
    $current=@($metadata|Where-Object{$_.SubscriptionId-ceq$selectedId}|Select-Object -First 1)
    if($current.Count){$summary.SubscriptionName=$current[0].Name;$summary.SourceHost=$current[0].SourceHost}
    $summary.SubscriptionHistory=@(foreach($m in $metadata){$s=Get-RelayUsageSummary -RootDirectory $root -SubscriptionId $m.SubscriptionId;@{SubscriptionId=$m.SubscriptionId;Name=$m.Name;ProviderAccount=$s.ProviderAccount;ToolMonth=$s.ToolMonth;History=$s.History}})
    Write-ProtectedJson $previousPath $summary
}

# Fixed protected-task manager. No user-supplied command, path, proxy or script is run.
function Read-LocalDevices {
    $si=[Diagnostics.ProcessStartInfo]::new('C:\Program Files\Tailscale\tailscale.exe')
    $si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
    $si.StandardOutputEncoding=[Text.UTF8Encoding]::new($false)
    foreach($arg in @('status','--json')){$si.ArgumentList.Add($arg)}
    $p=[Diagnostics.Process]::new();$p.StartInfo=$si
    try {
        if(-not $p.Start()){throw 'DeviceReadFailed'}
        $out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        if(-not $p.WaitForExit(6000)){$p.Kill($false);throw 'DeviceReadTimeout'}
        if($p.ExitCode-ne0){throw 'DeviceReadFailed'}
        $text=$out.GetAwaiter().GetResult();if($text.Length-gt2MB){throw 'DeviceListTooLarge'}
        $value=$text|ConvertFrom-Json -AsHashtable
        if($value.BackendState-ne'Running'-or-not $value.Self.ID){throw 'TailscaleNotReady'}
        return $value
    }finally{$p.Dispose()}
}
function Convert-DeviceRow($Peer) {
    $ip=@($Peer.TailscaleIPs|Where-Object{$_-match'^100\.'})|Select-Object -First 1
    if(-not $ip-or-not $Peer.ID){return $null}
    return @{Id=[string]$Peer.ID;Name=([string]$Peer.HostName-replace'[\x00-\x1f\x7f]',' ').Substring(0,[Math]::Min(120,([string]$Peer.HostName).Length));TailscaleIp=[string]$ip;Online=($Peer.Online-eq$true)}
}
function Convert-RouteRequest([byte[]]$Bytes,$Devices) {
    $v=[Text.UTF8Encoding]::new($false,$true).GetString($Bytes).TrimStart([char]0xfeff)|ConvertFrom-Json -AsHashtable
    $keys=@('SchemaVersion','RequestId','Operation','TargetPeerIp','TargetPeerId','DailyBudgetBytes','MonthlyBudgetBytes','OptimizeOnEnable','ScanIntervalSeconds')
    $id=[guid]::Empty
    if($v-isnot[Collections.IDictionary]-or$v.Count-ne$keys.Count-or @($v.Keys|Where-Object{$_-cnotin$keys}).Count-or
        $v.SchemaVersion-ne1-or$v.Operation-cne'Configure'-or-not[guid]::TryParse([string]$v.RequestId,[ref]$id)-or$id-eq[guid]::Empty-or
        $v.TargetPeerIp-isnot[string]-or$v.TargetPeerId-isnot[string]-or$v.TargetPeerId.Length-gt128-or
        $v.OptimizeOnEnable-isnot[bool]-or$v.OptimizeOnEnable-ne$true-or$v.ScanIntervalSeconds-ne7200){throw 'InvalidRouteRequest'}
    foreach($key in @('DailyBudgetBytes','MonthlyBudgetBytes')){
        if($v[$key]-isnot[int]-and$v[$key]-isnot[long]){throw 'InvalidBudget'}
        $limit=if($key-eq'DailyBudgetBytes'){128MB}else{4GB}
        if([long]$v[$key]-lt0-or[long]$v[$key]-gt$limit){throw 'InvalidBudget'}
    }
    $matches=@($Devices.Peer.Values|Where-Object{[string]$_.ID-ceq$v.TargetPeerId-and$v.TargetPeerIp-cin@($_.TailscaleIPs)})
    if($matches.Count-ne1-or$v.TargetPeerId-ceq[ string]$Devices.Self.ID-or($state-is[Collections.IDictionary]-and$state.Contains('PairAuxStableNodeID')-and$v.TargetPeerId-ceq$state.PairAuxStableNodeID)){throw 'TargetIdentityChanged'}
    if($v.TargetPeerIp-cne'@@TARGET_IP@@'-or$v.TargetPeerId-cne$state.PairTargetNodeID){throw 'TargetChangeRequiresReconfigure'}
    if($v.DailyBudgetBytes-gt0-and$v.MonthlyBudgetBytes-gt0-and$v.DailyBudgetBytes-gt$v.MonthlyBudgetBytes){throw 'InvalidBudget'}
    $v.RequestId=$id.ToString('D');return $v
}
function Read-ManagerConfig($Devices) {
    $path=Join-Path $root 'route-settings.json'
    if([IO.File]::Exists($path)){Assert-ProtectedItem $path;return ([IO.File]::ReadAllText($path)|ConvertFrom-Json -AsHashtable)}
    $peer=@($Devices.Peer.Values|Where-Object{'@@TARGET_IP@@'-cin@($_.TailscaleIPs)})
    return @{SchemaVersion=1;TargetPeerId=$(if($peer.Count-eq1){[string]$peer[0].ID}else{''});TargetPeerIp='@@TARGET_IP@@';DailyBudgetBytes=16MB;MonthlyBudgetBytes=256MB;OptimizeOnEnable=$true;ScanIntervalSeconds=7200;Applied=$false}
}
function Convert-ManagerPairUtc($Value){
    if($Value-is[datetimeoffset]){return $Value.ToUniversalTime()};if($Value-is[datetime]){return ([datetimeoffset]$Value).ToUniversalTime()}
    $parsed=[datetimeoffset]::MinValue
    if(-not[datetimeoffset]::TryParse([string]$Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind,[ref]$parsed)){throw 'InvalidPairTimestamp'}
    return $parsed.ToUniversalTime()
}
function Test-ManagerNativePairEnvironment($Manifest){
    try{
        if(-not$Manifest.Contains('PairNativeDaemonOriginalConfirmed')-or$Manifest.PairNativeDaemonOriginalConfirmed-isnot[bool]-or-not$Manifest.PairNativeDaemonOriginalConfirmed-or-not$Manifest.Contains('EnvOriginalExists')-or$Manifest.EnvOriginalExists-isnot[bool]){return $false}
        $path='C:\ProgramData\Tailscale\tailscaled-env.txt';Assert-NoReparsePath $path
        if(-not$Manifest.EnvOriginalExists){return -not(Test-Path -LiteralPath $path)}
        return $Manifest.Contains('EnvOriginalSha256')-and$Manifest.EnvOriginalSha256-cmatch'^[A-F0-9]{64}$'-and(Test-Path -LiteralPath $path)-and(Get-FileHash -LiteralPath $path).Hash-ceq$Manifest.EnvOriginalSha256
    }catch{return $false}
}
function Get-ManagerPairView($Manifest,$Configuration,[datetimeoffset]$Now=[datetimeoffset]::UtcNow){
    $v=@{Installed=$false;Applied=$false;ActiveConfiguration=$null;MeasurementSupported=$false;Reason='Legacy'}
    if($Manifest-isnot[Collections.IDictionary]-or-not$Manifest.Contains('PairStrictInstalled')-or$Manifest.PairStrictInstalled-isnot[bool]-or-not$Manifest.PairStrictInstalled){return $v}
    $v.Installed=$true;$v.Reason='Waiting'
    try{
        $p=Join-Path $root 'strict-pair-status.json';Assert-ProtectedItem $p
        if((Get-Item -LiteralPath $p).Length-gt65536){return $v}
        $s=[IO.File]::ReadAllText($p)|ConvertFrom-Json -AsHashtable
        if($s-isnot[Collections.IDictionary]-or$s.SchemaVersion-ne1){return $v}
        $age=($Now-(Convert-ManagerPairUtc $s.UpdatedUtc)).TotalSeconds
        $session=[guid]::Empty;$ip=$null
        if($age-lt-2-or$age-gt10-or$s.RouteInstalled-isnot[bool]-or$s.EnabledDesired-isnot[bool]-or$s.NativeDaemonRestored-isnot[bool]-or$s.TargetIP-isnot[string]-or-not[Net.IPAddress]::TryParse($s.TargetIP,[ref]$ip)-or$ip.AddressFamily-ne[Net.Sockets.AddressFamily]::InterNetwork-or$s.TargetIP-cnotmatch'^100\.'-or$s.TargetNodeID-isnot[string]-or$s.TargetNodeID.Length-gt128-or$s.TargetNodeID-match'[\x00-\x1f\x7f]'-or-not[guid]::TryParse([string]$s.AuxSessionId,[ref]$session)-or-not$Manifest.Contains('PairAuxStableNodeID')-or-not$Manifest.PairAuxStableNodeID-or$s.AuxStableNodeID-cne$Manifest.PairAuxStableNodeID-or-not$Manifest.Contains('PairTargetNodeID')-or$s.TargetNodeID-cne$Manifest.PairTargetNodeID){$v.Reason='Unknown';return $v}
        $matches=$Configuration-is[Collections.IDictionary]-and$Configuration.TargetPeerIp-ceq$s.TargetIP-and$Configuration.TargetPeerId-ceq$s.TargetNodeID
        $v.MeasurementSupported=$matches-and$s.TargetIP-ceq'@@TARGET_IP@@'
        if($s.State-ceq'Ready'-and$s.RouteInstalled){$v.ActiveConfiguration=@{TargetPeerIp=$s.TargetIP;TargetPeerId=$s.TargetNodeID;AuxStableNodeID=$s.AuxStableNodeID;AuxSessionId=$session.ToString('D');RouteInstalled=$true;MatchesDesired=[bool]$matches;NativeDaemonRestored=$s.NativeDaemonRestored;ProtocolScope='本机主动TCP/UDP IPv4';ICMP=$false;UpdatedUtc=$s.UpdatedUtc}}
        $native=Test-ManagerNativePairEnvironment $Manifest
        $v.Applied=$s.State-ceq'Ready'-and$s.RouteInstalled-and$s.EnabledDesired-and$s.NativeDaemonRestored-and$native-and$matches-and$v.MeasurementSupported
        $v.Reason=if($v.Applied){'Ready'}elseif(-not$native-or-not$s.NativeDaemonRestored){'NativeUnconfirmed'}elseif(-not$matches-or-not$v.MeasurementSupported){'TargetPending'}else{'Waiting'}
    }catch{$v.Reason='Unknown'}
    return $v
}
function Get-ManagerAuxiliaryLogin($Manifest,[datetimeoffset]$Now=[datetimeoffset]::UtcNow){
    $r=@{AuxiliaryLoginRequired=$false;AuxiliaryAuthUrl='';AuxiliaryIdentityNeedsRepair=$false}
    $identityChecked=$false
    if($Manifest-isnot[Collections.IDictionary]-or-not$Manifest.Contains('PairStrictInstalled')-or$Manifest.PairStrictInstalled-isnot[bool]-or-not$Manifest.PairStrictInstalled){return $r}
    try{
        $directory=Join-Path $root 'pair-node';$anchorPath=Join-Path $directory 'identity-anchor.json';$persistPath=Join-Path $directory 'tsnet-state\tailscaled.state'
        foreach($p in @($anchorPath,$persistPath)){Assert-ProtectedItem $p;if((Get-Item -LiteralPath $p).Length-lt1-or(Get-Item -LiteralPath $p).Length-gt4194304){throw 'InvalidAuxiliaryIdentity'}}
        $a=[IO.File]::ReadAllText($anchorPath)|ConvertFrom-Json -AsHashtable
        $fingerprint=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('pair-aux-identity-v1:'+$Manifest.PairAuxStableNodeID))).ToLowerInvariant()
        if($a.SchemaVersion-ne1-or-not$Manifest.PairAuxStableNodeID-or$a.AuxStableNodeID-cne$Manifest.PairAuxStableNodeID-or$a.Fingerprint-cne$fingerprint){throw 'InvalidAuxiliaryIdentity'}
        # Read only enough persisted structure to prove the existing profile.
        # No keys, raw state or parser messages are copied into public status.
        $store=[IO.File]::ReadAllText($persistPath)|ConvertFrom-Json -AsHashtable
        if($store-isnot[Collections.IDictionary]-or-not$store.Contains('_machinekey')-or-not$store.Contains('_current-profile')-or-not$store.Contains('_profiles')){throw 'InvalidAuxiliaryIdentity'}
        $keyBytes=[Convert]::FromBase64String([string]$store['_machinekey']);if($keyBytes.Length-lt1){throw 'InvalidAuxiliaryIdentity'}
        $current=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$store['_current-profile']))
        if($current-cnotmatch'^profile-[A-Za-z0-9_-]{1,120}$'-or-not$store.Contains($current)){throw 'InvalidAuxiliaryIdentity'}
        $prefs=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$store[$current]))|ConvertFrom-Json -AsHashtable
        $profiles=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$store['_profiles']))|ConvertFrom-Json -AsHashtable
        # ipn.Prefs.Persist is serialized under json:"Config", not "Persist".
        if($prefs-isnot[Collections.IDictionary]-or-not$prefs.Contains('Config')-or$prefs.Config-isnot[Collections.IDictionary]-or-not$prefs.Config.Contains('NodeID')-or-not$prefs.Config.Contains('PrivateNodeKey')-or$prefs.Config.NodeID-cne$a.AuxStableNodeID-or-not$prefs.Config.PrivateNodeKey-or$profiles-isnot[Collections.IDictionary]-or@($profiles.Values|Where-Object{$_.Key-ceq$current-and$_.NodeID-ceq$a.AuxStableNodeID}).Count-ne1){throw 'InvalidAuxiliaryIdentity'}
        $identityChecked=$true
        $statusPath=Join-Path $directory 'status.json';Assert-ProtectedItem $statusPath
        if((Get-Item -LiteralPath $statusPath).Length-gt65536){return $r};$s=[IO.File]::ReadAllText($statusPath)|ConvertFrom-Json -AsHashtable
        if($s.State-in@('IdentityBlocked','IdentityMismatch')){$r.AuxiliaryIdentityNeedsRepair=$true;return $r}
        if($s.SchemaVersion-ne1-or(($Now-(Convert-ManagerPairUtc $s.UpdatedUtc)).TotalSeconds)-gt10-or(($Now-(Convert-ManagerPairUtc $s.UpdatedUtc)).TotalSeconds)-lt-2-or$s.State-cne'NeedsLogin'-or$s.BackendState-cne'NeedsLogin'){return $r}
        $uri=$null
        if($s.AuthURL-is[string]-and$s.AuthURL.Length-le512-and[uri]::TryCreate($s.AuthURL,[UriKind]::Absolute,[ref]$uri)-and$uri.Scheme-ceq'https'-and$uri.DnsSafeHost-ceq'login.tailscale.com'-and$uri.Port-eq443-and-not$uri.UserInfo-and-not$uri.Query-and-not$uri.Fragment-and$uri.AbsolutePath-cmatch'^/a/[A-Za-z0-9]+$'){$r.AuxiliaryLoginRequired=$true;$r.AuxiliaryAuthUrl=$uri.AbsoluteUri}
    }catch{if(-not$identityChecked){$r.AuxiliaryIdentityNeedsRepair=$true}}
    return $r
}
function Publish-ManagerStatus($Devices,$Configuration,[string]$RequestId='', [string]$Result='Ready',[string]$Message='') {
    $aux=if($state-is[Collections.IDictionary]-and$state.Contains('PairAuxStableNodeID')){[string]$state.PairAuxStableNodeID}else{''}
    $peers=@($Devices.Peer.Values|Where-Object{-not$aux-or[string]$_.ID-cne$aux}|ForEach-Object{Convert-DeviceRow $_}|Where-Object{$null-ne$_}|Sort-Object Name)
    $view=Get-ManagerPairView $state $Configuration;$login=Get-ManagerAuxiliaryLogin $state
    $configurationCopy=$Configuration|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json -AsHashtable;$configurationCopy.Applied=[bool]$view.Applied
    $isolation=if(-not$view.Installed){'严格设备隔离尚未安装；当前兼容通道使用整个 Tailscale 服务代理。'}elseif($view.Applied){'严格设备隔离已生效，仅本机主动访问当前目标的TCP/UDP IPv4；不支持ICMP和远端主动连接。'}elseif($view.Reason-ceq'TargetPending'){'目标已保存但尚未验证；目标及测速资源通过部署配置绑定；更新目标后重新应用部署配置。'}elseif($view.Reason-ceq'NativeUnconfirmed'){'严格通道已安装，但原Tailscale恢复状态尚未确认，暂不显示为已应用。'}else{'严格通道已安装，正在等待目标路由和身份验证；暂未显示为已应用。'}
    if($Result-eq'PendingIsolation'-and$view.Applied){$Message='配置已保存；当前目标的严格隔离通道已生效。'}elseif($view.Installed-and$Result-eq'Ready'){$Message=$isolation}
    Write-ProtectedJson (Join-Path $root 'route-manager-status.json') @{
        SchemaVersion=1;RequestId=$RequestId;State=$(if($Result-eq'Ready'-and$view.Installed-and-not$view.Applied){'Waiting'}else{$Result});RequestResult=$(if($Result-eq'PendingIsolation'){'Success'}else{$Result});Message=$Message;UpdatedUtc=[datetimeoffset]::UtcNow.ToString('o');Applied=[bool]$view.Applied;ConfigurationSaved=($Result-eq'PendingIsolation')
        Self=(Convert-DeviceRow $Devices.Self);Peers=$peers;Configuration=$configurationCopy;ActiveConfiguration=$view.ActiveConfiguration
        Capabilities=@{CanConfigure=$true;StrictIsolation=[bool]$view.Installed;LocalInitiatedOnly=$true;ProtocolScope='本机主动TCP/UDP IPv4';ICMP=$false;MeasurementTargetSupported=[bool]$view.MeasurementSupported};StrictIsolationEnabled=[bool]$view.Applied;ProtocolScope='本机主动TCP/UDP IPv4';ICMP=$false
        IsolationMessage=$isolation;AuxiliaryLoginRequired=$login.AuxiliaryLoginRequired;AuxiliaryAuthUrl=$login.AuxiliaryAuthUrl;AuxiliaryIdentityNeedsRepair=$login.AuxiliaryIdentityNeedsRepair
    }
}
function Get-RouteRequestId([byte[]]$Bytes) {
    try {
        $value=[Text.UTF8Encoding]::new($false,$true).GetString($Bytes).TrimStart([char]0xfeff)|ConvertFrom-Json -AsHashtable
        $parsed=[guid]::Empty
        if($value-is[Collections.IDictionary]-and$value.Contains('RequestId')-and$value.RequestId-is[string]-and
            [guid]::TryParse($value.RequestId,[ref]$parsed)-and$parsed-ne[guid]::Empty){return $parsed.ToString('D')}
    }catch{}
    return ''
}
function Publish-RouteConfigurationResult([string]$RequestId,[string]$Result,$ConfigurationSaved,[string]$Message) {
    $parsed=[guid]::Empty
    if(-not[guid]::TryParseExact($RequestId,'D',[ref]$parsed)-or$parsed-eq[guid]::Empty-or$Result-cnotin@('PendingIsolation','Error')){throw 'InvalidConfigurationReceipt'}
    if($null-ne$ConfigurationSaved-and$ConfigurationSaved-isnot[bool]){throw 'InvalidConfigurationReceipt'}
    $receiptConfiguration=$cfg
    if($receiptConfiguration-isnot[Collections.IDictionary]){try{$path=Join-Path $root 'route-settings.json';Assert-ProtectedItem $path;if((Get-Item -LiteralPath $path).Length-le65536){$receiptConfiguration=[IO.File]::ReadAllText($path)|ConvertFrom-Json -AsHashtable}}catch{}}
    $view=Get-ManagerPairView $state $receiptConfiguration
    if($ConfigurationSaved-eq$true-and$view.Applied){$Message='配置已保存；当前目标的严格隔离通道已生效。'}
    Write-ProtectedJson (Join-Path $root 'route-config-result.json') @{
        SchemaVersion=1;Operation='Configure';RequestId=$parsed.ToString('D');State=$Result;RequestResult=$(if($ConfigurationSaved-eq$true){'Success'}else{$Result});Applied=[bool]$view.Applied
        ConfigurationSaved=$ConfigurationSaved;StrictIsolationEnabled=[bool]$view.Applied;ActiveConfiguration=$view.ActiveConfiguration;Message=$Message;UpdatedUtc=[datetimeoffset]::UtcNow.ToString('o')
    }
}
function Invoke-RouteManager {
    $guard=[Threading.Mutex]::new($false,'Global\TailRoute.Manager');$held=$false;$id=''
    $devices=$null;$cfg=$null;$bytes=$null;$trusted=$false;$writeAttempted=$false;$configurationSaved=$false;$result='';$message=''
    try {
        $state=[IO.File]::ReadAllText($statePath)|ConvertFrom-Json -AsHashtable
        if($state.Owner-cne'TailRoute.Isolated.v1'-or$state.RootPath-ine$root-or$state.InstallId-cne'@@INSTALL_ID@@'){throw 'InstallIdentityInvalid'}
        Assert-ProtectedItem $root -RootDirectory;Assert-ProtectedItem $statePath
        foreach($name in @('relay-manager.ps1','relay-usage.ps1')){
            $path=Join-Path $root $name;Assert-ProtectedItem $path
            if((Get-FileHash -LiteralPath $path).Hash-ine(Get-TrustedHash $state $name)){throw 'ManagerIntegrityInvalid'}
        }
        $trusted=$true
        # Read only the verified inbox before device discovery/lock waiting so
        # a valid request nonce can receive an error even when either is busy.
        if($Mode-eq'Configure'){$bytes=Read-SubscriptionInbox;$id=Get-RouteRequestId $bytes}
        try{$held=$guard.WaitOne($(if($Mode-eq'Configure'){15000}else{0}))}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not$held){if($Mode-eq'Configure'){throw 'ManagerBusy'};return}
        $devices=Read-LocalDevices;$cfg=Read-ManagerConfig $devices
        if($Mode-eq'Configure') {
            $request=Convert-RouteRequest $bytes $devices;$id=$request.RequestId
            $cfg=@{SchemaVersion=1;TargetPeerId=$request.TargetPeerId;TargetPeerIp=$request.TargetPeerIp;DailyBudgetBytes=[long]$request.DailyBudgetBytes;MonthlyBudgetBytes=[long]$request.MonthlyBudgetBytes;OptimizeOnEnable=$true;ScanIntervalSeconds=7200;Applied=$false;UpdatedUtc=[datetimeoffset]::UtcNow.ToString('o')}
            $writeAttempted=$true
            Write-ProtectedJson (Join-Path $root 'route-settings.json') $cfg
            $configurationSaved=$true;$result='PendingIsolation';$message='配置已保存；自动测速预算已读取，新目标将在严格隔离通道验证后生效。'
        }
        # Meter sampling must never turn a successful configuration write into
        # a false claim that the old file was retained. Stale status is visible.
        try{if(Get-Command Update-ManagerUsage -ErrorAction SilentlyContinue){Update-ManagerUsage $cfg}}catch{
            $failedUsage=@{SchemaVersion=1;AccountingState='Unavailable';AutomaticProbeAllowed=$false;SafeCode='UsageSamplingUnavailable';UpdatedUtc=[datetimeoffset]::UtcNow.ToString('o');ProviderAccount=$null;ToolMonth=$null;History=@()}
            try{
                $previousUsagePath=Join-Path $root 'usage-status.json'
                if([IO.File]::Exists($previousUsagePath)){
                    Assert-ProtectedItem $previousUsagePath
                    $previousUsage=[IO.File]::ReadAllText($previousUsagePath)|ConvertFrom-Json -AsHashtable
                    foreach($key in @('SubscriptionId','SubscriptionName','SourceHost','Subscriptions')){if($previousUsage.Contains($key)){$failedUsage[$key]=$previousUsage[$key]}}
                }
                Write-ProtectedJson (Join-Path $root 'usage-status.json') $failedUsage
            }catch{}
        }
        if($Mode-ne'Configure'){Publish-ManagerStatus $devices $cfg}
    }catch{
        # Do not log raw requests, command output, provider metadata or exception messages.
        if($Mode-eq'Configure'){
            if($configurationSaved){$result='PendingIsolation';$message='配置已保存；状态更新暂不可用，严格设备隔离尚未生效。'}
            elseif($writeAttempted){$configurationSaved=$null;$result='Error';$message='配置保存结果尚未确认，请刷新设置后重试；严格设备隔离尚未生效。'}
            else{$result='Error';$message='配置未保存，请检查设备是否仍在本机 Tailscale 网络中，或稍后重试；原有配置保留。'}
        }
    }finally{
        # This fixed receipt is never written by periodic Refresh. Publish the
        # terminal response after all potentially slow work, not before usage IO.
        if($Mode-eq'Configure'-and$trusted-and$id-and$result){
            if($held-and$devices-and$cfg-and(-not$writeAttempted-or$configurationSaved-eq$true)){
                try{Publish-ManagerStatus $devices $cfg $id $result $message}catch{}
            }
            try{Publish-RouteConfigurationResult $id $result $configurationSaved $message}catch{}
        }
        if($held){$guard.ReleaseMutex()};$guard.Dispose()
    }
}
Invoke-RouteManager
