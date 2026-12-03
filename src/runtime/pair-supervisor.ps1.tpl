#Requires -Version 7.0
#Requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateSet('Run')][string]$Mode='Run')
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

$pwshPath=Join-Path $root 'runtime\pwsh.exe'
$supervisorStarted=[Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().ToString('o')
# Functions below run only in the protected SYSTEM task. No caller data chooses
# a command, URL, executable or path. One enrolled auxiliary identity is reused.
$pairDirectory=Join-Path $root 'pair-node'
$pairExe=Join-Path $pairDirectory 'route-pair-node.exe'
$pairTunModule=Join-Path $root 'pair-tun.ps1'
$pairStatusPath=Join-Path $root 'strict-pair-status.json'
$pairRuntimePath=Join-Path $root 'strict-pair-runtime.json'
$pairTunScriptArgs='-NoLogo -NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -File "'+$pairTunModule+'" -Mode Run'
$script:PairAuxProcess=$null;$script:PairTunProcess=$null;$script:PairProbeClient=$null;$script:PairProbeSession='';$script:PairProofUtc=[datetimeoffset]::MinValue;$script:PairLastError=''
$script:PairAuxRetryUtc=[datetimeoffset]::MinValue;$script:PairTunRetryUtc=[datetimeoffset]::MinValue
$script:PairActivationRetryUtc=[datetimeoffset]::MinValue
function Convert-PairSupervisorUtc($Value){
    if($Value-is[datetimeoffset]){return $Value.ToUniversalTime()}
    if($Value-is[datetime]){return ([datetimeoffset]$Value).ToUniversalTime()}
    return [datetimeoffset]::Parse([string]$Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
}
function Read-PairSupervisorJson([string]$Path,[long]$Limit=262144){
    Assert-ProtectedItem $Path
    if((Get-Item -LiteralPath $Path).Length-gt$Limit){throw 'PairStateTooLarge'}
    return [IO.File]::ReadAllText($Path)|ConvertFrom-Json -AsHashtable
}
function Assert-PairSupervisorPayload([string]$Relative){
    $path=Join-Path $root $Relative;Assert-ProtectedItem $path
    if((Get-FileHash -LiteralPath $path).Hash-cne(Get-TrustedHash $state $Relative)){throw 'PairPayloadChanged'}
}
function Assert-PairSupervisorInstallation {
    Assert-NoReparsePath $statePath
    $script:state=[IO.File]::ReadAllText($statePath)|ConvertFrom-Json -AsHashtable
    if($state.Owner-cne'TailRoute.Isolated.v1'-or$state.InstallId-cne'@@INSTALL_ID@@'-or$state.RootPath-ine$root-or$state.PairStrictInstalled-isnot[bool]-or-not$state.PairStrictInstalled){throw 'PairInstallInvalid'}
    Assert-ProtectedItem $root -RootDirectory;Assert-ProtectedItem $statePath
    foreach($relative in @('pair-supervisor.ps1','pair-tun.ps1','pair-node/route-pair-node.exe','relay-core.exe','wintun.dll','runtime\pwsh.exe')){Assert-PairSupervisorPayload $relative}
    $envFile='C:\ProgramData\Tailscale\tailscaled-env.txt'
    if($state.EnvOriginalExists){if(-not(Test-Path -LiteralPath $envFile)-or(Get-FileHash -LiteralPath $envFile).Hash-cne$state.EnvOriginalSha256){throw 'PairOriginalDaemonProxyNotRestored'}}
    elseif(Test-Path -LiteralPath $envFile){throw 'PairOriginalDaemonProxyNotRestored'}
    if(-not$state.PairNativeDaemonOriginalConfirmed){throw 'PairOriginalDaemonRestartUnconfirmed'}
}
function Get-PairSupervisorDesired {
    # The worker's stop.request is also used during subscription hot reloads.
    # Those must retain the existing pair transport; OFF has a separate gate.
    if([IO.File]::Exists((Join-Path $root 'pair-supervisor.stop.request'))){return $false}
    $sw=Read-PairSupervisorJson (Join-Path $root 'switch-state.json')
    return $sw.Enabled-eq$true-and$sw.State-in@('Enabled','Enabling')
}
function Get-PairNativeProcess([int]$ProcessId){Get-CimInstance Win32_Process -Filter ('ProcessId='+$ProcessId) -ErrorAction SilentlyContinue}
function Test-PairAuxProcess($Process,$Snapshot){
    if(-not$Process-or$Process.ExecutablePath-ine$pairExe-or-not$Process.CommandLine){return $false}
    try{$created=Convert-PairSupervisorUtc $Process.CreationDate;$declared=Convert-PairSupervisorUtc $Snapshot.ProcessStartedUtc}catch{return $false}
    $delta=($declared.ToUniversalTime()-$created.ToUniversalTime()).TotalSeconds
    if($delta-lt-1-or$delta-gt5){return $false}
    return $Process.CommandLine.Contains('--state-dir')-and$Process.CommandLine.Contains($pairDirectory)
}
function Get-PairAuxContext {
    $snapshot=Read-PairSupervisorJson (Join-Path $pairDirectory 'status.json')
    $access=Read-PairSupervisorJson (Join-Path $pairDirectory 'control-access.json')
    $age=([datetimeoffset]::UtcNow-(Convert-PairSupervisorUtc $snapshot.UpdatedUtc)).TotalSeconds
    if($age-lt-5-or$age-gt12-or$access.SchemaVersion-ne1-or$snapshot.SchemaVersion-ne1-or$access.Host-cne'127.0.0.1'-or($access.Port-isnot[int]-and$access.Port-isnot[long])-or$access.Port-lt1-or$access.Port-gt65535-or$access.Secret-cnotmatch'^[a-fA-F0-9]{64}$'-or$access.Pid-ne$snapshot.Pid-or$access.SessionId-cne$snapshot.SessionId-or(Convert-PairSupervisorUtc $access.StartedUtc)-ne(Convert-PairSupervisorUtc $snapshot.ProcessStartedUtc)){throw 'PairAuxiliaryInstanceUnavailable'}
    $process=Get-PairNativeProcess ([int]$snapshot.Pid)
    if(-not(Test-PairAuxProcess $process $snapshot)){throw 'PairAuxiliaryProcessUnverified'}
    $listeners=@(Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort ([int]$access.Port) -State Listen -ErrorAction Stop)
    if($listeners.Count-ne1-or$listeners[0].OwningProcess-ne$snapshot.Pid){throw 'PairControlListenerUnverified'}
    return @{Status=$snapshot;Access=$access;Process=$process}
}
function Invoke-PairAuxControl($Context,[ValidateSet('GET','POST')][string]$Method,[ValidateSet('/status','/ping','/prefer-hkg')][string]$Path){
    $parameters=@{Uri=('http://127.0.0.1:'+$Context.Access.Port+$Path);Method=$Method;Headers=@{Authorization='Bearer '+$Context.Access.Secret};NoProxy=$true;TimeoutSec=6;ErrorAction='Stop'}
    $r=Invoke-RestMethod @parameters
    if($r.Pid-ne$Context.Status.Pid-or$r.SessionId-cne$Context.Status.SessionId-or(Convert-PairSupervisorUtc $r.StartedUtc)-ne(Convert-PairSupervisorUtc $Context.Status.ProcessStartedUtc)){throw 'PairControlInstanceChanged'}
    return $r
}
function Get-PairSupervisorConfiguration {
    $cfg=Read-PairSupervisorJson (Join-Path $root 'route-settings.json')
    # The installation binds one target and its benchmark resource.

    if($cfg.TargetPeerIp-cne'@@TARGET_IP@@'-or$cfg.TargetPeerId-cne$state.PairTargetNodeID){throw 'PairTargetPendingValidation'}
    return $cfg
}
function Ensure-PairAuxiliary($Configuration){
    try{$ctx=Get-PairAuxContext;return $ctx}catch{}
    $existing=@(Get-CimInstance Win32_Process -Filter "Name='route-pair-node.exe'" -ErrorAction Stop|Where-Object{$_.ExecutablePath-ieq$pairExe})
    if($existing.Count){throw 'PairAuxiliaryStartingOrUnverified'}
    if($script:PairAuxProcess-and$script:PairAuxProcess.HasExited){
        try{
            $previous=Read-PairSupervisorJson (Join-Path $pairDirectory 'status.json')
            if($previous.State-eq'IdentityBlocked'){throw 'PairIdentityBlocked'}
        }catch{if($_.Exception.Message-ceq'PairIdentityBlocked'){throw}}
    }
    if([datetimeoffset]::UtcNow-lt$script:PairAuxRetryUtc){throw 'PairAuxiliaryRestartBackoff'}
    Assert-PairSupervisorPayload 'pair-node/route-pair-node.exe'
    $si=[Diagnostics.ProcessStartInfo]::new($pairExe);$si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden;$si.WorkingDirectory=$pairDirectory
    $si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
    foreach($arg in @('--run','--state-dir',$pairDirectory,'--lifetime','0','--target-ip',[string]$Configuration.TargetPeerIp,'--target-node-id',[string]$Configuration.TargetPeerId,'--proxy-port','@@PROXY_PORT@@','--probe-port','@@BENCH_PORT@@','--probe-path','@@BENCH_PATH@@','--hostname','@@AUX_HOSTNAME@@')){$si.ArgumentList.Add($arg)}
    foreach($key in @($si.Environment.Keys)){if($key-match'^(?i:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|TS_AUTHKEY|TS_AUTH_KEY|TS_CLIENT_ID|TS_CLIENT_SECRET)$'){[void]$si.Environment.Remove($key)}}
    $proc=[Diagnostics.Process]::new();$proc.StartInfo=$si
    if(-not$proc.Start()){throw 'PairAuxiliaryStartFailed'}
    $script:PairAuxProcess=$proc
    $script:PairAuxRetryUtc=[datetimeoffset]::UtcNow.AddSeconds(30)
    $script:PairAuxDrain=@($proc.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null),$proc.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null))
    throw 'PairAuxiliaryStarting'
}
function Test-PairAuxHttp($Context){
    $st=$Context.Status;$credentials=Read-PairSupervisorJson (Join-Path $pairDirectory 'local-access.json')
    if($st.SocksAddress-cnotmatch'^127\.0\.0\.1:([1-9][0-9]{0,4})$'-or[int]$Matches[1]-gt65535-or$credentials.Pid-ne$st.Pid-or$credentials.SessionId-cne$st.SessionId){throw 'PairSocksInstanceUnverified'}
    $socksPort=[int]$Matches[1]
    $listeners=@(Get-NetTCPConnection -State Listen -LocalAddress '127.0.0.1' -LocalPort $socksPort)
    if($listeners.Count-ne1-or$listeners[0].OwningProcess-ne$st.Pid){throw 'PairSocksListenerUnverified'}
    if($script:PairProbeSession-cne$st.SessionId){
        if($script:PairProbeClient){$script:PairProbeClient.Dispose()}
        $handler=[Net.Http.HttpClientHandler]::new();$handler.AllowAutoRedirect=$false;$handler.UseCookies=$false;$handler.UseProxy=$true
        $proxy=[Net.WebProxy]::new(('socks5://'+$st.SocksAddress));$proxy.Credentials=[Net.NetworkCredential]::new([string]$credentials.Username,[string]$credentials.Password);$handler.Proxy=$proxy
        $script:PairProbeClient=[Net.Http.HttpClient]::new($handler);$script:PairProbeClient.Timeout=[timespan]::FromSeconds(6);$script:PairProbeSession=$st.SessionId
    }
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Head,'http://@@TARGET_IP@@:@@BENCH_PORT@@@@BENCH_PATH@@');$response=$null
    try{
        if($Context.Access.Contains('ApplicationMeterSchema')-and$Context.Access.ApplicationMeterSchema-eq1){
            if(-not$Context.Access.Contains('ProbeMarker')-or$Context.Access.ProbeMarker-cnotmatch'^[a-f0-9]{64}$'){throw 'PairProbeMarkerUnavailable'}
            $request.Headers.ConnectionClose=$true
            if(-not$request.Headers.TryAddWithoutValidation('X-Route-Probe-Marker',[string]$Context.Access.ProbeMarker)){throw 'PairProbeMarkerUnavailable'}
        }
        $response=$script:PairProbeClient.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if([int]$response.StatusCode-ne200-or$response.Content.Headers.ContentLength-lt100-or$response.Content.Headers.ContentLength-gt2097152){throw 'PairTargetHttpUnconfirmed'}
        $script:PairProofUtc=[datetimeoffset]::UtcNow
        return $true
    }finally{if($response){$response.Dispose()};$request.Dispose()}
}
function Publish-PairReadiness($Context,$Observed){
    if(-not$Observed.IdentityVerified-or$Observed.SelfNodeID-cne$state.PairAuxStableNodeID-or-not$Observed.TargetVerified-or$Observed.TargetIP-cne'@@TARGET_IP@@'-or$Observed.TargetNodeID-cne$state.PairTargetNodeID){throw 'PairBindingUnverified'}
    Write-ProtectedJson (Join-Path $pairDirectory 'readiness.json') @{SchemaVersion=1;Verified=$true;HttpStatus=200;CheckedUtc=$script:PairProofUtc.ToString('o');HelperPid=[int]$Context.Status.Pid;HelperSessionId=$Context.Status.SessionId;TargetIP='@@TARGET_IP@@';TargetNodeID=$state.PairTargetNodeID;NativeDaemonRestored=$true}
}
function Get-PairTunGuardProcesses {
    $pattern='(?i)(?:^|\s)-File\s+"?'+[regex]::Escape($pairTunModule)+'"?\s+-Mode\s+Run(?:\s|$)'
    return @(Get-CimInstance Win32_Process -Filter "Name='pwsh.exe'" -ErrorAction Stop|Where-Object{$_.ExecutablePath-ieq$pwshPath-and$_.CommandLine-match$pattern})
}
function Ensure-PairTunGuard {
    $guards=@(Get-PairTunGuardProcesses)
    if($guards.Count-gt1){throw 'PairDuplicateTunGuards'}
    if($guards.Count-eq1){return [int]$guards[0].ProcessId}
    if([datetimeoffset]::UtcNow-lt$script:PairTunRetryUtc){throw 'PairTunRestartBackoff'}
    Assert-PairSupervisorPayload 'pair-tun.ps1'
    $process=Start-Process -FilePath $pwshPath -ArgumentList $pairTunScriptArgs -WorkingDirectory $root -WindowStyle Hidden -PassThru
    $script:PairTunProcess=$process
    $script:PairTunRetryUtc=[datetimeoffset]::UtcNow.AddSeconds(15)
    return $process.Id
}
function Invoke-PairTunStop {
    Assert-PairSupervisorPayload 'pair-tun.ps1'
    $proc=Start-Process -FilePath $pwshPath -ArgumentList ('-NoLogo -NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -File "'+$pairTunModule+'" -Mode Stop') -WorkingDirectory $root -WindowStyle Hidden -PassThru
    if(-not$proc.WaitForExit(12000)){throw 'PairTunStopPending'}
    if($proc.ExitCode-ne0){throw 'PairTunStopFailed'}
}
function Stop-PairAuxiliary {
    $st=$null;try{$st=Read-PairSupervisorJson (Join-Path $pairDirectory 'status.json')}catch{}
    if(-not$st-or-not(Test-PairAuxProcess (Get-PairNativeProcess ([int]$st.Pid)) $st)){
        # A hung helper may have no fresh status. Kill only this protected
        # executable with the exact owned state directory and unchanged CIM
        # creation time/command; never a stock daemon or arbitrary PID.
        foreach($p in @(Get-CimInstance Win32_Process -Filter "Name='route-pair-node.exe'"|Where-Object{$_.ExecutablePath-ieq$pairExe-and$_.CommandLine.Contains('--state-dir')-and$_.CommandLine.Contains($pairDirectory)})){
            $again=Get-PairNativeProcess ([int]$p.ProcessId)
            if($again-and$again.CreationDate-eq$p.CreationDate-and$again.ExecutablePath-ieq$p.ExecutablePath-and$again.CommandLine-ceq$p.CommandLine){Stop-Process -Id ([int]$p.ProcessId) -Force}
        }
        return
    }
    try{
        $credentials=Read-PairSupervisorJson (Join-Path $pairDirectory 'local-access.json')
        if($st.HttpAddress-cnotmatch'^127\.0\.0\.1:([1-9][0-9]{0,4})$'-or[int]$Matches[1]-gt65535){throw 'PairStopListenerInvalid'}
        $port=[int]$Matches[1];$listeners=@(Get-NetTCPConnection -State Listen -LocalAddress '127.0.0.1' -LocalPort $port)
        if($listeners.Count-ne1-or$listeners[0].OwningProcess-ne$st.Pid){throw 'PairStopListenerInvalid'}
        $auth=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$credentials.Username+':'+[string]$credentials.Password))
        $null=Invoke-WebRequest -Uri ('http://127.0.0.1:'+$port+'/_pair/stop') -Method Post -Headers @{Authorization='Basic '+$auth} -NoProxy -TimeoutSec 3
    }catch{}
    $process=Get-Process -Id ([int]$st.Pid) -ErrorAction SilentlyContinue
    if($process-and-not$process.WaitForExit(4000)){
        $again=Get-PairNativeProcess ([int]$st.Pid)
        if(Test-PairAuxProcess $again $st){Stop-Process -Id ([int]$st.Pid) -Force}
    }
}
function Save-PairSupervisorStatus([string]$Value,$Context=$null,[int]$GuardPid=0,[string]$ErrorCode=''){
    $active=$false;$tunPid=0;$lease=$null
    try{
        $receipt=Read-PairSupervisorJson (Join-Path $root 'pair-tun\receipt.json')
        $route=@(Get-NetRoute -DestinationPrefix '@@TARGET_IP@@/32' -PolicyStore ActiveStore -ErrorAction Stop|Where-Object{$_.InterfaceIndex-eq$receipt.InterfaceIndex-and$_.InterfaceAlias-ceq'PeerRouteOnly'-and$_.NextHop-ceq'0.0.0.0'})
        $active=$route.Count-eq1-and$receipt.State-eq'Active';$tunPid=[int]$receipt.CorePid
        if($route.Count-eq1){$lease=$route[0].ValidLifetime.TotalSeconds}
    }catch{}
    $record=@{SchemaVersion=1;State=$Value;EnabledDesired=$(try{Get-PairSupervisorDesired}catch{$false});RouteInstalled=$active;RouteLeaseRemainingSeconds=$lease;AuxPid=$(if($Context){[int]$Context.Status.Pid}else{0});AuxSessionId=$(if($Context){$Context.Status.SessionId}else{''});AuxStableNodeID=$state.PairAuxStableNodeID;TargetIP='@@TARGET_IP@@';TargetNodeID=$state.PairTargetNodeID;TunGuardPid=$GuardPid;TunCorePid=$tunPid;SupervisorPid=$PID;SupervisorStartedUtc=$supervisorStarted;Scope='LocalInitiatedIPv4TCPUDP';ICMP=$false;NativeDaemonRestored=$true;LastError=$ErrorCode;UpdatedUtc=[datetimeoffset]::UtcNow.ToString('o')}
    Write-ProtectedJson $pairStatusPath $record
    Write-ProtectedJson $pairRuntimePath @{SchemaVersion=1;SupervisorPid=$PID;SupervisorStartedUtc=$supervisorStarted;AuxPid=$record.AuxPid;TunGuardPid=$GuardPid;UpdatedUtc=$record.UpdatedUtc}
}
function Resume-InterruptedPairActivation {
    $now=[datetimeoffset]::UtcNow
    if($now-lt$script:PairActivationRetryUtc){return}
    $sw=Read-PairSupervisorJson (Join-Path $root 'switch-state.json')
    if($sw.State-cne'Enabling'-or$sw.Enabled-isnot[bool]-or-not$sw.Enabled){return}
    $age=($now-(Convert-PairSupervisorUtc $sw.UpdatedUtc)).TotalSeconds
    if($age-lt30-or[IO.File]::Exists((Join-Path $root 'pair-supervisor.stop.request'))){return}
    $pair=Read-PairSupervisorJson $pairStatusPath;$worker=Read-PairSupervisorJson (Join-Path $root 'status.json')
    if($pair.State-cne'Ready'-or$pair.RouteInstalled-ne$true-or($now-(Convert-PairSupervisorUtc $pair.UpdatedUtc)).TotalSeconds-gt10-or$worker.State-cne'Running'-or$worker.AccelerationState-cne'Accelerated'-or$worker.TailscaleRouteConfirmed-ne$true){return}
    $task=Get-ScheduledTask -TaskName 'TailRoute-Isolated-Relay-Enable' -TaskPath '\' -ErrorAction Stop
    $arguments='-NoLogo -NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -File "'+(Join-Path $root 'relay-switch.ps1')+'" -Mode Enable'
    $actions=@($task.Actions)
    if($task.Description-cne('TailRoute isolated Tailscale relay control Enable; install-id='+$state.InstallId)-or$actions.Count-ne1-or$actions[0].Execute-ine$pwshPath-or$actions[0].Arguments-cne$arguments-or$actions[0].WorkingDirectory-ine$root-or$task.Principal.UserId-notin@('SYSTEM','S-1-5-18')-or[string]$task.Principal.RunLevel-cne'Highest'-or[string]$task.Principal.LogonType-cne'ServiceAccount'-or[string]$task.Settings.ExecutionTimeLimit-cne'PT5M'-or[string]$task.Settings.MultipleInstances-cne'IgnoreNew'){throw 'PairActivationTaskUnverified'}
    if(-not$task.Settings.Enabled-or[string]$task.State-ceq'Running'){return}
    Assert-PairSupervisorPayload 'relay-switch.ps1'
    $script:PairActivationRetryUtc=$now.AddSeconds(30)
    Start-ScheduledTask -InputObject $task
}
function Invoke-PairSupervisor {
    $guard=[Threading.Mutex]::new($false,'Global\TailRoute.PairSupervisor');$held=$false;$nextProof=[datetimeoffset]::MinValue;$nextIntegrity=[datetimeoffset]::MinValue;$auxUnresponsiveSince=[datetimeoffset]::MinValue
    try{
        try{$held=$guard.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true};if(-not$held){return}
        Assert-PairSupervisorInstallation
        while(Get-PairSupervisorDesired){
            $context=$null;$guardPid=0
            try{
                if([datetimeoffset]::UtcNow-ge$nextIntegrity){Assert-PairSupervisorInstallation;$nextIntegrity=[datetimeoffset]::UtcNow.AddSeconds(30)}
                $cfg=Get-PairSupervisorConfiguration;$context=Ensure-PairAuxiliary $cfg
                $observed=Invoke-PairAuxControl $context GET '/status'
                $auxUnresponsiveSince=[datetimeoffset]::MinValue
                if(-not$observed.IdentityVerified-or$observed.SelfNodeID-cne$state.PairAuxStableNodeID){throw 'PairIdentityBlocked'}
                if($observed.SelfOnline-ne$true-or-not$observed.TargetVerified-or$observed.SelfRelay-cne'hkg'-or$observed.TargetRelay-cne'hkg'){throw 'PairAuxiliaryNotConnected'}
                if($context.Status.SessionId-cne$script:PairProbeSession-or[datetimeoffset]::UtcNow-ge$nextProof){
                    $null=Test-PairAuxHttp $context;$nextProof=[datetimeoffset]::UtcNow.AddSeconds(20)
                }
                Publish-PairReadiness $context $observed
                $guardPid=Ensure-PairTunGuard
                Save-PairSupervisorStatus 'Ready' $context $guardPid
                # Power loss may leave Enabling persisted after its one-shot
                # task vanished. Resume that existing intent through the same
                # verified task; an OFF switch never reaches this path.
                try{Resume-InterruptedPairActivation}catch{}
            }catch{
                $code=$_.Exception.Message;if($code-cnotmatch'^Pair[A-Za-z]{1,80}$'){$code='PairConnectionPending'}
                Save-PairSupervisorStatus 'Waiting' $context $guardPid $code
                if($code-in@('PairAuxiliaryStartingOrUnverified','PairAuxiliaryInstanceUnavailable','PairControlInstanceChanged','PairConnectionPending')){
                    if($auxUnresponsiveSince-eq[datetimeoffset]::MinValue){$auxUnresponsiveSince=[datetimeoffset]::UtcNow}
                    if(([datetimeoffset]::UtcNow-$auxUnresponsiveSince).TotalSeconds-ge30){
                        try{
                            Invoke-PairTunStop
                            $owned=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop|Where-Object{$_.DestinationPrefix-ceq'@@TARGET_IP@@/32'-and$_.InterfaceAlias-ceq'PeerRouteOnly'})
                            if($owned.Count){throw 'PairRouteRemovalUnconfirmed'}
                            Stop-PairAuxiliary
                            $auxUnresponsiveSince=[datetimeoffset]::MinValue
                            $script:PairAuxRetryUtc=[datetimeoffset]::UtcNow.AddSeconds(5)
                        }catch{}
                    }
                }
                # Never fabricate a fresh readiness time on failure. The TUN
                # guard and finite route lease independently fall back.
            }
            Start-Sleep -Seconds 2
        }
    }finally{
        if($held){
            $routeGone=$false;$deadline=[datetimeoffset]::UtcNow.AddSeconds(35)
            do{
                try{Invoke-PairTunStop}catch{}
                try{$routeGone=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop|Where-Object{$_.DestinationPrefix-ceq'@@TARGET_IP@@/32'-and$_.InterfaceAlias-ceq'PeerRouteOnly'}).Count-eq0}catch{$routeGone=$false}
                if(-not$routeGone){Start-Sleep -Seconds 1}
            }while(-not$routeGone-and[datetimeoffset]::UtcNow-lt$deadline)
            if($routeGone){try{Stop-PairAuxiliary}catch{};try{Save-PairSupervisorStatus 'Stopped'}catch{}}
            else{try{Save-PairSupervisorStatus 'StopPending' $null 0 'PairRouteRemovalUnconfirmed'}catch{}}
            $guard.ReleaseMutex()
        }
        $guard.Dispose();if($script:PairProbeClient){$script:PairProbeClient.Dispose()}
    }
}
Invoke-PairSupervisor
