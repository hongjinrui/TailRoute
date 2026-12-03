#Requires -Version 7.0
#Requires -RunAsAdministrator
[CmdletBinding()]
param()
# Fixed SYSTEM task. The only user-controlled input is bounded JSON data in Inbox.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$root='C:\ProgramData\TailRoute'
$inbox='C:\ProgramData\TailRouteInbox'
$requestPath=Join-Path $inbox 'subscription.request.json'
$backendPath=Join-Path $root 'relay-subscription.ps1'
$statePath=Join-Path $root 'install-state.json'
$configPath=Join-Path $root 'config.json'
$settingsPath=Join-Path $root 'worker-settings.json'
$workerPath=Join-Path $root 'relay-worker.ps1'
$corePath=Join-Path $root 'relay-core.exe'
$pwshPath=Join-Path $root 'runtime\pwsh.exe'
$stopPath=Join-Path $root 'stop.request'
$taskName='TailRoute-Isolated-Relay'
$subscriptionTaskName='TailRoute-Relay-Subscription'
$healthUrl='https://derp20b.tailscale.com/derp/probe'
$state=$null;$oldCoreId=0;$apiSecret=$null
$script:stageProcess=$null;$script:stageStarted=$null;$script:stageConfigPath=$null
$script:subscriptionStage='Initial'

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

function Get-OwnTask {
    $task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop
    $actions=@($task.Actions)
    $arguments='-NoLogo -NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -File "'+$workerPath+'"'
    if($task.Description-cne$state.TaskDescription-or$actions.Count-ne1-or$actions[0].Execute-ine$pwshPath-or$actions[0].Arguments-cne$arguments-or
        $actions[0].WorkingDirectory-ine$root-or$task.Principal.UserId-notin@('SYSTEM','S-1-5-18')-or[string]$task.Principal.LogonType-ne'ServiceAccount'){throw 'Unverified worker task'}
    return $task
}

function Get-OwnWorkers {
    $pattern='(?i)(?:^|\s)-File\s+(?:"'+[regex]::Escape($workerPath)+'"|'+[regex]::Escape($workerPath)+')(?:\s|$)'
    foreach($process in @(Get-CimInstance Win32_Process -Filter "Name='pwsh.exe'")){
        if($process.ExecutablePath-ieq$pwshPath-and$process.CommandLine-match$pattern){$process}
    }
}

function Get-VerifiedCore {
    $listeners=@(Get-NetTCPConnection -State Listen -LocalPort @@PROXY_PORT@@,@@API_PORT@@)
    if(@($listeners|Where-Object{$_.LocalAddress-ne'127.0.0.1'}).Count-gt0-or@($listeners.LocalPort|Sort-Object -Unique).Count-ne2){throw 'Private listener guard failed'}
    $owners=@($listeners.OwningProcess|Sort-Object -Unique);if($owners.Count-ne1){throw 'Private listener owners differ'}
    $core=Get-CimInstance Win32_Process -Filter ('ProcessId='+$owners[0])
    $pattern='(?i)(?:^|\s)-f\s+(?:"'+[regex]::Escape($configPath)+'"|'+[regex]::Escape($configPath)+')(?:\s|$)'
    if($null-eq$core-or$core.ExecutablePath-ine$corePath-or$core.CommandLine-notmatch$pattern){throw 'Private core ownership guard failed'}
    if($oldCoreId-ne0-and$core.ProcessId-ne$oldCoreId){throw 'Private core changed during update'}
    return $core
}

function Stop-WorkerGracefully {
    $task=Get-OwnTask;Disable-ScheduledTask -InputObject $task|Out-Null
    Write-ProtectedBytes $stopPath ([byte[]]::new(0))
    $deadline=[datetime]::UtcNow.AddSeconds(20)
    do{if(@(Get-OwnWorkers).Count-eq0){return};Start-Sleep -Milliseconds 250}while([datetime]::UtcNow-lt$deadline)
    throw 'Supervisor did not stop gracefully; private core remains running'
}

function Start-WorkerAndWait {
    Assert-NoReparsePath $stopPath
    if([IO.File]::Exists($stopPath)){[IO.File]::Delete($stopPath)}
    $task=Get-OwnTask;Enable-ScheduledTask -InputObject $task|Out-Null
    $deadline=[datetime]::UtcNow.AddSeconds(30);$nextStart=[datetime]::MinValue
    do{
        $workers=@(Get-OwnWorkers)
        if($workers.Count-eq0-and[datetime]::UtcNow-ge$nextStart){
            $task=Get-OwnTask;if([string]$task.State-ne'Running'){Start-ScheduledTask -TaskName $taskName -TaskPath '\'}
            $nextStart=[datetime]::UtcNow.AddSeconds(3)
        }
        if($workers.Count-eq1){
            try{
                $status=Get-Content -LiteralPath (Join-Path $root 'status.json') -Raw|ConvertFrom-Json -AsHashtable
                $rawTime=$status['UpdatedUtc'];$fresh=[datetimeoffset]::MinValue
                if($rawTime-is[datetimeoffset]){$fresh=$rawTime}elseif($rawTime-is[datetime]){$fresh=[datetimeoffset]$rawTime}else{$fresh=[datetimeoffset]::Parse([string]$rawTime)}
                $core=Get-VerifiedCore
                if($status['State']-eq'Running'-and[int]$status['WorkerPid']-eq[int]$workers[0].ProcessId-and[int]$status['CorePid']-eq[int]$core.ProcessId-and
                    $status['CoreStartedByThisWorker']-eq$true-and$fresh-ge[datetimeoffset]::UtcNow.AddSeconds(-15)){return $status}
            }catch{}
        }
        Start-Sleep -Milliseconds 500
    }while([datetime]::UtcNow-lt$deadline)
    throw 'Replacement worker did not become Running'
}

function Get-TrustedHash($Manifest,[string]$Name) {
    foreach($key in @($Name,$Name.Replace('\','/'))){if($Manifest.SourceHashes.Contains($key)){return [string]$Manifest.SourceHashes[$key]}}
    throw 'Missing trusted source hash'
}
function Assert-SubscriptionInstallation {
    Assert-NoReparsePath $statePath
    $script:state=[IO.File]::ReadAllText($statePath)|ConvertFrom-Json -AsHashtable
    $id=[guid]::Empty
    if($state.Owner-cne'TailRoute.Isolated.v1'-or$state.SchemaVersion-ne1-or
       -not[guid]::TryParse([string]$state.InstallId,[ref]$id)-or$state.RootPath-ine$root-or
       $state.WorkerPath-ine$workerPath-or$state.PowerShellPath-ine$pwshPath-or$state.CorePath-ine$corePath-or
       $state.Status-notin@('Active','Disabled')-or$state.ReadOnlyUserSid-notmatch'^S-1-(?:5-21-(?:[0-9]+-){3}[0-9]+|12-1-(?:[0-9]+-){3}[0-9]+)$') {throw 'Invalid installation'}
    Assert-ProtectedItem $root -RootDirectory
    foreach($path in @($statePath,$configPath,$settingsPath,(Join-Path $root 'runtime'))){Assert-ProtectedItem $path}
    foreach($name in @('relay-worker.ps1','relay-core.exe','relay-subscription.ps1','runtime\pwsh.exe')){
        $path=Join-Path $root $name;Assert-ProtectedItem $path
        if((Get-FileHash -LiteralPath $path).Hash-ine(Get-TrustedHash $state $name)){throw 'Trusted payload changed'}
    }
    $task=Get-ScheduledTask -TaskName $subscriptionTaskName -TaskPath '\' -ErrorAction Stop
    $actions=@($task.Actions|Where-Object{$null-ne$_})
    $expectedArgs='-NoLogo -NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -File "'+$backendPath+'"'
    if($task.Description-cne('TailRoute isolated Tailscale relay subscription; install-id='+$state.InstallId)-or
       $actions.Count-ne1-or$actions[0].Execute-ine$pwshPath-or$actions[0].Arguments-cne$expectedArgs-or
       $actions[0].WorkingDirectory-ine$root-or$task.Principal.UserId-notin@('SYSTEM','S-1-5-18')-or
       [string]$task.Principal.LogonType-ne'ServiceAccount'-or[string]$task.Principal.RunLevel-ne'Highest'){throw 'Invalid subscription task'}
    $null=Get-OwnTask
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
function Convert-SubscriptionRequest([byte[]]$Bytes) {
    if($Bytes.Length-lt1-or$Bytes.Length-gt16384){throw 'Request size rejected'}
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($Bytes).TrimStart([char]0xFEFF)
    $value=$text|ConvertFrom-Json -AsHashtable
    $id=[guid]::Empty;$uri=$null
    if($value-isnot[Collections.IDictionary]-or$value.Count-ne3-or$value.SchemaVersion-ne1-or
       -not[guid]::TryParse([string]$value.RequestId,[ref]$id)-or$id-eq[guid]::Empty-or$value.Url-isnot[string]-or
       $value.Url.Length-lt1-or$value.Url.Length-gt8192-or$value.Url-match'[\x00-\x20\x7f]'-or
       -not[uri]::TryCreate($value.Url,[UriKind]::Absolute,[ref]$uri)-or$uri.Scheme-notin@('http','https')-or
       $uri.UserInfo-or$uri.Fragment-or-not$uri.Host){throw 'Invalid subscription request'}
    return @{SchemaVersion=1;RequestId=$id.ToString('D');Url=$value.Url;SourceHost=$uri.DnsSafeHost}
}
function Write-SubscriptionStatus([string]$Id,[ValidateSet('Validating','Applying','Success','Error')][string]$Value,[int]$Count,[string]$HostName='',[ValidateSet('','NoHealthy','NodeLimit','Busy','RollbackNeedsAttention','Error')][string]$Code='') {
    $messages=@{Validating='正在验证独立加速订阅';Applying='正在保存独立加速订阅';Success='独立加速订阅已保存';Error='订阅更新失败，原配置已保留'}
    $special=@{NoHealthy='暂未验证到可用节点，原订阅保持';NodeLimit='订阅节点超过512个，原订阅保持';Busy='正在优化，请稍后重新保存订阅';RollbackNeedsAttention='恢复未完成，请重试或联系维护者'}
    $message=if($special.ContainsKey($Code)){$special[$Code]}else{$messages[$Value]}
    Write-ProtectedJson (Join-Path $root 'subscription-status.json') @{RequestId=$Id;State=$Value;Message=$message;NodeCount=$Count;UpdatedUtc=[datetimeoffset]::UtcNow.ToString('o');SourceHost=$HostName;SafeCode=$Code;Stage=(Get-SubscriptionStage)}
}
function Get-SubscriptionStage {
    $allowed=@('Initial','InstallGuard','Inbox','Request','Snapshot','ChooseProvider','CreateStage','ValidateStage','CommitLock','Recheck','Commit','Restart')
    if($script:subscriptionStage-cin$allowed){return $script:subscriptionStage};return 'Initial'
}
function Write-SubscriptionDiagnostic([string]$Id,[Management.Automation.ErrorRecord]$Failure) {
    try{
        Assert-ProtectedItem $root -RootDirectory
        $type=$Failure.Exception.GetType().FullName
        if($type-cnotmatch'^[A-Za-z0-9_.+]{1,200}$'){$type='UnclassifiedException'}
        $errorId=[string]$Failure.FullyQualifiedErrorId
        # String throws can put the entire message in ErrorId. Keep identifiers
        # only, never message-shaped data, URLs, paths, arguments or query tokens.
        if($errorId-cnotmatch'^[A-Za-z0-9_.+,]{1,200}$'){$errorId='UnclassifiedError'}
        $frames=@(foreach($line in @(([string]$Failure.ScriptStackTrace)-split'\r?\n')){
            $m=[regex]::Match($line,'^\s*at\s+([^,]+),.*:\s*line\s+(\d+)\s*$')
            if($m.Success){
                $name=$m.Groups[1].Value
                if($name-cnotmatch'^(?:[A-Za-z_][A-Za-z0-9_-]{0,100}|<ScriptBlock>)$'){$name='Unknown'}
                @{Function=$name;Line=[int]$m.Groups[2].Value}
            }
        })
        $frames=@($frames|Select-Object -First 12)
        Write-ProtectedJson (Join-Path $root 'subscription-last-diagnostic.json') @{RequestId=$Id;Stage=(Get-SubscriptionStage);ErrorType=$type;ErrorId=$errorId;Stack=$frames}
    }catch{}
}
function Publish-SubscriptionBusyStatus {
    # This read/status-only path must work before installation validation has
    # populated state/id. It never queries a live core or changes configuration.
    try{
        Assert-NoReparsePath $statePath
        $manifest=[IO.File]::ReadAllText($statePath)|ConvertFrom-Json -AsHashtable
        $installId=[guid]::Empty
        if($manifest.Owner-cne'TailRoute.Isolated.v1'-or$manifest.SchemaVersion-ne1-or$manifest.RootPath-ine$root-or
           $manifest.Status-notin@('Active','Disabled','SwitchNeedsAttention')-or$manifest.ReadOnlyUserSid-notmatch'^S-1-(?:5-21-(?:[0-9]+-){3}[0-9]+|12-1-(?:[0-9]+-){3}[0-9]+)$'-or
           -not[guid]::TryParse([string]$manifest.InstallId,[ref]$installId)){return $false}
        $script:state=$manifest
        Assert-ProtectedItem $root -RootDirectory;Assert-ProtectedItem $statePath
        $bytes=Read-SubscriptionInbox
        $value=[Text.UTF8Encoding]::new($false,$true).GetString($bytes).TrimStart([char]0xFEFF)|ConvertFrom-Json -AsHashtable
        $requestId=[guid]::Empty
        if($value-isnot[Collections.IDictionary]-or$value.SchemaVersion-ne1-or
           -not[guid]::TryParse([string]$value.RequestId,[ref]$requestId)-or$requestId-eq[guid]::Empty){return $false}
        Write-SubscriptionStatus $requestId.ToString('D') Error 0 '' Busy
        return $true
    }catch{return $false}
}
function Copy-JsonValue($Value){return ($Value|ConvertTo-Json -Depth 100 -Compress|ConvertFrom-Json -AsHashtable)}
function New-SubscriptionProvider([string]$Url,[string]$Path,[string]$Prefix) {
    return @{type='http';url=$Url;path=$Path;interval=3600;proxy='DIRECT';'size-limit'=8388608;
        'exclude-type'='direct|reject|reject-drop|pass|dns|select|url-test|fallback|load-balance|relay';
        'health-check'=@{enable=$false;url=$healthUrl;interval=300;timeout=4000;lazy=$true;'expected-status'='200'};
        override=@{'dialer-proxy'='';'interface-name'='';'routing-mark'=0;'additional-prefix'=$Prefix}}
}
function Test-SubscriptionLeaf($Proxy) {
    return $null-ne$Proxy-and$Proxy.name-is[string]-and$Proxy.name.Length-gt0-and$Proxy.name.Length-le200-and
        $Proxy.name-notmatch'[\x00-\x1f\x7f]'-and
        $Proxy.type-notin@('Direct','Reject','RejectDrop','Pass','Dns','Selector','URLTest','Fallback','LoadBalance','Relay','Compatible')
}
function Assert-SubscriptionNodes([object[]]$Nodes,[string]$Prefix,$Providers,[string]$ProviderName) {
    if($Nodes.Count-gt512){throw 'Subscription node limit exceeded'}
    if($Nodes.Count-lt1-or@($Nodes|Where-Object{-not(Test-SubscriptionLeaf $_)-or-not$_.name.StartsWith($Prefix,[StringComparison]::Ordinal)}).Count){throw 'Subscription has invalid leaves'}
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($node in $Nodes){if(-not$names.Add([string]$node.name)){throw 'Duplicate provider node name'}}
    foreach($entry in $Providers.GetEnumerator()){
        if($entry.Key-cne$ProviderName){foreach($node in @($entry.Value.proxies)){if($names.Contains([string]$node.name)){throw 'Provider node name collision'}}}
    }
}
function Select-RetainedProvider($Providers,[string]$Current) {
    if(-not$Current-or$Current-eq'DIRECT'){return ''}
    $matches=@($Providers.GetEnumerator()|Where-Object{@($_.Value.proxies|Where-Object{$_.name-ceq$Current}).Count-gt0}|ForEach-Object{$_.Key})
    if($matches.Count-gt1){throw 'Ambiguous current provider'}
    if($matches.Count-eq1){return [string]$matches[0]};return ''
}
function Select-SubscriptionGateNodes([object[]]$Nodes) {
    $chosen=[Collections.Generic.List[object]]::new();$names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($node in @($Nodes|Where-Object{$_.name-match'香港|\bHK\b|Hong.?Kong'}|Select-Object -First 2)){
        if($names.Add([string]$node.name)){$chosen.Add($node)}
    }
    $slots=8-$chosen.Count
    for($i=0;$i-lt$slots-and$Nodes.Count;$i++){
        $index=if($slots-le1){0}else{[int][math]::Floor($i*($Nodes.Count-1)/($slots-1))}
        if($names.Add([string]$Nodes[$index].name)){$chosen.Add($Nodes[$index])}
    }
    foreach($node in $Nodes){if($chosen.Count-ge8){break};if($names.Add([string]$node.name)){$chosen.Add($node)}}
    return $chosen.ToArray()
}
function Find-SameSubscriptionProvider($Config,[string]$Url,[string]$CurrentProvider) {
    $canonical=([uri]$Url).AbsoluteUri
    $matches=@($Config['proxy-providers'].GetEnumerator()|Where-Object{
        $_.Value.type-eq'http'-and$_.Value.url-and([uri]$_.Value.url).AbsoluteUri-ceq$canonical
    }|ForEach-Object{$_.Key}|Sort-Object)
    if($CurrentProvider-in$matches){return $CurrentProvider}
    if($matches.Count){return [string]$matches[0]};return ''
}
function New-SubscriptionConfig($Original,[string]$NewName,$Provider,[string]$Retained,[string]$Current) {
    $next=Copy-JsonValue $Original;$kept=@{}
    if($Retained){if(-not$next['proxy-providers'].Contains($Retained)){throw 'Retained provider missing'};$kept[$Retained]=$next['proxy-providers'][$Retained]}
    $kept[$NewName]=$Provider;$next['proxy-providers']=$kept
    $group=@($next['proxy-groups']|Where-Object{$_.name-ceq'TS-Relay'})
    if($group.Count-ne1-or$group[0].type-cne'select'){throw 'Invalid managed group'}
    $group[0]['use']=@($kept.Keys|Sort-Object);$group[0]['proxies']=@('DIRECT')
    $static=@($next.proxies|Where-Object{$_.name-ceq$Current})
    if(-not$Retained-and$Current-and$Current-ne'DIRECT'){
        if($static.Count-ne1){throw 'Current route cannot be retained'};$group[0]['proxies']+=@($Current)
    }
    foreach($key in @('filter','exclude-filter','exclude-type')){$group[0].Remove($key)}
    return $next
}
function Assert-PrivateConfig($Config) {
    if($Config.port-ne@@PROXY_PORT@@-or$Config['external-controller']-cne'127.0.0.1:@@API_PORT@@'-or$Config['bind-address']-cne'127.0.0.1'-or
       $Config['allow-lan']-or$Config.tun.enable-or$Config['mixed-port']-or$Config['redir-port']-or$Config['tproxy-port']-or
       $Config['external-controller-pipe']-or$Config['external-controller-unix']-or-not$Config.secret){throw 'Private isolation changed'}
}
function New-ProtectedDirectory([string]$Path) {
    Assert-NoReparsePath $Path
    if(-not(Test-Path -LiteralPath $Path)){
        $null=New-Item -Path $Path -ItemType Directory
        $acl=Get-Acl -LiteralPath $Path;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $Path -AclObject $acl
    }
    Assert-ProtectedItem $Path
}
function Resolve-PrivateProviderCache([string]$Relative) {
    if([IO.Path]::IsPathRooted($Relative)){throw 'Provider cache must be relative'}
    $path=[IO.Path]::GetFullPath((Join-Path $root $Relative))
    if(-not$path.StartsWith((Join-Path $root 'providers')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Unsafe provider cache path'}
    Assert-ProtectedItem $path
    if((Get-Item -LiteralPath $path).Length-gt8388608){throw 'Provider cache too large'}
    return $path
}
function Invoke-SubscriptionApi([int]$Port,[string]$Secret,[string]$Method,[string]$Path,$Body=$null,[int]$Timeout=6) {
    if($Port-lt1-or$Port-gt65535-or-not$Path.StartsWith('/')-or$Path.StartsWith('//')){throw 'Invalid local API'}
    $parameters=@{Uri=('http://127.0.0.1:'+$Port+$Path);Method=$Method;Headers=@{Authorization=('Bearer '+$Secret)};NoProxy=$true;TimeoutSec=$Timeout;ErrorAction='Stop'}
    if($null-ne$Body){$parameters.Body=$Body|ConvertTo-Json -Depth 100 -Compress;$parameters.ContentType='application/json'}
    return Invoke-RestMethod @parameters|ConvertTo-Json -Depth 100 -Compress|ConvertFrom-Json -AsHashtable
}
function Get-AvailableStagePort {
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    try{$listener.Start();return ([Net.IPEndPoint]$listener.LocalEndpoint).Port}finally{$listener.Stop()}
}
function Assert-StageIdentity([int]$Port) {
    if(-not$script:stageProcess-or$script:stageProcess.HasExited-or$script:stageProcess.StartTime-ne$script:stageStarted-or
       $script:stageProcess.MainModule.FileName-ine$corePath){throw 'Validation core identity changed'}
    $listeners=@(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction Stop)
    if($listeners.Count-ne1-or$listeners[0].LocalAddress-ne'127.0.0.1'-or$listeners[0].OwningProcess-ne$script:stageProcess.Id){throw 'Validation API ownership changed'}
}
function Stop-SubscriptionStage {
    if($script:stageProcess){try{
        if(-not$script:stageProcess.HasExited-and$script:stageProcess.StartTime-eq$script:stageStarted-and$script:stageProcess.MainModule.FileName-ieq$corePath){
            $script:stageProcess.Kill($false);[void]$script:stageProcess.WaitForExit(2000)
        }
    }finally{$script:stageProcess.Dispose();$script:stageProcess=$null}}
}
function Test-SubscriptionInStage($Original,$Request,[string]$Folder,[string]$ProviderName,[string]$Prefix) {
    $port=Get-AvailableStagePort;$secret=[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N')
    $providers=@{};$index=0
    foreach($entry in $Original['proxy-providers'].GetEnumerator()){
        $source=Resolve-PrivateProviderCache ([string]$entry.Value.path);$file='old-'+$index+'.yaml';$index++
        Write-ProtectedBytes (Join-Path $Folder $file) ([IO.File]::ReadAllBytes($source))
        $copy=Copy-JsonValue $entry.Value;$copy.type='file';$copy.path='./'+$file;$copy.interval=0
        foreach($key in @('url','header','proxy','payload')){$copy.Remove($key)}
        $copy['health-check']=@{enable=$false;url=$healthUrl;interval=300;lazy=$true}
        $providers[$entry.Key]=$copy
    }
    $newProvider=New-SubscriptionProvider $Request.Url './new.yaml' $Prefix;$providers[$ProviderName]=$newProvider
    $dns=Copy-JsonValue $Original.dns;$dns['listen']=''
    $candidate=@{port=0;'allow-lan'=$false;'bind-address'='127.0.0.1';'external-controller'=('127.0.0.1:'+$port);secret=$secret;
        mode='rule';'log-level'='silent';ipv6=$false;'interface-name'=$Original['interface-name'];tun=@{enable=$false};dns=$dns;
        profile=@{'store-selected'=$false};proxies=@();'proxy-providers'=$providers;
        'proxy-groups'=@(@{name='Subscription-Validation';type='select';proxies=@('DIRECT');use=@($ProviderName)});rules=@('MATCH,DIRECT');'unified-delay'=$true}
    $script:stageConfigPath=Join-Path $Folder 'config.json';Write-ProtectedJson $script:stageConfigPath $candidate
    $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=$corePath;$si.WorkingDirectory=$Folder;$si.UseShellExecute=$false;$si.CreateNoWindow=$true
    $si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
    foreach($arg in @('-d',$Folder,'-f',$script:stageConfigPath)){$si.ArgumentList.Add($arg)}
    foreach($key in @($si.Environment.Keys)){if($key-match'^(?i:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|SAFE_PATHS|CLASH_.*)$'){[void]$si.Environment.Remove($key)}}
    $script:stageProcess=[Diagnostics.Process]::new();$script:stageProcess.StartInfo=$si
    if(-not$script:stageProcess.Start()){throw 'Validation core unavailable'}
    $script:stageStarted=$script:stageProcess.StartTime
    $null=$script:stageProcess.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
    $null=$script:stageProcess.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
    $until=[datetimeoffset]::UtcNow.AddSeconds(35);$snapshot=$null
    do{
        if($script:stageProcess.HasExited){throw 'Validation core exited'}
        try{Assert-StageIdentity $port;$snapshot=Invoke-SubscriptionApi $port $secret GET '/providers/proxies';if($snapshot.providers.Contains($ProviderName)-and@($snapshot.providers[$ProviderName].proxies).Count){break}}catch{}
        Start-Sleep -Milliseconds 250
    }while([datetimeoffset]::UtcNow-lt$until)
    if(-not$snapshot-or-not$snapshot.providers.Contains($ProviderName)){throw 'Subscription validation timed out'}
    $nodes=@($snapshot.providers[$ProviderName].proxies)
    Assert-SubscriptionNodes $nodes $Prefix $snapshot.providers $ProviderName
    $healthy=$false;$healthDeadline=[datetimeoffset]::UtcNow.AddSeconds(70)
    foreach($node in @(Select-SubscriptionGateNodes $nodes)){
        $success=0
        for($round=0;$round-lt2;$round++){
            if([datetimeoffset]::UtcNow-ge$healthDeadline){break}
            try{
                Assert-StageIdentity $port
                $path='/proxies/'+[uri]::EscapeDataString($node.name)+'/delay?timeout=4000&expected=200&url='+[uri]::EscapeDataString($healthUrl)
                $reply=Invoke-SubscriptionApi $port $secret GET $path $null 5
                if($reply.delay-gt0){$success++}
            }catch{break}
        }
        if($success-eq2){$healthy=$true;break}
    }
    if(-not$healthy){throw 'No bounded healthy candidate'}
    $cache=Join-Path $Folder 'new.yaml';Assert-ProtectedItem $cache
    if((Get-Item -LiteralPath $cache).Length-gt8388608){throw 'Downloaded provider too large'}
    return @{NodeCount=$nodes.Count;Providers=$snapshot.providers;CacheBytes=[IO.File]::ReadAllBytes($cache)}
}

function Get-SubscriptionSwitchMode {
    Assert-ProtectedItem (Join-Path $root 'switch-state.json')
    $ui=[IO.File]::ReadAllText((Join-Path $root 'switch-state.json'))|ConvertFrom-Json -AsHashtable
    $task=Get-OwnTask
    if($state.Status-ceq'Active'-and$ui.State-ceq'Enabled'-and$ui.Enabled-eq$true-and$task.Settings.Enabled-eq$true-and
       -not[IO.File]::Exists($stopPath)){return 'On'}
    if($state.Status-ceq'Disabled'-and$ui.State-ceq'Disabled'-and$ui.Enabled-eq$false-and$task.Settings.Enabled-eq$false){return 'Off'}
    throw 'Switch transition or inactive installation'
}
function Get-ProductionSnapshot([string]$Mode) {
    $config=[IO.File]::ReadAllText($configPath)|ConvertFrom-Json -AsHashtable;Assert-PrivateConfig $config
    $current='';$providers=@{}
    if($Mode-eq'On'){
        $null=Get-VerifiedCore
        $snapshot=Invoke-SubscriptionApi @@API_PORT@@ $config.secret GET '/providers/proxies'
        $providers=$snapshot.providers
        $current=[string](Invoke-SubscriptionApi @@API_PORT@@ $config.secret GET '/proxies/TS-Relay').now
        if(-not$current){throw 'Missing current relay selection'}
    }
    return @{Config=$config;Hash=(Get-FileHash -LiteralPath $configPath).Hash;Current=$current;Providers=$providers;Mode=$Mode}
}
function Write-SubscriptionOptimizeRequest {
    $path=Join-Path $root 'optimize.request.json';Assert-NoReparsePath $path
    if(Test-Path -LiteralPath $path){Assert-ProtectedItem $path}
    Write-ProtectedJson $path @{SchemaVersion=1;RequestId=[guid]::NewGuid().ToString('D');RequestedUtc=[datetimeoffset]::UtcNow.ToString('o');Reason='UserEnabled'}
}
function Invoke-SubscriptionBackend {
    $script:subscriptionStage='Initial'
    $install=$null;$held=$false;$benchmark=$null;$benchmarkHeld=$false;$id='';$hostName='';$count=0
    $mode='';$original=$null;$stageFolder=$null;$oldFiles=@{};$oldCache=$null;$cacheExisted=$false
    $providerCachePath=$null;$quiesced=$false;$changed=$false;$manifestChanged=$false;$request=$null;$error=$null
    $optimizationTouched=$false;$optimizationExisted=$false;$optimizationBytes=$null;$optimizationPath=Join-Path $root 'optimize.request.json'
    try{
        $install=[Threading.Mutex]::new($false,'Global\TailRoute.Install')
        try{$held=$install.WaitOne(15000)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not$held){[void](Publish-SubscriptionBusyStatus);return $false}
        $script:subscriptionStage='InstallGuard'
        Assert-SubscriptionInstallation
        $script:subscriptionStage='Inbox'
        $bytes=Read-SubscriptionInbox
        # Preserve a valid correlation ID even when other user data is rejected.
        try{$raw=[Text.UTF8Encoding]::new($false,$true).GetString($bytes).TrimStart([char]0xFEFF)|ConvertFrom-Json -AsHashtable;$g=[guid]::Empty;if([guid]::TryParse([string]$raw.RequestId,[ref]$g)){$id=$g.ToString('D')}}catch{}
        $script:subscriptionStage='Request'
        $request=Convert-SubscriptionRequest $bytes;$id=$request.RequestId;$hostName=$request.SourceHost
        Write-SubscriptionStatus $id Validating 0 $hostName
        $script:subscriptionStage='Snapshot'
        $mode=Get-SubscriptionSwitchMode;$original=Get-ProductionSnapshot $mode
        $script:subscriptionStage='ChooseProvider'
        $retained=Select-RetainedProvider $original.Providers $original.Current
        $same=Find-SameSubscriptionProvider $original.Config $request.Url $retained
        $name=if($same){$same}else{'TS-User-'+([guid]$id).ToString('N')}
        $prefix=''
        if($same){
            $sameDefinition=$original.Config['proxy-providers'][$same]
            if($sameDefinition.Contains('override')-and$null-ne$sameDefinition.override-and$sameDefinition.override.Contains('additional-prefix')){$prefix=[string]$sameDefinition.override['additional-prefix']}
        }else{$prefix='[S'+([guid]::NewGuid().ToString('N').Substring(0,8))+'] '}
        $cacheRelative=if($same){[string]$original.Config['proxy-providers'][$same].path}else{'./providers/user-'+([guid]$id).ToString('N')+'.yaml'}
        if($same){$null=Resolve-PrivateProviderCache $cacheRelative}
        $script:subscriptionStage='CreateStage'
        $stagingRoot=Join-Path $root 'subscription-staging';New-ProtectedDirectory $stagingRoot
        $stageFolder=Join-Path $stagingRoot (([guid]$id).ToString('N')+'-'+[guid]::NewGuid().ToString('N'))
        New-ProtectedDirectory $stageFolder
        $install.ReleaseMutex();$held=$false
        $script:subscriptionStage='ValidateStage'
        $validated=Test-SubscriptionInStage $original.Config $request $stageFolder $name $prefix
        $count=[int]$validated.NodeCount
        Stop-SubscriptionStage
        $script:subscriptionStage='CommitLock'
        try{$held=$install.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not$held){throw 'Another operation is active'}
        $benchmark=[Threading.Mutex]::new($false,'Global\TailRoute.Benchmark')
        try{$benchmarkHeld=$benchmark.WaitOne(0)}catch [Threading.AbandonedMutexException]{$benchmarkHeld=$true}
        if(-not$benchmarkHeld){throw 'Optimization is active'}
        $script:subscriptionStage='Recheck'
        Assert-SubscriptionInstallation
        $latest=Convert-SubscriptionRequest (Read-SubscriptionInbox)
        if($latest.RequestId-cne$id-or$latest.Url-cne$request.Url-or(Get-SubscriptionSwitchMode)-cne$mode){throw 'Request or switch changed'}
        $live=Get-ProductionSnapshot $mode
        if($live.Hash-cne$original.Hash-or$live.Current-cne$original.Current){throw 'Production route changed during validation'}
        $provider=New-SubscriptionProvider $request.Url $cacheRelative $prefix
        $next=New-SubscriptionConfig $original.Config $name $provider $retained $original.Current
        $newMembers=@($validated.Providers[$name].proxies|ForEach-Object{$_.name})
        if($same-and$retained-ceq$same-and$original.Current-notin$newMembers){throw 'Refreshed provider removed current route'}
        $reserved=@($next['proxy-groups']|ForEach-Object{$_.name})+@($next.proxies|ForEach-Object{$_.name})
        if(@($newMembers|Where-Object{$_-in$reserved}).Count){throw 'Node conflicts with a managed name'}
        $providerCachePath=[IO.Path]::GetFullPath((Join-Path $root $cacheRelative))
        if(-not$providerCachePath.StartsWith((Join-Path $root 'providers')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Unsafe destination cache'}
        New-ProtectedDirectory (Join-Path $root 'providers')
        Assert-NoReparsePath $providerCachePath
        $cacheExisted=[IO.File]::Exists($providerCachePath)
        if($cacheExisted){Assert-ProtectedItem $providerCachePath;$oldCache=[IO.File]::ReadAllBytes($providerCachePath)}
        $backupParent=Join-Path $root 'subscription-backups';New-ProtectedDirectory $backupParent
        $backup=Join-Path $backupParent (([guid]$id).ToString('N')+'-'+[guid]::NewGuid().ToString('N'));New-ProtectedDirectory $backup
        foreach($file in @('config.json','install-state.json')){$oldFiles[$file]=[IO.File]::ReadAllBytes((Join-Path $root $file));Write-ProtectedBytes (Join-Path $backup $file) $oldFiles[$file]}
        if($cacheExisted){Write-ProtectedBytes (Join-Path $backup 'provider.original.bin') $oldCache}
        if($mode-eq'On'){
            Assert-NoReparsePath $optimizationPath;$optimizationExisted=[IO.File]::Exists($optimizationPath)
            if($optimizationExisted){Assert-ProtectedItem $optimizationPath;$optimizationBytes=[IO.File]::ReadAllBytes($optimizationPath)}
        }
        $script:subscriptionStage='Commit'
        Write-SubscriptionStatus $id Applying $count $hostName
        if($mode-eq'On'){$oldCoreId=[int](Get-VerifiedCore).ProcessId;$quiesced=$true;Stop-WorkerGracefully}
        # The worker may update its physical interface up to the graceful stop.
        if((Get-FileHash -LiteralPath $configPath).Hash-cne$original.Hash){throw 'Configuration changed before commit'}
        $changed=$true
        Write-ProtectedBytes $providerCachePath $validated.CacheBytes
        Write-ProtectedJson $configPath $next
        if($mode-eq'On'){
            $null=Get-VerifiedCore
            $null=Invoke-SubscriptionApi @@API_PORT@@ $next.secret PUT '/configs?force=true' @{path=$configPath} 12
            $group=Invoke-SubscriptionApi @@API_PORT@@ $next.secret GET '/proxies/TS-Relay'
            if($original.Current-notin$group.all){throw 'Current route disappeared'}
            $null=Invoke-SubscriptionApi @@API_PORT@@ $next.secret PUT '/proxies/TS-Relay' @{name=$original.Current}
            if((Invoke-SubscriptionApi @@API_PORT@@ $next.secret GET '/proxies/TS-Relay').now-cne$original.Current){throw 'Current route selection was not retained'}
        }
        $state.SourceHashes['config.json']=(Get-FileHash -LiteralPath $configPath).Hash
        $relative=$cacheRelative.Replace('\','/').TrimStart('.','/')
        $state.SourceHashes[$relative]=(Get-FileHash -LiteralPath $providerCachePath).Hash
        $state.UpdatedUtc=[datetimeoffset]::UtcNow.ToString('o');$manifestChanged=$true;Write-ProtectedJson $statePath $state
        $script:subscriptionStage='Restart'
        if($mode-eq'On'){$null=Start-WorkerAndWait;$quiesced=$false}
        if($mode-eq'On'){$optimizationTouched=$true;Write-SubscriptionOptimizeRequest}
        Write-SubscriptionStatus $id Success $count $hostName
        return $true
    }catch{
        Write-SubscriptionDiagnostic $id $_
        $error=$_.Exception.Message
        $rollbackOk=$true
        try{
            if($changed){
                if($mode-eq'On'-and-not$quiesced){$quiesced=$true;Stop-WorkerGracefully}
                Write-ProtectedBytes $configPath $oldFiles['config.json']
                if($cacheExisted){Write-ProtectedBytes $providerCachePath $oldCache}
                elseif($providerCachePath-and[IO.File]::Exists($providerCachePath)){Assert-ProtectedItem $providerCachePath;[IO.File]::Delete($providerCachePath)}
                if($mode-eq'On'){
                    $null=Get-VerifiedCore
                    $null=Invoke-SubscriptionApi @@API_PORT@@ $original.Config.secret PUT '/configs?force=true' @{path=$configPath} 12
                    $null=Invoke-SubscriptionApi @@API_PORT@@ $original.Config.secret PUT '/proxies/TS-Relay' @{name=$original.Current}
                }
            }
            if($manifestChanged){Write-ProtectedBytes $statePath $oldFiles['install-state.json']}
            if($optimizationTouched){
                if($optimizationExisted){Write-ProtectedBytes $optimizationPath $optimizationBytes}
                elseif([IO.File]::Exists($optimizationPath)){Assert-ProtectedItem $optimizationPath;[IO.File]::Delete($optimizationPath)}
            }
            if($quiesced){$null=Start-WorkerAndWait;$quiesced=$false}
        }catch{$rollbackOk=$false}
        $code=if(-not$rollbackOk){'RollbackNeedsAttention'}elseif($error-ceq'No bounded healthy candidate'){'NoHealthy'}elseif($error-ceq'Subscription node limit exceeded'){'NodeLimit'}elseif($error-in@('Optimization is active','Another operation is active')){'Busy'}else{'Error'}
        if($id-and$state){try{Write-SubscriptionStatus $id Error $count $hostName $code}catch{}}
        return $false
    }finally{
        Stop-SubscriptionStage
        if($benchmarkHeld){$benchmark.ReleaseMutex()};if($benchmark){$benchmark.Dispose()}
        if($held){$install.ReleaseMutex()};if($install){$install.Dispose()}
    }
}

if([IO.Path]::GetFullPath($PSCommandPath)-ine$backendPath){throw 'Subscription backend must run from protected installation'}
if(-not(Invoke-SubscriptionBackend)){exit 1}
