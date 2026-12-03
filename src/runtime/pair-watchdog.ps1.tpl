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

$guard=$null;$held=$false
try{
    $guard=[Threading.Mutex]::new($false,'Global\TailRoute.Install')
    try{$held=$guard.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true};if(-not$held){return}
    Assert-NoReparsePath $statePath;$state=[IO.File]::ReadAllText($statePath)|ConvertFrom-Json -AsHashtable
    if($state.Owner-cne'TailRoute.Isolated.v1'-or$state.InstallId-cne'@@INSTALL_ID@@'-or$state.PairStrictInstalled-ne$true){throw 'PairWatchdogInstallInvalid'}
    Assert-ProtectedItem $root -RootDirectory;Assert-ProtectedItem $statePath
    foreach($relative in @('pair-watchdog.ps1','pair-supervisor.ps1','runtime\pwsh.exe')){
        $path=Join-Path $root $relative;Assert-ProtectedItem $path
        if((Get-FileHash -LiteralPath $path).Hash-cne(Get-TrustedHash $state $relative)){throw 'PairWatchdogPayloadInvalid'}
    }
    if([IO.File]::Exists((Join-Path $root 'stop.request'))){return}
    $swPath=Join-Path $root 'switch-state.json';Assert-ProtectedItem $swPath;$sw=[IO.File]::ReadAllText($swPath)|ConvertFrom-Json -AsHashtable
    if($state.Status-cne'Active'-or$sw.State-cne'Enabled'-or$sw.Enabled-ne$true){return}
    $scriptPath=Join-Path $root 'pair-supervisor.ps1';$pwshPath=Join-Path $root 'runtime\pwsh.exe'
    $arguments='-NoLogo -NoProfile -ExecutionPolicy Bypass -NonInteractive -WindowStyle Hidden -File "'+$scriptPath+'" -Mode Run'
    $task=Get-ScheduledTask -TaskName 'TailRoute-Pair-Supervisor' -TaskPath '\';$a=@($task.Actions)
    if($task.Description-cne('TailRoute strict Tailscale pair supervisor; install-id='+$state.InstallId)-or$a.Count-ne1-or$a[0].Execute-ine$pwshPath-or$a[0].Arguments-cne$arguments-or$a[0].WorkingDirectory-ine$root-or$task.Principal.UserId-notin@('SYSTEM','S-1-5-18')-or[string]$task.Principal.RunLevel-ne'Highest'-or[string]$task.Principal.LogonType-ne'ServiceAccount'-or[string]$task.Settings.ExecutionTimeLimit-cne'PT0S'-or[string]$task.Settings.MultipleInstances-ne'IgnoreNew'){throw 'PairWatchdogTaskInvalid'}
    if($task.Settings.Enabled-ne$true){return}
    $pattern='(?i)(?:^|\s)-File\s+"?'+[regex]::Escape($scriptPath)+'"?\s+-Mode\s+Run(?:\s|$)'
    $processes=@(Get-CimInstance Win32_Process -Filter "Name='pwsh.exe'"|Where-Object{$_.ExecutablePath-ieq$pwshPath-and$_.CommandLine-match$pattern})
    if($processes.Count-gt1){throw 'PairWatchdogDuplicateSupervisors'}
    if($processes.Count-eq1){
        $runtimePath=Join-Path $root 'strict-pair-runtime.json';$fresh=$false
        try{
            Assert-ProtectedItem $runtimePath;$runtime=[IO.File]::ReadAllText($runtimePath)|ConvertFrom-Json -DateKind String
            $age=([datetimeoffset]::UtcNow-[datetimeoffset]::Parse([string]$runtime.UpdatedUtc)).TotalSeconds
            $reportedStart=[datetimeoffset]::Parse([string]$runtime.SupervisorStartedUtc)
            $nativeStart=([datetimeoffset]$processes[0].CreationDate).ToUniversalTime()
            $fresh=$runtime.SupervisorPid-eq$processes[0].ProcessId-and[Math]::Abs(($reportedStart.ToUniversalTime()-$nativeStart).TotalMilliseconds)-le2-and$age-ge-2-and$age-le45
        }catch{}
        $started=[datetimeoffset]$processes[0].CreationDate
        if($fresh-or([datetimeoffset]::UtcNow-$started.ToUniversalTime()).TotalSeconds-lt90){return}
        $old=$processes[0];$again=Get-CimInstance Win32_Process -Filter ('ProcessId='+$old.ProcessId) -ErrorAction SilentlyContinue
        if(-not$again-or$again.CreationDate-ne$old.CreationDate-or$again.ExecutablePath-ine$old.ExecutablePath-or$again.CommandLine-cne$old.CommandLine){throw 'PairWatchdogSupervisorChanged'}
        Stop-Process -Id $again.ProcessId -Force
        $deadline=[datetimeoffset]::UtcNow.AddSeconds(8)
        do{Start-Sleep -Milliseconds 200;$task=Get-ScheduledTask -TaskName 'TailRoute-Pair-Supervisor'}while([string]$task.State-eq'Running'-and[datetimeoffset]::UtcNow-lt$deadline)
    }
    if([string]$task.State-ne'Running'){Start-ScheduledTask -InputObject $task}
    Write-ProtectedJson (Join-Path $root 'pair-watchdog-status.json') @{SchemaVersion=1;State='SupervisorRestartRequested';UpdatedUtc=[datetimeoffset]::UtcNow.ToString('o')}
}catch{
    try{Write-ProtectedJson (Join-Path $root 'pair-watchdog-status.json') @{SchemaVersion=1;State='Unavailable';SafeCode='PairWatchdogNeedsAttention';UpdatedUtc=[datetimeoffset]::UtcNow.ToString('o')}}catch{}
}finally{if($held){$guard.ReleaseMutex()};if($guard){$guard.Dispose()}}
