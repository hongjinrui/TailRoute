#Requires -Version 7.0
[CmdletBinding()]
param([ValidateSet('None','Start','Stop','Guard','Run','Status')][string]$Mode='None')

# Only the selected peer /32 is leased. Original Tailscale/default/DNS routes
# are never edited. The owner of a protected supervisor must refresh the HTTP
# readiness receipt; a caller-supplied boolean is deliberately insufficient.
$script:PairTunRoot='C:\ProgramData\TailRoute'
$script:PairTunModulePath=$PSCommandPath

function Convert-PairTunUtc($Value){
    if($Value-is[datetimeoffset]){return $Value.ToUniversalTime()}
    if($Value-is[datetime]){return ([datetimeoffset]$Value).ToUniversalTime()}
    $v=[datetimeoffset]::MinValue
    if(-not[datetimeoffset]::TryParse([string]$Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind,[ref]$v)){throw 'PairInvalidTimestamp'}
    return $v.ToUniversalTime()
}
function Get-PairTunPaths {
    $r=$script:PairTunRoot;$d=Join-Path $r 'pair-tun';$h=Join-Path $r 'pair-node'
    return @{Root=$r;Directory=$d;HelperDirectory=$h;Manifest=(Join-Path $r 'install-state.json');Settings=(Join-Path $r 'route-settings.json');Switch=(Join-Path $r 'switch-state.json');Stop=(Join-Path $r 'pair-tun.stop.request');Core=(Join-Path $r 'relay-core.exe');Wintun=(Join-Path $r 'wintun.dll');Helper=(Join-Path $h 'route-pair-node.exe');HelperStatus=(Join-Path $h 'status.json');Access=(Join-Path $h 'local-access.json');Anchor=(Join-Path $h 'identity-anchor.json');Readiness=(Join-Path $h 'readiness.json');Config=(Join-Path $d 'config.json');Receipt=(Join-Path $d 'receipt.json');Status=(Join-Path $r 'pair-tun-status.json')}
}
function Assert-PairTunNoReparse([string]$Path){
    $p=[IO.Path]::GetFullPath($Path)
    while($p){if((Test-Path -LiteralPath $p)-and((Get-Item -LiteralPath $p -Force).Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'PairReparsePath'};$parent=[IO.Directory]::GetParent($p);if(-not$parent){break};$p=$parent.FullName}
}
function Assert-PairTunProtected([string]$Path,[string]$UserSid,[switch]$RootDirectory){
    Assert-PairTunNoReparse $Path;$acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value-notin@('S-1-5-18','S-1-5-32-544')){throw 'PairOwnerInvalid'}
    if($RootDirectory-and-not$acl.AreAccessRulesProtected){throw 'PairRootAclInvalid'}
    $mask=[long]([Security.AccessControl.FileSystemRights]::ReadAndExecute-bor[Security.AccessControl.FileSystemRights]::Synchronize)
    foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($ace.AccessControlType-ne'Allow'-or$ace.IdentityReference.Value-in@('S-1-5-18','S-1-5-32-544')){continue}
        if($ace.IdentityReference.Value-cne$UserSid-or([long]$ace.FileSystemRights-band(-bnot$mask))-ne0){throw 'PairWritablePayload'}
    }
}
function Read-PairTunJson([string]$Path,[string]$UserSid){
    Assert-PairTunProtected $Path $UserSid
    if((Get-Item -LiteralPath $Path).Length-gt262144){throw 'PairStateTooLarge'}
    $v=[IO.File]::ReadAllText($Path)|ConvertFrom-Json -AsHashtable -ErrorAction Stop
    if($v-isnot[Collections.IDictionary]){throw 'PairInvalidState'};return $v
}
function Write-PairTunJson([string]$Path,$Value){
    Assert-PairTunNoReparse $Path;$temp=$Path+'.tmp-'+[guid]::NewGuid().ToString('N')
    try{[IO.File]::WriteAllText($temp,($Value|ConvertTo-Json -Depth 20 -Compress),[Text.UTF8Encoding]::new($false));if([IO.File]::Exists($Path)){[IO.File]::Replace($temp,$Path,[NullString]::Value)}else{[IO.File]::Move($temp,$Path)}}finally{if([IO.File]::Exists($temp)){[IO.File]::Delete($temp)}}
}
function Assert-PairTunInstallation {
    $p=Get-PairTunPaths
    if($p.Root-ine'C:\ProgramData\TailRoute'){throw 'PairRootInvalid'}
    Assert-PairTunNoReparse $p.Manifest
    $m=[IO.File]::ReadAllText($p.Manifest)|ConvertFrom-Json -AsHashtable
    $g=[guid]::Empty
    if($m.Owner-cne'TailRoute.Isolated.v1'-or$m.SchemaVersion-ne1-or$m.RootPath-ine$p.Root-or-not[guid]::TryParse([string]$m.InstallId,[ref]$g)-or$m.ReadOnlyUserSid-cnotmatch'^S-1-(?:5-21-(?:[0-9]+-){3}[0-9]+|12-1-(?:[0-9]+-){3}[0-9]+)$'){throw 'PairInstallIdentityInvalid'}
    Assert-PairTunProtected $p.Root $m.ReadOnlyUserSid -RootDirectory;Assert-PairTunProtected $p.Manifest $m.ReadOnlyUserSid
    $files=@{'pair-tun.ps1'=(Join-Path $p.Root 'pair-tun.ps1');'relay-core.exe'=$p.Core;'wintun.dll'=$p.Wintun;'pair-node/route-pair-node.exe'=$p.Helper}
    if($script:PairTunModulePath-ine$files['pair-tun.ps1']){throw 'PairModuleLocationInvalid'}
    foreach($key in $files.Keys){Assert-PairTunProtected $files[$key] $m.ReadOnlyUserSid;if(-not$m.SourceHashes.Contains($key)-or$m.SourceHashes[$key]-cnotmatch'^[A-F0-9]{64}$'-or(Get-FileHash -LiteralPath $files[$key]).Hash-cne$m.SourceHashes[$key]){throw 'PairPayloadHashInvalid'}}
    $sig=Get-AuthenticodeSignature -LiteralPath $p.Wintun
    if($sig.Status-ne'Valid'-or-not$sig.SignerCertificate-or$sig.SignerCertificate.Subject-notmatch'(?i)WireGuard'){throw 'PairWintunSignatureInvalid'}
    return @{Paths=$p;Manifest=$m}
}
function Enter-PairTunMutex {
    $m=[Threading.Mutex]::new($false,'Global\TailRoute.PairTun');$held=$false
    try{try{$held=$m.WaitOne(2000)}catch [Threading.AbandonedMutexException]{$held=$true};if(-not$held){throw 'PairBusy'};return $m}catch{$m.Dispose();throw}
}
function Get-PairTunProcess([int]$ProcessId){return Get-CimInstance Win32_Process -Filter ('ProcessId='+$ProcessId) -ErrorAction Stop}
function Test-PairTunCoreCommand($Process,$Paths){
    $pattern='^\s*(?:"'+[regex]::Escape($Paths.Core)+'"|'+[regex]::Escape($Paths.Core)+')\s+-d\s+(?:"'+[regex]::Escape($Paths.Directory)+'"|'+[regex]::Escape($Paths.Directory)+')\s+-f\s+(?:"'+[regex]::Escape($Paths.Config)+'"|'+[regex]::Escape($Paths.Config)+')\s*$'
    return $null-ne$Process-and[regex]::IsMatch([string]$Process.CommandLine,$pattern,[Text.RegularExpressions.RegexOptions]::IgnoreCase)
}
function Protect-PairTunPrivateDirectory([string]$Path){
    Assert-PairTunNoReparse $Path
    $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
    $admin=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544');$acl.SetOwner($admin)
    foreach($sid in @('S-1-5-18','S-1-5-32-544')){
        $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow);$acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
}
function Test-PairTunProcessIdentity($Process,[string]$Path,$CreatedUtc,[string]$CommandHash=''){
    if(-not$Process-or$Process.ExecutablePath-ine$Path){return $false}
    # CIM creation timestamps lose sub-microsecond precision. Final termination
    # separately compares the precise Process.StartTime captured at creation.
    try{if([Math]::Abs(((Convert-PairTunUtc $Process.CreationDate)-(Convert-PairTunUtc $CreatedUtc)).TotalMilliseconds)-gt2){return $false}}catch{return $false}
    if($CommandHash){$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes([string]$Process.CommandLine)));if($hash-cne$CommandHash){return $false}}
    return $true
}
function Get-PairTunLoopbackPort([string]$Address){
    if($Address-cnotmatch'^127\.0\.0\.1:([1-9][0-9]{0,4})$'){throw 'PairLoopbackAddressInvalid'};$port=[int]$Matches[1];if($port-gt65535){throw 'PairLoopbackAddressInvalid'};return $port
}
function Assert-PairTunOriginalEnvironment($Installation){
    $m=$Installation.Manifest;$path='C:\ProgramData\Tailscale\tailscaled-env.txt'
    if($m.EnvOriginalExists){if(-not[IO.File]::Exists($path)-or(Get-FileHash -LiteralPath $path).Hash-cne$m.EnvOriginalSha256){throw 'PairOriginalEnvironmentNotRestored'}}
    elseif([IO.File]::Exists($path)){throw 'PairOriginalEnvironmentNotRestored'}
    # The supervisor must separately confirm a successful original-daemon
    # restart. Disk equality alone does not prove it re-read its environment.
}
function Get-PairTunReadyContext($Installation,[int]$MaximumProofAgeSeconds=35){
    $p=$Installation.Paths;$sid=$Installation.Manifest.ReadOnlyUserSid
    if(-not$Installation.Manifest.Contains('PairStrictInstalled')-or$Installation.Manifest.PairStrictInstalled-isnot[bool]-or-not$Installation.Manifest.PairStrictInstalled){throw 'PairStrictNotInstalled'}
    if(-not$Installation.Manifest.Contains('PairNativeDaemonOriginalConfirmed')-or$Installation.Manifest.PairNativeDaemonOriginalConfirmed-isnot[bool]-or-not$Installation.Manifest.PairNativeDaemonOriginalConfirmed){throw 'PairNativeDaemonNotConfirmed'}
    if([IO.File]::Exists($p.Stop)){throw 'PairStopRequested'}
    $sw=Read-PairTunJson $p.Switch $sid;if($sw.Enabled-isnot[bool]-or-not$sw.Enabled-or$sw.State-notin@('Enabled','Enabling')){throw 'PairSwitchDisabled'}
    Assert-PairTunOriginalEnvironment $Installation
    $cfg=Read-PairTunJson $p.Settings $sid;$st=Read-PairTunJson $p.HelperStatus $sid;$access=Read-PairTunJson $p.Access $sid;$proof=Read-PairTunJson $p.Readiness $sid
    $anchor=Read-PairTunJson $p.Anchor $sid
    if(-not$Installation.Manifest.Contains('PairAuxStableNodeID')-or$anchor.SchemaVersion-ne1-or$anchor.AuxStableNodeID-cne$Installation.Manifest.PairAuxStableNodeID-or-not$Installation.Manifest.PairAuxStableNodeID-or-not$Installation.Manifest.Contains('PairTargetNodeID')-or$cfg.TargetPeerId-cne$Installation.Manifest.PairTargetNodeID){throw 'PairPinnedIdentityChanged'}
    $ip=$null;$guid=[guid]::Empty
    if(-not[Net.IPAddress]::TryParse([string]$cfg.TargetPeerIp,[ref]$ip)-or$ip.AddressFamily-ne[Net.Sockets.AddressFamily]::InterNetwork-or-not(Test-PairTunIPv4InPrefix $cfg.TargetPeerIp '100.64.0.0/10')-or$cfg.TargetPeerId-isnot[string]-or$cfg.TargetPeerId.Length-lt1-or$cfg.TargetPeerId.Length-gt128){throw 'PairTargetInvalid'}
    $now=[datetimeoffset]::UtcNow;$age=($now-(Convert-PairTunUtc $st.UpdatedUtc)).TotalSeconds
    if($st.SchemaVersion-ne1-or$st.State-cne'Running'-or$st.BackendState-cne'Running'-or$st.TargetVerified-isnot[bool]-or-not$st.TargetVerified-or$st.IdentityVerified-isnot[bool]-or-not$st.IdentityVerified-or$st.Target-cne$cfg.TargetPeerIp-or$st.TargetNodeID-cne$cfg.TargetPeerId-or$age-lt-2-or$age-gt8-or-not[guid]::TryParse([string]$st.SessionId,[ref]$guid)){throw 'PairHelperNotReady'}
    $process=Get-PairTunProcess ([int]$st.Pid)
    if(-not$process-or$process.ExecutablePath-ine$p.Helper-or[Math]::Abs(((Convert-PairTunUtc $process.CreationDate)-(Convert-PairTunUtc $st.ProcessStartedUtc)).TotalMilliseconds)-gt2){throw 'PairHelperIdentityInvalid'}
    $stateArg='(?:^|\s)-{1,2}state-dir(?:=|\s+)"?'+[regex]::Escape($p.HelperDirectory)+'"?(?=\s|$)'
    if($process.CommandLine-notmatch$stateArg){throw 'PairHelperCommandInvalid'}
    $socksPort=Get-PairTunLoopbackPort $st.SocksAddress
    $listeners=@(Get-NetTCPConnection -State Listen -LocalPort $socksPort -ErrorAction Stop)
    if($listeners.Count-ne1-or$listeners[0].LocalAddress-cne'127.0.0.1'-or$listeners[0].OwningProcess-ne[uint32]$st.Pid){throw 'PairSocksOwnerInvalid'}
    if($access.Username-cne'pair'-or$access.Password-isnot[string]-or$access.Password-cnotmatch'^[A-Fa-f0-9]{64}$'){throw 'PairSocksCredentialsInvalid'}
    $proofAge=($now-(Convert-PairTunUtc $proof.CheckedUtc)).TotalSeconds
    if($proof.SchemaVersion-ne1-or$proof.Verified-isnot[bool]-or-not$proof.Verified-or$proof.HttpStatus-ne200-or$proof.HelperSessionId-cne$st.SessionId-or$proof.HelperPid-ne$st.Pid-or$proof.TargetIP-cne$cfg.TargetPeerIp-or$proof.TargetNodeID-cne$cfg.TargetPeerId-or$proofAge-lt-2-or$proofAge-gt$MaximumProofAgeSeconds){throw 'PairReadinessExpired'}
    return @{TargetIP=$cfg.TargetPeerIp;TargetNodeID=$cfg.TargetPeerId;HelperPid=[int]$st.Pid;HelperCreatedUtc=(Convert-PairTunUtc $st.ProcessStartedUtc).ToString('o');HelperSessionId=$st.SessionId;SocksPort=$socksPort;Username=$access.Username;Password=$access.Password}
}
function Test-PairTunIPv4InPrefix([string]$Address,[string]$Prefix){
    try{$parts=$Prefix.Split('/');if($parts.Count-ne2){return $false};$bits=[int]$parts[1];if($bits-lt0-or$bits-gt32){return $false};$a=[Net.IPAddress]::Parse($Address).GetAddressBytes();$b=[Net.IPAddress]::Parse($parts[0]).GetAddressBytes();if($a.Length-ne4-or$b.Length-ne4){return $false};$av=0L;$bv=0L;for($i=0;$i-lt4;$i++){$av=($av-shl8)-bor$a[$i];$bv=($bv-shl8)-bor$b[$i]};if($bits-eq0){return $true};return ($av-shr(32-$bits))-eq($bv-shr(32-$bits))}catch{return $false}
}
function Get-PairTunAdapter {return @(Get-NetAdapter -IncludeHidden -ErrorAction Stop|Where-Object{$_.Name-ceq'PeerRouteOnly'})}
function Test-PairTunAdapterIdentity($Adapter,$Receipt){return $null-ne$Adapter-and$Adapter.Name-ceq'PeerRouteOnly'-and[int]$Adapter.ifIndex-eq[int]$Receipt.InterfaceIndex-and([guid]$Adapter.InterfaceGuid).ToString('D')-ceq([guid]$Receipt.InterfaceGuid).ToString('D')}
function Get-PairTunTargetRoutes([string]$TargetIP){return @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop|Where-Object{$_.DestinationPrefix-ceq($TargetIP+'/32')})}
function Get-PairTunRouteKey($Route){return '{0}|{1}|{2}|{3}|{4}'-f$Route.DestinationPrefix,$Route.InterfaceIndex,$Route.NextHop,$Route.RouteMetric,$Route.Protocol}
function Get-PairTunOriginalBaseline([string]$TargetIP){
    $routes=@(Get-PairTunTargetRoutes $TargetIP|Where-Object{$_.InterfaceAlias-cne'PeerRouteOnly'})
    $ts=@($routes|Where-Object{$_.InterfaceAlias-ceq'Tailscale'-and$_.RouteMetric-eq0-and$_.NextHop-ceq'0.0.0.0'})
    if($ts.Count-ne1){throw 'PairOriginalRouteMissing'}
    $iface=@(Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $ts[0].InterfaceIndex -ErrorAction Stop)
    if($iface.Count-ne1-or$iface[0].InterfaceMetric-ne@@NATIVE_METRIC@@){throw 'PairOriginalMetricUnexpected'}
    return @{Keys=@($routes|ForEach-Object{Get-PairTunRouteKey $_}|Sort-Object);OriginalIndex=[int]$ts[0].InterfaceIndex;OriginalMetric=[int]$iface[0].InterfaceMetric}
}
function Assert-PairTunBaseline($Receipt){
    $live=Get-PairTunOriginalBaseline $Receipt.TargetIP
    if($live.OriginalIndex-ne$Receipt.Baseline.OriginalIndex-or$live.OriginalMetric-ne$Receipt.Baseline.OriginalMetric-or($live.Keys|ConvertTo-Json -Compress)-cne($Receipt.Baseline.Keys|ConvertTo-Json -Compress)){throw 'PairOriginalRouteChanged'}
}
function Assert-PairTunAddressAvailable([int]$OwnedIndex=0){
    foreach($a in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop)){if($a.InterfaceIndex-ne$OwnedIndex-and(Test-PairTunIPv4InPrefix $a.IPAddress '198.19.247.0/30')){throw 'PairTunAddressCollision'}}
    foreach($r in @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop)){
        if($r.InterfaceIndex-eq$OwnedIndex-or$r.DestinationPrefix-ceq'0.0.0.0/0'){continue}
        if((Test-PairTunIPv4InPrefix '198.19.247.0' $r.DestinationPrefix)-or(Test-PairTunIPv4InPrefix $r.DestinationPrefix.Split('/')[0] '198.19.247.0/30')){throw 'PairTunRouteCollision'}
    }
}
function New-PairTunConfiguration($Context){
    return @{mode='rule';'log-level'='silent';ipv6=$false;'allow-lan'=$false;'bind-address'='127.0.0.1';port=0;'socks-port'=0;'mixed-port'=0;'redir-port'=0;'tproxy-port'=0;'external-controller'='';'external-controller-pipe'='';'external-controller-unix'='';'geo-auto-update'=$false;'find-process-mode'='off';profile=@{'store-selected'=$false;'store-fake-ip'=$false};sniffer=@{enable=$false};dns=@{enable=$false;listen='';'fake-ip-range'='198.19.247.1/30';'dns-hijack'=@();nameserver=@();'use-hosts'=$false;'use-system-hosts'=$false};tun=@{enable=$true;device='PeerRouteOnly';stack='gvisor';mtu=1280;'auto-route'=$false;'auto-detect-interface'=$false;'auto-redirect'=$false;'strict-route'=$false;'dns-hijack'=@();'route-address'=@();'inet6-address'=@();'disable-icmp-forwarding'=$true};proxies=@(@{name='SelectedPeerOnly';type='socks5';server='127.0.0.1';port=[int]$Context.SocksPort;username=$Context.Username;password=$Context.Password;udp=$true});rules=@(('IP-CIDR,'+$Context.TargetIP+'/32,SelectedPeerOnly,no-resolve'),'MATCH,REJECT')}
}
function Read-PairTunReceipt($Installation){
    $p=$Installation.Paths;if(-not[IO.File]::Exists($p.Receipt)){return $null};$r=Read-PairTunJson $p.Receipt $Installation.Manifest.ReadOnlyUserSid
    $g=[guid]::Empty
    if($r.SchemaVersion-ne1-or$r.Owner-cne'TailRoute.PeerTun.v1'-or$r.InstallId-cne$Installation.Manifest.InstallId-or$r.AdapterName-cne'PeerRouteOnly'-or$r.CorePath-ine$p.Core-or$r.ConfigPath-ine$p.Config-or$r.TargetPrefix-cne($r.TargetIP+'/32')-or-not[guid]::TryParse([string]$r.SessionId,[ref]$g)){throw 'PairReceiptInvalid'}
    return $r
}
function Get-PairTunOwnedRoutes($Receipt){
    $all=@(Get-PairTunTargetRoutes $Receipt.TargetIP|Where-Object{$_.InterfaceIndex-eq$Receipt.InterfaceIndex})
    foreach($r in $all){if($r.DestinationPrefix-cne$Receipt.TargetPrefix-or$r.NextHop-cne'0.0.0.0'-or$r.RouteMetric-ne0-or$r.InterfaceAlias-cne'PeerRouteOnly'-or[string]$r.Protocol-cne'NetMgmt'){throw 'PairOwnRouteConflict'}}
    if($all.Count-gt1){throw 'PairOwnRouteConflict'};return $all
}
function Assert-PairTunLeaseReadback($Route){
    foreach($field in @('ValidLifetime','PreferredLifetime')){if($null-eq$Route.$field-or$Route.$field.TotalSeconds-le0-or$Route.$field.TotalSeconds-gt31){throw 'PairLeaseNotFinite'}}
    if($Route.PSObject.Properties['Immortal']-and$Route.Immortal){throw 'PairLeaseImmortal'}
}
function Save-PairTunStatus($Installation,[string]$State,[string]$Code=''){
    Write-PairTunJson $Installation.Paths.Status @{SchemaVersion=1;State=$State;SafeCode=$Code;UpdatedUtc=[datetimeoffset]::UtcNow.ToString('o');Scope='SelectedTargetIPv4TCPUDPOnly';ICMP=$false;LeaseSeconds=30;DefaultRouteChanged=$false;DnsChanged=$false}
}
function Start-PairTun {
    $i=Assert-PairTunInstallation;$lock=Enter-PairTunMutex;$created=$false
    try{
        $p=$i.Paths;$ctx=Get-PairTunReadyContext $i 10;$old=Read-PairTunReceipt $i
        if($old-and$old.State-notin@('Stopped')){throw 'PairAlreadyOwnedUseGuard'}
        $existing=@(Get-PairTunAdapter)
        if($existing.Count-gt1-or($existing.Count-eq1-and(-not$old-or-not(Test-PairTunAdapterIdentity $existing[0] $old)))){throw 'PairAdapterNameConflict'}
        $ownedIndex=if($existing.Count){[int]$existing[0].ifIndex}else{0};Assert-PairTunAddressAvailable $ownedIndex
        $baseline=Get-PairTunOriginalBaseline $ctx.TargetIP
        Assert-PairTunNoReparse $p.Directory
        if([IO.Directory]::Exists($p.Directory)-and-not$old-and@(Get-ChildItem -LiteralPath $p.Directory -Force -ErrorAction Stop).Count){throw 'PairDirectoryConflict'}
        if(-not[IO.Directory]::Exists($p.Directory)){$null=[IO.Directory]::CreateDirectory($p.Directory)}
        Assert-PairTunProtected $p.Directory $i.Manifest.ReadOnlyUserSid
        # Config contains the helper SOCKS credential. Keep this directory private
        # to SYSTEM/Admins; only the separate sanitized status is user-readable.
        Protect-PairTunPrivateDirectory $p.Directory
        Write-PairTunJson $p.Config (New-PairTunConfiguration $ctx)
        $r=@{SchemaVersion=1;Owner='TailRoute.PeerTun.v1';InstallId=$i.Manifest.InstallId;SessionId=[guid]::NewGuid().ToString('D');State='Starting';AdapterName='PeerRouteOnly';InterfaceIndex=$ownedIndex;InterfaceGuid=$(if($existing.Count){([guid]$existing[0].InterfaceGuid).ToString('D')}else{'00000000-0000-0000-0000-000000000000'});TargetIP=$ctx.TargetIP;TargetPrefix=$ctx.TargetIP+'/32';TargetNodeID=$ctx.TargetNodeID;CorePath=$p.Core;ConfigPath=$p.Config;CorePid=0;CoreCreatedUtc=$null;CoreCommandHash='';HelperPid=$ctx.HelperPid;HelperCreatedUtc=$ctx.HelperCreatedUtc;HelperSessionId=$ctx.HelperSessionId;Baseline=$baseline;RouteInstalled=$false;CreatedUtc=[datetimeoffset]::UtcNow.ToString('o')}
        Write-PairTunJson $p.Receipt $r;$created=$true
        $args='-d "'+$p.Directory+'" -f "'+$p.Config+'"'
        $proc=Start-Process -FilePath $p.Core -ArgumentList $args -WorkingDirectory $p.Directory -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $p.Directory 'stdout.log') -RedirectStandardError (Join-Path $p.Directory 'stderr.log')
        $r.CorePid=$proc.Id;$r.CoreCreatedUtc=(Convert-PairTunUtc $proc.StartTime).ToString('o');Write-PairTunJson $p.Receipt $r
        $native=Get-PairTunProcess $proc.Id
        if(-not$native-or$native.ExecutablePath-ine$p.Core-or-not(Test-PairTunCoreCommand $native $p)){throw 'PairCoreStartIdentityInvalid'}
        $r.CoreCommandHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes([string]$native.CommandLine)));Write-PairTunJson $p.Receipt $r
        $deadline=[datetime]::UtcNow.AddSeconds(15);$adapter=$null
        do{if([IO.File]::Exists($p.Stop)){throw 'PairStopRequested'};$found=@(Get-PairTunAdapter);if($found.Count-eq1){$adapter=$found[0];break};if($proc.HasExited){throw 'PairCoreExited'};Start-Sleep -Milliseconds 200}while([datetime]::UtcNow-lt$deadline)
        if(-not$adapter){throw 'PairAdapterTimeout'}
        $r.InterfaceIndex=[int]$adapter.ifIndex;$r.InterfaceGuid=([guid]$adapter.InterfaceGuid).ToString('D');Write-PairTunJson $p.Receipt $r
        $addresses=@(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $r.InterfaceIndex -ErrorAction Stop)
        if(@($addresses|Where-Object{$_.IPAddress-ceq'198.19.247.1'-and$_.PrefixLength-eq30}).Count-ne1){throw 'PairAdapterAddressInvalid'}
        Set-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 1 -PolicyStore ActiveStore -ErrorAction Stop
        Assert-PairTunBaseline $r;$r.State='Ready';Write-PairTunJson $p.Receipt $r;Save-PairTunStatus $i 'Ready'
        return @{State='Ready';CorePid=$r.CorePid;InterfaceIndex=$r.InterfaceIndex;SessionId=$r.SessionId;RouteInstalled=$false}
    }catch{if($created){try{Stop-PairTunInternal $i}catch{}};throw}finally{$lock.ReleaseMutex();$lock.Dispose()}
}
function Test-PairTunHealthInternal($Installation,$Receipt){
    $ctx=Get-PairTunReadyContext $Installation 35
    if($Receipt.State-notin@('Ready','Active')-or$ctx.TargetIP-cne$Receipt.TargetIP-or$ctx.TargetNodeID-cne$Receipt.TargetNodeID-or$ctx.HelperSessionId-cne$Receipt.HelperSessionId-or$ctx.HelperPid-ne$Receipt.HelperPid-or(Convert-PairTunUtc $ctx.HelperCreatedUtc).UtcTicks-ne(Convert-PairTunUtc $Receipt.HelperCreatedUtc).UtcTicks){throw 'PairHelperSessionChanged'}
    $proc=Get-PairTunProcess $Receipt.CorePid
    if(-not(Test-PairTunProcessIdentity $proc $Receipt.CorePath $Receipt.CoreCreatedUtc $Receipt.CoreCommandHash)-or-not(Test-PairTunCoreCommand $proc $Installation.Paths)){throw 'PairCoreIdentityChanged'}
    $a=@(Get-PairTunAdapter)
    if($a.Count-ne1-or-not(Test-PairTunAdapterIdentity $a[0] $Receipt)-or[string]$a[0].Status-cne'Up'){throw 'PairAdapterUnavailable'}
    $iface=@(Get-NetIPInterface -InterfaceIndex $Receipt.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop)
    if($iface.Count-ne1-or$iface[0].InterfaceMetric-ne1){throw 'PairAdapterMetricChanged'}
    Assert-PairTunBaseline $Receipt;return $true
}
function Test-PairTunHealth {
    $i=Assert-PairTunInstallation;$r=Read-PairTunReceipt $i;if(-not$r){return $false};try{return Test-PairTunHealthInternal $i $r}catch{return $false}
}
function Set-PairTunLeaseInternal($Installation,[switch]$Refresh){
    $r=Read-PairTunReceipt $Installation;if(-not$r){throw 'PairReceiptMissing'};$null=Test-PairTunHealthInternal $Installation $r
    $routes=@(Get-PairTunOwnedRoutes $r);$life=[TimeSpan]::FromSeconds(30)
    if($routes.Count-eq1){Set-NetRoute -InputObject $routes[0] -ValidLifetime $life -PreferredLifetime $life -ErrorAction Stop|Out-Null}
    elseif($Refresh-and$r.State-ceq'Active'){
        # A lease can expire while the machine sleeps. Health still has to pass
        # before re-creating this exact owned prefix; no broad fallback mutation.
        New-NetRoute -DestinationPrefix $r.TargetPrefix -InterfaceIndex $r.InterfaceIndex -NextHop '0.0.0.0' -AddressFamily IPv4 -RouteMetric 0 -Protocol NetMgmt -PolicyStore ActiveStore -ValidLifetime $life -PreferredLifetime $life -ErrorAction Stop|Out-Null
    }else{New-NetRoute -DestinationPrefix $r.TargetPrefix -InterfaceIndex $r.InterfaceIndex -NextHop '0.0.0.0' -AddressFamily IPv4 -RouteMetric 0 -Protocol NetMgmt -PolicyStore ActiveStore -ValidLifetime $life -PreferredLifetime $life -ErrorAction Stop|Out-Null}
    $readback=@(Get-PairTunOwnedRoutes $r);if($readback.Count-ne1){throw 'PairLeaseReadbackMissing'};Assert-PairTunLeaseReadback $readback[0];Assert-PairTunBaseline $r
    $r.RouteInstalled=$true;$r.State='Active';$r.LastLeaseUtc=[datetimeoffset]::UtcNow.ToString('o');Write-PairTunJson $Installation.Paths.Receipt $r;Save-PairTunStatus $Installation 'Active'
    return @{State='Active';TargetPrefix=$r.TargetPrefix;InterfaceIndex=$r.InterfaceIndex;LeaseSeconds=30}
}
function Lease-PairTunRoute {$i=Assert-PairTunInstallation;$lock=Enter-PairTunMutex;try{Set-PairTunLeaseInternal $i}catch{try{Stop-PairTunInternal $i}catch{};throw}finally{$lock.ReleaseMutex();$lock.Dispose()}}
function Refresh-PairTunRoute {$i=Assert-PairTunInstallation;$lock=Enter-PairTunMutex;try{Set-PairTunLeaseInternal $i -Refresh}catch{try{Stop-PairTunInternal $i}catch{};throw}finally{$lock.ReleaseMutex();$lock.Dispose()}}
function Get-PairTunOldActorState($Native,$Receipt){
    if([int]$Receipt.CorePid-le0){return 'UnknownStartingActor'}
    if($null-eq$Native){return 'Absent'}
    if([int]$Native.ProcessId-ne[int]$Receipt.CorePid){return 'Unknown'}
    # A different process at the old PID proves the old actor is gone. Do not
    # kill it and do not turn that safe absence into a permanent restart block.
    if($Native.ExecutablePath-is[string]-and$Native.ExecutablePath.Length-gt0-and$Native.ExecutablePath-ine$Receipt.CorePath){return 'PidReusedDifferentPath'}
    try{
        $difference=[Math]::Abs(((Convert-PairTunUtc $Native.CreationDate)-(Convert-PairTunUtc $Receipt.CoreCreatedUtc)).TotalMilliseconds)
        if($difference-gt2){return 'PidReusedDifferentCreationTime'}
        if($Native.ExecutablePath-ieq$Receipt.CorePath){return 'Candidate'}
    }catch{}
    return 'Unknown'
}
function Stop-PairTunInternal($Installation){
    $p=$Installation.Paths;$r=Read-PairTunReceipt $Installation;if(-not$r){return @{State='Stopped';RouteRemoved=$true;CoreStopped=$true}}
    $routes=@(Get-PairTunOwnedRoutes $r)
    if($routes.Count){
        $a=@(Get-PairTunAdapter)
        if($a.Count-ne1-or-not(Test-PairTunAdapterIdentity $a[0] $r)){throw 'PairRouteOwnerUnproven'}
        # Never remove by prefix alone. Keep the data plane up if exact route
        # removal fails; otherwise it could strand traffic behind an old lease.
        Remove-NetRoute -InputObject $routes[0] -Confirm:$false -ErrorAction Stop
        if(@(Get-PairTunOwnedRoutes $r).Count){throw 'PairRouteRemovalUnconfirmed'}
    }
    $r.RouteInstalled=$false;Write-PairTunJson $p.Receipt $r
    $native=if($r.CorePid-gt0){Get-PairTunProcess $r.CorePid}else{$null}
    $evidence=Get-PairTunOldActorState $native $r
    $stopped=$evidence-in@('Absent','PidReusedDifferentPath','PidReusedDifferentCreationTime')
    if($evidence-ceq'Candidate'-and(Test-PairTunProcessIdentity $native $r.CorePath $r.CoreCreatedUtc $r.CoreCommandHash)-and(Test-PairTunCoreCommand $native $p)){
        $process=$null
        try{
            $process=Get-Process -Id $r.CorePid -ErrorAction Stop
            if((Convert-PairTunUtc $process.StartTime).UtcTicks-ne(Convert-PairTunUtc $r.CoreCreatedUtc).UtcTicks){$stopped=$true;$evidence='PidReusedDuringStop'}
            else{$process.Kill($false);$stopped=$process.WaitForExit(5000);$evidence=if($stopped){'OwnedProcessExited'}else{'OwnedProcessExitUnconfirmed'}}
        }catch{
            # It may exit or be replaced between CIM and opening its handle.
            # Re-read identity rather than assuming an error means absence.
            try{$evidence=Get-PairTunOldActorState (Get-PairTunProcess $r.CorePid) $r;$stopped=$evidence-in@('Absent','PidReusedDifferentPath','PidReusedDifferentCreationTime')}catch{$evidence='Unknown';$stopped=$false}
        }finally{if($process){$process.Dispose()}}
    }
    $r.CoreStopEvidence=$evidence;$r.State=if($stopped){'Stopped'}else{'NeedsAttention'};Write-PairTunJson $p.Receipt $r;Save-PairTunStatus $Installation $r.State $(if($stopped){''}elseif($evidence-ceq'UnknownStartingActor'){'PairStartingOwnerUnknown'}else{'PairCoreIdentityUnproven'})
    return @{State=$r.State;RouteRemoved=$true;CoreStopped=$stopped;CoreStopEvidence=$evidence}
}
function Stop-PairTun {$i=Assert-PairTunInstallation;Write-PairTunJson $i.Paths.Stop @{SchemaVersion=1;RequestedUtc=[datetimeoffset]::UtcNow.ToString('o')};$lock=Enter-PairTunMutex;try{Stop-PairTunInternal $i}finally{$lock.ReleaseMutex();$lock.Dispose()}}
function Invoke-PairTunRun {
    $runMutex=[Threading.Mutex]::new($false,'Global\TailRoute.PairTun.Run');$held=$false;$started=$false
    try{
        try{$held=$runMutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not$held){throw 'PairRunAlreadyActive'}
        $installation=Assert-PairTunInstallation
        # A new owner can clean its abandoned receipt before replacing it, but
        # never interrupts another Run (the independent lifetime mutex above).
        $sw=Read-PairTunJson $installation.Paths.Switch $installation.Manifest.ReadOnlyUserSid
        if(-not$installation.Manifest.Contains('PairStrictInstalled')-or-not$installation.Manifest.PairStrictInstalled-or$sw.Enabled-isnot[bool]-or-not$sw.Enabled-or$sw.State-notin@('Enabled','Enabling')){throw 'PairSwitchDisabled'}
        $old=Read-PairTunReceipt $installation
        if($old-and$old.State-cne'Stopped'){$cleanup=Stop-PairTun;if($cleanup.State-cne'Stopped'){throw 'PairAbandonedCleanupIncomplete'}}
        Assert-PairTunNoReparse $installation.Paths.Stop;if([IO.File]::Exists($installation.Paths.Stop)){[IO.File]::Delete($installation.Paths.Stop)}
        $null=Start-PairTun;$started=$true;$null=Lease-PairTunRoute;$next=[datetime]::UtcNow.AddSeconds(5)
        while($true){if([IO.File]::Exists($installation.Paths.Stop)-or-not(Test-PairTunHealth)){throw 'PairHealthLost'};if([datetime]::UtcNow-ge$next){$null=Refresh-PairTunRoute;$next=[datetime]::UtcNow.AddSeconds(5)};Start-Sleep -Seconds 1}
    }finally{if($started){try{$null=Stop-PairTun}catch{}};if($held){$runMutex.ReleaseMutex()};$runMutex.Dispose()}
}

if($MyInvocation.InvocationName-ne'.'-and$Mode-cne'None'){
    Set-StrictMode -Version Latest;$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
    try{$result=switch($Mode){Start{Start-PairTun}Stop{Stop-PairTun}Guard{if(Test-PairTunHealth){@{Healthy=$true}}else{Stop-PairTun}}Run{Invoke-PairTunRun}Status{$i=Assert-PairTunInstallation;Read-PairTunReceipt $i}};$result|ConvertTo-Json -Depth 20 -Compress}
    catch{$code=[string]$_.Exception.Message;if($code-cnotmatch'^Pair[A-Za-z]{1,80}$'){$code='PairOperationFailed'};@{State='Error';SafeCode=$code;Scope='SelectedTargetIPv4TCPUDPOnly'}|ConvertTo-Json -Compress;exit 1}
}
