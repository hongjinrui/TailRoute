param([Parameter(Mandatory)][string]$Project,[Parameter(Mandatory)][string]$RenderDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $Project 'scripts\Common.ps1')
$checks=0
function Check([bool]$Condition,[string]$Message){if(-not$Condition){throw $Message};$script:checks++}
function Import-TestFunction([string]$Path,[string]$Name){
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
 if($errors.Count){throw 'Fixture source did not parse.'}
 $fn=$ast.Find({param($a)$a-is[Management.Automation.Language.FunctionDefinitionAst]-and$a.Name-ceq$Name},$true)
 if(-not$fn){throw ('Missing function '+$Name)}
 $definition=[regex]::Replace($fn.Extent.Text,'^function\s+'+[regex]::Escape($Name),'function script:'+$Name)
 . ([scriptblock]::Create($definition))
}

# Render a different customer's target, HTTP resource, stable identities and ports.
$cfg=Read-ProjectConfig (Join-Path $Project 'examples\config.example.json')
$cfg.Target.TailscaleIp='100.101.23.45';$cfg.Benchmark.Url='http://100.101.23.45:19081/resources/throughput-v2.bin'
$cfg.Subscription.Url='https://new-user.example.invalid/subscribe?token=fixture-only'
$cfg.Network.ProxyPort=19197;$cfg.Network.ApiPort=19198
$installId=[guid]::NewGuid().ToString('D');$peerId='nExampleCustomer02CNTRL';$auxId='nExampleAux02CNTRL'
$v=New-RenderValues $cfg $installId $peerId $auxId 25
$custom=Join-Path $RenderDirectory 'new-user';Render-ProjectSources $custom $v
$texts=@(Get-ChildItem -LiteralPath $custom -Recurse -File|ForEach-Object{[IO.File]::ReadAllText($_.FullName)})
Check (-not@($texts|Where-Object{$_-match'@@[A-Z_]+@@|100\.64\.0\.20|nExamplePeer01CNTRL'}).Count) 'An example identity or unresolved token survived deployment.'
$probe=[IO.File]::ReadAllText((Join-Path $custom 'runtime\download-probe.cjs'))
Check ($probe.Contains($cfg.Benchmark.Url)) 'The configured benchmark URL was not rendered.'
Check (-not$probe.Contains(":8080'")) 'A fixed benchmark port survived the custom deployment.'
$supervisor=[IO.File]::ReadAllText((Join-Path $custom 'runtime\pair-supervisor.ps1'))
foreach($value in @($cfg.Target.TailscaleIp,'19197','19081','/resources/throughput-v2.bin')){
 Check ($supervisor.Contains($value)) ('Missing deployment value: '+$value)
}
$secret='a'*64;$core=New-PrivateCoreConfiguration $cfg $secret
Check ($core.port-eq19197-and$core['external-controller']-ceq'127.0.0.1:19198') 'Custom private ports were ignored.'
Check ($core['proxy-providers'].Subscription.url-ceq$cfg.Subscription.Url) 'A different subscription was selected.'
Check (-not$core.tun.enable-and-not$core.dns.enable-and-not$core['allow-lan']) 'The subscription core enables system-wide features.'
Check ($core['bind-address']-ceq'127.0.0.1'-and$core.secret-ceq$secret) 'The private API is not loopback-bound.'
Check ($core.rules.Count-eq1-and$core.rules[0]-ceq'MATCH,TS-Relay') 'The independent proxy group was not selected.'
$bad=$cfg|ConvertTo-Json -Depth 20|ConvertFrom-Json -AsHashtable;$bad.Budget.DailyMiB=65;$bad.Budget.MonthlyMiB=64
$path=Join-Path $custom 'invalid-budget.local.json';[IO.File]::WriteAllText($path,($bad|ConvertTo-Json -Depth 20))
$rejected=$false;try{$null=Read-ProjectConfig $path}catch{$rejected=$true};Check $rejected 'Contradictory daily/monthly budgets were accepted.'

# Execute the real scheduled-task factory against an in-memory scheduler.
# No native scheduler, service, registry or route mutation is called.
$script:Tasks=@{};$script:Descriptors=0;$script:registered=@()
function Get-ScheduledTask{[CmdletBinding()]param($TaskName,$TaskPath);return $script:Tasks[$TaskName]}
function New-ScheduledTaskAction{param($Execute,$Argument,$WorkingDirectory);[pscustomobject]@{Execute=$Execute;Arguments=$Argument;WorkingDirectory=$WorkingDirectory}}
function New-ScheduledTaskTrigger{param([switch]$AtStartup,[switch]$AtLogOn,[switch]$Once,$At,$RepetitionInterval);[pscustomobject]@{Repetition=[pscustomobject]@{StopAtDurationEnd=$true}}}
function New-ScheduledTaskSettingsSet{param([switch]$AllowStartIfOnBatteries,[switch]$DontStopIfGoingOnBatteries,[switch]$StartWhenAvailable,$MultipleInstances,[timespan]$ExecutionTimeLimit);[pscustomobject]@{MultipleInstances=$MultipleInstances;ExecutionTimeLimit=[Xml.XmlConvert]::ToString($ExecutionTimeLimit)}}
function New-ScheduledTaskPrincipal{param($UserId,$LogonType,$RunLevel);[pscustomobject]@{UserId=$UserId;LogonType=$LogonType;RunLevel=$RunLevel}}
function New-ScheduledTask{param($Action,$Settings,$Principal,$Description,$Trigger);[pscustomobject]@{TaskName='';TaskPath='';Actions=@($Action);Settings=$Settings;Principal=$Principal;Description=$Description}}
function Register-ScheduledTask{param($TaskName,$TaskPath,$InputObject,[switch]$Force);$InputObject.TaskName=$TaskName;$InputObject.TaskPath=$TaskPath;$script:Tasks[$TaskName]=$InputObject;return $InputObject}
$script:ComTask=[pscustomobject]@{};$script:ComTask|Add-Member ScriptMethod SetSecurityDescriptor {param($Sddl,$Flags);if($Sddl-notmatch'^D:P\(A;;GA;;;SY\)\(A;;GA;;;BA\)'){throw 'Unexpected scheduler permissions.'};$script:Descriptors++}
$script:ComFolder=[pscustomobject]@{};$script:ComFolder|Add-Member ScriptMethod GetTask {param($Name);return $script:ComTask}
$script:ComService=[pscustomobject]@{};$script:ComService|Add-Member ScriptMethod Connect {}; $script:ComService|Add-Member ScriptMethod GetFolder {param($Path);return $script:ComFolder}
function New-Object{param($ComObject);if($ComObject-cne'Schedule.Service'){throw 'Unexpected COM object.'};return $script:ComService}
Import-TestFunction (Join-Path $Project 'Install.ps1') 'Register-ProjectTask'
$root=Join-Path $custom 'runtime';$id=$installId;$userSid='S-1-5-21-1-2-3-1001';$pwshPath=Join-Path $root 'runtime\pwsh.exe'
$manifest=@{TaskDescription=('TailRoute isolated Tailscale relay; install-id='+$id);WatchdogDescription=('TailRoute isolated Tailscale relay watchdog; install-id='+$id)}
$tokens=$null;$errors=$null;$installerAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Project 'Install.ps1'),[ref]$tokens,[ref]$errors)
$calls=$installerAst.FindAll({param($a)$a-is[Management.Automation.Language.CommandAst]-and$a.GetCommandName()-ceq'Register-ProjectTask'},$true)
foreach($call in $calls){$invoke=[scriptblock]::Create($call.Extent.Text);if($call.Extent.Text.Contains('$mode')){foreach($mode in @('Enable','Disable')){& $invoke}}else{& $invoke}}
Check ($script:Tasks.Count-eq9-and$script:Descriptors-eq9) 'The installer did not register the complete isolated task set.'
Import-TestFunction (Join-Path $custom 'runtime\pair-switch-functions.ps1') 'Get-StrictPairTask'
$state=[pscustomobject]@{InstallId=$id}
foreach($kind in @('Supervisor','Watchdog')){Check ($null-ne(Get-StrictPairTask $kind)) ('Installed task rejected by its runtime consumer: '+$kind)}
foreach($task in $script:Tasks.Values){Check ($task.Actions[0].Execute-ceq$pwshPath-and$task.Principal.UserId-ceq'SYSTEM') 'A task uses an external executable or account.'}

# The settings task can update the deployed target's budgets, but cannot retarget
# a compiled channel to a different peer. Retargeting uses Install -Reconfigure.
Import-TestFunction (Join-Path $custom 'runtime\relay-manager.ps1') 'Convert-RouteRequest'
$state=@{PairTargetNodeID=$peerId;PairAuxStableNodeID=$auxId}
$devices=@{Self=@{ID='nExampleSelf02CNTRL'};Peer=@{One=@{ID=$peerId;TailscaleIPs=@($cfg.Target.TailscaleIp)};Other=@{ID='nExampleOther02CNTRL';TailscaleIPs=@('100.101.23.46')}}}
$request=@{SchemaVersion=1;RequestId=[guid]::NewGuid().ToString('D');Operation='Configure';TargetPeerIp=$cfg.Target.TailscaleIp;TargetPeerId=$peerId;DailyBudgetBytes=64MB;MonthlyBudgetBytes=1024MB;OptimizeOnEnable=$true;ScanIntervalSeconds=7200}
$bytes=[Text.Encoding]::UTF8.GetBytes(($request|ConvertTo-Json -Compress));Check ((Convert-RouteRequest $bytes $devices).TargetPeerId-ceq$peerId) 'The deployed target budget update was rejected.'
$request.TargetPeerId='nExampleOther02CNTRL';$request.TargetPeerIp='100.101.23.46';$bytes=[Text.Encoding]::UTF8.GetBytes(($request|ConvertTo-Json -Compress))
$rejected=$false;try{$null=Convert-RouteRequest $bytes $devices}catch{$rejected=$_.Exception.Message-ceq'TargetChangeRequiresReconfigure'}
Check $rejected 'The settings task can silently retarget an installed channel.'

# Ownership validation accepts a read-only Windows/Entra reader and rejects
# writable payloads or an installation directory owned by a regular account.
$aclDirectory=Join-Path $custom 'acl-fixture';[void][IO.Directory]::CreateDirectory($aclDirectory)
[IO.File]::WriteAllText((Join-Path $aclDirectory 'payload.txt'),'fixture')
$script:AclOwner='S-1-5-32-544';$script:AclReader='S-1-12-1-1-2-3-4';$script:AclRights=[Security.AccessControl.FileSystemRights]::ReadAndExecute
function Get-Acl{param($LiteralPath)
 $acl=[pscustomobject]@{AreAccessRulesProtected=$true}
 $acl|Add-Member ScriptMethod GetOwner {param($Type);return [pscustomobject]@{Value=$script:AclOwner}}
 $acl|Add-Member ScriptMethod GetAccessRules {param($Explicit,$Inherited,$Type);return @([pscustomobject]@{AccessControlType='Allow';IdentityReference=[pscustomobject]@{Value=$script:AclReader};FileSystemRights=$script:AclRights})}
 return $acl
}
Assert-InstalledTree $aclDirectory $script:AclReader;Check $true 'Read-only installed content was rejected.'
$script:AclRights=[Security.AccessControl.FileSystemRights]::Modify;$rejected=$false
try{Assert-InstalledTree $aclDirectory $script:AclReader}catch{$rejected=$true};Check $rejected 'Writable installed content was accepted.'
$script:AclRights=[Security.AccessControl.FileSystemRights]::ReadAndExecute;$script:AclOwner='S-1-5-21-1-2-3-1001';$rejected=$false
try{Assert-InstalledTree $aclDirectory $script:AclReader}catch{$rejected=$true};Check $rejected 'An unprivileged installation owner was accepted.'
[pscustomobject]@{Suite='NewUserDeployment';State='Passed';Assertions=$checks;SchedulerWrites=0;RouteWrites=0;PrivateConfigReads=0}|ConvertTo-Json -Compress
