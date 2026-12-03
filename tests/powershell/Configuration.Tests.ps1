param([Parameter(Mandatory)][string]$Project,[Parameter(Mandatory)][string]$RenderDirectory)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $Project 'scripts\Common.ps1')
$checks=0;function Check([bool]$Value){if(-not$Value){throw 'Configuration contract failed.'};$script:checks++}
$cfg=Read-ProjectConfig (Join-Path $Project 'examples\config.example.json')
Check ($cfg.Optimization.MinimumSpeedKiBps-eq128)
$legacy=$cfg|ConvertTo-Json -Depth 8|ConvertFrom-Json -AsHashtable
$legacy.Remove('Optimization')|Out-Null
$legacyPath=Join-Path $RenderDirectory 'floor-fixture.local.json'
[void][IO.Directory]::CreateDirectory($RenderDirectory)
[IO.File]::WriteAllText($legacyPath,($legacy|ConvertTo-Json -Depth 8))
Check ((Read-ProjectConfig $legacyPath).Optimization.MinimumSpeedKiBps-eq128)
foreach($floor in @(0,4097,'128')){
    $bad=$cfg|ConvertTo-Json -Depth 8|ConvertFrom-Json -AsHashtable;$bad.Optimization.MinimumSpeedKiBps=$floor
    [IO.File]::WriteAllText($legacyPath,($bad|ConvertTo-Json -Depth 8));$rejected=$false
    try{$null=Read-ProjectConfig $legacyPath}catch{$rejected=$true};Check $rejected
}
$values=New-RenderValues $cfg '00000000-0000-4000-8000-000000000001' 'nExamplePeer01CNTRL' 'nExampleAux01CNTRL' 5
Render-ProjectSources $RenderDirectory $values
Check ([IO.File]::Exists((Join-Path $RenderDirectory 'runtime\relay-worker.ps1')))
Check (([IO.File]::ReadAllText((Join-Path $RenderDirectory 'runtime\download-probe.cjs'))).Contains("http://100.64.0.20:8080/routebench.bin"))
foreach($file in Get-ChildItem -LiteralPath $Project -Recurse -File -Filter '*.ps1'|Where-Object{[IO.Path]::GetRelativePath($Project,$_.FullName)-notmatch'(?:^|[\\/])(\.build|\.dist|\.git)[\\/]'}){$t=$null;$e=$null;[void][Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$t,[ref]$e);if($e.Count){throw ('Parse failed: '+$file.Name)};$checks++}
foreach($file in Get-ChildItem -LiteralPath (Join-Path $RenderDirectory 'runtime') -File -Filter '*.ps1'){$t=$null;$e=$null;[void][Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$t,[ref]$e);if($e.Count){throw ('Rendered parse failed: '+$file.Name)};$checks++}
foreach($bad in @('http://100.64.0.21:8080/routebench.bin','http://100.64.0.20:8080/x?token=a','http://100.64.0.20:8080/../x','https://100.64.0.20/x')){$copy=$cfg|ConvertTo-Json -Depth 8|ConvertFrom-Json -AsHashtable;$copy.Benchmark.Url=$bad;$temp=Join-Path $RenderDirectory 'bad-config.local.json';[IO.File]::WriteAllText($temp,($copy|ConvertTo-Json -Depth 8));$rejected=$false;try{$null=Read-ProjectConfig $temp}catch{$rejected=$true};Check $rejected}
Check ($values.INSTALL_ID-cne'00000000-0000-0000-0000-000000000000')
[pscustomobject]@{Suite='Configuration';State='Passed';Assertions=$checks;SystemChanges=0}|ConvertTo-Json -Compress
