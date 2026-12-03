#Requires -Version 7.5
[CmdletBinding()]
param([string]$GoPath,[string]$NodePath)
Set-StrictMode -Version Latest;$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Common.ps1');$project=Get-ProjectRoot
if(-not$GoPath){$GoPath=(Get-Command go -ErrorAction Stop).Source};if(-not$NodePath){$candidate=Join-Path $project '.build\runtime\node.exe';$NodePath=if(Test-Path -LiteralPath $candidate){$candidate}else{(Get-Command node -ErrorAction Stop).Source}}
foreach($module in @('peer-node','benchmark-server')){Push-Location (Join-Path $project ('src\'+$module));try{& $GoPath test ./...;if($LASTEXITCODE-ne0){throw ($module+' tests failed.')}; & $GoPath vet ./...;if($LASTEXITCODE-ne0){throw ($module+' vet failed.')}}finally{Pop-Location}}
$render=Join-Path $project '.build\test-render';[void][IO.Directory]::CreateDirectory($render)
& (Join-Path $project 'tests\powershell\Configuration.Tests.ps1') -Project $project -RenderDirectory $render
& (Join-Path $project 'tests\powershell\Deployment.Tests.ps1') -Project $project -RenderDirectory $render
& (Join-Path $project 'tests\powershell\RouteScheduling.Tests.ps1') -Project $project -RenderDirectory $render
& (Join-Path $project 'tests\powershell\SpeedSearch.Tests.ps1') -Project $project -RenderDirectory $render
& (Join-Path $project 'tests\powershell\Downloads.Tests.ps1') -Project $project
& (Join-Path $project 'tests\powershell\EnableOptimization.Tests.ps1') -Project $project -RenderDirectory $render
& (Join-Path $project 'tests\powershell\WidgetOptimization.Tests.ps1') -Project $project -RenderDirectory $render
& (Join-Path $project 'tests\powershell\Packaging.Tests.ps1') -Project $project -RenderDirectory $render
 Copy-Item -LiteralPath (Join-Path $project 'tests\powershell\Usage.Tests.ps1') -Destination (Join-Path $render 'runtime\Usage.Tests.ps1') -Force
 & (Join-Path $render 'runtime\Usage.Tests.ps1')
foreach($file in Get-ChildItem -LiteralPath (Join-Path $project 'tests\node') -File){Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $render 'runtime') -Force}
& $NodePath --check (Join-Path $render 'runtime\download-probe.cjs');if($LASTEXITCODE-ne0){throw 'Download probe syntax failed.'}
foreach($file in Get-ChildItem -LiteralPath (Join-Path $render 'runtime') -Filter '*.test.cjs' -File){& $NodePath $file.FullName --project $project --pwsh (Join-Path $PSHOME 'pwsh.exe') --core (Join-Path $project '.build\runtime\relay-core.exe');if($LASTEXITCODE-ne0){throw ($file.Name+' failed.')}}
Build-ProjectWidget (Join-Path $render 'widget')
Write-Host 'Tests passed: peer identity, SOCKS/UDP, accounting, relay policy, benchmark HTTP, route ranking, configuration, rendered scripts and widget compilation.'
