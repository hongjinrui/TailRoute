param([Parameter(Mandatory)][string]$Project,[Parameter(Mandatory)][string]$RenderDirectory)
$ErrorActionPreference='Stop'
$framework=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$output=Join-Path $RenderDirectory 'OptimizationWidget.Tests.exe'
$arguments=@('/nologo','/target:exe','/codepage:65001',('/out:'+$output),'/reference:System.dll','/reference:System.Core.dll','/reference:System.Web.Extensions.dll','/reference:Microsoft.CSharp.dll',
    (Join-Path $RenderDirectory 'widget\RelaySettings.cs'),(Join-Path $RenderDirectory 'widget\LegacyWidgetOptimization.cs'),(Join-Path $Project 'tests\widget\EnableOptimizationTests.cs'))
& (Join-Path $framework 'csc.exe') @arguments
if($LASTEXITCODE-ne0){throw 'Optimization widget test build failed.'}
& $output
if($LASTEXITCODE-ne0){throw 'Optimization widget status tests failed.'}
