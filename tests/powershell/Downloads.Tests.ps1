param([Parameter(Mandatory)][string]$Project)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $Project 'scripts\Common.ps1')
if(-not('RuntimeDownloadProxyFixture'-as[type])){
    Add-Type -TypeDefinition @'
using System;
using System.Net;
public sealed class RuntimeDownloadProxyFixture : IWebProxy {
    public Uri Address;
    public bool Bypass;
    public ICredentials Credentials {get;set;}
    public Uri GetProxy(Uri destination) { return Address; }
    public bool IsBypassed(Uri destination) { return Bypass; }
}
'@
}
$checks=0
function Check([bool]$Value,[string]$Message){if(-not$Value){throw $Message};$script:checks++}
function Get-Command {param($Name,$ErrorAction);if($Name-cne'curl.exe'){throw 'Unexpected command lookup.'};return @{Source='Invoke-TestCurl'}}
function Invoke-TestCurl {$script:CurlArguments=@($args);$global:LASTEXITCODE=0}
$oldProxy=[Net.Http.HttpClient]::DefaultProxy
$savedEnvironment=@{}
foreach($key in @('HTTPS_PROXY','HTTP_PROXY','ALL_PROXY')){
    $savedEnvironment[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
    [Environment]::SetEnvironmentVariable($key,$null,'Process')
}
try{
    $proxy=[RuntimeDownloadProxyFixture]::new();$proxy.Bypass=$false;$proxy.Address=$null
    [Net.Http.HttpClient]::DefaultProxy=$proxy
    Save-RuntimeArchive -Uri 'https://nodejs.org/dist/fixture.zip' -Destination 'fixture.zip'
    Check ('--proxy'-cnotin$script:CurlArguments) 'A null default proxy was passed to curl.'
    Check ($script:CurlArguments[-1]-ceq'https://nodejs.org/dist/fixture.zip') 'The download URL changed.'

    $proxy.Address=[uri]'http://127.0.0.1:19199'
    Save-RuntimeArchive -Uri 'https://nodejs.org/dist/fixture.zip' -Destination 'fixture.zip'
    $index=[array]::IndexOf($script:CurlArguments,'--proxy')
    Check ($index-ge0-and$script:CurlArguments[$index+1]-ceq'http://127.0.0.1:19199/') 'A configured system proxy was omitted.'

    $proxy.Address=[uri]'https://nodejs.org/dist/fixture.zip'
    Save-RuntimeArchive -Uri 'https://nodejs.org/dist/fixture.zip' -Destination 'fixture.zip'
    Check ('--proxy'-cnotin$script:CurlArguments) 'A direct destination was used as its own proxy.'

    $proxy.Bypass=$true;$proxy.Address=[uri]'http://127.0.0.1:19199'
    Save-RuntimeArchive -Uri 'https://nodejs.org/dist/fixture.zip' -Destination 'fixture.zip'
    Check ('--proxy'-cnotin$script:CurlArguments) 'A bypassed destination was sent to a proxy.'

    $proxy.Bypass=$false;$env:HTTPS_PROXY='http://127.0.0.1:19200'
    Save-RuntimeArchive -Uri 'https://nodejs.org/dist/fixture.zip' -Destination 'fixture.zip'
    Check ('--proxy'-cnotin$script:CurlArguments) 'The process proxy environment was overridden.'
}finally{
    [Net.Http.HttpClient]::DefaultProxy=$oldProxy
    foreach($key in $savedEnvironment.Keys){[Environment]::SetEnvironmentVariable($key,$savedEnvironment[$key],'Process')}
}
[pscustomobject]@{Suite='RuntimeDownloads';State='Passed';Assertions=$checks;ExternalNetworkCalls=0;SystemChanges=0}|ConvertTo-Json -Compress
