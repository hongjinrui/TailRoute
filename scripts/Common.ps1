#Requires -Version 7.5
Set-StrictMode -Version Latest
function Get-ProjectRoot { Split-Path $PSScriptRoot -Parent }
function Read-ProjectConfig([string]$Path) {
 $v=[IO.File]::ReadAllText([IO.Path]::GetFullPath($Path))|ConvertFrom-Json -AsHashtable -DateKind String
 if($v.SchemaVersion-ne1){throw 'Configuration schema must be 1.'}
 $ip=$null;if(-not[Net.IPAddress]::TryParse([string]$v.Target.TailscaleIp,[ref]$ip)-or$ip.AddressFamily-ne[Net.Sockets.AddressFamily]::InterNetwork){throw 'Target.TailscaleIp must be a Tailscale IPv4 address.'}
 $bytes=$ip.GetAddressBytes();if($bytes[0]-ne100-or$bytes[1]-lt64-or$bytes[1]-gt127){throw 'Target address must be in 100.64.0.0/10.'}
 $probe=[uri]$v.Benchmark.Url
 if(-not$probe.IsAbsoluteUri-or$probe.Scheme-cne'http'-or$probe.Host-cne$ip.ToString()-or$probe.UserInfo-or$probe.Query-or$probe.Fragment-or$probe.AbsolutePath-cnotmatch'^/[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$'-or([string]$v.Benchmark.Url).Contains('..')){throw 'Benchmark.Url must point to a static HTTP resource on the selected device.'}
 $subscription=[uri]$v.Subscription.Url;if(-not$subscription.IsAbsoluteUri-or$subscription.Scheme-cne'https'-or$subscription.UserInfo){throw 'Subscription.Url must be an HTTPS Clash/Mihomo subscription.'}
 foreach($key in @('ProxyPort','ApiPort')){if($v.Network[$key]-isnot[long]-and$v.Network[$key]-isnot[int]){throw "Network.$key must be an integer."};if($v.Network[$key]-lt1024-or$v.Network[$key]-gt65535){throw "Network.$key must be 1024..65535."}}
 if($v.Network.ProxyPort-eq$v.Network.ApiPort){throw 'ProxyPort and ApiPort must differ.'}
 foreach($key in @('DailyMiB','MonthlyMiB')){$limit=if($key-eq'DailyMiB'){128}else{4096};if($v.Budget[$key]-lt0-or$v.Budget[$key]-gt$limit-or[long]$v.Budget[$key]-ne$v.Budget[$key]){throw "Budget.$key must be an integer from 0 to $limit."}}
 if($v.Budget.DailyMiB-gt0-and$v.Budget.MonthlyMiB-gt0-and$v.Budget.DailyMiB-gt$v.Budget.MonthlyMiB){throw 'DailyMiB must not exceed MonthlyMiB.'}
 if(-not$v.ContainsKey('Optimization')){$v.Optimization=@{MinimumSpeedKiBps=128}}
 $speed=$v.Optimization.MinimumSpeedKiBps
 if(($speed-isnot[int]-and$speed-isnot[long])-or$speed-lt32-or$speed-gt4096){throw 'Optimization.MinimumSpeedKiBps must be an integer from 32 to 4096.'}
 return $v
}
function New-RenderValues($Config,[string]$InstallId,[string]$TargetId,[string]$AuxId,[int]$NativeMetric=5) {
 foreach($id in @($TargetId,$AuxId)){if($id-cnotmatch'^[A-Za-z0-9_-]{1,128}$'){throw 'Invalid Tailscale stable device ID.'}}
 $g=[guid]::Parse($InstallId);$u=[uri]$Config.Benchmark.Url
 $hostname=('tailroute-'+$env:COMPUTERNAME.ToLowerInvariant())-replace'[^a-z0-9-]','-';if($hostname.Length-gt60){$hostname=$hostname.Substring(0,60)}
 return @{'INSTALL_ID'=$g.ToString('D');'TARGET_IP'=[string]$Config.Target.TailscaleIp;'TARGET_ID'=$TargetId;'AUX_ID'=$AuxId;'PROXY_PORT'=[string]$Config.Network.ProxyPort;'API_PORT'=[string]$Config.Network.ApiPort;'BENCH_PORT'=[string]$u.Port;'BENCH_PATH'=$u.AbsolutePath;'BENCH_PATH_REGEX'=([regex]::Escape($u.AbsolutePath).Replace('/','\/'));'NATIVE_METRIC'=[string]$NativeMetric;'AUX_HOSTNAME'=$hostname}
}
function Render-ProjectSources([string]$Destination,$Values) {
 $project=Get-ProjectRoot
 foreach($group in @('runtime','widget')){
  $dest=Join-Path $Destination $group;[void][IO.Directory]::CreateDirectory($dest)
  foreach($file in Get-ChildItem -LiteralPath (Join-Path $project ('src\'+$group)) -File){
   $text=[IO.File]::ReadAllText($file.FullName);foreach($key in $Values.Keys){$text=$text.Replace(('@@'+$key+'@@'),[string]$Values[$key])}
   if($text-cmatch'@@[A-Z_]+@@'){throw ('Unresolved template token: '+$file.Name)}
   $name=$file.Name-replace'\.tpl$','';[IO.File]::WriteAllText((Join-Path $dest $name),$text,[Text.UTF8Encoding]::new($false))
  }
 }
}
function Build-ProjectWidget([string]$Directory) {
 $framework=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319';$compiler=Join-Path $framework 'csc.exe'
 $arguments=@('/nologo','/target:winexe','/platform:x64','/optimize+','/codepage:65001',('/out:'+(Join-Path $Directory 'TailRouteWidget.exe')),('/win32manifest:'+(Join-Path $Directory 'app.manifest')))
 foreach($ref in @('System.dll','System.Core.dll','System.Web.Extensions.dll','Microsoft.CSharp.dll','WPF\WindowsBase.dll','WPF\PresentationCore.dll','WPF\PresentationFramework.dll','System.Xaml.dll')){$arguments+=('/reference:'+(Join-Path $framework $ref))}
 $arguments+=@(Get-ChildItem -LiteralPath $Directory -Filter '*.cs' -File|ForEach-Object FullName)
 & $compiler @arguments;if($LASTEXITCODE-ne0){throw 'Widget build failed.'}
}
function Get-FileSha([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash}
function Test-BenchmarkResource([uri]$Uri) {
 $handler=[Net.Http.HttpClientHandler]::new();$handler.UseProxy=$false;$handler.AllowAutoRedirect=$false;$handler.AutomaticDecompression=[Net.DecompressionMethods]::None
 $client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[timespan]::FromSeconds(15)
 try{
  $head=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Head,$Uri);$response=$null
  try{$response=$client.SendAsync($head,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult();$length=$response.Content.Headers.ContentLength;if([int]$response.StatusCode-ne200-or$null-eq$length-or$length-le131072-or$length-gt2097152){throw 'Benchmark resource must provide 128 KiB..2 MiB and Content-Length.'}}finally{if($response){$response.Dispose()};$head.Dispose()}
  $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$Uri);$request.Headers.Range=[Net.Http.Headers.RangeHeaderValue]::new(0,0);$response=$null
  try{$response=$client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult();if([int]$response.StatusCode-ne206-or$response.Content.Headers.ContentLength-ne1-or$response.Content.Headers.ContentRange.Length-ne$length){throw 'Benchmark resource must support HTTP byte ranges.'}}finally{if($response){$response.Dispose()};$request.Dispose()}
  return [long]$length
 }finally{$client.Dispose()}
}


function New-PrivateCoreConfiguration($Config, [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$Secret) {
    $provider = @{
        type = 'http'; url = [string]$Config.Subscription.Url
        path = './providers/subscription.yaml'; interval = 3600; proxy = 'DIRECT'
        'size-limit' = 8388608
        'exclude-type' = 'direct|reject|reject-drop|pass|dns|select|url-test|fallback|load-balance|relay'
        'health-check' = @{ enable = $false; url = 'https://derp20b.tailscale.com/derp/probe'; interval = 300; timeout = 4000; lazy = $true; 'expected-status' = '200' }
        override = @{ 'dialer-proxy' = ''; 'interface-name' = ''; 'routing-mark' = 0 }
    }
    return @{
        port = [int]$Config.Network.ProxyPort
        'socks-port' = 0; 'mixed-port' = 0; 'redir-port' = 0; 'tproxy-port' = 0
        'external-controller' = '127.0.0.1:' + $Config.Network.ApiPort
        'external-controller-pipe' = ''; 'external-controller-unix' = ''
        'geo-auto-update' = $false; secret = $Secret
        'bind-address' = '127.0.0.1'; 'allow-lan' = $false
        mode = 'rule'; 'log-level' = 'silent'; ipv6 = $false
        dns = @{ enable = $false }; tun = @{ enable = $false }
        'find-process-mode' = 'off'; profile = @{ 'store-selected' = $false }
        'proxy-providers' = @{ Subscription = $provider }
        'proxy-groups' = @(@{ name = 'TS-Relay'; type = 'select'; proxies = @('DIRECT'); use = @('Subscription') })
        rules = @('MATCH,TS-Relay')
    }
}

function Select-PrivateBootstrapNode {
    param(
        [Parameter(Mandatory)][ValidateCount(1,512)][string[]]$Names,
        [Parameter(Mandatory)][ValidateRange(1024,65535)][int]$ApiPort,
        [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$Secret
    )
    $ordered = @($Names | Sort-Object -Stable @{ Expression = { if ($_ -match '(?i:香港|港|hong.?kong|\bhk\b|hkg|🇭🇰)') { 0 } else { 1 } } })
    $handler = [Net.Http.HttpClientHandler]::new(); $handler.UseProxy = $false
    $client = [Net.Http.HttpClient]::new($handler); $client.Timeout = [timespan]::FromSeconds(6)
    $client.DefaultRequestHeaders.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$Secret)
    try {
        for ($offset = 0; $offset -lt $ordered.Count; $offset += 8) {
            $batch = @()
            foreach ($name in @($ordered | Select-Object -Skip $offset -First 8)) {
                $path = '/proxies/' + [uri]::EscapeDataString($name) + '/delay?timeout=2500&url=' + [uri]::EscapeDataString('https://derp20b.tailscale.com/derp/probe')
                $batch += @{ Name = $name; Task = $client.GetAsync('http://127.0.0.1:' + $ApiPort + $path) }
            }
            $good = @()
            foreach ($entry in $batch) {
                $response = $null
                try {
                    $response = $entry.Task.GetAwaiter().GetResult()
                    if ($response.IsSuccessStatusCode) {
                        $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json -AsHashtable
                        if ($body.Contains('delay') -and $body.delay -is [ValueType] -and $body.delay -gt 0) {
                            $good += @{ Name = $entry.Name; Delay = [double]$body.delay }
                        }
                    }
                } catch { } finally { if ($response) { $response.Dispose() } }
            }
            if ($good.Count) { return [string]($good | Sort-Object Delay | Select-Object -First 1).Name }
        }
        throw 'No subscription node reached the Hong Kong relay.'
    } finally { $client.Dispose() }
}


function Assert-InstalledTree([string]$RootDirectory,[string]$ReaderSid) {
    $rootItem = Get-Item -LiteralPath $RootDirectory -Force
    $rootAcl = Get-Acl -LiteralPath $RootDirectory
    if (-not $rootAcl.AreAccessRulesProtected) { throw 'Installation directory permissions do not match.' }
    $readMask = [long]([Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [Security.AccessControl.FileSystemRights]::Synchronize)
    foreach ($item in @($rootItem) + @(Get-ChildItem -LiteralPath $RootDirectory -Recurse -Force)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Installation content must not contain reparse points.' }
        $acl = Get-Acl -LiteralPath $item.FullName
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Installation content owner does not match.' }
        foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -ne 'Allow' -or $ace.IdentityReference.Value -in @('S-1-5-18','S-1-5-32-544')) { continue }
            if ($ace.IdentityReference.Value -cne $ReaderSid -or ([long]$ace.FileSystemRights -band (-bnot $readMask)) -ne 0) { throw 'Installation content is writable by another account.' }
        }
    }
}

function Stop-PrivateSetupProcesses([string]$RootDirectory) {
    $root = $RootDirectory
    $core = Join-Path $root 'relay-core.exe'
    $helper = Join-Path $root 'pair-node\route-pair-node.exe'
    $pairDir = Join-Path $root 'pair-node'
    $corePattern = '^\s*(?:"' + [regex]::Escape($core) + '"|' + [regex]::Escape($core) + ')\s+-d\s+(?:"' + [regex]::Escape($root) + '"|' + [regex]::Escape($root) + ')\s+-f\s+(?:"' + [regex]::Escape((Join-Path $root 'config.json')) + '"|' + [regex]::Escape((Join-Path $root 'config.json')) + ')\s*$'
    $statePattern = '(?:^|\s)--state-dir\s+"?' + [regex]::Escape($pairDir) + '"?(?=\s|$)'
    foreach ($native in @(Get-CimInstance Win32_Process | Where-Object {
        ($_.ExecutablePath -ieq $core -and $_.CommandLine -match $corePattern) -or
        ($_.ExecutablePath -ieq $helper -and $_.CommandLine -match $statePattern)
    })) {
        $process = Get-Process -Id $native.ProcessId -ErrorAction SilentlyContinue
        if (-not $process) { continue }
        try {
            if ($process.Path -ine $native.ExecutablePath -or [Math]::Abs(($process.StartTime.ToUniversalTime() - ([datetime]$native.CreationDate).ToUniversalTime()).TotalMilliseconds) -gt 2) { throw 'Setup process identity changed.' }
            $handle = $process.SafeHandle
            $again = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $native.ProcessId) -ErrorAction SilentlyContinue
            if ($again -and $again.CreationDate -eq $native.CreationDate -and $again.ExecutablePath -ieq $native.ExecutablePath -and $again.CommandLine -ceq $native.CommandLine) {
                $process.Kill($false)
                if (-not $process.WaitForExit(5000)) { throw 'Setup process did not stop.' }
            }
        } finally { $process.Dispose() }
    }
}

function Save-RuntimeArchive([uri]$Uri,[string]$Destination) {
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        $arguments = @('--fail','--location','--silent','--show-error','--connect-timeout','20','--max-time','600','--retry','2','--retry-delay','2')
        if (-not ($env:HTTPS_PROXY -or $env:HTTP_PROXY -or $env:ALL_PROXY)) {
            $proxy = [Net.Http.HttpClient]::DefaultProxy
            if ($proxy -and -not $proxy.IsBypassed($Uri)) {
                $proxyUri = $proxy.GetProxy($Uri)
                # Some Windows/.NET proxy implementations return null for a
                # direct route even when IsBypassed returns false.
                if ($proxyUri -and $proxyUri.IsAbsoluteUri -and $proxyUri.AbsoluteUri -cne $Uri.AbsoluteUri) {
                    $arguments += @('--proxy',$proxyUri.AbsoluteUri)
                }
            }
        }
        $arguments += @('--output',$Destination,$Uri.AbsoluteUri)
        & $curl.Source @arguments
        if ($LASTEXITCODE -ne 0) { throw 'Runtime download failed. Check network access to the official release host and rerun Build.ps1.' }
    } else {
        Invoke-WebRequest -Uri $Uri -OutFile $Destination -ConnectionTimeoutSeconds 20 -OperationTimeoutSeconds 600
    }
}
