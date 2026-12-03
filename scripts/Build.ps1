#Requires -Version 7.5
[CmdletBinding()]
param([switch]$SkipDependencies,[switch]$SkipTests,[switch]$DownloadPowerShell)
Set-StrictMode -Version Latest;$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
. (Join-Path $PSScriptRoot 'Common.ps1')
$project=Get-ProjectRoot;$build=Join-Path $project '.build';$bin=Join-Path $build 'bin';[void][IO.Directory]::CreateDirectory($bin)
$go=(Get-Command go -ErrorAction Stop).Source
Push-Location (Join-Path $project 'src\peer-node')
try{& $go build -trimpath -o (Join-Path $bin 'route-pair-node.exe') .;if($LASTEXITCODE-ne0){throw 'Peer node build failed.'}}finally{Pop-Location}
Push-Location (Join-Path $project 'src\benchmark-server')
try{& $go build -trimpath -o (Join-Path $bin 'benchmark-server.exe') .;if($LASTEXITCODE-ne0){throw 'Benchmark server build failed.'}}finally{Pop-Location}
if(-not$SkipDependencies){
 $lock=[IO.File]::ReadAllText((Join-Path $project 'dependencies.lock.json'))|ConvertFrom-Json -AsHashtable
 $downloads=Join-Path $build 'downloads';$runtime=Join-Path $build 'runtime';[void][IO.Directory]::CreateDirectory($downloads);[void][IO.Directory]::CreateDirectory($runtime)
 if(-not$DownloadPowerShell){
  $dest=Join-Path $runtime 'powershell';[void][IO.Directory]::CreateDirectory($dest)
  if([IO.Path]::GetFullPath($PSHOME).TrimEnd('\')-ine[IO.Path]::GetFullPath($dest).TrimEnd('\')){
   foreach($file in Get-ChildItem -LiteralPath $PSHOME -Recurse -File|Where-Object{$_.Name-notmatch'(?i)profile\.ps1$'}){
    $relative=[IO.Path]::GetRelativePath($PSHOME,$file.FullName);$target=Join-Path $dest $relative
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target));Copy-Item -LiteralPath $file.FullName -Destination $target -Force
   }
  }
 }
 $components=if($DownloadPowerShell){@('PowerShell','Node','Mihomo','Wintun')}else{@('Node','Mihomo','Wintun')}
 foreach($name in $components){
  $item=$lock[$name];$archive=Join-Path $downloads ($name+'.zip')
  if(-not[IO.File]::Exists($archive)-or(Get-FileSha $archive)-ine$item.Sha256){Write-Host ('Downloading '+$name+' '+$item.Version);Save-RuntimeArchive -Uri $item.Url -Destination $archive}
  if((Get-FileSha $archive)-ine$item.Sha256){throw ($name+' archive checksum failed.')}
  $stage=Join-Path $downloads ($name+'-'+$item.Version);$receipt=Join-Path $stage '.archive-sha256'
  if(-not[IO.File]::Exists($receipt)-or[IO.File]::ReadAllText($receipt).Trim()-ine$item.Sha256){Expand-Archive -LiteralPath $archive -DestinationPath $stage -Force;[IO.File]::WriteAllText($receipt,[string]$item.Sha256)}
  switch($name){
   PowerShell{$dest=Join-Path $runtime 'powershell';[void][IO.Directory]::CreateDirectory($dest);Copy-Item -Path (Join-Path $stage '*') -Destination $dest -Recurse -Force}
   Node{$file=@(Get-ChildItem -LiteralPath $stage -Recurse -Filter node.exe -File);if($file.Count-ne1){throw 'Node archive layout changed.'};Copy-Item -LiteralPath $file[0].FullName -Destination (Join-Path $runtime 'node.exe') -Force}
   Mihomo{$file=@(Get-ChildItem -LiteralPath $stage -Recurse -Filter '*.exe' -File);if($file.Count-ne1){throw 'Mihomo archive layout changed.'};Copy-Item -LiteralPath $file[0].FullName -Destination (Join-Path $runtime 'relay-core.exe') -Force}
   Wintun{Copy-Item -LiteralPath (Join-Path $stage 'wintun\bin\amd64\wintun.dll') -Destination (Join-Path $runtime 'wintun.dll') -Force}
  }
 }
 $sig=Get-AuthenticodeSignature -LiteralPath (Join-Path $runtime 'wintun.dll');if($sig.Status-ne'Valid'-or$sig.SignerCertificate.Subject-notmatch'WireGuard'){throw 'Wintun signature verification failed.'}
 $manifest=@{};foreach($path in @('powershell\pwsh.exe','node.exe','relay-core.exe','wintun.dll')){$manifest[$path]=Get-FileSha (Join-Path $runtime $path)}
 [IO.File]::WriteAllText((Join-Path $build 'runtime-manifest.json'),($manifest|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
}
if(-not$SkipTests){& (Join-Path $PSScriptRoot 'Test.ps1') -GoPath $go}
Write-Host 'Build complete. Configure examples/config.example.json, then run Install.ps1 as administrator.'
