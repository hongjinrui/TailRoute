#Requires -Version 7.5
[CmdletBinding()]
param([ValidatePattern('^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$')][string]$Version='0.1.4')
Set-StrictMode -Version Latest;$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Common.ps1');$project=Get-ProjectRoot;$dist=Join-Path $project '.dist';[void][IO.Directory]::CreateDirectory($dist)
& (Join-Path $PSScriptRoot 'Verify-PublicPackage.ps1')
$stage=Join-Path $dist ('stage-'+[guid]::NewGuid().ToString('N'));$folder=Join-Path $stage ('tailroute-'+$Version);[void][IO.Directory]::CreateDirectory($folder)
try{
 foreach($entry in @('README.md','README.en.md','LICENSE','THIRD-PARTY-NOTICES.md','.gitignore','.gitattributes','dependencies.lock.json','Install.ps1','Uninstall.ps1','src','scripts','tests','docs','examples','.github')){
  $source=Get-Item -LiteralPath (Join-Path $project $entry) -Force
  if($source.Attributes-band[IO.FileAttributes]::ReparsePoint){throw 'Package sources must be regular files and directories.'}
  $items=if($source.PSIsContainer){@(Get-ChildItem -LiteralPath $source.FullName -Recurse -File -Force)}else{@($source)}
  foreach($file in $items){$relative=[IO.Path]::GetRelativePath($project,$file.FullName);if($file.Name-like'*.local.json'-or$file.Name-like'.env*'-or$relative-match'(?:^|[\\/])(\.git|\.build|\.dist)[\\/]'){continue};if($file.Attributes-band[IO.FileAttributes]::ReparsePoint){throw 'Package sources must be regular files.'};$dest=Join-Path $folder $relative;[void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest));Copy-Item -LiteralPath $file.FullName -Destination $dest}
 }
 $zip=Join-Path $dist ('tailroute-'+$Version+'-source.zip');if(Test-Path -LiteralPath $zip){Remove-Item -LiteralPath $zip}
 Compress-Archive -LiteralPath $folder -DestinationPath $zip -CompressionLevel Optimal
 & (Join-Path $PSScriptRoot 'Verify-PublicPackage.ps1') -ArchivePath $zip
 $hash=Get-FileSha $zip;[IO.File]::WriteAllText(($zip+'.sha256'),($hash.ToLowerInvariant()+'  '+[IO.Path]::GetFileName($zip)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
 [pscustomobject]@{Zip=$zip;Bytes=(Get-Item -LiteralPath $zip).Length;Sha256=$hash}|ConvertTo-Json -Compress
}finally{$resolved=[IO.Path]::GetFullPath($stage);if(-not$resolved.StartsWith([IO.Path]::GetFullPath($dist)+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw 'Package cleanup path mismatch.'};if(Test-Path -LiteralPath $resolved){Remove-Item -LiteralPath $resolved -Recurse -Force}}
