param([Parameter(Mandatory)][string]$Project,[Parameter(Mandatory)][string]$RenderDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$checks=0
$verify=Join-Path $Project 'scripts\Verify-PublicPackage.ps1'
$fixture=Join-Path $RenderDirectory 'archive-fixtures';[void][IO.Directory]::CreateDirectory($fixture)
function Make-Archive([string]$Name,[string]$Content){
 $path=Join-Path $fixture ([guid]::NewGuid().ToString('N')+'.zip')
 $zip=[IO.Compression.ZipFile]::Open($path,[IO.Compression.ZipArchiveMode]::Create)
 try{$entry=$zip.CreateEntry('tailroute-0.1.1/'+$Name);$writer=[IO.StreamWriter]::new($entry.Open(),[Text.UTF8Encoding]::new($false));try{$writer.Write($Content)}finally{$writer.Dispose()}}finally{$zip.Dispose()}
 return $path
}
function Must-Reject([string]$Name,[string]$Content){
 $path=Make-Archive $Name $Content;$rejected=$false
 try{$null=& $verify -ArchivePath $path}catch{$rejected=$true}
 if(-not$rejected){throw ('Private archive fixture was accepted: '+$Name)};$script:checks++
}
Must-Reject 'config.local.json' '{}'
Must-Reject '.env' 'PRIVATE_TOKEN=fixture'
Must-Reject 'src/status.json' '{}'
Must-Reject 'src/providers/cached.yaml' 'proxies: []'
Must-Reject 'README.md' ('n'+'PrivateFixtureABC'+'CNTRL')
Must-Reject 'README.md' ('reader'+'@'+'mail.test')
Must-Reject 'README.md' ('tskey-'+'auth-'+('x'*30))
Must-Reject 'README.md' ('https://'+'private-provider.test'+'/sub?token='+('x'*30))
Must-Reject 'README.md' ('100.110.0.'+'99')
Must-Reject '../outside.txt' 'outside'
Must-Reject 'bin/runtime.exe' 'binary'
$valid=Make-Archive 'README.md' 'Use https://subscription.example.invalid/clash.yaml and 100.64.0.20 as examples.'
$result=(& $verify -ArchivePath $valid|Out-String)|ConvertFrom-Json
if($result.State-cne'Passed'-or$result.SourceFiles-ne1-or-not$result.ArchiveChecked){throw 'Public example archive was rejected.'};$checks++
[pscustomobject]@{Suite='PublicArchive';State='Passed';Assertions=$checks;PrivateConfigReads=0}|ConvertTo-Json -Compress
