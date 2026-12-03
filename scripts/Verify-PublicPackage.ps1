#Requires -Version 7.5
[CmdletBinding()]
param([string]$ArchivePath)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$project=Split-Path $PSScriptRoot -Parent
$script:problems=[Collections.Generic.List[string]]::new()
$runtimeNames=@('config.json','install-state.json','identity-anchor.json','identity-initialized.json','local-access.json','control-access.json','status.json','usage-ledger.json','usage-status.json','switch-state.json','worker-settings.json','route-settings.json')
function Test-PublicContent([string]$Relative,[string]$Text){
    $name=[IO.Path]::GetFileName($Relative)
    if($name-like'*.local.json'-or$name-like'.env*'-or$name-in$runtimeNames-or$Relative-match'(?:^|/)(providers|tsnet-state|\.git|\.build|\.dist)/'-or$Relative-match'\.(?:exe|dll|zip|log|state|pid|db|key|pfx|pem)$'){
        $script:problems.Add('Runtime or private file: '+$Relative)
    }
    foreach($m in [regex]::Matches($Text,'\bn[A-Za-z0-9]{8,24}CNTRL\b')){
        if($m.Value-notmatch'^n(?:Example|Pending)'){$script:problems.Add('Device identity: '+$Relative)}
    }
    if($Text-match'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'-or$Text-match'\beyJ[A-Za-z0-9_-]{50,}\.[A-Za-z0-9_-]+\.'-or$Text-match'tskey-(?:auth|api|client)-[A-Za-z0-9_-]{8,}'){$script:problems.Add('Credential material: '+$Relative)}
    if($Text-match'[A-Z]:[\\/]+Users[\\/]+(?!Public\b|Default\b)[A-Za-z0-9._-]+'-or$Text-match'[A-Za-z0-9._%+-]+@(?!(?:example\.(?:com|net|org)|[^@\s]*\.invalid)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}'){$script:problems.Add('Personal account reference: '+$Relative)}
    if($Text-match'https://login\.tailscale\.com/a/[A-Za-z0-9]{8,}'){$script:problems.Add('Device login link: '+$Relative)}
    $exampleIps=@('100.64.0.0','100.64.0.20','100.64.0.21','100.64.0.77','100.101.23.45','100.101.23.46')
    foreach($m in [regex]::Matches($Text,'\b100\.(?:\d{1,3}\.){2}\d{1,3}\b')){if($m.Value-notin$exampleIps){$script:problems.Add('Non-example tailnet address: '+$Relative)}}
    $publicHosts=@('github.com','docs.github.com','nodejs.org','www.wintun.net','go.dev','learn.microsoft.com','tailscale.com','login.tailscale.com','derp20b.tailscale.com','schemas.microsoft.com','goproxy.cn','127.0.0.1','other')+$exampleIps
    foreach($m in [regex]::Matches($Text,'https?://[^\s\x22\x27<>`]+')){
        $uri=$null
        if([uri]::TryCreate($m.Value,[UriKind]::Absolute,[ref]$uri)-and$uri.Host){
            if($uri.Host-notin$publicHosts-and$uri.Host-notmatch'(?:^|\.)example\.(?:com|net|org)$|\.invalid$'){$script:problems.Add('Unlisted URL host: '+$Relative)}
            if($uri.UserInfo-and$uri.Host-notmatch'\.invalid$'){$script:problems.Add('URL credentials: '+$Relative)}
        }
    }
}
$count=0
if($ArchivePath){
    $zip=[IO.Compression.ZipFile]::OpenRead([IO.Path]::GetFullPath($ArchivePath))
    try{
        foreach($entry in $zip.Entries){
            if($entry.FullName.EndsWith('/')){continue}
            $path=$entry.FullName.Replace('\','/');$parts=$path.Split('/')
            if($path.StartsWith('/')-or$path.Contains(':')-or$parts-contains'..'-or$parts.Count-lt2-or(($entry.ExternalAttributes-shr16)-band61440)-eq40960){throw 'Archive contains an invalid path or symbolic link.'}
            $relative=$parts[1..($parts.Count-1)]-join'/'
            if($relative-notmatch'^(?:README(?:\.en)?\.md|LICENSE|THIRD-PARTY-NOTICES\.md|\.gitignore|\.gitattributes|dependencies\.lock\.json|Install\.ps1|Uninstall\.ps1|(?:src|scripts|tests|docs|examples|\.github)/.+)$'){throw 'Archive contains a file outside the source distribution.'}
            if($entry.Length-gt2MB){throw 'Archive contains an oversized source file.'}
            $stream=$entry.Open();$reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$true)
            try{$text=$reader.ReadToEnd()}finally{$reader.Dispose();$stream.Dispose()}
            Test-PublicContent $relative $text;$count++
        }
    }finally{$zip.Dispose()}
}else{
    $files=@(Get-ChildItem -LiteralPath $project -Recurse -File -Force|Where-Object{[IO.Path]::GetRelativePath($project,$_.FullName)-notmatch'(?:^|[\\/])(\.build|\.dist|\.git)[\\/]'-and$_.Name-notlike'*.local.json'-and$_.Name-notlike'.env*'})
    foreach($file in $files){Test-PublicContent ([IO.Path]::GetRelativePath($project,$file.FullName).Replace('\','/')) ([IO.File]::ReadAllText($file.FullName));$count++}
}
if(-not$count){throw 'No public source files were found.'}
if($script:problems.Count){throw (($script:problems|Select-Object -Unique)-join[Environment]::NewLine)}
[pscustomobject]@{State='Passed';SourceFiles=$count;ArchiveChecked=[bool]$ArchivePath;RuntimeStateIncluded=$false;BinariesIncluded=$false}|ConvertTo-Json -Compress
