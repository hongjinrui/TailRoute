[CmdletBinding()]
param(
    [ValidateSet('None','Initialize','Summary','Publish','Reserve','Settle','AddBytes','Counter','EstimatedCounter','ProviderSnapshot')][string]$Action='None',
    [string]$RootDirectory='C:\ProgramData\TailRoute',
    [string]$SubscriptionId,
    [guid]$RequestId=[guid]::Empty,
    [long]$Bytes=0,
    [ValidateSet('Observed','Estimated','Unknown')][string]$MeasurementKind='Observed',
    [string]$Scope='ToolTransport',
    [string]$Source='core-total',
    [string]$CounterEpoch='default',
    [string]$Outcome='Completed',
    [ValidateSet('Automatic','ManualEnable')][string]$BudgetClass='Automatic',
    [guid]$EnableRequestId=[guid]::Empty,
    [long]$Upload=0,[long]$Download=0,[long]$Total=0,[long]$Expire=0,
    [datetimeoffset]$At=[datetimeoffset]::UtcNow
)

# Dot-source for worker integration. No network requests, provider resets, system
# configuration changes or automatic initialization happen when dot-sourced.
# The caller must protect RootDirectory; never expose its choice as a privileged
# task argument to an untrusted user. All filenames below are fixed under root.

function Get-RelayUsageSubscriptionId {
    param([Parameter(Mandatory)][string]$Url)
    if($Url.Length-gt8192-or$Url-match'[\x00-\x20\x7f]'){throw 'UsageInvalidSubscriptionUrl'}
    $uri=$null
    if(-not[uri]::TryCreate($Url,[UriKind]::Absolute,[ref]$uri)-or$uri.Scheme-notin@('http','https')-or$uri.UserInfo-or$uri.Fragment){throw 'UsageInvalidSubscriptionUrl'}
    # An existing persisted ID may instead be reused when an account rotates URL
    # credentials. Never log Url or derive a display name from its path/query.
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($uri.AbsoluteUri)))
}

function Get-RelayUsagePeriod {
    param([datetimeoffset]$At=[datetimeoffset]::UtcNow)
    $zone=$null
    foreach($name in @('Asia/Shanghai','China Standard Time')){try{$zone=[TimeZoneInfo]::FindSystemTimeZoneById($name);break}catch{}}
    if(-not$zone){throw 'UsageShanghaiTimezoneUnavailable'}
    $local=[TimeZoneInfo]::ConvertTime($At,$zone)
    return @{Month=$local.ToString('yyyy-MM',[Globalization.CultureInfo]::InvariantCulture);Day=$local.ToString('yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture);Timezone='Asia/Shanghai'}
}

function Convert-RelayUsageUtc {
    param($Value)
    if($Value-is[datetimeoffset]){return $Value.ToUniversalTime()}
    if($Value-is[datetime]){return ([datetimeoffset]$Value).ToUniversalTime()}
    $parsed=[datetimeoffset]::MinValue
    if($Value-isnot[string]-or-not[datetimeoffset]::TryParse($Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind,[ref]$parsed)){throw 'UsageInvalidTimestamp'}
    return $parsed.ToUniversalTime()
}

function Convert-RelayUsageBytes {
    param($Value)
    if($Value-isnot[byte]-and$Value-isnot[int16]-and$Value-isnot[uint16]-and$Value-isnot[int32]-and$Value-isnot[uint32]-and$Value-isnot[int64]-and$Value-isnot[uint64]-and$Value-isnot[decimal]){throw 'UsageInvalidBytes'}
    $n=[decimal]$Value
    if($n-lt0-or$n-gt9000000000000000-or[decimal]::Truncate($n)-ne$n){throw 'UsageInvalidBytes'}
    return [long]$n
}

function Add-RelayUsageNumber {
    param([long]$Left,[long]$Right)
    return Convert-RelayUsageBytes ([decimal]$Left+[decimal]$Right)
}

function Assert-RelayUsageId {
    param([string]$Id)
    if($Id-cnotmatch'^[A-F0-9]{64}$'){throw 'UsageInvalidSubscriptionId'}
}

function Get-RelayUsagePaths {
    param([Parameter(Mandatory)][string]$RootDirectory)
    $root=[IO.Path]::GetFullPath($RootDirectory)
    if(-not[IO.Directory]::Exists($root)){throw 'UsageRootMissing'}
    $cursor=Get-Item -LiteralPath $root -Force -ErrorAction Stop
    while($cursor){
        if($cursor.Attributes-band[IO.FileAttributes]::ReparsePoint){throw 'UsageReparsePath'}
        $cursor=$cursor.Parent
    }
    $paths=@{Root=$root;Ledger=(Join-Path $root 'usage-ledger.json');Anchor=(Join-Path $root 'usage-ledger.initialized.json');Lock=(Join-Path $root 'usage-ledger.lock')}
    foreach($key in @('Ledger','Anchor','Lock')){
        if(Test-Path -LiteralPath $paths[$key]){if((Get-Item -LiteralPath $paths[$key] -Force).Attributes-band[IO.FileAttributes]::ReparsePoint){throw 'UsageReparsePath'}}
    }
    return $paths
}

function Enter-RelayUsageLock {
    param($Paths,[int]$TimeoutMilliseconds=2000)
    $deadline=[datetime]::UtcNow.AddMilliseconds([Math]::Max(0,[Math]::Min(15000,$TimeoutMilliseconds)))
    do{
        try{return [IO.File]::Open($Paths.Lock,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)}
        catch [IO.IOException]{if([datetime]::UtcNow-ge$deadline){throw 'UsageBusy'};Start-Sleep -Milliseconds 25}
    }while($true)
}

function Write-RelayUsageAtomic {
    param([string]$Path,$Value)
    if((Test-Path -LiteralPath $Path)-and((Get-Item -LiteralPath $Path -Force).Attributes-band[IO.FileAttributes]::ReparsePoint)){throw 'UsageReparsePath'}
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 40 -Compress))
    if($bytes.Length-gt16777216){throw 'UsageLedgerTooLarge'}
    $temp=$Path+'.tmp-'+[guid]::NewGuid().ToString('N');$stream=$null
    try{
        $stream=[IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $stream.Write($bytes,0,$bytes.Length);$stream.Flush($true);$stream.Dispose();$stream=$null
        if([IO.File]::Exists($Path)){[IO.File]::Replace($temp,$Path,[NullString]::Value)}else{[IO.File]::Move($temp,$Path)}
    }finally{if($stream){$stream.Dispose()};if([IO.File]::Exists($temp)){[IO.File]::Delete($temp)}}
}

function New-RelayUsageLedger {
    param([datetimeoffset]$At)
    return @{SchemaVersion=1;LedgerId=[guid]::NewGuid().ToString('D');CreatedUtc=$At.ToUniversalTime().ToString('o');UpdatedUtc=$At.ToUniversalTime().ToString('o');Timezone='Asia/Shanghai';
        Limits=@{AutomaticProbeMonthlyBytes=268435456L;AutomaticProbeDailyBytes=16777216L};
        Coverage=@{ToolBytes='Observed/estimated by declared source; potentially overlapping scopes must not be summed as a bill';AutomaticProbe='Reservations and settlements only; application/transport estimates, not provider billing';Provider='Whole subscription account, including other apps/devices';UnknownScopes=@('Native health checks not included unless explicitly sampled','Control/log/provider refresh and protocol overhead not fully attributed','Traffic before first counter sample or during counter reset gaps','Provider billing multipliers and other applications');Calendar='Shanghai month/day by observation time; probe settlements remain in reservation period'};
        Subscriptions=@{};CumulativeSources=@{};CounterEvents=@();CounterEventCount=0L;UnknownMonths=@{}}
}

function Assert-RelayUsageLedger {
    param($Ledger)
    if($Ledger-isnot[Collections.IDictionary]-or$Ledger.SchemaVersion-ne1-or$Ledger.Timezone-cne'Asia/Shanghai'-or$Ledger.Subscriptions-isnot[Collections.IDictionary]-or$Ledger.Limits-isnot[Collections.IDictionary]-or$Ledger.CumulativeSources-isnot[Collections.IDictionary]-or$Ledger.UnknownMonths-isnot[Collections.IDictionary]){throw 'UsageLedgerCorrupt'}
    $null=Convert-RelayUsageUtc $Ledger.CreatedUtc;$null=Convert-RelayUsageUtc $Ledger.UpdatedUtc
    $guid=[guid]::Empty;if(-not[guid]::TryParse([string]$Ledger.LedgerId,[ref]$guid)){throw 'UsageLedgerCorrupt'}
    foreach($key in @('AutomaticProbeMonthlyBytes','AutomaticProbeDailyBytes')){$null=Convert-RelayUsageBytes $Ledger.Limits[$key]}
    if([long]$Ledger.Limits.AutomaticProbeMonthlyBytes-gt4294967296-or[long]$Ledger.Limits.AutomaticProbeDailyBytes-gt134217728){throw 'UsageLedgerCorrupt'}
    if($Ledger.Subscriptions.Count-gt1024-or@($Ledger.CounterEvents).Count-gt256-or(Convert-RelayUsageBytes $Ledger.CounterEventCount)-lt@($Ledger.CounterEvents).Count){throw 'UsageLedgerCorrupt'}
    foreach($id in $Ledger.Subscriptions.Keys){
        Assert-RelayUsageId $id;$sub=$Ledger.Subscriptions[$id]
        if($sub-isnot[Collections.IDictionary]-or$sub.Months-isnot[Collections.IDictionary]-or$sub.Counters-isnot[Collections.IDictionary]-or$sub.ProviderHistory-isnot[Collections.IDictionary]-or-not$sub.Contains('ProviderSnapshots')-or@($sub.ProviderSnapshots).Count-gt256){throw 'UsageLedgerCorrupt'}
        foreach($monthKey in $sub.Months.Keys){
            if($monthKey-cnotmatch'^\d{4}-(?:0[1-9]|1[0-2])$'){throw 'UsageLedgerCorrupt'}
            $month=$sub.Months[$monthKey]
            if($month-isnot[Collections.IDictionary]-or$month.Days-isnot[Collections.IDictionary]-or$month.Reservations-isnot[Collections.IDictionary]-or$month.Additions-isnot[Collections.IDictionary]-or$month.Additions.Count-gt1024){throw 'UsageLedgerCorrupt'}
            $sums=@{ObservedBytes=0L;EstimatedBytes=0L;ProbeReservedBytes=0L;ProbeSettledBytes=0L}
            foreach($key in $sums.Keys){$null=Convert-RelayUsageBytes $month[$key]}
            foreach($dayKey in $month.Days.Keys){
                $date=[datetime]::MinValue
                if(-not$dayKey.StartsWith($monthKey+'-',[StringComparison]::Ordinal)-or-not[datetime]::TryParseExact($dayKey,'yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$date)){throw 'UsageLedgerCorrupt'}
                foreach($key in @($sums.Keys)){$sums[$key]=Add-RelayUsageNumber $sums[$key] (Convert-RelayUsageBytes $month.Days[$dayKey][$key])}
            }
            foreach($key in $sums.Keys){if($sums[$key]-ne[long]$month[$key]){throw 'UsageLedgerCorrupt'}}
            $reserved=0L;$settled=0L
            foreach($rid in $month.Reservations.Keys){
                $g=[guid]::Empty;$r=$month.Reservations[$rid]
                if(-not[guid]::TryParse($rid,[ref]$g)-or$r-isnot[Collections.IDictionary]-or$r.Month-cne$monthKey-or-not$month.Days.Contains($r.Day)-or$r.State-notin@('Reserved','SettledObserved','SettledEstimated','SettledUnknown')){throw 'UsageLedgerCorrupt'}
                $n=Convert-RelayUsageBytes $r.ReservedBytes;$charged=Convert-RelayUsageBytes $r.ChargedBytes
                if($n-le0){throw 'UsageLedgerCorrupt'}
                if($r.Contains('BudgetClass')-and$r.BudgetClass-notin@('Automatic','ManualEnable')){throw 'UsageLedgerCorrupt'}
                if($r.Contains('BudgetClass')-and$r.BudgetClass-ceq'ManualEnable'){
                    $enableId=[guid]::Empty
                    if($n-gt12MB-or-not$r.Contains('EnableRequestId')-or-not[guid]::TryParse([string]$r.EnableRequestId,[ref]$enableId)-or$enableId-eq[guid]::Empty){throw 'UsageLedgerCorrupt'}
                }
                if($r.State-ceq'Reserved'){if($charged-ne0){throw 'UsageLedgerCorrupt'};$reserved=Add-RelayUsageNumber $reserved $n}else{$settled=Add-RelayUsageNumber $settled $charged}
            }
            if($reserved-ne[long]$month.ProbeReservedBytes-or$settled-ne[long]$month.ProbeSettledBytes){throw 'UsageLedgerCorrupt'}
        }
        foreach($sourceName in $sub.Counters.Keys){
            if($sourceName-cnotmatch'^[A-Za-z][A-Za-z0-9_.-]{0,63}$'){throw 'UsageLedgerCorrupt'}
            $c=$sub.Counters[$sourceName];$null=Convert-RelayUsageBytes $c.LastValue;$null=Convert-RelayUsageUtc $c.LastCapturedUtc
            if($c.ResetCount-lt0-or$c.Epoch-cnotmatch'^[A-Za-z0-9_.:-]{1,100}$'){throw 'UsageLedgerCorrupt'}
        }
        foreach($snapshot in @($sub.ProviderSnapshots)){
            if($snapshot-isnot[Collections.IDictionary]){throw 'UsageLedgerCorrupt'}
            foreach($key in @('Upload','Download','Total','Expire')){$null=Convert-RelayUsageBytes $snapshot[$key]}
            $null=Convert-RelayUsageUtc $snapshot.CapturedUtc
        }
    }
    foreach($name in $Ledger.CumulativeSources.Keys){
        $c=$Ledger.CumulativeSources[$name]
        if($name-cnotmatch'^[A-Za-z][A-Za-z0-9_.-]{0,63}$'-or$c.Epoch-cnotmatch'^[A-Za-z0-9_.:-]{1,100}$'-or$c.Kind-notin@('Observed','Estimated')){throw 'UsageLedgerCorrupt'}
        $null=Convert-RelayUsageBytes $c.LastValue;$null=Convert-RelayUsageUtc $c.LastCapturedUtc
        if($c.LastSubscriptionId){Assert-RelayUsageId $c.LastSubscriptionId}
    }
    foreach($key in $Ledger.UnknownMonths.Keys){
        if($key-cnotmatch'^\d{4}-(?:0[1-9]|1[0-2])$'){throw 'UsageLedgerCorrupt'}
        $m=$Ledger.UnknownMonths[$key]
        foreach($pair in @(@('TrackedBytes','Days'),@('EstimatedBytes','EstimatedDays'))){
            $n=Convert-RelayUsageBytes $m[$pair[0]];$sum=0L;$days=$m[$pair[1]]
            if($days-isnot[Collections.IDictionary]){throw 'UsageLedgerCorrupt'}
            foreach($dayKey in $days.Keys){if(-not$dayKey.StartsWith($key+'-',[StringComparison]::Ordinal)){throw 'UsageLedgerCorrupt'};$sum=Add-RelayUsageNumber $sum (Convert-RelayUsageBytes $days[$dayKey])}
            if($sum-ne$n){throw 'UsageLedgerCorrupt'}
        }
    }
}

function Read-RelayUsageLedger {
    param($Paths)
    if(-not[IO.File]::Exists($Paths.Ledger)-or-not[IO.File]::Exists($Paths.Anchor)){throw 'UsageLedgerMissing'}
    if((Get-Item -LiteralPath $Paths.Ledger).Length-gt16777216-or(Get-Item -LiteralPath $Paths.Anchor).Length-gt4096){throw 'UsageLedgerCorrupt'}
    try{
        $ledger=[IO.File]::ReadAllText($Paths.Ledger,[Text.Encoding]::UTF8)|ConvertFrom-Json -AsHashtable -ErrorAction Stop
        $anchor=[IO.File]::ReadAllText($Paths.Anchor,[Text.Encoding]::UTF8)|ConvertFrom-Json -AsHashtable -ErrorAction Stop
        Assert-RelayUsageLedger $ledger
        if($anchor.SchemaVersion-ne1-or$anchor.LedgerId-cne$ledger.LedgerId){throw 'UsageLedgerCorrupt'}
        return $ledger
    }catch{throw 'UsageLedgerCorrupt'}
}

function Initialize-RelayUsageLedger {
    param([Parameter(Mandatory)][string]$RootDirectory,[datetimeoffset]$At=[datetimeoffset]::UtcNow)
    $paths=Get-RelayUsagePaths $RootDirectory;$held=Enter-RelayUsageLock $paths
    try{
        if([IO.File]::Exists($paths.Ledger)-and[IO.File]::Exists($paths.Anchor)){$l=Read-RelayUsageLedger $paths;return @{Initialized=$false;LedgerId=$l.LedgerId}}
        if([IO.File]::Exists($paths.Ledger)-or[IO.File]::Exists($paths.Anchor)){throw 'UsageInitializationRefused'}
        $ledger=New-RelayUsageLedger $At
        # Write the anchor first: an interrupted first initialization must fail
        # closed on the next run, not silently manufacture a fresh allowance.
        Write-RelayUsageAtomic $paths.Anchor @{SchemaVersion=1;LedgerId=$ledger.LedgerId;CreatedUtc=$At.ToUniversalTime().ToString('o')}
        Write-RelayUsageAtomic $paths.Ledger $ledger
        return @{Initialized=$true;LedgerId=$ledger.LedgerId}
    }finally{$held.Dispose()}
}

function Get-RelayUsageSubscription {
    param($Ledger,[string]$SubscriptionId,[datetimeoffset]$At)
    Assert-RelayUsageId $SubscriptionId
    if(-not$Ledger.Subscriptions.Contains($SubscriptionId)){$Ledger.Subscriptions[$SubscriptionId]=@{CreatedUtc=$At.ToUniversalTime().ToString('o');Months=@{};Counters=@{};CounterEvents=@();ProviderSnapshots=@();ProviderHistory=@{}}}
    return $Ledger.Subscriptions[$SubscriptionId]
}

function Get-RelayUsageMonth {
    param($Subscription,$Period)
    if(-not$Subscription.Months.Contains($Period.Month)){$Subscription.Months[$Period.Month]=@{ObservedBytes=0L;EstimatedBytes=0L;ProbeReservedBytes=0L;ProbeSettledBytes=0L;Days=@{};Reservations=@{};Additions=@{};Scopes=@{}}}
    $month=$Subscription.Months[$Period.Month]
    if(-not$month.Days.Contains($Period.Day)){$month.Days[$Period.Day]=@{ObservedBytes=0L;EstimatedBytes=0L;ProbeReservedBytes=0L;ProbeSettledBytes=0L}}
    return $month
}

function Add-RelayUsageMeasurement {
    param($Subscription,$Period,[long]$Bytes,[ValidateSet('Observed','Estimated')][string]$Kind,[string]$Scope)
    if($Scope-cnotmatch'^[A-Za-z][A-Za-z0-9_.-]{0,63}$'){throw 'UsageInvalidScope'}
    $month=Get-RelayUsageMonth $Subscription $Period;$key=$Kind+'Bytes'
    $month[$key]=Add-RelayUsageNumber $month[$key] $Bytes;$month.Days[$Period.Day][$key]=Add-RelayUsageNumber $month.Days[$Period.Day][$key] $Bytes
    if(-not$month.Scopes.Contains($Scope)){$month.Scopes[$Scope]=@{ObservedBytes=0L;EstimatedBytes=0L}}
    $month.Scopes[$Scope][$key]=Add-RelayUsageNumber $month.Scopes[$Scope][$key] $Bytes
}

function Invoke-RelayUsageTransaction {
    param([string]$RootDirectory,[scriptblock]$Operation,[datetimeoffset]$At=[datetimeoffset]::UtcNow)
    $paths=Get-RelayUsagePaths $RootDirectory;$held=Enter-RelayUsageLock $paths
    try{$ledger=Read-RelayUsageLedger $paths;$result=& $Operation $ledger;$ledger.UpdatedUtc=$At.ToUniversalTime().ToString('o');Assert-RelayUsageLedger $ledger;Write-RelayUsageAtomic $paths.Ledger $ledger;return $result}finally{$held.Dispose()}
}

function Find-RelayUsageReservation {
    param($Subscription,[string]$Id)
    $found=@(foreach($key in $Subscription.Months.Keys){$m=$Subscription.Months[$key];if($m.Reservations.Contains($Id)){@{Month=$m;Record=$m.Reservations[$Id]}}})
    if($found.Count-gt1){throw 'UsageLedgerCorrupt'}
    if($found.Count){return $found[0]};return $null
}

function Get-RelayUsageProbeTotals {
    param($Ledger,$Period,[ValidateSet('Automatic','ManualEnable')][string]$BudgetClass='Automatic')
    $monthly=0L;$daily=0L;$reserved=0L;$settled=0L
    foreach($sub in $Ledger.Subscriptions.Values){
        if(-not$sub.Months.Contains($Period.Month)){continue};$m=$sub.Months[$Period.Month]
        foreach($r in $m.Reservations.Values){
            $kind=if($r.Contains('BudgetClass')){[string]$r.BudgetClass}else{'Automatic'}
            if($kind-cne$BudgetClass){continue}
            $counted=if($r.State-ceq'Reserved'){[long]$r.ReservedBytes}else{[long]$r.ChargedBytes}
            if($r.State-ceq'Reserved'){$reserved=Add-RelayUsageNumber $reserved $counted}else{$settled=Add-RelayUsageNumber $settled $counted}
            if($r.Day-ceq$Period.Day){$daily=Add-RelayUsageNumber $daily $counted}
        }
    }
    $monthly=Add-RelayUsageNumber $reserved $settled
    return @{Monthly=$monthly;Daily=$daily;Reserved=$reserved;Settled=$settled}
}

function Reserve-RelayUsageProbe {
    param([Parameter(Mandatory)][string]$RootDirectory,[Parameter(Mandatory)][string]$SubscriptionId,[Parameter(Mandatory)][guid]$RequestId,[Parameter(Mandatory)][long]$Bytes,[datetimeoffset]$At=[datetimeoffset]::UtcNow,[ValidateSet('Automatic','ManualEnable')][string]$BudgetClass='Automatic',[guid]$EnableRequestId=[guid]::Empty)
    if($RequestId-eq[guid]::Empty-or$Bytes-le0){throw 'UsageInvalidReservation'};$Bytes=Convert-RelayUsageBytes $Bytes;$period=Get-RelayUsagePeriod $At;$id=$RequestId.ToString('D')
    if($BudgetClass-ceq'ManualEnable'-and($EnableRequestId-eq[guid]::Empty-or$Bytes-gt12MB)){throw 'UsageInvalidManualReservation'}
    Invoke-RelayUsageTransaction $RootDirectory {
        param($ledger)
        $sub=Get-RelayUsageSubscription $ledger $SubscriptionId $At;$old=Find-RelayUsageReservation $sub $id
        if($old){
            $oldClass=if($old.Record.Contains('BudgetClass')){[string]$old.Record.BudgetClass}else{'Automatic'}
            if([long]$old.Record.ReservedBytes-ne$Bytes-or$oldClass-cne$BudgetClass-or($BudgetClass-ceq'ManualEnable'-and$old.Record.EnableRequestId-cne$EnableRequestId.ToString('D'))){throw 'UsageReservationConflict'}
            return @{Allowed=$true;Idempotent=$true;State=$old.Record.State;RequestId=$id;Month=$old.Record.Month;Day=$old.Record.Day}
        }
        $m=Get-RelayUsageMonth $sub $period;$day=$m.Days[$period.Day]
        $totals=Get-RelayUsageProbeTotals $ledger $period;$monthly=$totals.Monthly;$daily=$totals.Daily
        if($BudgetClass-ceq'Automatic'-and([decimal]$monthly+$Bytes-gt[long]$ledger.Limits.AutomaticProbeMonthlyBytes-or[decimal]$daily+$Bytes-gt[long]$ledger.Limits.AutomaticProbeDailyBytes)){return @{Allowed=$false;Reason='AutomaticProbeBudgetReached';Month=$period.Month;Day=$period.Day}}
        $m.Reservations[$id]=@{RequestId=$id;Month=$period.Month;Day=$period.Day;BudgetClass=$BudgetClass;EnableRequestId=$(if($BudgetClass-ceq'ManualEnable'){$EnableRequestId.ToString('D')}else{$null});ReservedBytes=$Bytes;ChargedBytes=0L;State='Reserved';CreatedUtc=$At.ToUniversalTime().ToString('o');SettledUtc=$null;Outcome=$null}
        $m.ProbeReservedBytes=Add-RelayUsageNumber $m.ProbeReservedBytes $Bytes;$day.ProbeReservedBytes=Add-RelayUsageNumber $day.ProbeReservedBytes $Bytes
        return @{Allowed=$true;Idempotent=$false;State='Reserved';RequestId=$id;Month=$period.Month;Day=$period.Day}
    } $At
}

function Settle-RelayUsageProbe {
    param([Parameter(Mandatory)][string]$RootDirectory,[Parameter(Mandatory)][string]$SubscriptionId,[Parameter(Mandatory)][guid]$RequestId,[ValidateSet('Observed','Estimated','Unknown')][string]$MeasurementKind='Unknown',[long]$Bytes=0,[ValidateSet('Completed','Cancelled','Failed','Interrupted')][string]$Outcome='Completed',[datetimeoffset]$At=[datetimeoffset]::UtcNow)
    $Bytes=Convert-RelayUsageBytes $Bytes;$id=$RequestId.ToString('D')
    Invoke-RelayUsageTransaction $RootDirectory {
        param($ledger)
        $sub=Get-RelayUsageSubscription $ledger $SubscriptionId $At;$found=Find-RelayUsageReservation $sub $id
        if(-not$found){throw 'UsageReservationMissing'};$r=$found.Record;$m=$found.Month
        $charged=if($MeasurementKind-ceq'Unknown'){[long]$r.ReservedBytes}else{$Bytes};$nextState='Settled'+$MeasurementKind
        if($r.State-cne'Reserved'){if($r.State-cne$nextState-or[long]$r.ChargedBytes-ne$charged-or$r.Outcome-cne$Outcome){throw 'UsageSettlementConflict'};return @{Settled=$true;Idempotent=$true;ChargedBytes=$charged;Month=$r.Month;Day=$r.Day}}
        $day=$m.Days[$r.Day];$m.ProbeReservedBytes=[long]$m.ProbeReservedBytes-[long]$r.ReservedBytes;$day.ProbeReservedBytes=[long]$day.ProbeReservedBytes-[long]$r.ReservedBytes
        $m.ProbeSettledBytes=Add-RelayUsageNumber $m.ProbeSettledBytes $charged;$day.ProbeSettledBytes=Add-RelayUsageNumber $day.ProbeSettledBytes $charged
        $r.ChargedBytes=$charged;$r.State=$nextState;$r.SettledUtc=$At.ToUniversalTime().ToString('o');$r.Outcome=$Outcome
        return @{Settled=$true;Idempotent=$false;ChargedBytes=$charged;Month=$r.Month;Day=$r.Day;MeasurementKind=$MeasurementKind}
    } $At
}

function Add-RelayUsageBytes {
    param([Parameter(Mandatory)][string]$RootDirectory,[Parameter(Mandatory)][string]$SubscriptionId,[Parameter(Mandatory)][guid]$EventId,[long]$Bytes,[ValidateSet('Observed','Estimated')][string]$MeasurementKind='Observed',[string]$Scope='ToolTransport',[datetimeoffset]$At=[datetimeoffset]::UtcNow)
    if($EventId-eq[guid]::Empty){throw 'UsageInvalidEventId'};$Bytes=Convert-RelayUsageBytes $Bytes;$period=Get-RelayUsagePeriod $At;$id=$EventId.ToString('D')
    Invoke-RelayUsageTransaction $RootDirectory {
        param($ledger)
        $sub=Get-RelayUsageSubscription $ledger $SubscriptionId $At
        foreach($oldMonth in $sub.Months.Values){if($oldMonth.Additions.Contains($id)){$old=$oldMonth.Additions[$id];if($old.Bytes-ne$Bytes-or$old.Kind-cne$MeasurementKind-or$old.Scope-cne$Scope){throw 'UsageAdditionConflict'};return @{Added=$false;Idempotent=$true}}}
        $m=Get-RelayUsageMonth $sub $period
        if($m.Additions.Count-ge1024){throw 'UsageAdditionsLimitUseCumulative'}
        Add-RelayUsageMeasurement $sub $period $Bytes $MeasurementKind $Scope
        $sub.Months[$period.Month].Additions[$id]=@{Bytes=$Bytes;Kind=$MeasurementKind;Scope=$Scope;AtUtc=$At.ToUniversalTime().ToString('o')}
        return @{Added=$true;Idempotent=$false;Bytes=$Bytes;Month=$period.Month}
    } $At
}

function Add-RelayUsageCounterSample {
    param([Parameter(Mandatory)][string]$RootDirectory,[Parameter(Mandatory)][string]$SubscriptionId,[string]$Source='core-total',[string]$CounterEpoch='default',[long]$CounterBytes,[string]$Scope='ToolTransport',[datetimeoffset]$At=[datetimeoffset]::UtcNow)
    Record-RelayUsageCumulative -RootDirectory $RootDirectory -SubscriptionId $SubscriptionId -Source $Source -CoreEpoch $CounterEpoch -CounterBytes $CounterBytes -Scope $Scope -At $At
}

function Record-RelayUsageCumulative {
    param([Parameter(Mandatory)][string]$RootDirectory,[AllowEmptyString()][string]$SubscriptionId='',[string]$Source='core-total',[string]$CoreEpoch='default',[long]$CounterBytes,[string]$Scope='ToolTransport',[ValidateSet('Observed','Estimated')][string]$MeasurementKind='Observed',[switch]$AttributionUncertain,[datetimeoffset]$At=[datetimeoffset]::UtcNow)
    if($SubscriptionId){Assert-RelayUsageId $SubscriptionId}
    if($Source-cnotmatch'^[A-Za-z][A-Za-z0-9_.-]{0,63}$'-or$CoreEpoch-cnotmatch'^[A-Za-z0-9_.:-]{1,100}$'-or$Scope-cnotmatch'^[A-Za-z][A-Za-z0-9_.-]{0,63}$'){throw 'UsageInvalidCounterSource'}
    $CounterBytes=Convert-RelayUsageBytes $CounterBytes;$period=Get-RelayUsagePeriod $At
    Invoke-RelayUsageTransaction $RootDirectory {
        param($ledger)
        $old=$ledger.CumulativeSources[$Source];$delta=0L;$reason='Increment';$reset=$false;$crossed=$false;$assign=$false
        if(-not$old){$reason='InitialBaseline';$old=@{LastValue=0L;Epoch=$CoreEpoch;LastCapturedUtc=$At.ToUniversalTime().ToString('o');ResetCount=0;LastMonth=$period.Month;LastSubscriptionId='';Kind=$MeasurementKind};$ledger.CumulativeSources[$Source]=$old}
        else{
            if($old.Kind-cne$MeasurementKind){throw 'UsageCounterKindConflict'}
            if($At-lt(Convert-RelayUsageUtc $old.LastCapturedUtc)){throw 'UsageOutOfOrderCounter'}
            if($old.Epoch-cne$CoreEpoch){$reason='EpochChanged';$reset=$true}
            elseif($CounterBytes-lt[long]$old.LastValue){$reason='CounterDecreased';$reset=$true}
            else{$delta=$CounterBytes-[long]$old.LastValue}
            $crossed=$old.LastMonth-cne$period.Month
            $assign=$reason-ceq'Increment'-and$SubscriptionId-and$old.LastSubscriptionId-ceq$SubscriptionId-and-not$AttributionUncertain
        }
        if($reason-cne'Increment'-or$crossed-or($delta-gt0-and-not$assign)){
            $ledger.CounterEventCount=Add-RelayUsageNumber $ledger.CounterEventCount 1
            $ledger.CounterEvents=@(@($ledger.CounterEvents)+@{Source=$Source;Kind=$MeasurementKind;AtUtc=$At.ToUniversalTime().ToString('o');Reason=$reason;PreviousValue=[long]$old.LastValue;Value=$CounterBytes;UnknownGap=($reason-cne'Increment');UnknownAttribution=(-not$assign);CrossedMonth=$crossed}|Select-Object -Last 256)
        }
        if($reset){$old.ResetCount=[int]$old.ResetCount+1}
        if($delta-gt0){
            if($assign){$sub=Get-RelayUsageSubscription $ledger $SubscriptionId $At;Add-RelayUsageMeasurement $sub $period $delta $MeasurementKind $Scope}
            else{
                if(-not$ledger.UnknownMonths.Contains($period.Month)){$ledger.UnknownMonths[$period.Month]=@{TrackedBytes=0L;Days=@{};EstimatedBytes=0L;EstimatedDays=@{}}}
                $m=$ledger.UnknownMonths[$period.Month];$valueKey=if($MeasurementKind-ceq'Observed'){'TrackedBytes'}else{'EstimatedBytes'};$dayKey=if($MeasurementKind-ceq'Observed'){'Days'}else{'EstimatedDays'}
                if(-not$m[$dayKey].Contains($period.Day)){$m[$dayKey][$period.Day]=0L}
                $m[$valueKey]=Add-RelayUsageNumber $m[$valueKey] $delta;$m[$dayKey][$period.Day]=Add-RelayUsageNumber $m[$dayKey][$period.Day] $delta
            }
        }
        # Global source baseline prevents A→B→A from recounting B's bytes as A.
        # Attribution assumes no unobserved provider transition between samples;
        # callers must set AttributionUncertain when continuity is not known.
        $old.LastValue=$CounterBytes;$old.Epoch=$CoreEpoch;$old.LastCapturedUtc=$At.ToUniversalTime().ToString('o');$old.LastMonth=$period.Month;$old.LastSubscriptionId=$SubscriptionId
        return @{Recorded=$true;DeltaBytes=$delta;AttributedSubscriptionId=$(if($assign){$SubscriptionId}else{''});UnknownAttribution=(-not$assign);ResetDetected=$reset;UnknownGap=($reason-cne'Increment');CrossedMonth=$crossed;Month=$period.Month}
    } $At
}

function Add-RelayUsageEstimatedCounter {
    param([Parameter(Mandatory)][string]$RootDirectory,[AllowEmptyString()][string]$SubscriptionId='',[string]$Source='health-estimate',[string]$CounterEpoch='default',[long]$CounterBytes,[string]$Scope='HealthEstimated',[switch]$AttributionUncertain,[datetimeoffset]$At=[datetimeoffset]::UtcNow)
    Record-RelayUsageCumulative -RootDirectory $RootDirectory -SubscriptionId $SubscriptionId -Source $Source -CoreEpoch $CounterEpoch -CounterBytes $CounterBytes -Scope $Scope -MeasurementKind Estimated -AttributionUncertain:$AttributionUncertain -At $At
}

function Set-RelayUsageBudgets {
    param([Parameter(Mandatory)][string]$RootDirectory,[long]$MonthlyBytes=268435456,[long]$DailyBytes=16777216,[datetimeoffset]$At=[datetimeoffset]::UtcNow)
    if($MonthlyBytes-lt0-or$MonthlyBytes-gt4294967296-or$DailyBytes-lt0-or$DailyBytes-gt134217728){throw 'UsageInvalidBudget'}
    Invoke-RelayUsageTransaction $RootDirectory {param($ledger)
        $ledger.Limits.AutomaticProbeMonthlyBytes=$MonthlyBytes;$ledger.Limits.AutomaticProbeDailyBytes=$DailyBytes
        return @{Updated=$true;Scope='ToolAllSubscriptions';MonthlyBytes=$MonthlyBytes;DailyBytes=$DailyBytes}
    } $At
}

function Update-RelayUsageProviderHistory {
    param($Subscription,$Snapshot,[datetimeoffset]$At,[bool]$Changed)
    $period=Get-RelayUsagePeriod $At
    if(-not$Subscription.ProviderHistory.Contains($period.Month)){$Subscription.ProviderHistory[$period.Month]=@{Month=$period.Month;Scope='WholeAccount';FirstCapturedUtc=$At.ToUniversalTime().ToString('o');FirstUploadBytes=$Snapshot.Upload;FirstDownloadBytes=$Snapshot.Download;MaxUsedBytes=0L;CounterDecreaseCount=0L;ChangedSnapshotCount=0L}}
    $h=$Subscription.ProviderHistory[$period.Month]
    $h.LatestCapturedUtc=$At.ToUniversalTime().ToString('o');$h.LatestUploadBytes=$Snapshot.Upload;$h.LatestDownloadBytes=$Snapshot.Download;$h.LatestTotalBytes=$Snapshot.Total;$h.LatestExpire=$Snapshot.Expire
    $h.MaxUsedBytes=[Math]::Max([long]$h.MaxUsedBytes,[long]$Snapshot.AccountUsedBytes)
    if($Changed){$h.ChangedSnapshotCount=Add-RelayUsageNumber $h.ChangedSnapshotCount 1;if($Snapshot.CounterDecreaseDetected){$h.CounterDecreaseCount=Add-RelayUsageNumber $h.CounterDecreaseCount 1}}
}

function Add-RelayUsageProviderSnapshot {
    param([Parameter(Mandatory)][string]$RootDirectory,[Parameter(Mandatory)][string]$SubscriptionId,[long]$Upload,[long]$Download,[long]$Total,[long]$Expire,[datetimeoffset]$At=[datetimeoffset]::UtcNow)
    foreach($n in @($Upload,$Download,$Total,$Expire)){$null=Convert-RelayUsageBytes $n}
    Invoke-RelayUsageTransaction $RootDirectory {
        param($ledger)
        $sub=Get-RelayUsageSubscription $ledger $SubscriptionId $At;$previous=@($sub.ProviderSnapshots)|Select-Object -Last 1
        if($previous-and$At-lt(Convert-RelayUsageUtc $previous.CapturedUtc)){throw 'UsageOutOfOrderProviderSnapshot'}
        if($previous-and[long]$previous.Upload-eq$Upload-and[long]$previous.Download-eq$Download-and[long]$previous.Total-eq$Total-and[long]$previous.Expire-eq$Expire){
            # Repeated polling is fresh evidence, not another billing period.
            $previous.CapturedUtc=$At.ToUniversalTime().ToString('o')
            $previous.IsExpired=$(if($Expire-gt0){$At.ToUnixTimeSeconds()-ge$Expire}else{$null})
            Update-RelayUsageProviderHistory $sub $previous $At $false
            return @{Recorded=$false;Refreshed=$true;Scope='WholeAccount';CounterDecreaseDetected=$previous.CounterDecreaseDetected;QuotaExhausted=$previous.QuotaExhausted;IsExpired=$previous.IsExpired}
        }
        $used=Add-RelayUsageNumber $Upload $Download;$decrease=[bool]($previous-and($Upload-lt[long]$previous.Upload-or$Download-lt[long]$previous.Download))
        $snapshot=@{FirstCapturedUtc=$At.ToUniversalTime().ToString('o');CapturedUtc=$At.ToUniversalTime().ToString('o');Upload=$Upload;Download=$Download;Total=$Total;Expire=$Expire;AccountUsedBytes=$used;Scope='WholeAccount';CounterDecreaseDetected=$decrease;QuotaExhausted=$(if($Total-gt0){$used-ge$Total}else{$null});IsExpired=$(if($Expire-gt0){$At.ToUnixTimeSeconds()-ge$Expire}else{$null})}
        $sub.ProviderSnapshots=@(@($sub.ProviderSnapshots)+@($snapshot)|Select-Object -Last 256)
        Update-RelayUsageProviderHistory $sub $snapshot $At $true
        return @{Recorded=$true;Scope='WholeAccount';CounterDecreaseDetected=$decrease;QuotaExhausted=$snapshot.QuotaExhausted;IsExpired=$snapshot.IsExpired}
    } $At
}

function New-RelayUsageStatus {
    param($Ledger,[string]$SubscriptionId,[datetimeoffset]$At)
    Assert-RelayUsageId $SubscriptionId;$period=Get-RelayUsagePeriod $At;$sub=$Ledger.Subscriptions[$SubscriptionId]
    $m=if($sub-and$sub.Months.Contains($period.Month)){$sub.Months[$period.Month]}else{$null}
    $totals=Get-RelayUsageProbeTotals $Ledger $period
    $probe=@{Scope='ToolAllSubscriptions';MonthlyBudgetBytes=$Ledger.Limits.AutomaticProbeMonthlyBytes;DailyBudgetBytes=$Ledger.Limits.AutomaticProbeDailyBytes;MonthCountedBytes=$totals.Monthly;DayCountedBytes=$totals.Daily;MonthRemainingBytes=[Math]::Max([long]0,([long]$Ledger.Limits.AutomaticProbeMonthlyBytes-[long]$totals.Monthly));DayRemainingBytes=[Math]::Max([long]0,([long]$Ledger.Limits.AutomaticProbeDailyBytes-[long]$totals.Daily));ReservedBytes=$totals.Reserved;SettledBytes=$totals.Settled}
    $manualTotals=Get-RelayUsageProbeTotals $Ledger $period ManualEnable
    $manual=@{Scope='ToolAllSubscriptions';Trigger='ManualEnable';AutomaticBudgetApplies=$false;MonthCountedBytes=$manualTotals.Monthly;DayCountedBytes=$manualTotals.Daily;ReservedBytes=$manualTotals.Reserved;SettledBytes=$manualTotals.Settled}
    $latest=if($sub){@($sub.ProviderSnapshots)|Select-Object -Last 1}else{$null};$provider=$null
    if($latest){
        $expiry=$null;if([long]$latest.Expire-gt0){try{$expiry=[datetimeoffset]::FromUnixTimeSeconds([long]$latest.Expire).ToString('o')}catch{}}
        $provider=@{Scope='WholeAccount';UploadBytes=$latest.Upload;DownloadBytes=$latest.Download;TotalBytes=$latest.Total;UsedBytes=$latest.AccountUsedBytes;RemainingBytes=$(if([long]$latest.Total-gt0){[Math]::Max([long]0,([long]$latest.Total-[long]$latest.AccountUsedBytes))}else{$null});ExpireUtc=$expiry;CapturedUtc=$latest.CapturedUtc;QuotaExhausted=$latest.QuotaExhausted;IsExpired=$latest.IsExpired;CounterDecreaseDetected=$latest.CounterDecreaseDetected}
    }
    $unknown=if($Ledger.UnknownMonths.Contains($period.Month)){[long]$Ledger.UnknownMonths[$period.Month].TrackedBytes}else{0L};$unknownEstimated=if($Ledger.UnknownMonths.Contains($period.Month)){[long]$Ledger.UnknownMonths[$period.Month].EstimatedBytes}else{0L};$globalTracked=$unknown
    foreach($s in $Ledger.Subscriptions.Values){if($s.Months.Contains($period.Month)){$globalTracked=Add-RelayUsageNumber $globalTracked $s.Months[$period.Month].ObservedBytes}}
    $health=if($m-and$m.Scopes.Contains('HealthEstimated')){[long]$m.Scopes.HealthEstimated.EstimatedBytes}else{0L}
    $estimated=if($m){[long]$m.EstimatedBytes}else{0L};$observed=if($m){[long]$m.ObservedBytes}else{0L}
    $history=@(if($sub){foreach($key in @($sub.Months.Keys|Sort-Object)){$h=$sub.Months[$key];@{Month=$key;TrackedBytes=$h.ObservedBytes;EstimatedBytes=$h.EstimatedBytes;ProbeSettledBytes=$h.ProbeSettledBytes;ProbeReservedBytes=$h.ProbeReservedBytes}}})
    return @{SchemaVersion=1;AccountingState='Ready';SubscriptionId=$SubscriptionId;UpdatedUtc=$At.ToUniversalTime().ToString('o');LedgerUpdatedUtc=$Ledger.UpdatedUtc;
        ProviderAccount=$provider;ToolMonth=@{Month=$period.Month;Timezone='Asia/Shanghai';TrackedBytes=$observed;HealthEstimatedBytes=$health;OtherEstimatedBytes=$estimated-$health;UnknownAttributionTrackedBytes=$unknown;UnknownAttributionEstimatedBytes=$unknownEstimated;UnknownAttributionScope='AllSubscriptions';AllSubscriptionsTrackedBytes=$globalTracked;AutomaticProbe=$probe;ManualEnableProbe=$manual};History=$history;ProviderHistory=$(if($sub){@($sub.ProviderHistory.Values|Sort-Object Month)}else{@()});Coverage=$Ledger.Coverage;
        # Compatible machine-facing fields; consumers should display the clearer
        # ProviderAccount/ToolMonth separation above, never sum probe + tracked.
        Month=$period.Month;Day=$period.Day;Timezone='Asia/Shanghai';ObservedBytes=$observed;EstimatedBytes=$estimated;AutomaticProbe=$probe;ManualEnableProbe=$manual;Scopes=$(if($m){$m.Scopes}else{@{}})}
}

function Get-RelayUsageSummary {
    param([Parameter(Mandatory)][string]$RootDirectory,[Parameter(Mandatory)][string]$SubscriptionId,[datetimeoffset]$At=[datetimeoffset]::UtcNow)
    Assert-RelayUsageId $SubscriptionId;$paths=Get-RelayUsagePaths $RootDirectory;$held=Enter-RelayUsageLock $paths
    try{$ledger=Read-RelayUsageLedger $paths;return New-RelayUsageStatus $ledger $SubscriptionId $At}finally{$held.Dispose()}
}

function Publish-RelayUsageStatus {
    param([Parameter(Mandatory)][string]$RootDirectory,[Parameter(Mandatory)][string]$SubscriptionId,[datetimeoffset]$At=[datetimeoffset]::UtcNow)
    Assert-RelayUsageId $SubscriptionId;$paths=Get-RelayUsagePaths $RootDirectory;$held=Enter-RelayUsageLock $paths
    try{
        try{$ledger=Read-RelayUsageLedger $paths;$status=New-RelayUsageStatus $ledger $SubscriptionId $At}
        catch{$status=@{SchemaVersion=1;AccountingState='Unavailable';AutomaticProbeAllowed=$false;SubscriptionId=$SubscriptionId;UpdatedUtc=$At.ToUniversalTime().ToString('o');SafeCode='UsageLedgerUnavailable';ProviderAccount=$null;ToolMonth=$null;History=@()}}
        Write-RelayUsageAtomic (Join-Path $paths.Root 'usage-status.json') $status
        return $status
    }finally{$held.Dispose()}
}

if($MyInvocation.InvocationName-ne'.'-and$Action-cne'None'){
    Set-StrictMode -Version Latest;$ErrorActionPreference='Stop'
    try{
        $common=@{RootDirectory=$RootDirectory;SubscriptionId=$SubscriptionId;At=$At}
        $result=switch($Action){
            Initialize {Initialize-RelayUsageLedger -RootDirectory $RootDirectory -At $At}
            Summary {Get-RelayUsageSummary @common}
            Publish {Publish-RelayUsageStatus @common}
            Reserve {Reserve-RelayUsageProbe @common -RequestId $RequestId -Bytes $Bytes -BudgetClass $BudgetClass -EnableRequestId $EnableRequestId}
            Settle {Settle-RelayUsageProbe @common -RequestId $RequestId -Bytes $Bytes -MeasurementKind $MeasurementKind -Outcome $Outcome}
            AddBytes {if($MeasurementKind-ceq'Unknown'){throw 'UsageInvalidMeasurementKind'};Add-RelayUsageBytes @common -EventId $RequestId -Bytes $Bytes -MeasurementKind $MeasurementKind -Scope $Scope}
            Counter {Add-RelayUsageCounterSample @common -CounterBytes $Bytes -Source $Source -CounterEpoch $CounterEpoch -Scope $Scope}
            EstimatedCounter {Add-RelayUsageEstimatedCounter @common -CounterBytes $Bytes -Source $Source -CounterEpoch $CounterEpoch -Scope $Scope}
            ProviderSnapshot {Add-RelayUsageProviderSnapshot @common -Upload $Upload -Download $Download -Total $Total -Expire $Expire}
        }
        $result|ConvertTo-Json -Depth 20 -Compress
    }catch{
        $safe=[string]$_.Exception.Message;if($safe-cnotmatch'^Usage[A-Za-z]{1,80}$'){$safe='UsageOperationFailed'}
        @{SchemaVersion=1;AccountingState='Unavailable';AutomaticProbeAllowed=$false;SafeCode=$safe}|ConvertTo-Json -Compress
        exit 1
    }
}
