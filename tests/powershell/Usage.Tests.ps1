[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'relay-usage.ps1') -Action None
$script:passed=0
function Check([bool]$Condition,[string]$Name){if(-not$Condition){throw ('FAIL: '+$Name)};$script:passed++}
function Equal($Actual,$Expected,[string]$Name){Check ($Actual-ceq$Expected) $Name}
function Throws([scriptblock]$Body,[string]$Code,[string]$Name){$caught=$false;try{&$Body|Out-Null}catch{$caught=$_.Exception.Message-match$Code};Check $caught $Name}
$fixture=Join-Path $PSScriptRoot ('usage-fixture-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($fixture)
$jan=[datetimeoffset]::Parse('2027-01-31T15:59:00Z') # Shanghai Jan 31 23:59
$feb=[datetimeoffset]::Parse('2027-01-31T16:01:00Z') # Shanghai Feb 1 00:01
$march=[datetimeoffset]::Parse('2027-02-28T16:00:00Z')
$id=Get-RelayUsageSubscriptionId 'https://example.invalid/sub?token=fixture-only'
$id2=Get-RelayUsageSubscriptionId 'https://other.invalid/sub?token=fixture-only'
$ledgerPath=Join-Path $fixture 'usage-ledger.json'
try{
    Equal $id.Length 64 'stable id length'
    Equal $id (Get-RelayUsageSubscriptionId 'https://example.invalid/sub?token=fixture-only') 'stable id repeat'
    Check ($id-cne$id2) 'different subscription ids'
    Throws {Get-RelayUsageSubscriptionId 'https://user:password@example.invalid/x'} 'UsageInvalidSubscriptionUrl' 'URL userinfo rejected'
    Equal (Get-RelayUsagePeriod $jan).Month '2027-01' 'Shanghai before month boundary'
    Equal (Get-RelayUsagePeriod $feb).Month '2027-02' 'Shanghai after month boundary'
    Equal (Get-RelayUsagePeriod $march).Day '2027-03-01' 'Shanghai day independent machine zone'
    Throws {Reserve-RelayUsageProbe $fixture $id ([guid]::NewGuid()) 1 -At $jan} 'UsageLedgerMissing' 'missing ledger never auto initializes'
    Check (-not[IO.File]::Exists($ledgerPath)) 'reserve did not manufacture zero ledger'
    $init=Initialize-RelayUsageLedger $fixture -At $jan
    Check $init.Initialized 'explicit initialization'
    Check (-not(Initialize-RelayUsageLedger $fixture -At $feb).Initialized) 'initialization idempotent'
    $s=Get-RelayUsageSummary $fixture $id -At $jan
    Equal $s.AutomaticProbe.MonthlyBudgetBytes 268435456L 'default 256MiB monthly'
    Equal $s.AutomaticProbe.DailyBudgetBytes 16777216L 'default 16MiB daily'
    Equal $s.ProviderAccount $null 'no provider data is unknown'
    $r1=[guid]::NewGuid();$r2=[guid]::NewGuid()
    Check (Reserve-RelayUsageProbe $fixture $id $r1 12582912 -At $jan).Allowed 'reserve 12MiB'
    Check (Reserve-RelayUsageProbe $fixture $id $r1 12582912 -At $feb).Idempotent 'cross month reservation retry idempotent'
    Throws {Reserve-RelayUsageProbe $fixture $id $r1 1 -At $jan} 'UsageReservationConflict' 'same run changed amount refused'
    Check (-not(Reserve-RelayUsageProbe $fixture $id2 $r2 8388608 -At $jan).Allowed) 'daily limit across subscriptions'
    $before=Get-RelayUsageSummary $fixture $id -At $jan
    Equal $before.AutomaticProbe.ReservedBytes 12582912L 'reserved quota persists'
    $settled=Settle-RelayUsageProbe $fixture $id $r1 -MeasurementKind Observed -Bytes 6291456 -At $feb
    Equal $settled.Month '2027-01' 'late settlement stays reservation month'
    Equal $settled.Day '2027-01-31' 'late settlement stays reservation day'
    Check (Settle-RelayUsageProbe $fixture $id $r1 -MeasurementKind Observed -Bytes 6291456 -At $feb).Idempotent 'settlement retry idempotent'
    Throws {Settle-RelayUsageProbe $fixture $id $r1 -MeasurementKind Observed -Bytes 1 -At $feb} 'UsageSettlementConflict' 'changed settlement refused'
    $s=Get-RelayUsageSummary $fixture $id -At $jan
    Equal $s.AutomaticProbe.MonthCountedBytes 6291456L 'unused reservation released with known result'
    Equal $s.ToolMonth.TrackedBytes 0L 'settlement not double added to transport observation'
    Equal (Get-RelayUsageSummary $fixture $id -At $feb).AutomaticProbe.MonthCountedBytes 0L 'new month allowance no old reservation debit'
    $null=Reserve-RelayUsageProbe $fixture $id $r2 100000 -At $feb
    $unknown=Settle-RelayUsageProbe $fixture $id $r2 -MeasurementKind Unknown -Outcome Interrupted -At $march
    Equal $unknown.ChargedBytes 100000L 'unknown interrupted run conservatively charged reservation'
    $event=[guid]::NewGuid()
    $null=Add-RelayUsageBytes $fixture $id $event -Bytes 2000 -MeasurementKind Estimated -Scope HealthEstimated -At $feb
    Check (Add-RelayUsageBytes $fixture $id $event -Bytes 2000 -MeasurementKind Estimated -Scope HealthEstimated -At $feb).Idempotent 'estimated event retry idempotent'
    $s=Get-RelayUsageSummary $fixture $id -At $feb
    Equal $s.ToolMonth.HealthEstimatedBytes 2000L 'health estimate separate'
    Equal $s.ToolMonth.TrackedBytes 0L 'estimated health not claimed observed'
    Equal $s.AutomaticProbe.MonthCountedBytes 100000L 'health estimates do not consume download reservation twice'

    $t=$feb.AddMinutes(10)
    $c=Record-RelayUsageCumulative $fixture -SubscriptionId $id -CounterBytes 10000 -CoreEpoch '100:200' -At $t
    Equal $c.DeltaBytes 0L 'first cumulative sample baseline not guessed'
    Check $c.UnknownGap 'first sample coverage gap recorded'
    $c=Record-RelayUsageCumulative $fixture -SubscriptionId $id -CounterBytes 12000 -CoreEpoch '100:200' -At $t.AddMinutes(1)
    Equal $c.DeltaBytes 2000L 'same epoch counter delta'
    Equal $c.AttributedSubscriptionId $id 'stable subscription attributed'
    $null=Record-RelayUsageCumulative $fixture -SubscriptionId $id2 -CounterBytes 15000 -CoreEpoch '100:200' -At $t.AddMinutes(2)
    $null=Record-RelayUsageCumulative $fixture -SubscriptionId $id2 -CounterBytes 19000 -CoreEpoch '100:200' -At $t.AddMinutes(3)
    $null=Record-RelayUsageCumulative $fixture -SubscriptionId $id -CounterBytes 22000 -CoreEpoch '100:200' -At $t.AddMinutes(4)
    $null=Record-RelayUsageCumulative $fixture -SubscriptionId $id -CounterBytes 23000 -CoreEpoch '100:200' -At $t.AddMinutes(5)
    $s=Get-RelayUsageSummary $fixture $id -At $t
    Equal $s.ToolMonth.TrackedBytes 3000L 'A B A does not recount B traffic as A'
    Equal (Get-RelayUsageSummary $fixture $id2 -At $t).ToolMonth.TrackedBytes 4000L 'B own stable interval counted once'
    Equal $s.ToolMonth.UnknownAttributionTrackedBytes 6000L 'selector transition deltas unknown bucket'
    Equal $s.ToolMonth.AllSubscriptionsTrackedBytes 13000L 'all positive deltas conserved'
    $null=Record-RelayUsageCumulative $fixture -SubscriptionId $id -CounterBytes 24000 -CoreEpoch '100:200' -AttributionUncertain -At $t.AddMinutes(6)
    Equal (Get-RelayUsageSummary $fixture $id -At $t).ToolMonth.UnknownAttributionTrackedBytes 7000L 'explicit uncertain interval unattributed'
    $reset=Record-RelayUsageCumulative $fixture -SubscriptionId $id -CounterBytes 10 -CoreEpoch '100:200' -At $t.AddMinutes(7)
    Check $reset.ResetDetected 'counter decrease detected'
    Equal $reset.DeltaBytes 0L 'counter decrease never negative credit'
    $epoch=Record-RelayUsageCumulative $fixture -SubscriptionId $id -CounterBytes 30000 -CoreEpoch '101:201' -At $t.AddMinutes(8)
    Check $epoch.ResetDetected 'core epoch change detected even higher counter'
    Equal $epoch.DeltaBytes 0L 'new epoch baseline not guessed delta'
    Equal (Get-RelayUsageSummary $fixture $id -At $t).AutomaticProbe.MonthCountedBytes 100000L 'resets never refill probe quota'
    Throws {Record-RelayUsageCumulative $fixture -SubscriptionId $id -CounterBytes 30001 -CoreEpoch '101:201' -At $t} 'UsageOutOfOrderCounter' 'old counter sample rejected'
    $null=Add-RelayUsageEstimatedCounter $fixture -SubscriptionId $id -Source health-estimate -CounterEpoch 'worker:1' -CounterBytes 0 -At $t
    $null=Add-RelayUsageEstimatedCounter $fixture -SubscriptionId $id -Source health-estimate -CounterEpoch 'worker:1' -CounterBytes 7286 -At $t.AddMinutes(1)
    $est=Get-RelayUsageSummary $fixture $id -At $t
    Equal $est.ToolMonth.HealthEstimatedBytes 9286L 'estimated cumulative first probe after zero seed counted'
    Equal $est.ToolMonth.TrackedBytes 3000L 'estimated counter never mixed into observed bytes'
    $raw=[IO.File]::ReadAllText($ledgerPath)|ConvertFrom-Json -AsHashtable;$eventCount=$raw.CounterEventCount;$eventLength=@($raw.CounterEvents).Count
    1..5|ForEach-Object{$null=Add-RelayUsageEstimatedCounter $fixture -SubscriptionId $id -Source health-estimate -CounterEpoch 'worker:1' -CounterBytes 7286 -At $t.AddMinutes($_+1)}
    $raw=[IO.File]::ReadAllText($ledgerPath)|ConvertFrom-Json -AsHashtable
    Equal $raw.CounterEventCount $eventCount 'same counter samples do not grow event count'
    Equal @($raw.CounterEvents).Count $eventLength 'same counter samples do not grow journal'
    Equal $raw.Subscriptions[$id].Months['2027-02'].Additions.Count 1 'health cumulative does not allocate GUID events'
    Throws {Record-RelayUsageCumulative $fixture -SubscriptionId $id -Source health-estimate -CoreEpoch 'worker:1' -CounterBytes 7287 -At $t.AddMinutes(9)} 'UsageCounterKindConflict' 'source cannot change estimated to observed'
    $null=Add-RelayUsageEstimatedCounter $fixture -SubscriptionId $id2 -Source health-estimate -CounterEpoch 'worker:1' -CounterBytes 14572 -At $t.AddMinutes(9)
    Equal (Get-RelayUsageSummary $fixture $id -At $t).ToolMonth.UnknownAttributionEstimatedBytes 7286L 'health transition estimate has separate unknown bucket'

    $null=Add-RelayUsageProviderSnapshot $fixture $id -Upload 10 -Download 100 -Total 1000 -Expire 0 -At $t
    $null=Add-RelayUsageProviderSnapshot $fixture $id -Upload 20 -Download 200 -Total 1000 -Expire 0 -At $march
    $p=Add-RelayUsageProviderSnapshot $fixture $id -Upload 1 -Download 2 -Total 1000 -Expire 0 -At $march.AddMinutes(1)
    Check $p.CounterDecreaseDetected 'provider decrease/reset recorded across month'
    $null=Add-RelayUsageProviderSnapshot $fixture $id -Upload 1 -Download 2 -Total 1000 -Expire 0 -At $march.AddMinutes(2)
    $raw=[IO.File]::ReadAllText($ledgerPath)|ConvertFrom-Json -AsHashtable
    Equal @($raw.Subscriptions[$id].ProviderSnapshots).Count 3 'identical provider poll deduplicated'
    Equal @($raw.Subscriptions[$id].ProviderSnapshots)[1].Upload 20L 'history not reset at month start'
    Equal $raw.Subscriptions[$id].ProviderHistory['2027-03'].CounterDecreaseCount 1L 'provider monthly decrease history retained'
    Equal $raw.Subscriptions[$id].ProviderHistory['2027-03'].MaxUsedBytes 220L 'provider monthly maximum retained after reset'
    $s=Publish-RelayUsageStatus $fixture $id -At $march.AddMinutes(3)
    Equal $s.ProviderAccount.Scope 'WholeAccount' 'provider scope explicit'
    Equal $s.ProviderAccount.UsedBytes 3L 'provider totals not tool totals'
    Equal $s.ProviderAccount.ExpireUtc $null 'zero expiry not invented'
    Check ([IO.File]::ReadAllText((Join-Path $fixture 'usage-status.json'))-notmatch'fixture-only|https?://|token=') 'public status no URL credentials'
    Check (@($s.History|Where-Object{$_.Month-ceq'2027-01'}).Count-eq1) 'month history retained'
    $quotaId=Get-RelayUsageSubscriptionId 'https://quota.invalid/fixture'
    $null=Add-RelayUsageEstimatedCounter $fixture -SubscriptionId $quotaId -Source health-quota -CounterEpoch 'fixture:1' -CounterBytes 0 -At $march
    $null=Add-RelayUsageEstimatedCounter $fixture -SubscriptionId $quotaId -Source health-quota -CounterEpoch 'fixture:1' -CounterBytes 8192 -At $march.AddMinutes(1)
    $null=Add-RelayUsageProviderSnapshot $fixture $quotaId -Upload 1GB -Download 1GB -Total 8GB -Expire 0 -At $march.AddMinutes(2)
    $large=Get-RelayUsageSummary $fixture $quotaId -At $march.AddMinutes(3)
    Equal $large.ProviderAccount.RemainingBytes 6GB 'provider balance above Int32 uses Int64 Math Max overload'
    Equal $large.ToolMonth.TrackedBytes 0L 'health-only status supports no observed usage'
    Equal $large.ToolMonth.HealthEstimatedBytes 8192L 'health-only status preserves estimate'
    Check ($large.ProviderAccount.RemainingBytes-is[long]) 'large provider balance returned Int64'
    $null=Set-RelayUsageBudgets $fixture -MonthlyBytes 4GB -DailyBytes 128MB -At $march
    $large=Publish-RelayUsageStatus $fixture $quotaId -At $march
    Equal $large.AutomaticProbe.MonthRemainingBytes 4GB '4GiB monthly budget remainder uses Int64 overload'
    Equal $large.AccountingState 'Ready' 'large quota status not falsely unavailable'
    $null=Set-RelayUsageBudgets $fixture -MonthlyBytes 0 -DailyBytes 0 -At $march
    Check (-not(Reserve-RelayUsageProbe $fixture $id ([guid]::NewGuid()) 1 -At $march).Allowed) 'zero budget disables new probes'
    $null=Set-RelayUsageBudgets $fixture -MonthlyBytes 268435456 -DailyBytes 16777216 -At $march
    $paths=Get-RelayUsagePaths $fixture;$held=Enter-RelayUsageLock $paths
    try{Throws {Enter-RelayUsageLock $paths -TimeoutMilliseconds 0} 'UsageBusy' 'actual file share lock blocks concurrent access'}finally{$held.Dispose()}

    $good=[IO.File]::ReadAllBytes($ledgerPath)
    [IO.File]::WriteAllText($ledgerPath,'{broken')
    $badHash=(Get-FileHash -LiteralPath $ledgerPath).Hash
    Throws {Initialize-RelayUsageLedger $fixture -At $march} 'UsageLedgerCorrupt' 'corrupt ledger refuses reinit'
    Throws {Reserve-RelayUsageProbe $fixture $id ([guid]::NewGuid()) 1 -At $march} 'UsageLedgerCorrupt' 'corrupt ledger blocks probe'
    $unavailable=Publish-RelayUsageStatus $fixture $id -At $march
    Equal $unavailable.AccountingState 'Unavailable' 'corruption exposed as unavailable'
    Check (-not$unavailable.AutomaticProbeAllowed) 'corruption denies automatic spending'
    Equal (Get-FileHash -LiteralPath $ledgerPath).Hash $badHash 'corrupt bytes never overwritten'
    [IO.File]::WriteAllBytes($ledgerPath,$good)
    $tampered=[IO.File]::ReadAllText($ledgerPath)|ConvertFrom-Json -AsHashtable
    $tampered.Subscriptions[$id].Months['2027-02'].ProbeSettledBytes=0
    [IO.File]::WriteAllText($ledgerPath,($tampered|ConvertTo-Json -Depth 40 -Compress))
    Throws {Get-RelayUsageSummary $fixture $id -At $feb} 'UsageLedgerCorrupt' 'inconsistent quota rejected'
    [IO.File]::WriteAllBytes($ledgerPath,$good)
    [IO.File]::Delete($ledgerPath)
    Throws {Initialize-RelayUsageLedger $fixture -At $march} 'UsageInitializationRefused' 'missing ledger with anchor never resets allowance'
    [IO.File]::WriteAllBytes($ledgerPath,$good)
    Equal @([IO.Directory]::GetFiles($fixture,'*.tmp-*')).Count 0 'atomic temporary files cleaned'
    $coverage=(Get-RelayUsageSummary $fixture $id -At $feb).Coverage
    Check (($coverage.UnknownScopes-join' ')-match'Native health') 'native health coverage gap explicit'
    $raw=[IO.File]::ReadAllText($ledgerPath)|ConvertFrom-Json -AsHashtable
    $raw.CounterEvents=@(1..256|ForEach-Object{@{Reason='Fixture'}});$raw.CounterEventCount=300L
    [IO.File]::WriteAllText($ledgerPath,($raw|ConvertTo-Json -Depth 40 -Compress))
    $null=Record-RelayUsageCumulative $fixture -SubscriptionId $id -CounterBytes 0 -CoreEpoch '102:202' -At $march
    $raw=[IO.File]::ReadAllText($ledgerPath)|ConvertFrom-Json -AsHashtable
    Equal @($raw.CounterEvents).Count 256 'counter journal bounded'
    Equal $raw.CounterEventCount 301L 'lifetime event count retained after journal truncation'
    $saved=[IO.File]::ReadAllBytes($ledgerPath)
    $raw=[IO.File]::ReadAllText($ledgerPath)|ConvertFrom-Json -AsHashtable
    $raw.Subscriptions[$id].ProviderSnapshots=@(1..256|ForEach-Object{$raw.Subscriptions[$id].ProviderSnapshots[-1].Clone()})
    [IO.File]::WriteAllText($ledgerPath,($raw|ConvertTo-Json -Depth 40 -Compress))
    $null=Add-RelayUsageProviderSnapshot $fixture $id -Upload 2 -Download 3 -Total 1000 -Expire 0 -At $march.AddMinutes(20)
    $bounded=[IO.File]::ReadAllText($ledgerPath)|ConvertFrom-Json -AsHashtable
    Equal @($bounded.Subscriptions[$id].ProviderSnapshots).Count 256 'provider raw journal bounded'
    Equal $bounded.Subscriptions[$id].ProviderHistory['2027-03'].MaxUsedBytes 220L 'monthly provider summary survives raw journal trim'
    [IO.File]::WriteAllBytes($ledgerPath,$saved)
    $raw=[IO.File]::ReadAllText($ledgerPath)|ConvertFrom-Json -AsHashtable
    1..1024|ForEach-Object{$raw.Subscriptions[$id].Months['2027-02'].Additions[[guid]::NewGuid().ToString('D')]=@{Bytes=0L;Kind='Estimated';Scope='Fixture';AtUtc=$feb.ToString('o')}}
    # There was one existing February event; remove it to reach exactly 1024.
    $raw.Subscriptions[$id].Months['2027-02'].Additions.Remove($event.ToString('D'))
    [IO.File]::WriteAllText($ledgerPath,($raw|ConvertTo-Json -Depth 40 -Compress))
    $limitHash=(Get-FileHash -LiteralPath $ledgerPath).Hash
    Throws {Add-RelayUsageBytes $fixture $id ([guid]::NewGuid()) -Bytes 1 -At $feb} 'UsageAdditionsLimitUseCumulative' 'bounded low frequency idempotency journal fails closed'
    Equal (Get-FileHash -LiteralPath $ledgerPath).Hash $limitHash 'journal capacity never discards history'
    [IO.File]::WriteAllBytes($ledgerPath,$saved)
    [IO.File]::WriteAllBytes($ledgerPath,[byte[]]::new(16777217))
    Throws {Reserve-RelayUsageProbe $fixture $id ([guid]::NewGuid()) 1 -At $march} 'UsageLedgerCorrupt' 'oversized long term state blocks new allowance'
    Equal (Get-Item -LiteralPath $ledgerPath).Length 16777217L 'oversized state not cleared'
    [IO.File]::WriteAllBytes($ledgerPath,$saved)
    $april=[datetimeoffset]::Parse('2027-04-01T00:00:00Z')
    $null=Set-RelayUsageBudgets $fixture -DailyBytes 0 -MonthlyBytes 0 -At $april
    Check (-not(Reserve-RelayUsageProbe $fixture $id ([guid]::NewGuid()) 1 -At $april).Allowed) 'automatic probes respect exhausted budgets'
    $manualRun=[guid]::NewGuid();$enableRequest=[guid]::NewGuid()
    Check (Reserve-RelayUsageProbe $fixture $id $manualRun 12MB -At $april -BudgetClass ManualEnable -EnableRequestId $enableRequest).Allowed 'manual enable bypasses automatic day and month limits'
    Check (Reserve-RelayUsageProbe $fixture $id $manualRun 12MB -At $april -BudgetClass ManualEnable -EnableRequestId $enableRequest).Idempotent 'manual reservation is idempotent'
    $manualSummary=Get-RelayUsageSummary $fixture $id -At $april
    Equal $manualSummary.AutomaticProbe.MonthCountedBytes 0L 'manual use does not consume automatic budget'
    Equal $manualSummary.ManualEnableProbe.MonthCountedBytes 12582912L 'manual reservation is visible'
    $null=Settle-RelayUsageProbe $fixture $id $manualRun -MeasurementKind Estimated -Bytes 5MB -Outcome Completed -At $april
    $manualSummary=Get-RelayUsageSummary $fixture $id -At $april
    Equal $manualSummary.ManualEnableProbe.DayCountedBytes 5242880L 'manual settlement uses actual attributed bytes'
    Equal $manualSummary.ToolMonth.ManualEnableProbe.MonthCountedBytes 5242880L 'manual accounting is exposed to the widget'
    Throws {Reserve-RelayUsageProbe $fixture $id $manualRun 12MB -At $april} 'UsageReservationConflict' 'a reservation cannot change budget class'
    Throws {Reserve-RelayUsageProbe $fixture $id ([guid]::NewGuid()) 12MB -At $april -BudgetClass ManualEnable} 'UsageInvalidManualReservation' 'manual exemption requires an enable request'
    Throws {Reserve-RelayUsageProbe $fixture $id ([guid]::NewGuid()) 13MB -At $april -BudgetClass ManualEnable -EnableRequestId $enableRequest} 'UsageInvalidManualReservation' 'manual exemption retains the round cap'
    Write-Output ('PASS '+$script:passed+' offline assertions')
}finally{
    # Only this freshly-created workspace fixture, no recursive deletion.
    $absolute=[IO.Path]::GetFullPath($fixture);$expected=[IO.Path]::GetFullPath($PSScriptRoot)+[IO.Path]::DirectorySeparatorChar
    if(-not$absolute.StartsWith($expected,[StringComparison]::OrdinalIgnoreCase)){throw 'UnsafeFixtureCleanup'}
    if([IO.Directory]::Exists($absolute)){foreach($file in [IO.Directory]::GetFiles($absolute)){[IO.File]::Delete($file)};[IO.Directory]::Delete($absolute)}
}
