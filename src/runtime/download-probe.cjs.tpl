'use strict';
// Private-core target-device throughput probe for one bounded, worker-selected pool batch.
// Configuration and credentials stay in memory; this helper never imports nodes or subscriptions.
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { performance } = require('node:perf_hooks');
const ROOT = 'C:\\ProgramData\\TailRoute';
const MARKER = 'TS-DownloadProbe';
const TARGET = '@@TARGET_IP@@';
const ASSET = 'http://@@TARGET_IP@@:@@BENCH_PORT@@@@BENCH_PATH@@';
const CSS_PATH = /^@@BENCH_PATH_REGEX@@$/;
const FULL_BYTES = 861670;
const DERPS = new Set(['derp20b.tailscale.com', 'derp20c.tailscale.com', 'derp20d.tailscale.com']);
const DEFAULTS = Object.freeze({ IdleSeconds: 60, IdleSampleSeconds: 10, IdleTrafficBytesPerSample: 8192,
  MaxMeasurementSeconds: 300, MaxRunBytes: 12582912, ScreenBytes: 131072, ScreenTimeoutMs: 5000,
  FullTimeoutMs: 12000, ProofTimeoutMs: 5000, MaxCandidates: 12,
  MaxValidScreens: 4, MaxFinalists: 2, MinimumSpeedBytesPerSecond: 131072,
  MinImprovementRatio: 1.25, MinImprovementBytesPerSecond: 32768 });
const fault = code => Object.assign(new Error(code), { code });
const json = file => JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
const median = xs => { const a = [...xs].sort((x, y) => x - y), i = Math.floor(a.length / 2); return a.length % 2 ? a[i] : (a[i - 1] + a[i]) / 2; };
function validateInput(x, parentPid) {
  if (!x || x.SchemaVersion !== 1 || !/^[a-zA-Z0-9-]{8,80}$/.test(x.RunId || '') ||
      ![x.ParentPid, x.WorkerPid, x.CorePid].every(n => Number.isInteger(n) && n > 0) ||
      x.ParentPid !== x.WorkerPid || x.ParentPid !== parentPid || !Number.isFinite(Date.parse(x.HealthEpochUtc)) ||
      !/^[a-fA-F0-9]{64}$/.test(x.NetworkId || '') || typeof x.OriginalSelection !== 'string' ||
      !x.OriginalSelection || x.OriginalSelection.length > 200 || x.OriginalSelection === 'DIRECT' ||
      !Number.isSafeInteger(x.DailyRemainingBytes) || x.DailyRemainingBytes < 0 ||
      !/^[a-fA-F0-9]{64}$/.test(x.PoolFingerprint || '') || !Number.isSafeInteger(x.BatchCursor) || x.BatchCursor < 0 ||
      !Array.isArray(x.CandidateNames) || x.CandidateNames.length < 1 || x.CandidateNames.length > 12 ||
      new Set(x.CandidateNames).size !== x.CandidateNames.length || !x.CandidateNames.includes(x.OriginalSelection) ||
      x.CandidateNames.some(n => typeof n !== 'string' || !n || n.length > 200 || /[\x00-\x1f\x7f]/.test(n) || ['DIRECT','REJECT'].includes(n))) throw fault('InvalidInput');
  if (x.ExpandedSearch !== undefined && typeof x.ExpandedSearch !== 'boolean') throw fault('InvalidSearchMode');
  if (x.StrictPeerMode !== undefined && typeof x.StrictPeerMode !== 'boolean') throw fault('InvalidStrictMode');
  const p = { ...DEFAULTS, ...x.Policy };
  for (const key of Object.keys(DEFAULTS)) if (!Number.isFinite(p[key]) || p[key] < 0) throw fault('InvalidPolicy');
  // The parent may tighten budgets, but cannot expand this helper's approved scope.
  if (p.IdleSeconds < 60 || p.IdleSeconds > 60 || p.IdleSampleSeconds < 1 || p.IdleSampleSeconds > 10 ||
      p.IdleTrafficBytesPerSample > 8192 || p.MaxMeasurementSeconds < 1 || p.MaxMeasurementSeconds > 300 ||
      p.MaxRunBytes < 1 || p.MaxRunBytes > DEFAULTS.MaxRunBytes || p.ScreenBytes !== DEFAULTS.ScreenBytes ||
      p.ScreenTimeoutMs < 100 || p.ScreenTimeoutMs > 5000 || p.FullTimeoutMs < 100 || p.FullTimeoutMs > 12000 ||
      p.ProofTimeoutMs < 100 || p.ProofTimeoutMs > 5000 || !Number.isInteger(p.MaxCandidates) || p.MaxCandidates < 1 || p.MaxCandidates > 12 ||
      !Number.isInteger(p.MaxValidScreens) || p.MaxValidScreens < 1 || p.MaxValidScreens > 4 ||
      !Number.isInteger(p.MaxFinalists) || p.MaxFinalists < 1 || p.MaxFinalists > 2 ||
      !Number.isSafeInteger(p.MinimumSpeedBytesPerSecond) || p.MinimumSpeedBytesPerSecond < 32768 || p.MinimumSpeedBytesPerSecond > 4194304 ||
      p.MinImprovementRatio < 1.25 || p.MinImprovementBytesPerSecond < 32768) throw fault('InvalidPolicy');
  p.MaxRunBytes = Math.min(p.MaxRunBytes, x.DailyRemainingBytes);
  if (x.CandidateNames.length > p.MaxCandidates) throw fault('CandidateBatchTooLarge');
  return p;
}
function validateCandidateBatch(managed, proxies, names, original, limit) {
  if (managed?.type !== 'Selector' || managed.now !== original || !Array.isArray(managed.all) ||
      !Array.isArray(names) || names.length < 1 || names.length > limit || names.length > 12 ||
      new Set(names).size !== names.length || !names.includes(original)) throw fault('CandidateBatchInvalid');
  const nonLeafTypes = new Set(['selector','urltest','fallback','loadbalance','relay','direct','reject','rejectdrop','pass','compatible']);
  for (const name of names) {
    if (typeof name !== 'string' || !managed.all.includes(name) || !Object.hasOwn(proxies, name)) throw fault('CandidateNotManaged');
    const proxy = proxies[name];
    if (!proxy || typeof proxy.type !== 'string' || !proxy.type || Array.isArray(proxy.all) ||
        nonLeafTypes.has(proxy.type.toLowerCase())) throw fault('CandidateNotLeaf');
  }
  // The managed pool may contain hundreds of nodes. Only this validated batch is sampled.
  return [...names];
}
function validateConfig(c) {
  if (!c || c.port !== @@PROXY_PORT@@ || (c['mixed-port'] || 0) !== 0 || c['external-controller'] !== '127.0.0.1:@@API_PORT@@' ||
      c['bind-address'] !== '127.0.0.1' || c['allow-lan'] || c.mode !== 'rule' || c.tun?.enable ||
      c['redir-port'] || c['tproxy-port'] || c['external-controller-pipe'] || c['external-controller-unix'] || !c.secret ||
      !Array.isArray(c.rules) || !Array.isArray(c['proxy-groups'])) throw fault('PrivateConfigGuardFailed');
  if (c['proxy-groups'].filter(g => g.name === 'TS-Relay' && g.type === 'select').length !== 1 ||
      c['proxy-groups'].some(g => g.name === MARKER) || c.rules.some(r => String(r).includes(MARKER))) throw fault('ManagedConfigGuardFailed');
}
function temporaryConfig(original, candidateNames = []) {
  validateConfig(original);
  const c = JSON.parse(JSON.stringify(original));
  // Reuse the existing provider and its filter; provider members are not static global proxies.
  const managed = c['proxy-groups'].find(g => g.name === 'TS-Relay');
  const declaredStaticNames = new Set((c.proxies || []).map(p => p.name));
  const existingStaticBatch = candidateNames.filter(name => declaredStaticNames.has(name));
  c['proxy-groups'].push({ ...managed, name: MARKER, type: 'select', proxies: ['TS-Relay', ...existingStaticBatch] });
  c.rules = [...DERPS].map(host => `DOMAIN,${host},${MARKER}`).concat(c.rules);
  return c;
}
function recoveryPlan(currentEpoch, initialEpoch, group, original, enabled) {
  if (!enabled) return { Skip: true };
  if (![currentEpoch, initialEpoch].every(Number.isFinite)) throw fault('InvalidRecoveryEpoch');
  const changed = currentEpoch !== initialEpoch, target = changed ? group?.now : original;
  if (group?.type !== 'Selector' || typeof target !== 'string' || !group.all?.includes(target)) throw fault('InvalidRecoverySelection');
  return { Skip: false, NetworkEpochChanged: changed, TargetSelection: target, Epoch: currentEpoch };
}
function planCandidateBudget(names, original, policy, expectedBytes, countedBytes = 0) {
  if (!Array.isArray(names) || !names.includes(original) || new Set(names).size !== names.length ||
      !Number.isSafeInteger(expectedBytes) || expectedBytes <= 131072 || expectedBytes > 2097152 ||
      !Number.isSafeInteger(countedBytes) || countedBytes < 0 ||
      !Number.isSafeInteger(policy.MaxRunBytes) || policy.MaxRunBytes < 0 ||
      policy.MaxRunBytes > DEFAULTS.MaxRunBytes || policy.ScreenBytes !== DEFAULTS.ScreenBytes) throw fault('InvalidBudgetPlan');
  // Keep both baseline bodies, two complete confirmations and room for control
  // traffic. A short screening read never substitutes for full confirmation.
  const headroom = 262144;
  const fixed = countedBytes + Math.ceil(expectedBytes * 4 * 1.2) + headroom;
  const screenCost = Math.ceil(policy.ScreenBytes * 1.2);
  const capacity = Math.floor((policy.MaxRunBytes - fixed) / screenCost);
  const alternatives = names.filter(name => name !== original);
  if (!alternatives.length) throw fault('NoAlternativeCandidates');
  if (capacity < 1) throw fault('DailyBudgetInsufficient');
  const ScreenNames = alternatives.slice(0, capacity);
  return { ScreenNames, DeferredNames: alternatives.slice(ScreenNames.length),
    ReservedFinishBytes: Math.ceil(expectedBytes * 3 * 1.2) + headroom,
    EstimatedMaximumBytes: fixed + screenCost * ScreenNames.length };
}
function discoverCssPath(html) {
  if (typeof html !== 'string' || Buffer.byteLength(html) > 65536) throw fault('AssetDiscoveryFailed');
  const matches = [...html.matchAll(/\bhref\s*=\s*["'](\/stylesheets\/main-style-[a-f0-9]{16,64}\.css)["']/g)].map(m => m[1]);
  const unique = [...new Set(matches)];
  if (unique.length !== 1 || !CSS_PATH.test(unique[0])) throw fault('AssetDiscoveryFailed');
  return unique[0];
}
function rankSamples(samples, original, policy, expectedBytes = FULL_BYTES) {
  const names = [...new Set(samples.map(s => s.Name))];
  const ranking = names.map(Name => {
    const full = samples.filter(s => s.Name === Name && s.Phase !== 'Screen' && s.Valid && s.Bytes === expectedBytes && samplePairRouteMatches(s));
    const speeds = full.map(s => s.BytesPerSecond);
    return { Name, CompleteSamples: speeds.length, MedianBytesPerSecond: speeds.length ? median(speeds) : null,
      MinBytesPerSecond: speeds.length ? Math.min(...speeds) : null, MaxBytesPerSecond: speeds.length ? Math.max(...speeds) : null };
  }).sort((a, b) => (b.MinBytesPerSecond || 0) - (a.MinBytesPerSecond || 0));
  const baselines = samples.filter(s => s.Name === original && ['BaselineBefore','BaselineAfter'].includes(s.Phase));
  const proofMatches = s => s.ProofBefore?.ConnectionId && s.ProofAfter?.ConnectionId === s.ProofBefore.ConnectionId &&
    DERPS.has(s.ProofBefore.Host) && s.ProofAfter.Host === s.ProofBefore.Host &&
    s.ProofBefore.Node === original && s.ProofAfter.Node === original && s.ProofBefore.Marker === MARKER &&
    s.ProofAfter.Marker === MARKER && s.ProofBefore.SelfRelay === 'hkg' && s.ProofAfter.SelfRelay === 'hkg';
  const legitimateBaseline = s => !s.Cancelled && samplePairRouteMatches(s) && s.ExpectedBytes === expectedBytes && s.HeadersValid === true &&
    s.HttpStatus === 200 && Number.isFinite(s.ElapsedMs) && s.ElapsedMs > 0 && proofMatches(s) &&
    ((s.Valid && s.HttpComplete && s.Bytes === expectedBytes && !s.Error) ||
     (!s.Valid && !s.HttpComplete && s.Bytes < expectedBytes && s.Error === 'HttpDeadline' && s.OwnFullDeadline === true &&
      s.DeadlineMs === policy.FullTimeoutMs && s.ElapsedMs + 5 >= s.DeadlineMs));
  const baselineQualified = baselines.length === 2 && new Set(baselines.map(s => s.Phase)).size === 2 && baselines.every(legitimateBaseline);
  const censored = baselineQualified && baselines.some(s => !s.HttpComplete);
  const comparison = baselineQualified ? 2 * expectedBytes * 1000 / baselines.reduce((n, s) => n + s.ElapsedMs, 0) : null;
  const metadata = { BaselineQualified: baselineQualified, BaselineComparisonBytesPerSecond: comparison,
    BaselineComparisonKind: baselineQualified ? (censored ? 'CensoredUpperBound' : 'MeasuredAggregate') : 'Unavailable',
    BaselineDeadlineSamples: baselineQualified ? baselines.filter(s => !s.HttpComplete).length : 0 };
  const eligible = ranking.filter(r => r.Name !== original && r.Name !== 'DIRECT' && r.CompleteSamples === 2 && baselineQualified &&
    r.MinBytesPerSecond >= comparison * policy.MinImprovementRatio &&
    r.MinBytesPerSecond - comparison >= policy.MinImprovementBytesPerSecond);
  // A slow current path may reconnect DERP before its timeout proof is read.
  // Do not claim an attributed relative benchmark in that case. Two actual
  // full download deadlines on the SAME owned OS path can instead justify
  // recovery to an alternative with two complete, strictly attributed bodies.
  const stalled = s => s.StrictPeerMode===true && (s.ProofAfter===null||proofMatches(s)) && !!s.ProofBefore?.ConnectionId && !s.Cancelled && samplePairRouteMatches(s) && s.HeadersValid===true && s.HttpStatus===200 &&
    s.ExpectedBytes===expectedBytes && s.Bytes<expectedBytes && !s.HttpComplete && s.OwnFullDeadline===true &&
    s.Error==='HttpDeadline' && s.DeadlineMs===policy.FullTimeoutMs && s.ElapsedMs+5>=s.DeadlineMs &&
    s.ProofBefore?.Node===original && s.ProofBefore.Marker===MARKER && s.ProofBefore.SelfRelay==='hkg';
  const repeatedStall=!baselineQualified&&baselines.length===2&&new Set(baselines.map(s=>s.Phase)).size===2&&baselines.every(stalled);
  const deadlineBound=expectedBytes*1000/policy.FullTimeoutMs;
  const recovery=repeatedStall?ranking.find(r=>r.Name!==original&&r.Name!=='DIRECT'&&r.CompleteSamples===2&&
    r.MinBytesPerSecond>=deadlineBound*policy.MinImprovementRatio&&r.MinBytesPerSecond-deadlineBound>=policy.MinImprovementBytesPerSecond):null;
  // Require two independent, owned-path low baselines. A missing sample,
  // one transient dip, or user activity never opens the subscription-wide search.
  const floor = policy.MinimumSpeedBytesPerSecond ?? DEFAULTS.MinimumSpeedBytesPerSecond;
  const belowFloor = (baselineQualified && baselines.every(s =>
    (s.HttpComplete ? s.BytesPerSecond : expectedBytes * 1000 / s.ElapsedMs) < floor)) ||
    (repeatedStall && deadlineBound < floor);
  const floorCandidate = belowFloor ? ranking.find(r => r.Name !== original && r.CompleteSamples === 2 &&
    r.MinBytesPerSecond >= Math.ceil(floor * 1.10)) : null;
  // Crossing the usable floor with 10% headroom can justify recovery even
  // when the ordinary 25% / 32 KiB/s improvement gate would reject it.
  const recommendation = floorCandidate?.Name || eligible[0]?.Name || recovery?.Name || null;
  const selected = ranking.find(r => r.Name === (recommendation || original));
  metadata.RecoveryAfterRepeatedDownloadDeadline = repeatedStall && !!recommendation;
  metadata.MinimumSpeedBytesPerSecond = floor;
  metadata.BaselineFloorKnown = baselineQualified || repeatedStall;
  metadata.BaselineBelowFloor = belowFloor;
  metadata.SelectedStableMeetsFloor = !!selected && selected.CompleteSamples === 2 &&
    selected.MinBytesPerSecond >= (recommendation ? Math.ceil(floor * 1.10) : floor);
  metadata.FloorRecovery = !!floorCandidate;
  return { Ranking: ranking, Recommendation: recommendation, Metadata: metadata };
}
function activityExcess(peer, baseline, wire, tolerance = 32768) {
  const rx = peer.Rx - baseline.Rx, tx = peer.Tx - baseline.Tx;
  if (rx < 0 || tx < 0) throw fault('PeerCountersReset');
  if(peer.BusinessOnlyMeter===true||baseline.BusinessOnlyMeter===true){
    if(peer.BusinessOnlyMeter!==true||baseline.BusinessOnlyMeter!==true)throw fault('PeerMeterScopeChanged');
    return {Rx:rx,Tx:tx};
  }
  // Cumulative accounting avoids moving interval boundaries between TS and Node socket callbacks.
  // The bounded receive-buffer allowance and ACK estimate make this explicitly best effort.
  return { Rx: Math.max(0, rx - wire.Rx * 1.08 - tolerance),
    Tx: Math.max(0, tx - wire.Tx * 1.08 - wire.Rx * 0.10 - 8192) };
}
function isAbortCommand(command) { return command?.action === 'abort' || command?.Action === 'Abort'; }
function parsePeerStatus(data) {
  const peer = Object.values(data.Peer || {}).find(p => p.TailscaleIPs?.includes(TARGET));
  if (peer?.CurAddr) throw fault('TargetDirectConnection');
  if (peer?.Relay && peer.Relay !== 'hkg') throw fault('TargetOtherRelay');
  if (data.BackendState !== 'Running' || data.Self?.Relay !== 'hkg' || data.Self?.Online !== true ||
      !peer || peer.Online !== true || ![peer.TxBytes, peer.RxBytes].every(n => Number.isSafeInteger(n) && n >= 0)) throw fault('PeerNotReady');
  // A connection record on the proxy is not evidence that peer traffic uses that DERP path.
  if (peer.Relay !== 'hkg') throw fault('TargetOtherRelay');
  return { Tx: peer.TxBytes, Rx: peer.RxBytes, SelfRelay: 'hkg', Online: true,
    ...(data.BusinessOnlyMeter===true?{BusinessOnlyMeter:true}:{}) };
}
function resolveStrictMode(input, settings) {
  if (!settings || (settings.strictPeerMode !== undefined && typeof settings.strictPeerMode !== 'boolean')) throw fault('PairTransportUnavailable');
  const requested = input.StrictPeerMode === true, installed = settings.strictPeerMode === true;
  if (requested !== installed) throw fault('PairTransportMismatch');
  return requested;
}
function pairIdentityMatches(value, identity) {
  return value?.Pid === identity.Pid && value?.StartedUtc === identity.StartedUtc && value?.SessionId === identity.SessionId;
}
function validatePairAccess(access, state) {
  if (!access || access.SchemaVersion !== 1 || access.Host !== '127.0.0.1' ||
      !Number.isInteger(access.Port) || access.Port < 1024 || access.Port > 65535 || !Number.isInteger(access.Pid) || access.Pid < 1 ||
      typeof access.Secret !== 'string' || access.Secret.length < 32 || access.Secret.length > 512 || /[\x00-\x20\x7f]/.test(access.Secret) ||
      !/^[a-fA-F0-9]{32}$/.test(access.SessionId || '') || !Number.isFinite(Date.parse(access.StartedUtc)) ||
      !state || state.Pid !== access.Pid || state.SessionId !== access.SessionId || state.ProcessStartedUtc !== access.StartedUtc ||
      typeof state.TargetNodeID !== 'string' || !state.TargetNodeID) throw fault('PairControlUnavailable');
  if(access.ApplicationMeterSchema!==undefined&&(access.ApplicationMeterSchema!==1||!/^[a-f0-9]{64}$/.test(access.ProbeMarker||'')))throw fault('PairControlUnavailable');
  return { ...access, TargetNodeID: state.TargetNodeID };
}
function convertPairStatus(data, identity) {
  if (!pairIdentityMatches(data, identity) || data.IdentityVerified !== true || data.TargetVerified !== true ||
      data.TargetIP !== TARGET || data.TargetNodeID !== identity.TargetNodeID ||
      typeof data.TargetDirect !== 'boolean') throw fault('PairHelperNotReady');
  const metered=data.ApplicationMeterSchema===1;
  if(metered!== (identity.ApplicationMeterSchema===1)||metered&&![data.BusinessRxBytes,data.BusinessTxBytes,data.ProbeRxBytes,data.ProbeTxBytes].every(n=>Number.isSafeInteger(n)&&n>=0))throw fault('PairHelperNotReady');
  return { BackendState: data.BackendState, Self: { Online: data.SelfOnline, Relay: data.SelfRelay },
    ...(metered?{BusinessOnlyMeter:true}:{}),
    Peer: { Target: { ID: data.TargetNodeID, TailscaleIPs: [TARGET], Online: data.TargetOnline, Relay: data.TargetRelay,
      CurAddr: data.TargetDirect ? 'direct' : '', RxBytes: metered?data.BusinessRxBytes:data.TargetRxBytes, TxBytes: metered?data.BusinessTxBytes:data.TargetTxBytes } } };
}
function validatePairRouteProof(proof, identity, now = Date.now()) {
  const age=now-Date.parse(proof?.VerifiedUtc);
  if (!proof || proof.SchemaVersion!==1 || proof.TargetIP!==TARGET || proof.TargetNodeID!==identity.TargetNodeID ||
      proof.HelperPid!==identity.Pid || proof.HelperStartedUtc!==identity.StartedUtc || proof.HelperSessionId!==identity.SessionId ||
      !Number.isInteger(proof.InterfaceIndex) || proof.InterfaceIndex<1 || !/^[a-fA-F0-9-]{36}$/.test(proof.InterfaceGuid||'') ||
      !Number.isInteger(proof.CorePid) || proof.CorePid<1 || !Number.isFinite(Date.parse(proof.CoreStartedUtc)) ||
      proof.RouteMetric!==0 || proof.InterfaceMetric!==1 || !Number.isFinite(proof.LeaseRemainingSeconds) ||
      proof.LeaseRemainingSeconds<=2 || proof.LeaseRemainingSeconds>31 || !Number.isFinite(age) || age < -2000 || age>10000) throw fault('PairTargetRouteUnavailable');
  return proof;
}
function pairRouteMatches(before,after) {
  return !!before && !!after && ['TargetIP','TargetNodeID','HelperPid','HelperStartedUtc','HelperSessionId','InterfaceIndex','InterfaceGuid','CorePid','CoreStartedUtc']
    .every(key=>before[key]===after[key]);
}
function samplePairRouteMatches(sample) {
  return sample.StrictPeerMode!==true || pairRouteMatches(sample.PairRouteBefore,sample.PairRouteAfter);
}
const PAIR_OWNER_CHECK = Buffer.from(`$reads=0
function Write-OwnerFrame($Value){[Console]::Out.WriteLine('PAIR-OWNER:'+($Value|ConvertTo-Json -Depth 5 -Compress));[Console]::Out.Flush()}
try{$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$WarningPreference='SilentlyContinue';$InformationPreference='SilentlyContinue';Set-StrictMode -Version Latest
$script:Root='C:\\ProgramData\\TailRoute';$script:Settings=@{strictPeerMode=$true}
$manifest=[IO.File]::ReadAllText((Join-Path $script:Root 'install-state.json'))|ConvertFrom-Json -AsHashtable -DateKind String
$worker=Join-Path $script:Root 'relay-worker.ps1'
$guardHash=(Get-FileHash -LiteralPath $worker).Hash
if($guardHash-cne$manifest.SourceHashes['relay-worker.ps1']){throw 'PairWorkerIntegrityInvalid'}
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($worker,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'PairWorkerParseInvalid'}
foreach($name in @('Test-StrictPeerMode','Convert-PairControlUtc','Assert-ProtectedPairItem','Get-PairControlIdentity','Assert-PairTargetRouteSelection','Assert-PairTargetBinding','Get-PairTargetRouteProof')){
 $functions=@($ast.FindAll({param($n)$n-is[Management.Automation.Language.FunctionDefinitionAst]-and$n.Name-ceq$name},$false))
 if($functions.Count-ne1){throw 'PairGuardUnavailable'};. ([scriptblock]::Create($functions[0].Extent.Text))
}
while(($line=[Console]::ReadLine())-ne$null){
 if($line-cnotmatch'^route ([1-9][0-9]{0,2})$'){break}
 $requested=[int]$Matches[1]
 if($requested-ne($reads+1)-or$requested-gt128){break};$reads=$requested
 try{
  $latest=[IO.File]::ReadAllText((Join-Path $script:Root 'install-state.json'))|ConvertFrom-Json -AsHashtable -DateKind String
  if($latest.SourceHashes['relay-worker.ps1']-cne$guardHash-or(Get-FileHash -LiteralPath $worker).Hash-cne$guardHash){throw 'PairGuardVersionChanged'}
  $a=Get-PairControlIdentity
  $route=Get-PairTargetRouteProof $a
  Write-OwnerFrame @{RequestId=$reads;Pid=$a.Pid;StartedUtc=$a.StartedUtc;SessionId=$a.SessionId;Port=$a.Port;TargetNodeID=$a.TargetNodeID;RouteProof=$route}
 }catch{$code=if($_.Exception.Message-cmatch'^Pair[A-Za-z]{1,70}$'){$_.Exception.Message}else{'PairOwnerReadFailed'};Write-OwnerFrame @{RequestId=$reads;SafeCode=$code}}
}
}catch{$code=if($_.Exception.Message-cmatch'^Pair[A-Za-z]{1,70}$'){$_.Exception.Message}else{'PairOwnerReadFailed'};Write-OwnerFrame @{RequestId=$reads;SafeCode=$code};exit 1}`, 'utf16le').toString('base64');

class Probe {
  constructor(input) {
    this.input = input; this.policy = validateInput(input, process.ppid); this.epoch = Date.parse(input.HealthEpochUtc); this.started = performance.now();
    this.agent = new http.Agent({ keepAlive: false, proxyEnv: {} }); this.requests = new Set(); this.children = new Set();
    this.asset = ASSET; this.fullBytes = FULL_BYTES;
    this.sockets = new Set(); this.closedWire = { Rx: 0, Tx: 0 }; this.cancelled = null; this.changed = false;
    this.report = { SchemaVersion: 1, RunId: input.RunId, ParentPid: input.ParentPid, WorkerPid: input.WorkerPid,
      CorePid: input.CorePid, HealthEpochUtc: input.HealthEpochUtc, NetworkId: input.NetworkId, State: 'WaitingForIdle',
      StrictPeerMode: input.StrictPeerMode === true,
      PoolFingerprint: input.PoolFingerprint, BatchCursor: input.BatchCursor, CandidateNames: [...input.CandidateNames],
      Phase: 'WaitingForIdle', ErrorPhase: null, ProofReadinessRetries: 0,
      RouteWarmupAttempts: 0, RouteWarmupCompleted: 0,
      StartedUtc: new Date().toISOString(), CompletedUtc: null, OriginalSelection: input.OriginalSelection,
      Recommendation: null, Ranking: [], Samples: [], ConfigHash: null, ExpectedFullBytes: FULL_BYTES,
      PayloadBytes: 0, CoreTrafficBytes: 0, CountedTrafficBytes: 0,
      ActivityDetection: { Approximate: true, IdleBytesPerSample: this.policy.IdleTrafficBytesPerSample,
        MeasurementSampleSeconds: 1, ReceiveBufferAllowanceBytes: 32768, AckAllowanceRatio: 0.10, ConsecutiveExcessSamples: 2 },
      LastActivityObservation: null,
      Restore: { Succeeded: false, SkippedForUserSwitch: false, NetworkEpochChanged: false, TargetSelection: null, Error: null }, Error: null };
  }
  enabled() { try { const s = json(path.join(ROOT, 'switch-state.json')); return !fs.existsSync(path.join(ROOT, 'stop.request')) && s.State === 'Enabled' && s.Enabled === true; } catch { return false; } }
  state() { return json(path.join(ROOT, 'status.json')); }
  readPairJson(filename, maximum = 65536) {
    const full = path.join(ROOT, filename);
    if (!['worker-settings.json','pair-node/control-access.json','pair-node/status.json'].includes(filename) ||
        fs.lstatSync(ROOT).isSymbolicLink() || fs.lstatSync(full).isSymbolicLink() || fs.statSync(full).size > maximum) throw fault('PairControlUnavailable');
    if (filename.startsWith('pair-node/') && fs.lstatSync(path.join(ROOT, 'pair-node')).isSymbolicLink()) throw fault('PairControlUnavailable');
    return json(full);
  }
  strictMode() {
    try { return resolveStrictMode(this.input, this.readPairJson('worker-settings.json')); }
    catch (e) { throw fault(e.code?.startsWith('Pair') ? e.code : 'PairTransportUnavailable'); }
  }
  verifyPairWorkerProof(state, identity) {
    const proof = state.PairControlProof, age = Date.now() - Date.parse(proof?.VerifiedUtc);
    const observed=this.pairOwnerVerified,elapsed=observed?performance.now()-observed.CheckedMonotonic:Infinity;
    const workerAge=Date.now()-Date.parse(state.UpdatedUtc);
    const independentlyFresh=!!observed&&pairIdentityMatches(observed,identity)&&elapsed>=0&&elapsed<=10000&&
      this.pairRoute?.LeaseRemainingSeconds-elapsed/1000>2&&Number.isFinite(workerAge)&&workerAge>=-5000&&workerAge<=90000;
    this.report.LastParentProofObservation={StrictMode:state.StrictPeerMode===true,IdentityMatches:pairIdentityMatches(proof,identity),
      AgeMs:Number.isFinite(age)?age:null,WorkerAgeMs:Number.isFinite(workerAge)?workerAge:null,LiveOwnedRouteProof:independentlyFresh};
    if (state.StrictPeerMode !== true || !pairIdentityMatches(proof, identity) || !Number.isFinite(age) || age < -5000 ||
        (age>15000&&!(age<=90000&&independentlyFresh))) throw fault('PairProofUnavailable');
    if(age>15000)this.report.ParentObservationRefreshedByLiveOwnedVerifier=true;
  }
  verifyPairOwner() {
    return new Promise((resolve, reject) => {
      const started=performance.now();
      if(this.ownerReply)return reject(fault('PairOwnerReadBusy'));
      const settle=(code,value)=>{
        const pending=this.ownerReply;if(!pending)return;
        this.ownerReply=null;clearTimeout(pending.timer);
        this.report.LastPairOwnerCheck={ElapsedMs:Math.round(performance.now()-pending.started),Succeeded:!code,SafeCode:code||null,PersistentReadOnlyChannel:true};
        code?pending.reject(fault(code)):pending.resolve(value);
      };
      if(!this.ownerProcess){
        const environment={...process.env};
        for(const key of Object.keys(environment))if(/^(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|PSModulePath)$/i.test(key))delete environment[key];
        const child=spawn(path.join(ROOT,'runtime','pwsh.exe'),['-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-NonInteractive','-EncodedCommand',PAIR_OWNER_CHECK],
          {windowsHide:true,env:environment,stdio:['pipe','pipe','pipe']});
        this.ownerProcess=child;this.ownerWarmed=false;this.ownerSequence=0;this.children.add(child);
        let buffer='',stderrBytes=0;
        child.stdout.setEncoding('utf8');
        child.stdout.on('data',chunk=>{
          if(this.ownerProcess!==child)return;
          buffer+=chunk;
          if(Buffer.byteLength(buffer)>16384){settle('PairOwnerProtocolFailed');child.kill();return;}
          let end;
          while((end=buffer.indexOf('\n'))>=0){
            const line=buffer.slice(0,end).trim();buffer=buffer.slice(end+1);if(!line)continue;
            if(!line.startsWith('PAIR-OWNER:')){stderrBytes+=Buffer.byteLength(line);this.report.OwnerDiagnosticBytes=stderrBytes;if(stderrBytes>1048576){settle('PairOwnerProtocolFailed');child.kill();}continue;}
            let value;try{value=JSON.parse(line.slice(11));}catch{settle('PairOwnerProtocolFailed');child.kill();return;}
            if(!value||typeof value!=='object'||Array.isArray(value)){settle('PairOwnerProtocolFailed');child.kill();return;}
            if(!this.ownerReply){child.kill();return;}
            const code=/^Pair[A-Za-z]{1,70}$/.test(value?.SafeCode||'')?value.SafeCode:null;
            if(value.RequestId!==this.ownerReply.requestId&&!(code&&value.RequestId===0&&!this.ownerWarmed&&this.ownerReply.requestId===1)){settle('PairOwnerProtocolFailed');child.kill();return;}
            this.ownerWarmed=true;settle(code,value);
          }
        });
        child.stderr.on('data',chunk=>{stderrBytes+=chunk.length;this.report.OwnerDiagnosticBytes=stderrBytes;if(stderrBytes>1048576){settle('PairOwnerProtocolFailed');child.kill();}});
        child.once('error',()=>{if(this.ownerProcess===child)settle('PairOwnerUnavailable');});
        child.once('exit',()=>{this.children.delete(child);if(this.ownerProcess===child){settle('PairOwnerUnavailable');this.ownerProcess=null;}});
      }
      const requestId=++this.ownerSequence;
      this.ownerReply={resolve,reject,started,requestId,timer:setTimeout(()=>{settle('PairOwnerReadTimedOut');this.ownerProcess?.kill();},15000)};
      this.ownerProcess.stdin.write('route '+requestId+'\n',error=>{if(error)settle('PairOwnerUnavailable');});
    });
  }
  async ensurePairRoute(force=false,deadline) {
    this.guard();
    if (!this.strictMode()) return null;
    if (!force && this.pairRoute && performance.now()<this.pairRouteNextCheck) return this.pairRoute;
    try{
    // Owner verification is shared with the activity monitor. A nearly expired
    // candidate proof must not kill the shared read and cancel that monitor.
    // Each caller bounds its own wait; the read itself retains its fixed limit.
    if (deadline !== undefined && performance.now() >= deadline) throw fault('IdentityProofDeadline');
    if (!this.pairOwnerTask) this.pairOwnerTask=this.verifyPairOwner().finally(()=>{this.pairOwnerTask=null;});
    const owner=await this.withProofDeadline(this.pairOwnerTask,deadline);
    this.guard();
    let access;
    try {access=validatePairAccess(this.readPairJson('pair-node/control-access.json',16384),this.readPairJson('pair-node/status.json'));}
    catch {throw fault('PairControlUnavailable');}
    if (!pairIdentityMatches(owner,access)||owner.Port!==access.Port||owner.TargetNodeID!==access.TargetNodeID) throw fault('PairOwnerUnavailable');
    if (this.pairIdentity && (!pairIdentityMatches(access,this.pairIdentity)||access.Secret!==this.pairIdentity.Secret||access.Port!==this.pairIdentity.Port||access.ProbeMarker!==this.pairIdentity.ProbeMarker)) throw fault('PairInstanceChanged');
    this.pairIdentity=access;
    const proof=validatePairRouteProof(owner.RouteProof,access);
    if(this.pairRoute&&!pairRouteMatches(this.pairRoute,proof))throw fault('PairTargetRouteChanged');
    this.pairRoute=proof;this.pairOwnerVerified={Pid:access.Pid,StartedUtc:access.StartedUtc,SessionId:access.SessionId,CheckedMonotonic:performance.now()};
    this.pairRouteNextCheck=performance.now()+Math.min(10000,(proof.LeaseRemainingSeconds-2)*1000);
    return proof;
    }catch(error){this.pairRouteNextCheck=0;this.pairOwnerVerified=null;throw error;}
  }
  withProofDeadline(task,deadline) {
    if(deadline===undefined)return task;
    const remaining=deadline-performance.now();
    if(remaining<=0)return Promise.reject(fault('IdentityProofDeadline'));
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>reject(fault('IdentityProofDeadline')),remaining);
      task.then(value=>{clearTimeout(timer);resolve(value);},error=>{clearTimeout(timer);reject(error);});
    });
  }
  async pairStatus(deadline) {
    await this.ensurePairRoute(false,deadline);
    let access;
    try { access = validatePairAccess(this.readPairJson('pair-node/control-access.json',16384),this.readPairJson('pair-node/status.json')); }
    catch { throw fault('PairControlUnavailable'); }
    if (this.pairIdentity && (!pairIdentityMatches(access,this.pairIdentity) || access.Port !== this.pairIdentity.Port ||
        access.Secret !== this.pairIdentity.Secret || access.TargetNodeID !== this.pairIdentity.TargetNodeID || access.ProbeMarker !== this.pairIdentity.ProbeMarker)) throw fault('PairInstanceChanged');
    this.verifyPairWorkerProof(this.state(),access);
    const data = await new Promise((resolve,reject) => {
      const remaining = deadline === undefined ? 1800 : Math.min(1800,deadline-performance.now());
      if (remaining <= 0) return reject(fault('IdentityProofDeadline'));
      const req=http.request({hostname:'127.0.0.1',port:access.Port,path:'/status',method:'GET',agent:this.agent,
        headers:{Authorization:'Bearer '+access.Secret}},res=>{
        const chunks=[];let size=0;
        res.on('data',chunk=>{size+=chunk.length;if(size>65536)req.destroy(fault('PairResponseTooLarge'));else chunks.push(chunk);});
        res.on('end',()=>{if(res.statusCode!==200)return reject(fault('PairHelperNotReady'));try{resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));}catch{reject(fault('PairHelperNotReady'));}});
        res.on('error',()=>reject(fault('PairHelperNotReady')));
      });
      const timeout=setTimeout(()=>req.destroy(fault('PairControlUnavailable')),remaining);
      this.requests.add(req);req.once('close',()=>{clearTimeout(timeout);this.requests.delete(req);});
      req.once('error',()=>reject(fault('PairControlUnavailable')));req.end();
    });
    this.guard();this.verifyPairWorkerProof(this.state(),access);
    return convertPairStatus(data,access);
  }
  identity(s, epoch) {
    if (s.CorePid !== this.input.CorePid || s.WorkerPid !== this.input.WorkerPid || !s.CoreStartedByThisWorker ||
        Date.parse(s.HealthEpochUtc) !== epoch) throw fault('WorkerOrNetworkEpochChanged');
  }
  guard(recovery = false) {
    if (!this.enabled()) throw fault('UserSwitchDisabled');
    if (!recovery && this.cancelled) throw fault(this.cancelled);
    if (!recovery && this.outputFailure) throw fault('ResultWriteFailed');
    const state = this.state();
    if (recovery && this.recoveryEpoch === undefined) {
      if (state.CorePid !== this.input.CorePid || state.WorkerPid !== this.input.WorkerPid || !state.CoreStartedByThisWorker) throw fault('RecoveryIdentityChanged');
    } else this.identity(state, recovery ? this.recoveryEpoch : this.epoch);
    if (!recovery) {
      try { process.kill(this.input.ParentPid, 0); } catch { throw fault('ParentExited'); }
      if (performance.now() - this.started >= 360000) throw fault('MeasurementDeadline');
      if (this.measureStart && performance.now() - this.measureStart > this.policy.MaxMeasurementSeconds * 1000) throw fault('MeasurementDeadline');
      if (this.report.CountedTrafficBytes >= this.policy.MaxRunBytes) throw fault('TrafficBudgetReached');
    } else if (performance.now() > this.cleanupDeadline) throw fault('CleanupDeadline');
  }
  persist() {
    this.report.CountedTrafficBytes = Math.max(this.report.PayloadBytes, this.report.CoreTrafficBytes);
    const filename = path.join(ROOT, 'download-route-result.json'), temp = filename + '.' + crypto.randomUUID() + '.tmp';
    try {
      fs.writeFileSync(temp, JSON.stringify(this.report) + '\n', { encoding: 'utf8', flag: 'wx' });
      fs.renameSync(temp, filename);
    } catch {
      this.outputFailure = true;
      try { if (fs.existsSync(temp)) fs.unlinkSync(temp); } catch {}
    }
    // A broken parent pipe must not prevent runtime restoration.
    try { process.stdout.write(JSON.stringify({ RunId: this.input.RunId, State: this.report.State,
      CountedTrafficBytes: this.report.CountedTrafficBytes, SampleCount: this.report.Samples.length }) + '\n'); }
    catch { this.cancel('ParentPipeClosed'); }
  }
  cancel(reason) {
    if (!this.cancelled || this.cancelled === 'MeasurementFinished') this.cancelled = reason;
    for (const req of this.requests) req.destroy(fault(this.cancelled));
    for (const child of this.children) { try { child.kill(); } catch {} }
  }
  async wait(ms) {
    const end = performance.now() + ms;
    while (performance.now() < end) { this.guard(); await new Promise(resolve => setTimeout(resolve, Math.min(200, end - performance.now()))); }
  }
  api(method, endpoint, body, recovery = false, deadline) {
    this.guard(recovery);
    if (deadline !== undefined && performance.now() >= deadline) throw fault('IdentityProofDeadline');
    return new Promise((resolve, reject) => {
      const bytes = body === undefined ? null : Buffer.from(JSON.stringify(body));
      const req = http.request({ hostname: '127.0.0.1', port: @@API_PORT@@, path: endpoint, method, agent: this.agent,
        headers: { Authorization: 'Bearer ' + this.secret, ...(bytes ? { 'Content-Type': 'application/json', 'Content-Length': bytes.length } : {}) } }, res => {
        const chunks = []; let size = 0;
        res.on('data', chunk => { size += chunk.length; if (size > 4194304) req.destroy(fault('ApiTooLarge')); else chunks.push(chunk); });
        res.on('end', () => {
          if (res.statusCode < 200 || res.statusCode >= 300) return reject(fault('ApiResponseRejected'));
          try { resolve(size ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : null); } catch { reject(fault('ApiInvalidJson')); }
        });
        res.on('error', () => reject(fault('ApiReadFailed')));
      });
      const limit = endpoint.startsWith('/configs') ? 5000 : endpoint.startsWith('/proxies/')&&endpoint.includes('/delay?') ? 4000 : 1800;
      const bounded = deadline === undefined ? limit : Math.max(1, Math.min(limit, deadline - performance.now()));
      const timeout = setTimeout(() => req.destroy(fault('ApiDeadline')), recovery ? Math.max(1, Math.min(bounded, this.cleanupDeadline - performance.now())) : bounded);
      if (!recovery) this.requests.add(req);
      req.once('close', () => { clearTimeout(timeout); this.requests.delete(req); });
      req.once('error', () => reject(fault(deadline !== undefined && performance.now() >= deadline ? 'IdentityProofDeadline' : 'ApiRequestFailed')));
      if (bytes) req.write(bytes); req.end();
    });
  }
  async peerStatus(deadline) {
    this.guard();
    if (deadline !== undefined && performance.now() >= deadline) throw fault('IdentityProofDeadline');
    const data = this.strictMode() ? await this.pairStatus(deadline) : await new Promise((resolve, reject) => {
      const child = execFile('C:\\Program Files\\Tailscale\\tailscale.exe', ['status', '--json'],
        { windowsHide: true, timeout: deadline === undefined ? 1500 : Math.max(1, Math.min(1500, Math.floor(deadline - performance.now()))), encoding: 'utf8', maxBuffer: 4194304 }, (err, stdout) => {
          this.children.delete(child);
          if (err) return reject(fault(deadline !== undefined && performance.now() >= deadline ? 'IdentityProofDeadline' : 'PeerStatusUnavailable'));
          try { resolve(JSON.parse(stdout)); } catch { reject(fault('PeerStatusInvalid')); }
        }); this.children.add(child);
    });
    try { return parsePeerStatus(data); }
    catch (e) {
      if (this.measureStart && ['TargetDirectConnection','TargetOtherRelay'].includes(e.code)) this.cancel(e.code);
      throw e;
    }
  }
  async connections(recovery = false, deadline) {
    const data = await this.api('GET', '/connections', undefined, recovery, deadline);
    const total = Number(data.uploadTotal) + Number(data.downloadTotal);
    if (!Number.isFinite(total)) throw fault('TrafficCounterUnavailable');
    if (this.trafficBase !== undefined) {
      if (total < this.trafficBase) { if (!recovery) throw fault('TrafficCounterReset'); }
      else this.report.CoreTrafficBytes = Math.max(this.report.CoreTrafficBytes, total - this.trafficBase);
      this.report.CountedTrafficBytes = Math.max(this.report.CoreTrafficBytes, this.report.PayloadBytes);
      if (!recovery && this.report.CountedTrafficBytes >= this.policy.MaxRunBytes) throw fault('TrafficBudgetReached');
    }
    return { Total: total, List: data.connections || [] };
  }
  async closeDerp(recovery = false) {
    const matching = (await this.connections(recovery)).List.filter(c => DERPS.has(c.metadata?.host));
    for (const c of matching) await this.api('DELETE', '/connections/' + encodeURIComponent(c.id), undefined, recovery);
    return new Set(matching.map(c => c.id));
  }
  wireBytes() {
    const wire = { ...this.closedWire };
    for (const socket of this.sockets) { wire.Rx += socket.bytesRead; wire.Tx += socket.bytesWritten; }
    return wire;
  }
  trackSocket(req) {
    req.on('socket', socket => {
      if (this.sockets.has(socket)) return;
      this.sockets.add(socket);
      socket.once('close', () => { this.closedWire.Rx += socket.bytesRead; this.closedWire.Tx += socket.bytesWritten; this.sockets.delete(socket); });
    });
  }
  async readPublicAsset(method, assetPath) {
    this.guard();
    // Wake-up/discovery is not a speed sample. Reuse only the short-lived
    // proof here; actual downloads still force live OS checks before/after.
    await this.ensurePairRoute(false);
    if (!(method === 'HEAD' && CSS_PATH.test(assetPath))) throw fault('AssetDiscoveryFailed');
    return new Promise((resolve, reject) => {
      let done = false, received = 0;
      const finish = (err, value) => { if (done) return; done=true; clearTimeout(timer); err ? reject(fault(err)) : resolve(value); };
      const req = http.request({ hostname: TARGET, port: @@BENCH_PORT@@, path: assetPath, method, agent: this.agent,
        headers: { 'Accept-Encoding': 'identity', 'Cache-Control': 'no-cache', ...this.targetProbeHeaders() } }, res => {
        const chunks = [];
        if (![200,404].includes(res.statusCode) || (res.headers['content-encoding'] && res.headers['content-encoding'] !== 'identity')) {
          finish('AssetDiscoveryFailed'); res.destroy(); req.destroy(); return;
        }
        res.on('data', chunk => {
          received += chunk.length; this.report.PayloadBytes += chunk.length;
          this.report.CountedTrafficBytes = Math.max(this.report.PayloadBytes, this.report.CoreTrafficBytes);
          if (received > (method === 'GET' ? 65536 : 0) || this.report.CountedTrafficBytes >= this.policy.MaxRunBytes) {
            finish('AssetDiscoveryFailed'); req.destroy(); return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => finish(null, { Status: res.statusCode, Length: Number(res.headers['content-length']),
          Html: method === 'GET' ? Buffer.concat(chunks).toString('utf8') : null }));
        res.on('error', () => finish('AssetDiscoveryFailed')); res.on('aborted', () => finish('AssetDiscoveryFailed'));
      });
      const timer = setTimeout(() => { finish('AssetDiscoveryFailed'); req.destroy(); }, 4000);
      this.trackSocket(req); this.requests.add(req);
      req.once('close', () => this.requests.delete(req)); req.on('error', () => finish('AssetDiscoveryFailed')); req.end();
    });
  }
  async discoverAsset() {
    let assetPath = new URL(ASSET).pathname, head = await this.readPublicAsset('HEAD', assetPath);
    if (head.Status === 404) throw fault('AssetDiscoveryFailed');
    if (head.Status !== 200 || !Number.isSafeInteger(head.Length) || head.Length <= this.policy.ScreenBytes || head.Length > 2097152) throw fault('AssetDiscoveryFailed');
    this.asset = 'http://' + TARGET + ':@@BENCH_PORT@@' + assetPath; this.fullBytes = head.Length;
    this.report.ExpectedFullBytes = head.Length; this.report.AssetPath = assetPath;
  }
  async observe() {
    const selectingAtStart = this.switchInProgress === true;
    this.guard(); await this.connections();
    const managed = await this.api('GET', '/proxies/TS-Relay');
    if (managed.now !== this.input.OriginalSelection) throw fault('ManagedSelectionChanged');
    const selectingAtPeerRead = this.switchInProgress === true;
    let peer;
    try { peer = await this.peerStatus(); }
    catch (e) {
      if (e.code === 'PeerNotReady' && (selectingAtStart || selectingAtPeerRead || this.switchInProgress === true)) return;
      throw e;
    }
    const wire = this.wireBytes();
    const excess = activityExcess(peer, this.activityBase, wire);
    // A timed-out response can still have its own bytes queued in the TUN.
    // While that same validated response is drained, keep the cumulative RX
    // baseline and defer only its RX verdict. TX and all identity guards remain.
    const draining = this.rxDrainInProgress === true && peer.BusinessOnlyMeter !== true;
    const over = (!draining && excess.Rx > this.policy.IdleTrafficBytesPerSample) || excess.Tx > this.policy.IdleTrafficBytesPerSample;
    this.excessCount = over ? (this.excessCount || 0) + 1 : (draining ? (this.excessCount || 0) : 0);
    this.report.LastActivityObservation = { peerRxDelta: peer.Rx - this.activityBase.Rx,
      peerTxDelta: peer.Tx - this.activityBase.Tx, wireRx: wire.Rx, wireTx: wire.Tx,
      excessRx: excess.Rx, excessTx: excess.Tx, consecutive: this.excessCount,
      switching: (selectingAtStart || selectingAtPeerRead || this.switchInProgress === true) ? 1 : 0 };
    if(draining)this.report.LastActivityObservation.rxDeferredForOwnDrain=true;
    if (this.excessCount >= 2) throw fault('UserActivityDetected');
  }
  startMonitor() {
    this.monitor = setInterval(() => {
      if (this.monitorTask || this.cancelled) return;
      this.monitorTask = this.observe().catch(e => this.cancel(e.code || 'ActivityGuardFailed')).finally(() => { this.monitorTask = null; });
    }, 1000);
  }
  targetProbeHeaders(){
    if(this.input.StrictPeerMode!==true)return {};
    if(this.pairIdentity?.ApplicationMeterSchema!==1||!/^[a-f0-9]{64}$/.test(this.pairIdentity.ProbeMarker||''))throw fault('PairApplicationMeterUnavailable');
    this.report.ActivityDetection.Attribution='AuxiliaryBusinessStreamsExcludingOwnPublicProbe';
    return {'X-Route-Probe-Marker':this.pairIdentity.ProbeMarker};
  }
  async proof(name, oldIds, previous) {
    const until = performance.now() + this.policy.ProofTimeoutMs;
    do {
      this.guard();
      const [probe, managed] = await Promise.all([this.api('GET', '/proxies/' + MARKER, undefined, false, until), this.api('GET', '/proxies/TS-Relay', undefined, false, until)]);
      const selected = name === this.input.OriginalSelection ? 'TS-Relay' : name;
      if (probe.now !== selected || managed.now !== this.input.OriginalSelection) throw fault('SelectorChanged');
      const found = (await this.connections(false, until)).List.find(c => DERPS.has(c.metadata?.host) &&
        (!previous || c.id === previous.ConnectionId) && (!oldIds || !oldIds.has(c.id)) &&
        c.chains?.includes(name) && c.chains?.includes(MARKER) &&
        String(c.rule).toLowerCase() === 'domain' && c.rulePayload === c.metadata.host);
      if (found) {
        try {
          const peer = await this.peerStatus(until);
          return { ConnectionId: found.id, Host: found.metadata.host, Node: name, Marker: MARKER, SelfRelay: peer.SelfRelay };
        } catch (e) {
          if (e.code !== 'PeerNotReady') throw e;
          this.report.ProofReadinessRetries++;
          await this.wait(Math.max(0, Math.min(200, until - performance.now())));
          continue;
        }
      }
      if (previous) return null;
      await this.wait(Math.max(0, Math.min(200, until - performance.now())));
    } while (performance.now() < until);
    throw fault('IdentityProofDeadline');
  }
  async select(name) {
    this.switchInProgress = true; this.report.Phase = 'SelectingRoute';
    try {
      await this.api('PUT', '/proxies/' + MARKER, { name: name === this.input.OriginalSelection ? 'TS-Relay' : name });
      const oldIds = await this.closeDerp();
      // A quiet Tailscale peer may not immediately reconnect after closing DERP.
      // This bounded, body-free request only wakes that path; it is never a sample.
      this.report.Phase = 'RouteWarmup'; this.report.RouteWarmupAttempts++;
      try {
        const head = await this.readPublicAsset('HEAD', new URL(this.asset).pathname);
        if (head.Status === 200 && head.Length === this.fullBytes) this.report.RouteWarmupCompleted++;
      } catch (e) {
        if (e.code !== 'AssetDiscoveryFailed') throw e;
        // A four-second HEAD deadline can still have initiated DERP reconnection.
        // Only the strict marker/connection/peer proof below grants attribution.
      }
      this.guard(); this.report.Phase = 'IdentityProof';
      return await this.proof(name, oldIds);
    } finally { this.switchInProgress = false; }
  }
  async download(name, phase, proof) {
    this.guard();
    const routeBefore=await this.ensurePairRoute(true);
    this.report.Phase = phase;
    const range = phase === 'Screen', expected = range ? this.policy.ScreenBytes : this.fullBytes;
    if (this.report.CountedTrafficBytes + expected * 1.2 > this.policy.MaxRunBytes) throw fault('TrafficBudgetReached');
    const sample = { Name: name, Phase: phase, ExpectedBytes: expected, Bytes: 0, ElapsedMs: null,
      FirstByteMs: null, BytesPerSecond: 0, HttpStatus: null, HeadersValid: false, OwnFullDeadline: false,
      DeadlineMs: range ? this.policy.ScreenTimeoutMs : this.policy.FullTimeoutMs,
      HttpComplete: false, Valid: false, Cancelled: false, ProofBefore: proof, ProofAfter: null, Error: null,
      StrictPeerMode:this.input.StrictPeerMode===true,PairRouteBefore:routeBefore,PairRouteAfter:null };
    await new Promise(resolve => {
      const started = performance.now(); let done = false, response = null, draining = false, drainStarted = 0, drainTimer = null;
      const stopMeasurement = reason => {
        if(sample.ElapsedMs !== null)return;
        sample.ElapsedMs = Math.max(1, Math.round(performance.now() - started));
        sample.BytesPerSecond = Math.round(sample.Bytes * 1000 / sample.ElapsedMs); sample.Error = reason || null;
      };
      const finish = reason => {
        if (done) return; done = true; clearTimeout(timer); clearTimeout(drainTimer);
        stopMeasurement(reason);
        if(draining){sample.TimeoutDrain.ElapsedMs=Math.max(0,Math.round(performance.now()-drainStarted));sample.TimeoutDrain.FinishReason=reason;this.rxDrainInProgress=false;}
        resolve();
      };
      const req = http.get(this.asset, { agent: this.agent, headers: { 'Accept-Encoding': 'identity', 'Cache-Control': 'no-cache',
        ...this.targetProbeHeaders(),
        ...(range ? { Range: `bytes=0-${expected - 1}` } : {}) } }, res => {
        response=res;sample.HttpStatus = res.statusCode;
        if (res.statusCode !== (range ? 206 : 200) || Number(res.headers['content-length']) !== expected ||
            (res.headers['content-encoding'] && res.headers['content-encoding'] !== 'identity') ||
            (range && res.headers['content-range'] !== `bytes 0-${expected - 1}/${this.fullBytes}`)) {
          finish('UnexpectedHttpResponse'); req.destroy(); res.destroy(); return;
        }
        sample.HeadersValid = true;
        res.on('data', chunk => {
          if (done) return;
          sample.FirstByteMs ??= Math.round(performance.now() - started);
          if(draining)sample.TimeoutDrain.Bytes+=chunk.length;else sample.Bytes += chunk.length;
          this.report.PayloadBytes += chunk.length;
          this.report.CountedTrafficBytes = Math.max(this.report.PayloadBytes, this.report.CoreTrafficBytes);
          if (sample.Bytes+(sample.TimeoutDrain?.Bytes||0) > expected) {finish('UnexpectedHttpResponse');this.cancel('UnexpectedHttpResponse');return;}
          if (this.report.CountedTrafficBytes >= this.policy.MaxRunBytes) { finish('TrafficBudgetReached'); this.cancel('TrafficBudgetReached'); }
        });
        res.on('end', () => {
          if(draining){sample.TimeoutDrain.CompletedBody=sample.Bytes+sample.TimeoutDrain.Bytes===expected;finish(sample.TimeoutDrain.CompletedBody?'DrainBodyComplete':'DrainIncompleteBody');}
          else{sample.HttpComplete = sample.Bytes === expected; finish(sample.HttpComplete ? null : 'IncompleteBody');}
        });
        res.on('error', () => finish('HttpBodyFailed')); res.on('aborted', () => finish('HttpBodyAborted'));
      });
      this.trackSocket(req);
      this.requests.add(req);
      const timer = setTimeout(() => {
        sample.OwnFullDeadline = !range && !this.cancelled;
        stopMeasurement('HttpDeadline');
        if(!this.cancelled&&sample.HeadersValid&&response&&!response.destroyed){
          draining=true;drainStarted=performance.now();this.rxDrainInProgress=true;
          sample.TimeoutDrain={Bytes:0,ElapsedMs:0,CompletedBody:false,LimitMs:4000,FinishReason:null};
          drainTimer=setTimeout(()=>{finish('DrainDeadline');req.destroy();},4000);
        }else{finish('HttpDeadline');req.destroy();}
      }, range ? this.policy.ScreenTimeoutMs : this.policy.FullTimeoutMs);
      req.once('close', () => this.requests.delete(req));
      req.on('error', () => finish(this.cancelled || 'HttpRequestFailed'));
    });
    try { sample.PairRouteAfter=await this.ensurePairRoute(true);sample.ProofAfter = await this.proof(name, null, proof); }
    catch (e) { sample.Error ||= e.code || 'ProofFailed'; }
    sample.Valid = sample.HttpComplete && !sample.Error && !!sample.ProofAfter && samplePairRouteMatches(sample);
    sample.Cancelled = !!this.cancelled;
    if (!sample.Valid) sample.Error ||= 'RouteChangedDuringTransfer';
    this.report.Samples.push(sample); this.persist(); this.guard();
    if (sample.Error === 'UnexpectedHttpResponse') throw fault('UnexpectedHttpResponse');
    return sample;
  }
  async cleanup() {
    this.cleanupDeadline = Math.min(performance.now() + 15000, this.started + 375000);
    clearInterval(this.monitor); clearInterval(this.controlMonitor);
    this.cancel(this.cancelled || 'MeasurementFinished');
    if (this.monitorTask) await this.monitorTask;
    if (this.measureStart) { try { await this.connections(true); } catch {} }
    const restore = this.report.Restore;
    this.report.State = 'Restoring'; this.report.Recommendation = null; this.persist();
    if (!this.enabled()) { restore.SkippedForUserSwitch = true; return; }
    if (!this.changed) { restore.Succeeded = this.initialClean === true; restore.TargetSelection = this.input.OriginalSelection; return; }
    try {
      const current = this.state();
      if (current.CorePid !== this.input.CorePid || current.WorkerPid !== this.input.WorkerPid) throw fault('RecoveryIdentityChanged');
      const group = await this.api('GET', '/proxies/TS-Relay', undefined, true);
      const plan = recoveryPlan(Date.parse(current.HealthEpochUtc), this.epoch, group, this.input.OriginalSelection, this.enabled());
      if (plan.Skip) throw fault('UserSwitchDisabled');
      this.recoveryEpoch = plan.Epoch; restore.NetworkEpochChanged = plan.NetworkEpochChanged; restore.TargetSelection = plan.TargetSelection;
      const text = fs.readFileSync(path.join(ROOT, 'config.json'), 'utf8').replace(/^\uFEFF/, '');
      const disk = JSON.parse(text); validateConfig(disk);
      if (disk.secret !== this.secret) throw fault('RecoveryApiIdentityChanged');
      await this.api('PUT', '/configs?force=true', { payload: text }, true);
      const after = await this.api('GET', '/proxies/TS-Relay', undefined, true);
      if (!after.all?.includes(plan.TargetSelection)) throw fault('RecoverySelectionRemoved');
      await this.api('PUT', '/proxies/TS-Relay', { name: plan.TargetSelection }, true);
      await this.closeDerp(true);
      const final = await this.api('GET', '/proxies/TS-Relay', undefined, true);
      const all = (await this.api('GET', '/proxies', undefined, true)).proxies || {};
      const rules = (await this.api('GET', '/rules', undefined, true)).rules || [];
      this.guard(true);
      if (final.now !== plan.TargetSelection || all[MARKER] || rules.some(r => r.proxy === MARKER)) throw fault('RestoreVerificationFailed');
      restore.Succeeded = true;
    } catch (e) { restore.SkippedForUserSwitch = !this.enabled(); restore.Error = e.code || 'RestoreFailed'; }
  }
  remainingMeasurementMs(){
    const now=performance.now();return Math.max(0,Math.min(this.started+360000,(this.measureStart??now)+this.policy.MaxMeasurementSeconds*1000)-now);
  }
  finishingTimeBudget(){
    const read=Math.max(2000,Math.min(5000,this.report.LastPairOwnerCheck?.ElapsedMs||3000));
    const proof=Math.min(2000,this.policy.ProofTimeoutMs),switching=4000+Math.min(3000,this.policy.ProofTimeoutMs)+read;
    const full=this.policy.FullTimeoutMs+4000+2*read+proof;
    return {Finalist:3*full+2*switching+3000,Screen:this.policy.ScreenTimeoutMs+4000+2*read+proof+switching};
  }
  async candidateConnectivity(name){
    // Check the private proxy's HTTPS path before tearing down a working DERP
    // connection. This is only a failure filter; ranking still uses target
    // download throughput, never this request's latency.
    this.report.Phase='CandidateConnectivity';
    const hosts = this.input.ExpandedSearch ? [...DERPS] : [...DERPS].slice(0, 2);
    for (const host of hosts) {
      try {
        const result = await this.api('GET', '/proxies/' + encodeURIComponent(name) +
          '/delay?timeout=2500&url=' + encodeURIComponent('https://' + host + '/'));
        if (Number.isFinite(result?.delay) && result.delay > 0) return;
      } catch (e) {
        this.guard();
        if (!['ApiResponseRejected','ApiRequestFailed','ApiDeadline','ApiReadFailed'].includes(e.code)) throw e;
      }
    }
    throw fault('CandidateUnreachable');
  }
  async run() {
    let outcome = 'Failed', cause = null;
    try {
      this.guard();
      this.controlMonitor = setInterval(() => { try { this.guard(); } catch (e) { this.cancel(e.code || 'ControlGuardFailed'); } }, 1000);
      const configBytes = fs.readFileSync(path.join(ROOT, 'config.json'));
      this.original = JSON.parse(configBytes.toString('utf8').replace(/^\uFEFF/, '')); validateConfig(this.original); this.secret = this.original.secret;
      this.report.ConfigHash = crypto.createHash('sha256').update(configBytes).digest('hex').toUpperCase();
      const managed = await this.api('GET', '/proxies/TS-Relay');
      if (managed.type !== 'Selector' || managed.now !== this.input.OriginalSelection || !managed.all?.includes(managed.now)) throw fault('InitialSelectionChanged');
      const all = (await this.api('GET', '/proxies')).proxies || {};
      if (all[MARKER] || (await this.api('GET', '/rules')).rules?.some(r => r.proxy === MARKER)) throw fault('OrphanProbePresent');
      this.initialClean = true;
      this.candidates = validateCandidateBatch(managed, all, this.input.CandidateNames, this.input.OriginalSelection, this.policy.MaxCandidates);
      if (this.candidates.length < 2) throw fault('NoAlternativeCandidates');
      this.persist();
      let previous = await this.peerStatus(), idleStart = performance.now();
      while (performance.now() - idleStart < this.policy.IdleSeconds * 1000) {
        await this.wait(Math.min(this.policy.IdleSampleSeconds * 1000, this.policy.IdleSeconds * 1000 - (performance.now() - idleStart)));
        const peer = await this.peerStatus(), delta = peer.Rx - previous.Rx + peer.Tx - previous.Tx;
        if (peer.Rx < previous.Rx || peer.Tx < previous.Tx) throw fault('PeerCountersReset');
        if (delta > this.policy.IdleTrafficBytesPerSample) throw fault('UserNotIdle');
        previous = peer;
      }
      this.activityBase = await this.peerStatus(); this.trafficBase = (await this.connections()).Total;
      this.measureStart = performance.now(); this.report.State = 'Measuring'; this.report.Phase = 'DiscoveringAsset'; this.persist(); this.startMonitor();
      await this.discoverAsset();
      const budgetPlan = planCandidateBudget(this.candidates, this.input.OriginalSelection,
        this.policy, this.fullBytes, this.report.CountedTrafficBytes);
      this.report.BudgetPlan = budgetPlan;
      clearInterval(this.monitor); if (this.monitorTask) await this.monitorTask; this.guard();
      this.changed = true;
      await this.api('PUT', '/configs?force=true', { payload: JSON.stringify(temporaryConfig(this.original, this.candidates)) });
      await this.api('PUT', '/proxies/TS-Relay', { name: this.input.OriginalSelection });
      const marker = await this.api('GET', '/proxies/' + MARKER);
      if (marker.type !== 'Selector' || !this.candidates.every(n => marker.all?.includes(n))) throw fault('ProbePoolMismatch');
      this.startMonitor();
      const baseline = this.input.OriginalSelection;
      await this.download(baseline, 'BaselineBefore', await this.select(baseline));
      const screens=budgetPlan.ScreenNames;
      for (const name of screens) {
        // Four useful short reads provide broader choice, while preserving
        // two full confirmations and the final current-route control sample.
        if(this.report.Samples.filter(s=>s.Phase==='Screen'&&s.Valid).length>=this.policy.MaxValidScreens){this.report.ScreeningDeferredForConfirmation=true;break;}
        if(this.report.CountedTrafficBytes + Math.ceil(this.policy.ScreenBytes * 1.2) + budgetPlan.ReservedFinishBytes > this.policy.MaxRunBytes){
          this.report.ScreeningDeferredForBudget=true;break;
        }
        const time=this.finishingTimeBudget();
        if(this.remainingMeasurementMs()<time.Finalist+time.Screen){this.report.ScreeningDeferredForFinish=true;break;}
        try{await this.candidateConnectivity(name);}
        catch(e){
          this.guard();
          if(!['CandidateUnreachable','ApiResponseRejected','ApiRequestFailed','ApiDeadline','ApiReadFailed'].includes(e.code))throw e;
          this.report.Samples.push({Name:name,Phase:'Screen',Bytes:0,Valid:false,PreflightOnly:true,Error:'CandidateConnectivityFailed'});this.persist();continue;
        }
        let sample;
        try { sample = await this.download(name, 'Screen', await this.select(name)); }
        catch (e) {
          this.guard();
          if (!['IdentityProofDeadline','PeerNotReady','ApiRequestFailed','ApiDeadline'].includes(e.code)) throw e;
          this.report.Samples.push({ Name: name, Phase: 'Screen', Bytes: 0, Valid: false, Error: e.code }); this.persist();
        }
        if (!sample?.Valid) await this.select(baseline);
      }
      const top = this.report.Samples.filter(s => s.Phase === 'Screen' && s.Valid).sort((a, b) => b.BytesPerSecond - a.BytesPerSecond).slice(0, this.policy.MaxFinalists);
      for (const candidate of top) {
        // Two complete confirmations are useful only if the final baseline
        // and cleanup can still finish. Do not consume the whole run screening.
        if(this.remainingMeasurementMs()<this.finishingTimeBudget().Finalist){this.report.FinalistsDeferredForFinish=true;break;}
        // Always leave budget for the final baseline; a large replacement asset may permit only one finalist.
        if (this.report.CountedTrafficBytes + budgetPlan.ReservedFinishBytes > this.policy.MaxRunBytes) break;
        const proof = await this.select(candidate.Name);
        for (let i = 0; i < 2; i++) if (!(await this.download(candidate.Name, 'Confirm' + (i + 1), proof)).Valid) { await this.select(baseline); break; }
        // In expanded recovery, stop spending as soon as a twice-confirmed
        // alternative clears the floor plus headroom. Normal batches still
        // compare up to two finalists for a useful local optimum.
        const confirmed = this.report.Samples.filter(s => s.Name === candidate.Name &&
          /^Confirm[12]$/.test(s.Phase) && s.Valid && s.Bytes === this.fullBytes && samplePairRouteMatches(s));
        if (this.input.ExpandedSearch && confirmed.length === 2 &&
            confirmed.every(s => s.BytesPerSecond >= Math.ceil(this.policy.MinimumSpeedBytesPerSecond * 1.10))) {
          this.report.StoppedAtStableFloor = true; break;
        }
      }
      this.report.DeferredCandidateNames = this.report.Samples.filter(s => s.Phase === 'Screen' && s.Valid &&
        !this.report.Samples.some(c => c.Name === s.Name && /^Confirm[12]$/.test(c.Phase))).map(s => s.Name);
      await this.download(baseline, 'BaselineAfter', await this.select(baseline));
      await this.observe();
      outcome = 'Completed';
    } catch (e) {
      cause = this.cancelled || e.code || 'ProbeFailed';
      this.report.ErrorPhase = this.report.Phase;
      outcome = ['TargetDirectConnection','TargetOtherRelay'].includes(cause) || cause.startsWith('Pair') ? (this.measureStart ? 'Cancelled' : 'Deferred') :
        ['UserNotIdle','DailyBudgetInsufficient','NoAlternativeCandidates','AssetDiscoveryFailed'].includes(cause) ? 'Deferred' :
        ['UserSwitchDisabled','ParentAbort','ParentExited','ParentPipeClosed','Signal','UserActivityDetected','WorkerOrNetworkEpochChanged','MeasurementDeadline','TrafficBudgetReached','ManagedSelectionChanged'].includes(cause) ? 'Cancelled' : 'Failed';
    } finally {
      await this.cleanup();
      if (outcome === 'Completed' && this.cancelled !== 'MeasurementFinished') { outcome = 'Cancelled'; cause ||= this.cancelled; }
      const ranked = rankSamples(this.report.Samples, this.input.OriginalSelection, this.policy, this.fullBytes);
      this.report.Ranking = ranked.Ranking;
      this.report.Metadata = ranked.Metadata;
      this.report.State = this.report.Restore.Succeeded ? outcome : (this.report.Restore.SkippedForUserSwitch ? 'Cancelled' : 'Failed');
      this.report.Error = cause || this.report.Restore.Error;
      if (this.report.State === 'Completed' && this.report.Restore.Succeeded && !this.report.Restore.NetworkEpochChanged) this.report.Recommendation = ranked.Recommendation;
      this.report.RestoreSucceeded = this.report.Restore.Succeeded;
      this.report.MeasuredSpeed = this.report.Ranking.find(r => r.Name === this.report.Recommendation)?.MinBytesPerSecond || null;
      this.report.CompletedUtc = new Date().toISOString(); this.persist(); this.agent.destroy();
      return this.report;
    }
  }
}
function main() {
  let buffer = '', probe, started = false;
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', chunk => {
    buffer += chunk;
    if (buffer.length > 65536) { if (probe) probe.cancel('InputTooLarge'); else process.exitCode = 3; return; }
    let index;
    while ((index = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, index); buffer = buffer.slice(index + 1);
      let command; try { command = JSON.parse(line); } catch { continue; }
      if (!started) {
        started = true;
        try { probe = new Probe(command); }
        catch { process.stderr.write('InvalidProbeInput\n'); process.exit(3); return; }
        probe.run().then(result => process.exit(result.State === 'Completed' || result.State === 'Deferred' ? 0 : 2))
          .catch(() => { process.stderr.write('ProbeInternalFailure\n'); process.exit(3); });
      } else if (isAbortCommand(command)) probe.cancel('ParentAbort');
    }
  });
  process.stdin.on('end', () => { if (probe) probe.cancel('ParentPipeClosed'); else process.exit(2); });
  process.stdin.on('error', () => { if (probe) probe.cancel('ParentPipeClosed'); });
  process.stdout.on('error', () => { if (probe) probe.cancel('ParentPipeClosed'); });
  process.stderr.on('error', () => { if (probe) probe.cancel('ParentPipeClosed'); });
  for (const signal of ['SIGINT','SIGTERM']) process.on(signal, () => { if (probe) probe.cancel('Signal'); else process.exit(2); });
}
module.exports = { DEFAULTS, FULL_BYTES, MARKER, PAIR_OWNER_CHECK, validateInput, validateCandidateBatch, validateConfig, temporaryConfig, recoveryPlan, planCandidateBudget, discoverCssPath, rankSamples, activityExcess, isAbortCommand, parsePeerStatus, resolveStrictMode, validatePairAccess, pairIdentityMatches, convertPairStatus, validatePairRouteProof, pairRouteMatches, samplePairRouteMatches, Probe };
if (require.main === module) main();
