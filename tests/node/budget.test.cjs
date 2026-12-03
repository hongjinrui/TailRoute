'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const { DEFAULTS, MARKER, FULL_BYTES, planCandidateBudget, Probe } = require('./download-probe.cjs');
http.request = http.get = () => { throw Error('External network disabled'); };
const MiB = 1048576;
const names = ['Current', ...Array.from({length: 7}, (_, i) => 'Alternative-' + i)];
let checks = 0;
const check = f => { f(); checks++; };
check(() => {
  const budget = planCandidateBudget(names, 'Current', {...DEFAULTS, MaxRunBytes: 6619838}, FULL_BYTES);
  assert.equal(budget.ScreenNames.length, 7);
  assert(budget.EstimatedMaximumBytes <= 6619838);
});
check(() => {
  const budget = planCandidateBudget(names, 'Current', {...DEFAULTS, MaxRunBytes: Math.floor(4.4 * MiB)}, FULL_BYTES);
  assert.equal(budget.ScreenNames.length, 1);
  assert.equal(budget.DeferredNames.length, 6);
});
check(() => assert.throws(() => planCandidateBudget(names, 'Current', {...DEFAULTS, MaxRunBytes: 2 * MiB}, FULL_BYTES), {code: 'DailyBudgetInsufficient'}));
check(() => assert.throws(() => planCandidateBudget(['Current'], 'Current', DEFAULTS, FULL_BYTES), {code: 'NoAlternativeCandidates'}));
check(() => assert.throws(() => planCandidateBudget(names, 'Current', DEFAULTS, 3 * MiB), {code: 'InvalidBudgetPlan'}));
check(() => {
  const budget = planCandidateBudget(names, 'Current', DEFAULTS, 2 * MiB, 65536);
  assert(budget.ScreenNames.length >= 1);
  assert(budget.EstimatedMaximumBytes <= DEFAULTS.MaxRunBytes);
});
check(() => assert.throws(() => planCandidateBudget(names, 'Current', {...DEFAULTS, MaxRunBytes: Math.floor(4.4 * MiB)}, FULL_BYTES, MiB), {code: 'DailyBudgetInsufficient'}));

// Execute the real orchestration with deterministic transport and counters.
// Assertions cover full confirmations and zero selector writes when the
// budget cannot fund a complete comparison, rather than only testing math.
const config = {port:17897, 'mixed-port':0, 'external-controller':'127.0.0.1:17898',
  'bind-address':'127.0.0.1', 'allow-lan':false, mode:'rule', tun:{enable:false},
  secret:'fixture-only', rules:[], 'proxy-groups':[{name:'TS-Relay', type:'select', proxies:names}]};
const originalRead = fs.readFileSync;
fs.readFileSync = (file, ...args) => /[\\/]TailRoute[\\/]config\.json$/.test(String(file)) ? Buffer.from(JSON.stringify(config)) : originalRead(file, ...args);
const route = {TargetIP:'100.64.0.20', TargetNodeID:'nExamplePeer01CNTRL', HelperPid:20,
  HelperStartedUtc:'2026-01-01T00:00:00Z', HelperSessionId:'a'.repeat(32), InterfaceIndex:30,
  InterfaceGuid:'00000000-0000-4000-8000-000000000002', CorePid:40, CoreStartedUtc:'2026-01-01T00:00:00Z'};
async function exercise(budget, options = {}) {
  const input = {SchemaVersion:1, RunId:'adaptive-budget-fixture', ParentPid:process.ppid, WorkerPid:process.ppid,
    CorePid:4321, HealthEpochUtc:new Date().toISOString(), NetworkId:'a'.repeat(64), OriginalSelection:'Current',
    DailyRemainingBytes:budget, PoolFingerprint:'b'.repeat(64), BatchCursor:0, CandidateNames:names,
    StrictPeerMode:true, ExpandedSearch:options.expanded === true, Policy:{MaxRunBytes:budget}};
  const p = new Probe(input); let writes = 0;
  p.policy.IdleSeconds = 0;
  p.guard = () => {}; p.persist = () => {}; p.enabled = () => true;
  p.peerStatus = async () => ({Rx:0, Tx:0});
  p.connections = async () => ({Total:{Rx:0, Tx:0}});
  p.startMonitor = () => {}; p.observe = async () => {};
  p.discoverAsset = async () => { p.fullBytes = FULL_BYTES; };
  p.remainingMeasurementMs = () => 300000;
  p.finishingTimeBudget = () => ({Finalist:30000, Screen:10000});
  p.candidateConnectivity = async () => {};
  p.select = async name => ({Name:name});
  p.api = async (method, url) => {
    if (method === 'PUT') { writes++; return {}; }
    if (url === '/proxies/TS-Relay' || url === '/proxies/' + MARKER) return {type:'Selector', now:'Current', all:names};
    if (url === '/rules') return {rules:[]};
    if (url === '/proxies') return {proxies:Object.fromEntries(names.map(n => [n, {type:'socks5'}]))};
    throw Error('Unexpected API call');
  };
  p.download = async (Name, Phase) => {
    const Bytes = Phase === 'Screen' ? DEFAULTS.ScreenBytes : FULL_BYTES;
    const speed = options.speed ? options.speed(Name, Phase) : Name === 'Current' ? 100000 : 400000;
    const proof = {ConnectionId:Name, Host:'derp20b.tailscale.com', Node:Name, Marker:MARKER, SelfRelay:'hkg'};
    const sample = {Name, Phase, StrictPeerMode:true, PairRouteBefore:route, PairRouteAfter:{...route},
      Bytes, ExpectedBytes:FULL_BYTES, ElapsedMs:Bytes * 1000 / speed, BytesPerSecond:speed,
      Valid:true, HttpComplete:true, HttpStatus:200, HeadersValid:true, Error:null, Cancelled:false,
      ProofBefore:proof, ProofAfter:{...proof}};
    p.report.Samples.push(sample);
    p.report.CountedTrafficBytes += Math.ceil(Bytes * 1.1);
    return sample;
  };
  p.cleanup = async () => {
    clearInterval(p.controlMonitor); clearInterval(p.monitor);
    p.cancelled = 'MeasurementFinished';
    p.report.Restore = {Succeeded:true, NetworkEpochChanged:false};
  };
  try { return {result:await p.run(), writes}; }
  finally { clearInterval(p.controlMonitor); p.agent.destroy(); }
}
(async () => {
  try {
    const small = await exercise(Math.floor(4.4 * MiB));
    assert.equal(small.result.State, 'Completed');
    assert.equal(small.result.Recommendation, 'Alternative-0');
    assert.deepEqual(small.result.Samples.map(s => s.Phase), ['BaselineBefore','Screen','Confirm1','Confirm2','BaselineAfter']);
    assert(small.result.CountedTrafficBytes <= Math.floor(4.4 * MiB)); checks += 4;
    const insufficient = await exercise(2 * MiB);
    assert.equal(insufficient.result.State, 'Deferred');
    assert.equal(insufficient.result.Error, 'DailyBudgetInsufficient');
    assert.equal(insufficient.writes, 0);
    assert.equal(insufficient.result.Recommendation, null); checks += 4;
    const normal = (await exercise(12 * MiB)).result;
    assert.equal(normal.Samples.filter(s => s.Phase === 'Screen' && s.Valid).length, 4);
    assert.equal(normal.Samples.filter(s => /^Confirm/.test(s.Phase)).length, 4);
    assert.equal(normal.DeferredCandidateNames.length, 2);
    assert(normal.CountedTrafficBytes < 12 * MiB); checks += 4;
    const expanded = (await exercise(12 * MiB, {expanded:true})).result;
    assert.equal(expanded.StoppedAtStableFloor, true);
    assert.equal(expanded.Samples.filter(s => /^Confirm/.test(s.Phase)).length, 2);
    assert.equal(expanded.Metadata.SelectedStableMeetsFloor, true);
    assert(expanded.CountedTrafficBytes < normal.CountedTrafficBytes); checks += 4;
    const unstable = (await exercise(12 * MiB, {expanded:true, speed:(name, phase) =>
      name === 'Current' ? 100000 : name === 'Alternative-0' ? (phase === 'Confirm2' ? 90000 : 900000) : 160000})).result;
    assert.equal(unstable.Recommendation, 'Alternative-1');
    assert.equal(unstable.Samples.filter(s => /^Confirm/.test(s.Phase)).length, 4);
    assert.equal(unstable.Metadata.SelectedStableMeetsFloor, true); checks += 3;
    console.log(JSON.stringify({Suite:'AdaptiveProbeBudget', State:'Passed', Assertions:checks, ExternalNetworkCalls:0, ProductionWrites:0}));
  } finally { fs.readFileSync = originalRead; }
})().catch(e => { console.error(e); process.exitCode = 1; });
