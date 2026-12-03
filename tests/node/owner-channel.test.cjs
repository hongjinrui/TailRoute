'use strict';
const assert=require('node:assert/strict'),http=require('node:http'),cp=require('node:child_process');
const {EventEmitter}=require('node:events');const {PassThrough,Writable}=require('node:stream');
http.request=http.get=()=>{throw Error('NetworkForbidden')};
let starts=0,kills=0,commands=0,mode='good';
const owner={Pid:1234,StartedUtc:'2026-12-02T00:00:00.1234567Z',SessionId:'a'.repeat(32),Port:20000,TargetNodeID:'nStable'};
cp.spawn=(file,args,options)=>{
 assert.equal(file,'C:\\ProgramData\\TailRoute\\runtime\\pwsh.exe'.replaceAll('\\\\','\\'));
 assert(options.windowsHide);assert.deepEqual(options.stdio,['pipe','pipe','pipe']);starts++;
 const c=new EventEmitter();c.stdout=new PassThrough();c.stderr=new PassThrough();
 c.stdin=new Writable({write(chunk,_encoding,cb){assert.match(String(chunk),/^route [1-9][0-9]*\n$/);const RequestId=Number(String(chunk).trim().split(' ')[1]);commands++;queueMicrotask(()=>{
  if(mode==='exit')return c.emit('exit',1);
  const text=mode==='bad'?'PAIR-OWNER:not json\n':mode==='large'?'x'.repeat(17000):'PAIR-OWNER:'+JSON.stringify(mode==='safe'?{RequestId,SafeCode:'PairRouteMissingOrChanged'}:{...owner,RequestId:mode==='wrong-id'?RequestId+1:RequestId})+'\n';
  if(mode==='noisy'){c.stderr.write('diagnostic-only'.repeat(2000));c.stdout.write('unframed diagnostic\n');}
  c.stdout.write(text.slice(0,5));c.stdout.write(text.slice(5));
 });cb();}});
 c.kill=()=>{kills++;queueMicrotask(()=>c.emit('exit',0));return true};return c;
};
const {Probe,DEFAULTS,PAIR_OWNER_CHECK}=require('./download-probe.cjs');
const input={SchemaVersion:1,RunId:'owner-stream-offline',ParentPid:process.ppid,WorkerPid:process.ppid,CorePid:4321,
 HealthEpochUtc:new Date().toISOString(),NetworkId:'a'.repeat(64),OriginalSelection:'HK',DailyRemainingBytes:DEFAULTS.MaxRunBytes,
 PoolFingerprint:'b'.repeat(64),BatchCursor:0,CandidateNames:['HK'],StrictPeerMode:true};
const make=()=>{const p=new Probe(input);p.agent.destroy();return p};let checks=0;const check=x=>{assert(x);checks++};
(async()=>{
 const p=make();check((await p.verifyPairOwner()).Pid===owner.Pid);check((await p.verifyPairOwner()).Pid===owner.Pid);
 check(starts===1&&commands===2);check(p.report.LastPairOwnerCheck.PersistentReadOnlyChannel===true);p.cancel('TestComplete');await new Promise(setImmediate);check(!p.ownerProcess);
 mode='noisy';const noisy=make();check((await noisy.verifyPairOwner()).Pid===owner.Pid);check(noisy.report.OwnerDiagnosticBytes>16384);noisy.cancel('TestComplete');await new Promise(setImmediate);
 for(const entry of [['bad','PairOwnerProtocolFailed'],['large','PairOwnerProtocolFailed'],['exit','PairOwnerUnavailable'],['safe','PairRouteMissingOrChanged'],['wrong-id','PairOwnerProtocolFailed']]){
  mode=entry[0];const q=make();await assert.rejects(()=>q.verifyPairOwner(),e=>e.code===entry[1]);checks++;q.cancel('TestComplete');await new Promise(setImmediate);
 }
 const source=Buffer.from(PAIR_OWNER_CHECK,'base64').toString('utf16le');
 check(source.includes("^route ([1-9][0-9]{0,2})$"));check(source.includes('[Console]::ReadLine()'));check(source.includes('$requested-gt128'));
 check(source.includes('PairGuardVersionChanged'));check(!source.includes('Restart-Service')&&!source.includes('tailscale.exe'));
 require('node:fs').writeFileSync(require('node:path').join(__dirname,'owner-read-channel-parser-fixture.ps1'),source,'utf8');
 console.log(JSON.stringify({State:'Passed',Assertions:checks,SyntheticStarts:starts,SyntheticCommands:commands,SyntheticKills:kills,NetworkCalls:0,RealProcessStarts:0,ProductionWrites:0}));
})().catch(e=>{console.error(e.stack);process.exitCode=1});
