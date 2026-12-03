'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs'), http = require('node:http');
const {performance} = require('node:perf_hooks');
const {Probe} = require('./download-probe.cjs');
http.request = http.get = () => {throw Error('External network disabled');};
const input = {SchemaVersion:1,RunId:'cleanup-boundary-fixture',ParentPid:process.ppid,WorkerPid:process.ppid,
  CorePid:1234,HealthEpochUtc:new Date().toISOString(),NetworkId:'a'.repeat(64),OriginalSelection:'Current',
  DailyRemainingBytes:12582912,PoolFingerprint:'b'.repeat(64),BatchCursor:0,CandidateNames:['Current','Other']};
const config={port:17897,'mixed-port':0,'external-controller':'127.0.0.1:17898','bind-address':'127.0.0.1',
  'allow-lan':false,mode:'rule',tun:{enable:false},secret:'fixture-only',rules:[],
  'proxy-groups':[{name:'TS-Relay',type:'select',proxies:['Current','Other']}]};
const read=fs.readFileSync;
fs.readFileSync=(file,...args)=>/[\\/]TailRoute[\\/]config\.json$/.test(String(file))?JSON.stringify(config):read(file,...args);
async function restoreAt(age){
  const p=new Probe(input);let writes=0;
  p.started=performance.now()-age;p.changed=true;p.secret=config.secret;
  p.enabled=()=>true;p.persist=()=>{};
  p.state=()=>({CorePid:input.CorePid,WorkerPid:input.WorkerPid,CoreStartedByThisWorker:true,HealthEpochUtc:input.HealthEpochUtc});
  p.api=async(method,endpoint)=>{
    p.guard(true);
    if(method==='PUT'){writes++;return {};}
    if(endpoint==='/proxies/TS-Relay')return {type:'Selector',now:'Current',all:['Current','Other']};
    if(endpoint==='/proxies')return {proxies:{}};
    if(endpoint==='/rules')return {rules:[]};
    throw Error('Unexpected fixture request');
  };
  p.closeDerp=async()=>{};
  try{await p.cleanup();return {restore:p.report.Restore,writes};}finally{p.agent.destroy();}
}
(async()=>{
  try{
    const long=await restoreAt(270000);
    assert.equal(long.restore.Succeeded,true);assert.equal(long.writes,2);
    const expired=await restoreAt(400000);
    assert.equal(expired.restore.Succeeded,false);assert.equal(expired.restore.Error,'CleanupDeadline');assert.equal(expired.writes,0);
    console.log(JSON.stringify({Suite:'LongBatchCleanup',State:'Passed',Assertions:5,ExternalNetworkCalls:0,ProductionWrites:0}));
  }finally{fs.readFileSync=read;}
})().catch(e=>{console.error(e);process.exitCode=1;});
