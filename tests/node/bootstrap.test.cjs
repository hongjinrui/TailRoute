'use strict';
const assert=require('node:assert/strict');
const http=require('node:http');
const path=require('node:path');
const {spawn}=require('node:child_process');
const args=process.argv.slice(2);
const project=args[args.indexOf('--project')+1];
const pwsh=args[args.indexOf('--pwsh')+1];
assert(project&&pwsh,'Test runner must provide project and PowerShell paths.');
const secret='a'.repeat(64),requests=[];
let successful='Node-29';
const server=http.createServer((req,res)=>{
  assert.equal(req.headers.authorization,'Bearer '+secret);
  const u=new URL(req.url,'http://127.0.0.1');
  assert.equal(u.searchParams.get('url'),'https://derp20b.tailscale.com/derp/probe');
  const match=/^\/proxies\/(.+)\/delay$/.exec(u.pathname);assert(match);
  const name=decodeURIComponent(match[1]);requests.push(name);
  res.setHeader('content-type','application/json');
  if(name===successful){res.end(JSON.stringify({delay:35}));}
  else{res.statusCode=503;res.end('{}');}
});
async function run(names){
  const command="$ErrorActionPreference='Stop'; . $env:TAILROUTE_TEST_COMMON; $names=@(ConvertFrom-Json $env:TAILROUTE_TEST_NAMES); Select-PrivateBootstrapNode -Names $names -ApiPort ([int]$env:TAILROUTE_TEST_PORT) -Secret $env:TAILROUTE_TEST_SECRET | ConvertTo-Json -Compress";
  const child=spawn(pwsh,['-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-NonInteractive','-Command',command],{
    windowsHide:true,env:{...process.env,HTTP_PROXY:'http://127.0.0.1:1',HTTPS_PROXY:'http://127.0.0.1:1',
      TAILROUTE_TEST_COMMON:path.join(project,'scripts','Common.ps1'),TAILROUTE_TEST_NAMES:JSON.stringify(names),
      TAILROUTE_TEST_PORT:String(server.address().port),TAILROUTE_TEST_SECRET:secret}
  });
  let out='',err='';child.stdout.setEncoding('utf8');child.stderr.setEncoding('utf8');
  child.stdout.on('data',x=>out+=x);child.stderr.on('data',x=>err+=x);
  const timer=setTimeout(()=>child.kill(),20000);
  try{return await new Promise((resolve,reject)=>{child.on('error',reject);child.on('close',code=>resolve({code,out,err}));});}
  finally{clearTimeout(timer);}
}
(async()=>{
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  try{
    const first=await run(Array.from({length:30},(_,i)=>'Node-'+i));
    assert.equal(first.code,0,first.err);assert.equal(JSON.parse(first.out),'Node-29');
    assert(requests.includes('Node-0')&&requests.includes('Node-29'));
    assert.equal(new Set(requests).size,30);
    successful='missing';const last=await run(['Unavailable-1','Unavailable-2']);
    assert.notEqual(last.code,0);assert.match(last.err,/No subscription node reached/);
    assert(!last.err.includes(secret));
    console.log(JSON.stringify({Suite:'SubscriptionBootstrap',State:'Passed',LateCandidateReached:true,LoopbackRequests:requests.length,ExternalNetworkCalls:0}));
  }finally{await new Promise(resolve=>server.close(resolve));}
})().catch(e=>{console.error(e);process.exitCode=1;});
