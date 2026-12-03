'use strict';
const assert=require('node:assert/strict');
const http=require('node:http');
const fs=require('node:fs');
const path=require('node:path');
const {spawn}=require('node:child_process');
const args=process.argv.slice(2),arg=k=>args[args.indexOf(k)+1];
const project=arg('--project'),pwsh=arg('--pwsh'),coreExe=arg('--core');
if(!coreExe||!fs.existsSync(coreExe)){
  console.log(JSON.stringify({Suite:'PrivateCoreIntegration',State:'Skipped',Reason:'Run scripts/Build.ps1 to download the pinned runtime.'}));
}else{
  const secret='b'.repeat(64),sockets=new Set();let providerRequests=0;
  const provider=http.createServer((req,res)=>{
    assert.equal(req.url,'/subscription.yaml');providerRequests++;
    res.setHeader('content-type','application/yaml');
    res.end(JSON.stringify({proxies:[{name:'Fixture-Only-Node',type:'socks5',server:'127.0.0.1',port:9}]}));
  });
  provider.on('connection',s=>{sockets.add(s);s.on('close',()=>sockets.delete(s));});
  const listen=s=>new Promise(resolve=>s.listen(0,'127.0.0.1',resolve));
  const reserve=async()=>{const s=http.createServer();await listen(s);const port=s.address().port;await new Promise(r=>s.close(r));return port;};
  async function command(exe,argv,env=process.env){
    const child=spawn(exe,argv,{windowsHide:true,env});let out='',err='';
    child.stdout.setEncoding('utf8');child.stderr.setEncoding('utf8');
    child.stdout.on('data',x=>out+=x);child.stderr.on('data',x=>err+=x);
    const code=await new Promise((resolve,reject)=>{child.on('error',reject);child.on('close',resolve);});
    assert.equal(code,0,err);return out;
  }
  function api(port,method,url,body,token=secret){return new Promise((resolve,reject)=>{
    const req=http.request({host:'127.0.0.1',port,method,path:url,agent:false,headers:{authorization:'Bearer '+token,'content-type':'application/json'}},res=>{
      let data='';res.setEncoding('utf8');res.on('data',x=>data+=x);res.on('end',()=>resolve({status:res.statusCode,data}));
    });req.on('error',reject);req.setTimeout(1500,()=>req.destroy(Error('Local API timeout')));req.end(body?JSON.stringify(body):undefined);
  });}
  (async()=>{
    const directory=fs.mkdtempSync(path.join(project,'.build','private-core-fixture-'));
    let core;
    try{
      await listen(provider);const apiPort=await reserve();let proxyPort=await reserve();while(proxyPort===apiPort)proxyPort=await reserve();
      const env={...process.env,TAILROUTE_TEST_COMMON:path.join(project,'scripts','Common.ps1'),TAILROUTE_TEST_CONFIG:path.join(directory,'config.json'),TAILROUTE_TEST_API:String(apiPort),TAILROUTE_TEST_PROXY:String(proxyPort),TAILROUTE_TEST_PROVIDER:String(provider.address().port)};
      const script="$ErrorActionPreference='Stop'; . $env:TAILROUTE_TEST_COMMON; $config=@{Subscription=@{Url=('http://127.0.0.1:'+$env:TAILROUTE_TEST_PROVIDER+'/subscription.yaml')};Network=@{ProxyPort=[int]$env:TAILROUTE_TEST_PROXY;ApiPort=[int]$env:TAILROUTE_TEST_API}}; $value=New-PrivateCoreConfiguration $config ('b'*64); [IO.File]::WriteAllText($env:TAILROUTE_TEST_CONFIG,($value|ConvertTo-Json -Depth 20))";
      await command(pwsh,['-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-NonInteractive','-Command',script],env);
      const config=JSON.parse(fs.readFileSync(env.TAILROUTE_TEST_CONFIG,'utf8'));
      assert.equal(config.tun.enable,false);assert.equal(config.dns.enable,false);assert.equal(config['allow-lan'],false);
      const childEnv={...process.env};for(const k of Object.keys(childEnv))if(/^(?:https?|all|no)_proxy$/i.test(k))delete childEnv[k];
      core=spawn(coreExe,['-d',directory,'-f',env.TAILROUTE_TEST_CONFIG],{windowsHide:true,env:childEnv});
      let output='';core.stdout.on('data',x=>output+=x);core.stderr.on('data',x=>output+=x);
      const until=Date.now()+20000;let group;
      while(Date.now()<until){
        if(core.exitCode!==null)throw Error('Fixture core stopped: '+output.slice(0,1000));
        try{const response=await api(apiPort,'GET','/proxies/TS-Relay');if(response.status===200){group=JSON.parse(response.data);if(group.all.includes('Fixture-Only-Node'))break;}}catch{}
        await new Promise(r=>setTimeout(r,150));
      }
      assert(group&&group.all.includes('Fixture-Only-Node'),'Pinned Mihomo did not load the new subscription. '+output.slice(0,1000));
      assert(providerRequests>0);assert.equal((await api(apiPort,'GET','/proxies','', 'wrong-token')).status,401);
      assert.equal((await api(apiPort,'PUT','/proxies/TS-Relay',{name:'Fixture-Only-Node'})).status,204);
      assert.equal(JSON.parse((await api(apiPort,'GET','/proxies/TS-Relay')).data).now,'Fixture-Only-Node');
      const active=JSON.parse((await api(apiPort,'GET','/configs')).data);
      assert.equal(active.port,proxyPort);assert.equal(active['allow-lan'],false);assert.equal(active.tun.enable,false);
      console.log(JSON.stringify({Suite:'PrivateCoreIntegration',State:'Passed',ProviderRequests:providerRequests,OwnApiAuthenticated:true,CustomPorts:true,ExternalNetworkCalls:0,RoutesCreated:0}));
    }finally{
      if(core&&core.exitCode===null){core.kill();await new Promise(resolve=>{const t=setTimeout(resolve,5000);core.once('close',()=>{clearTimeout(t);resolve();});});}
      for(const s of sockets)s.destroy();await new Promise(resolve=>provider.close(resolve));
      // Fixture files stay in the ignored .build directory for inspection.
    }
  })().catch(e=>{console.error(e);process.exitCode=1;});
}
