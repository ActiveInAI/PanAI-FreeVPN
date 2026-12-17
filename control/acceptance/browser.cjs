const fs=require('node:fs'), cp=require('node:child_process');
const [origin,profile]=process.argv.slice(2);
const chrome=cp.spawn('google-chrome',['--headless','--disable-background-networking','--disable-sync','--no-first-run','--user-data-dir='+profile,'--remote-debugging-port=0','about:blank'],{stdio:'ignore'});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const timeout=setTimeout(()=>{chrome.kill();process.exit(3)},30000);
(async()=>{
 const file=profile+'/DevToolsActivePort';while(!fs.existsSync(file))await sleep(100);
 const port=fs.readFileSync(file,'utf8').split('\n')[0];
 const tabs=await (await fetch('http://127.0.0.1:'+port+'/json')).json();
 const ws=new WebSocket(tabs.find(t=>t.type==='page').webSocketDebuggerUrl);
 await new Promise(r=>ws.onopen=r);
 let id=0;const callbacks=new Map();
 ws.onmessage=e=>{const msg=JSON.parse(e.data);callbacks.get(msg.id)?.(msg)};
 const call=(method,params={})=>new Promise((resolve,reject)=>{
   callbacks.set(++id,msg=>msg.error?reject(Error(method)):resolve(msg.result));
   ws.send(JSON.stringify({id,method,params}));
 });
 await call('WebAuthn.enable');
 await call('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 await call('Page.addScriptToEvaluateOnNewDocument',{source:"localStorage.setItem('panai.panel.config','legacy')"});
 await call('Page.navigate',{url:origin+'/#/login'});
 await sleep(900);
 const run=async expression=>{
 const o=await call('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,userGesture:true});
 if(o.exceptionDetails)throw Error('browser evaluation '+o.exceptionDetails.exception?.className);
 return o.result.value};
 if(!await run("document.querySelector('input[type=password]')!==null && !localStorage.getItem('panai.panel.config')"))throw Error('login page or storage');
 const result=await run('('+async function(){
 const send=(path,key,body)=>fetch('/api/v2/'+path,{method:'POST',headers:{'X-Panel-Request':'1','Content-Type':'application/json',...(key?{'Hiddify-API-Key':'fixture-only'}:{})},body:body&&JSON.stringify(body)});
 const logout=()=>send('session/logout/');
 const me=()=>fetch('/api/v2/admin/me/',{headers:{'X-Panel-Request':'1'}});
 if((await send('session/login/',true)).status!==204||document.cookie.includes('panai'))return 'cookie';
 for(const register of [true,false]){
 const path='passkey/'+(register?'register':'login')+'/';
 const begin=await send(path+'?begin',register);if(!begin.ok)return 'begin '+begin.status;
 const opts=(await begin.json()).publicKey;
 const value=register?await navigator.credentials.create({publicKey:PublicKeyCredential.parseCreationOptionsFromJSON(opts)}):await navigator.credentials.get({publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(opts)});
 const finish=await send(path+'?finish',register,value);
 if(finish.status!==204)return path+finish.status;
 if((await send(path+'?finish',register,value)).ok)return 'replay';
 if((await me()).status!==200)return 'auth';
 if(!register && (await send('passkey/remove/',true)).status!==204)return 'remove';
 await logout();
 if((await me()).status!==401)return 'logout';
 }
 return 'ok'
 }+')()');
 if(result!=='ok')throw Error(result);
 ws.close()
})().catch(e=>{console.error(e.message);process.exitCode=1}).finally(()=>{clearTimeout(timeout);chrome.kill()})
