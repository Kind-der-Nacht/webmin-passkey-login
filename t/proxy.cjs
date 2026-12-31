// Webmin behind a reverse proxy: public name and port differ from what Webmin listens
// on, and Webmin is also opened directly at https://localhost:10000. Run by t/run.sh.
const {chromium}=require(process.env.PLAYWRIGHT||'playwright');const cr=require('crypto'),fs=require('fs'),https=require('https'),{execFileSync:x}=require('child_process');
const H='public.test',P=9443,U=`https://${H}:${P}`,L='https://localhost:10000',shots=process.env.SHOTS||'/tmp';let bad=0,hostHeader=`${H}:${P}`;
const sh=c=>x('docker',['exec','wm','sh','-c',c]).toString().trim(),wait=ms=>new Promise(r=>setTimeout(r,ms));
const ok=(n,v,i)=>{console.log((v?'ok     ':'NOT OK ')+n+(!v&&i?'  ['+i+']':''));if(!v)bad++};
const totp=()=>{const k=Buffer.from('48656c6c6f21deadbeef','hex'),b=Buffer.alloc(8);b.writeUInt32BE(Math.floor(Date.now()/30000),4);const h=cr.createHmac('sha1',k).update(b).digest(),o=h[19]&15;return String((h.readUInt32BE(o)&0x7fffffff)%1e6).padStart(6,'0')};
// The proxy. Talks TLS to Webmin without checking its certificate
const pem=fs.readFileSync(process.env.PEM),proxy=https.createServer({key:pem,cert:pem},(q,s)=>{
 const u=https.request({host:'127.0.0.1',port:10000,path:q.url,method:q.method,rejectUnauthorized:false,headers:{...q.headers,host:hostHeader,'x-forwarded-for':'203.0.113.7','x-forwarded-proto':'https'}},r=>{s.writeHead(r.statusCode,r.headers);r.pipe(s)});
 u.on('error',()=>{s.writeHead(502);s.end()});q.pipe(u)});
const req=(p,o={})=>new Promise(r=>{const base=o.base||U,[,h,port]=base.match(/\/\/([^:]+):(\d+)/);const q=https.request({host:'127.0.0.1',port,path:p,method:o.body?'POST':'GET',rejectUnauthorized:false,headers:{Host:`${h}:${port}`,Referer:base+'/passkey/',Cookie:'testing=1'+(o.sid?'; sid='+o.sid:''),'Content-Type':'application/x-www-form-urlencoded','User-Agent':'Mozilla/5.0','Content-Length':Buffer.byteLength(o.body||'')}},s=>{let d='';s.on('data',c=>d+=c).on('end',()=>r({d,st:s.statusCode,h:s.headers,loc:s.headers.location||'',sid:(String(s.headers['set-cookie']).match(/sid=([0-9a-f]{8,})/)||[])[1]}))});q.end(o.body||'')});
const login=(base,t)=>req('/session_login.cgi',{base,body:'user=root&pass=Test-pw-123&twofactor='+(t||totp())});
const save=(sid,base,what='save',o=U,h=H)=>req('/passkey/save_settings.cgi',{base,sid,body:`${what}=1&rpid=${h}&origins=${encodeURIComponent(o)}`});
// Webmin's redirects are relative or absolute, depending on its settings
const at=(loc,base)=>!!loc&&new URL(loc,base).origin==base;
const conf=()=>sh('cat /etc/webmin/passkey/config');
(async()=>{
 await new Promise(r=>proxy.listen(P,'127.0.0.1',r));
 const b=await chromium.launch({args:['--ignore-certificate-errors-spki-list='+process.env.SPKI]});
 const mk=async()=>{const ctx=await b.newContext({viewport:{width:1100,height:850}}),p=await ctx.newPage();p.setDefaultTimeout(8000);p.on('requestfailed',q=>process.env.DEBUG&&console.log('  failed',q.url(),q.failure().errorText));p.on('request',q=>process.env.DEBUG&&console.log('  >',q.url()));p.on('response',q=>process.env.DEBUG&&console.log('  <',q.status(),q.url()));const c=await ctx.newCDPSession(p);await c.send('WebAuthn.enable');
  const {authenticatorId:id}=await c.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'usb',hasResidentKey:false,hasUserVerification:false,automaticPresenceSimulation:true}});return{ctx,p,c,id}};
 const start=async(p,o=U)=>{await p.goto(o+'/');await p.fill('input[name=user]','root');await p.fill('input[name=pass]','Test-pw-123');await p.click('[data-submit=login]')};
 const inside=async(p,o)=>{try{await p.waitForFunction(()=>!document.querySelector('input[name=pass]')&&location.pathname!='/',null,{timeout:6000});return new URL(p.url()).origin==o}catch(e){return false}};
 const code=async p=>{await p.waitForSelector('.session_login_flipper.twofactor');await p.waitForTimeout(700);await p.fill('input[name=twofactor]',totp());await p.click('[data-submit="2fa"]')};
 const a=await mk(),p=a.p;
 try{
 // Settings are used as typed, whatever address or Host header the request has
 let s=(await login(L)).sid,r=await save(s,L);ok('public address saved while using localhost',/^rpid=public.test$/m.test(conf())&&conf().includes('origins='+U),conf());ok('redirect stays on localhost',at(r.loc,L),r.loc);
 r=await req('/passkey/',{base:L,sid:s});ok('form shows the saved address',r.d.includes(`value="${H}"`)&&r.d.includes(`value="${U}"`));
 // Through the proxy
 r=await login(U);s=r.sid;ok('login redirect keeps the public port',r.loc.startsWith(U+'/'),r.loc);
 r=await save(s,U);ok('saving through the proxy',r.st==302&&at(r.loc,U),r.st+r.loc+r.d.replace(/<[^>]*>/g,' ').slice(0,300));
 await start(p);await code(p);ok('one-time code through the proxy',await inside(p,U),p.url());
 await p.goto(U+'/passkey/');await p.click('[name=enable]');await p.waitForSelector('[name=disable]',{timeout:15000});ok('enabled through the proxy',true);
 await p.click('form[action*="add_form"] button, form[action*="add_form"] [type=submit]');await p.waitForSelector('#passkey_form');await p.waitForTimeout(1000);await p.click('#passkey_form button:visible');await p.waitForSelector('input[name^=name_]');ok('key registered',/^root\t/.test(sh('cat /etc/webmin/passkey/keys')));
 await a.ctx.clearCookies();await start(p);ok('login by touch',await inside(p,U),p.url());
 const cred=(await a.c.send('WebAuthn.getCredentials',{authenticatorId:a.id})).credentials[0];
 // A proxy may drop the port from the Host header
 hostHeader=H;const n=await mk();await n.c.send('WebAuthn.addCredential',{authenticatorId:n.id,credential:{...cred,signCount:cred.signCount+10}});
 await start(n.p);await n.p.waitForSelector('.session_login_flipper.twofactor');await n.p.waitForTimeout(900);const before=sh('cut -f5 /etc/webmin/passkey/keys');await n.p.click('#passkey_login');await n.p.waitForTimeout(3000);
 ok('key accepted without port in Host header',+sh('cut -f5 /etc/webmin/passkey/keys')>+before,before);
 hostHeader=`${H}:${P}`;
 // Changing the address while passkeys are on also updates the login page
 s=(await login(L)).sid;await save(s,L,'save',U+' '+L.replace('localhost',H));ok('login page has the new addresses',(await req('/')).d.includes(`data-origins="${U} https://${H}:10000"`));await save(s,L);
 // Direct access
 const e=await mk();await e.c.send('WebAuthn.addCredential',{authenticatorId:e.id,credential:{...cred,signCount:cred.signCount+20}});
 await start(e.p,L);await e.p.waitForSelector('.session_login_flipper.twofactor');await e.p.waitForTimeout(900);await e.p.screenshot({path:shots+'/7-localhost.png'});
 ok('no key button on localhost',!await e.p.$('#passkey_login'));
 await e.p.fill('input[name=twofactor]',totp());await e.p.click('[data-submit="2fa"]');ok('one-time code on localhost',await inside(e.p,L),e.p.url());
 r=await req('/passkey/',{base:L,sid:(await login(L)).sid});ok('hint about the other address on localhost',/index_otherhost|only work|<tt>public.test<\/tt>/.test(r.d));
 // Caching
 for(const [f,o] of [['challenge.cgi',{body:'user=root'}],['login.js',{}]]){r=await req('/passkey/'+f,o);console.log(`  info ${f}: ${r.st} cache-control=${r.h['cache-control']} expires=${r.h.expires}`);if(o.body)ok('challenge is not cached',/no-store/.test(r.h['cache-control']))}
 }catch(e){bad++;console.log('FAIL',e.message.slice(0,500));await p.screenshot({path:shots+'/fail.png'})}
 await b.close();console.log(bad?bad+' failed':'all passed');process.exit(bad?1:0)})();
