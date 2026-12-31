// Upgrade of Webmin while the module is enabled. Run by t/run.sh with an older
// Webmin, whose image has the newer package in /root/next.deb.
const cr=require('crypto'),{execFileSync:x}=require('child_process'),https=require('https');
let bad=0;const O='https://webmin.test:10000',wait=ms=>new Promise(r=>setTimeout(r,ms));
const sh=c=>{try{return x('docker',['exec','wm','sh','-c',c],{stdio:['ignore','pipe','pipe']}).toString().trim()}catch(e){return 'ERR '+e.stdout+e.stderr}};
const ok=(n,v,i)=>{console.log((v?'ok     ':'NOT OK ')+n+(!v&&i?'  ['+i+']':''));if(!v)bad++};
const b=s=>Buffer.from(s).toString('base64url'),sha=s=>cr.createHash('sha256').update(s).digest();
const req=(p,body,sid)=>new Promise(r=>{const q=https.request({host:'127.0.0.1',port:10000,path:p,method:body?'POST':'GET',rejectUnauthorized:false,headers:{Host:'webmin.test:10000',Referer:O+'/',Cookie:'testing=1'+(sid?'; sid='+sid:''),'Content-Type':'application/x-www-form-urlencoded','User-Agent':'Mozilla/5.0','Content-Length':Buffer.byteLength(body||'')}},s=>{let d='';s.on('data',c=>d+=c).on('end',()=>r({d,sid:(String(s.headers['set-cookie']).match(/sid=([0-9a-f]{8,})/)||[])[1]}))});q.end(body||'')});
const b32=s=>{let v='';for(const c of s.replace(/=/g,''))v+='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5,'0');return Buffer.from(v.match(/.{8}/g).map(z=>parseInt(z,2)))};
const code=(s='JBSWY3DPEHPK3PXP')=>{const z=Buffer.alloc(8);z.writeUInt32BE(Math.floor(Date.now()/30000),4);const h=cr.createHmac('sha1',b32(s)).update(z).digest(),o=h[19]&15;return String((h.readUInt32BE(o)&0x7fffffff)%1e6).padStart(6,'0')};
const pw={root:'Test-pw-123'};
const login=async(u,t)=>(await req('/session_login.cgi',`user=${u}&pass=${pw[u]}`+(t?`&twofactor=${t}`:''))).sid;
const mk=()=>({...cr.generateKeyPairSync('ec',{namedCurve:'P-256'}),raw:cr.randomBytes(48),n:0}),k=mk();
const tok=async()=>{const c=JSON.parse((await req('/passkey/challenge.cgi','user=root')).d).challenge,cd=JSON.stringify({type:'webauthn.get',challenge:c,origin:O}),z=Buffer.alloc(4);z.writeUInt32BE(++k.n);const ad=Buffer.concat([sha('webmin.test'),Buffer.from([1]),z]);return['wa1',b(k.raw),b(ad),b(cd),b(cr.sign('sha256',Buffer.concat([ad,sha(cd)]),k.privateKey))].join('.')};
const enable=async s=>{await req('/passkey/save_settings.cgi','enable=1&rpid=webmin.test&origins='+encodeURIComponent(O),s);await wait(2500)};
(async()=>{
 await enable(await login('root',code()));
 sh(`printf 'root\\troot\\t${b(k.raw)}\\t${b(k.publicKey.export({type:'spki',format:'der'}))}\\t0\\t1\\t\\tMine\\n' > /etc/webmin/passkey/keys; chmod 600 /etc/webmin/passkey/keys`);
 ok('login with key',!!await login('root',await tok()));
 const st=()=>sh('md5sum /etc/webmin/passkey/keys /etc/webmin/passkey/secret /etc/webmin/passkey/config /etc/webmin/passkey/twofactor.pl; grep -E "^(twofactor_wrapper|unauthcgi)=" /etc/webmin/miniserv.conf; cat /etc/webmin/custom-lang');
 const ver=()=>sh('cat /usr/share/webmin/version'),pid=()=>sh('cat /var/webmin/miniserv.pid'),before=st(),old=ver(),oldpid=pid();
 const o=sh('DEBIAN_FRONTEND=noninteractive dpkg -i --force-depends /root/next.deb 2>&1');await wait(4000);
 ok(`Webmin upgraded from ${old} to ${ver()} and restarted`,ver()!=old&&pid()!=oldpid&&/^\d+$/.test(pid()),o.slice(-300));
 ok('module still there',/^name=Passkey$/m.test(sh('cat /usr/share/webmin/passkey/module.info')));
 ok('keys, settings and hooks unchanged',st()==before,before+'\n---\n'+st());
 ok('login page loads the script',/passkey\/login\.js/.test((await req('/')).d));
 ok('key works',!!await login('root',await tok()));ok('code works',!!await login('root',code()));ok('password alone refused',!await login('root'));
 const p=(await req('/passkey/','',await login('root',await tok()))).d;ok('module page works, still enabled',/name="disable"|name='disable'|disable/.test(p)&&/Mine/.test(p));
 console.log(bad?bad+' failed':'all passed');process.exit(bad?1:0)})().catch(e=>{console.log('FAIL',e);process.exit(1)});
