// Update, new installation, and who may change the settings. Run by t/run.sh.
const cr=require('crypto'),{execFileSync:x}=require('child_process'),https=require('https');
let bad=0;const O='https://webmin.test:10000',M='/usr/share/webmin/passkey';
const sh=c=>{try{return x('docker',['exec','-e','WEBMIN_CONFIG=/etc/webmin','-e','WEBMIN_VAR=/var/webmin','wm','sh','-c',c],{stdio:['ignore','pipe','pipe']}).toString().trim()}catch(e){return 'ERR '+e.stdout+e.stderr}};
const ok=(n,v,i)=>{console.log((v?'ok     ':'NOT OK ')+n+(!v&&i?'  ['+i+']':''));if(!v)bad++};
const b=s=>Buffer.from(s).toString('base64url'),sha=s=>cr.createHash('sha256').update(s).digest();
const req=(p,body,sid,m,type)=>new Promise(r=>{const q=https.request({host:'127.0.0.1',port:10000,path:p,method:m||(body?'POST':'GET'),rejectUnauthorized:false,headers:{Host:'webmin.test:10000',Referer:O+'/',Cookie:'testing=1'+(sid?'; sid='+sid:''),'Content-Type':type||'application/x-www-form-urlencoded','User-Agent':'Mozilla/5.0','Content-Length':Buffer.byteLength(body||'')}},s=>{let d='';s.on('data',c=>d+=c).on('end',()=>r({d,st:s.statusCode,sid:(String(s.headers['set-cookie']).match(/sid=([0-9a-f]{8,})/)||[])[1]}))});q.end(body||'')});
const code=()=>{const K=Buffer.from('48656c6c6f21deadbeef','hex'),z=Buffer.alloc(8);z.writeUInt32BE(Math.floor(Date.now()/30000),4);const h=cr.createHmac('sha1',K).update(z).digest(),o=h[19]&15;return String((h.readUInt32BE(o)&0x7fffffff)%1e6).padStart(6,'0')};
const pw={root:'Test-pw-123',bob:'Bob-pw-123',anna:'Anna-pw-123',carl:'Anna-pw-123'};
const login=async(u,t)=>(await req('/session_login.cgi',`user=${u}&pass=${pw[u]}&twofactor=${t||code()}`)).sid;
const admin=async u=>{const d=(await req('/passkey/','',await login(u))).d;if(!/add_form|save_settings|index_none|name="d"|passkey/i.test(d)||/name="pass"/.test(d))return 'no page';return /save_settings/.test(d)};
const {privateKey:k,publicKey:pub}=cr.generateKeyPairSync('ec',{namedCurve:'P-256'}),raw=cr.randomBytes(48);let n=0;
const tok=async()=>{const c=JSON.parse((await req('/passkey/challenge.cgi','user=root')).d).challenge,cd=JSON.stringify({type:'webauthn.get',challenge:c,origin:O});const z=Buffer.alloc(4);z.writeUInt32BE(++n);const ad=Buffer.concat([sha('webmin.test'),Buffer.from([1]),z]);return['wa1',b(raw),b(ad),b(cd),b(cr.sign('sha256',Buffer.concat([ad,sha(cd)]),k))].join('.')};
// The same upload as in Webmin Configuration, Webmin Modules
const ui=async(f,sid)=>{const data=x('docker',['exec','wm','cat',f]),B='xxPASSKEYxx',p=(n,v)=>`--${B}\r\nContent-Disposition: form-data; name="${n}"\r\n\r\n${v}\r\n`;
 return(await req('/webmin/install_mod.cgi',Buffer.concat([Buffer.from(p('source','1')+p('grant','0')+p('grantto','root')+`--${B}\r\nContent-Disposition: form-data; name="upload"; filename="passkey.wbm.gz"\r\nContent-Type: application/gzip\r\n\r\n`),data,Buffer.from(`\r\n--${B}--\r\n`)]),sid,'POST','multipart/form-data; boundary='+B)).d};
const enable=sid=>req('/passkey/save_settings.cgi','enable=1&rpid=webmin.test&origins='+encodeURIComponent(O),sid);
const state=()=>sh(`cat /etc/webmin/passkey/keys /etc/webmin/passkey/config /etc/webmin/passkey/secret | md5sum; grep -E '^(twofactor_wrapper|unauthcgi)=' /etc/webmin/miniserv.conf`);
const ver=()=>sh('sed -n s/^version=//p '+M+'/module.info');
(async()=>{
 const now=x('sed',['-n','s/^version=//p',__dirname+'/../passkey/module.info']).toString().trim();
 sh('rm -rf '+M+' /etc/webmin/passkey /var/webmin/passkey /var/webmin/module.infos.cache; cd /usr/share/webmin && ./install-module.pl /root/old.wbm.gz /etc/webmin');
 ok('old version installed',ver()=='0.0.1',ver());
 // anna only has this module, carl was explicitly allowed to manage it
 sh(`perl -e '$ENV{WEBMIN_CONFIG}="/etc/webmin";$ENV{WEBMIN_VAR}="/var/webmin";$main::no_acl_check=1;chdir "/usr/share/webmin/acl";$0="/usr/share/webmin/acl/x.pl";require "./acl-lib.pl";create_user({name=>"carl",pass=>encrypt_password("Anna-pw-123"),modules=>["passkey"],twofactor_provider=>"totp",twofactor_id=>"JBSWY3DPEHPK3PXP"});my($a)=grep{$_->{name} eq "anna"}list_users();$a->{modules}=["passkey"];modify_user("anna",$a)'; echo manage=1 > /etc/webmin/passkey/carl.acl; /etc/webmin/restart; sleep 1`);
 await enable(await login('root'));await new Promise(r=>setTimeout(r,2500));
 sh(`printf 'root\\troot\\t${b(raw)}\\t${b(pub.export({type:'spki',format:'der'}))}\\t0\\t1\\t\\tMine\\n' > /etc/webmin/passkey/keys; chmod 600 /etc/webmin/passkey/keys`);
 ok('old version: login with key',!!await login('root',await tok()));
 const old=state(),s=await login('root');
 const page=await ui('/root/passkey.wbm.gz',s);ok('updated in Webmin to '+now,ver()==now,page.replace(/<[^>]*>/g,' ').slice(-400));
 ok('keys, secret and login settings unchanged',state()==old,state());ok('session survives the update',/save_settings/.test((await req('/passkey/','',s)).d));
 ok('login page loads the new script',new RegExp('login.js\\?'+now.replace(/\./g,'\\.')).test((await req('/')).d));
 ok('login with key after update',!!await login('root',await tok()));ok('login with code after update',!!await login('root'));
 ok('root can manage',await admin('root')===true);ok('Unix user mapped to root can manage',await admin('bob')===true);
 ok('explicit permission is kept',await admin('carl')===true);ok('anna can only manage own keys',await admin('anna')===false);
 const a=await login('anna');await req('/passkey/save_settings.cgi','disable=1',a);await req('/passkey/save_keys.cgi','delete=1&confirm=1&d='+b(raw),a);ok('anna cannot disable or delete by request',state()==sh('true')||/twofactor_wrapper/.test(state())&&/Mine/.test(sh('cat /etc/webmin/passkey/keys')));
 const give=async(acl)=>{sh(`sed -i 's/^anna:.*/anna: passkey acl/' /etc/webmin/webmin.acl; printf '${acl}' > /etc/webmin/acl/anna.acl; /etc/webmin/restart; sleep 1`);return admin('anna')};
 ok('restricted user administrators cannot manage',await give('users=~\\n')===false&&await give('users=*\\nmode=1\\n')===false&&await give('users=*\\nacl=0\\n')===false);
 ok('full user administrators can manage',await give('users=*\\n')===true);
 // Emergency command, then on and off again
 const line=()=>sh('grep ^unauthcgi= /etc/webmin/miniserv.conf');
 sh("sed -i '/^twofactor_wrapper=/d' /etc/webmin/miniserv.conf; /etc/webmin/restart; sleep 1");const r=await login('root');ok('login with code after emergency command',!!r);
 await enable(r);await new Promise(r=>setTimeout(r,2500));await req('/passkey/save_settings.cgi','disable=1',await login('root'));await new Promise(r=>setTimeout(r,2500));ok('no unauthcgi line left after disabling',!/unauthcgi/.test(line()),line());
 // Hostname checks
 const q=await login('root');for(const [h,o] of [['com','https://webmin.com'],['test',O],['10.0.0.1','https://10.0.0.1:10000'],['webmin.test','https://a.webmin.test'],['webmin.test','http://webmin.test:10000']]){await req('/passkey/save_settings.cgi',`save=1&confirm=1&rpid=${h}&origins=${encodeURIComponent(o)}`,q);ok(`hostname ${h} with ${o} refused`,/^rpid=webmin.test$/m.test(sh('cat /etc/webmin/passkey/config'))&&sh('cat /etc/webmin/passkey/config').includes('origins='+O+'\n'.trim()))}
 // New installation
 sh(`perl -e '$ENV{WEBMIN_CONFIG}="/etc/webmin";$ENV{WEBMIN_VAR}="/var/webmin";$main::no_acl_check=1;chdir "/usr/share/webmin/webmin";$0="/usr/share/webmin/webmin/x.pl";require "./webmin-lib.pl";delete_webmin_module("passkey",1)'; rm -rf /etc/webmin/passkey /var/webmin/passkey; /etc/webmin/restart; sleep 1`);
 const f=await login('root');await ui('/root/passkey.wbm.gz',f);ok('new installation',ver()==now);ok('installing admin can manage',await admin('root')===true);
 await enable(await login('root'));await new Promise(r=>setTimeout(r,2500));ok('installing admin can enable',/passkey\/twofactor.pl/.test(state()));
 console.log(bad?bad+' failed':'all passed');process.exit(bad?1:0)})().catch(e=>{console.log('FAIL',e);process.exit(1)});
