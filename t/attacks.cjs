// Attack cases and settings, with a key simulated in software. Run by t/run.sh.
const cr=require('crypto'),{execFileSync:x,execFile}=require('child_process'),https=require('https');
let bad=0;const M='/usr/share/webmin/passkey';
const D=(...a)=>{try{return[0,x('docker',['exec','-e','WEBMIN_CONFIG=/etc/webmin','-e','WEBMIN_VAR=/var/webmin','wm',...a],{stdio:['ignore','pipe','pipe']}).toString().trim()]}catch(e){return[e.status,(e.stdout+e.stderr).toString().trim()]}};
const sh=c=>D('sh','-c',c)[1],W=c=>D('perl','-e',`$ENV{WEBMIN_CONFIG}="/etc/webmin";$ENV{WEBMIN_VAR}="/var/webmin";$main::no_acl_check=1;$remote_user="root";chdir "${M}";$0="${M}/x.pl";require "./passkey-lib.pl";$SIG{__WARN__}=sub{};`+c);
const core=c=>D('perl','-e',`require "${M}/core-lib.pl";pk_init("/etc/webmin","/var/webmin");`+c);
const ok=(n,v,i)=>{console.log((v?'ok     ':'NOT OK ')+n+(i?'  ['+i+']':''));if(!v)bad++};
const b=s=>Buffer.from(s).toString('base64url'),sha=s=>cr.createHash('sha256').update(s).digest();
const {privateKey:k,publicKey:pub}=cr.generateKeyPairSync('ec',{namedCurve:'P-256'}),k2=cr.generateKeyPairSync('ec',{namedCurve:'P-256'}).privateKey;
const raw=cr.randomBytes(48),jwk=pub.export({format:'jwk'}),O='https://webmin.test:10000';
const req=(p,body,o={})=>new Promise(r=>{const q=https.request({host:'127.0.0.1',port:10000,path:p,method:o.m||'POST',rejectUnauthorized:false,headers:{Host:'webmin.test:10000',Referer:O+'/',Cookie:o.c||'testing=1','Content-Type':'application/x-www-form-urlencoded','User-Agent':'Mozilla/5.0','Content-Length':Buffer.byteLength(body||'')}},s=>{let d='';s.on('data',c=>d+=c).on('end',()=>r({h:s.headers,d,st:s.statusCode,sid:(String(s.headers['set-cookie']).match(/sid=([0-9a-f]{8,})/)||[])[1]}))});q.end(body)});
const json=async u=>JSON.parse((await req('/passkey/challenge.cgi','user='+u)).d);
let n=10;const u32=v=>{const t=Buffer.alloc(4);t.writeUInt32BE(v);return t};
const tok=async(o={})=>{const cd=o.raw||JSON.stringify({type:o.type||'webauthn.get',challenge:o.chal||(await json('root')).challenge,origin:o.origin||O,crossOrigin:!!o.cross});
 const ad=Buffer.concat([sha(o.rp||'webmin.test'),Buffer.from([o.flags??1]),u32(o.cnt??++n)]);
 return['wa1',o.id||b(raw),b(ad),b(o.cd2||cd),b(cr.sign('sha256',Buffer.concat([ad,sha(cd)]),o.key||k))].join('.')};
const args=(t,u)=>[u||'root','totp','JBSWY3DPEHPK3PXP',t,''];
const v=(t,u)=>D('/etc/webmin/passkey/twofactor.pl',...args(t,u));
const no=(n,r)=>ok(n+' rejected',r[0]!==0&&r[1]!=='',r[1].slice(0,90)),yes=(n,r)=>ok(n+' accepted',r[0]===0,r[1]);
const reg=(o={})=>{const c=o.chal||core(`print pk_b64enc(pk_new_challenge("register\\0root"))`)[1];
 const cd=JSON.stringify({type:o.type||'webauthn.create',challenge:c,origin:o.origin||O});
 const cose=Buffer.concat([Buffer.from('a5010203262001215820','hex'),Buffer.from(jwk.x,'base64url'),Buffer.from('225820','hex'),Buffer.from(jwk.y,'base64url')]);if(o.alg)cose[4]=0x27;
 let ad=Buffer.concat([sha(o.rp||'webmin.test'),Buffer.from([o.flags??0x41]),u32(0),Buffer.alloc(16),Buffer.from([0,48]),raw,cose]);if(o.cut)ad=ad.subarray(0,o.cut);
 return core(`eval{pk_register("root","root","Test",pk_b64dec("${b(ad)}"),pk_b64dec("${b(cd)}"));1} or do{print $@;exit 1}`)};
(async()=>{
 const before=sh('cat /etc/webmin/miniserv.conf');
 // Settings, with an existing text on the login page
 sh(`printf 'session_postfix=<b>Hello</b>\\nfoo=bar\\n' > /etc/webmin/custom-lang; printf 'session_postfix=<b>Hallo</b>\\n' > /etc/webmin/custom-lang.de`);
 W(`$config{rpid}="webmin.test";$config{origins}="${O}";save_module_config();my $e=enable_passkeys();print $e;`);sh('/etc/webmin/restart');
 let l=(await req('/','',{m:'GET'})).d;ok('login page keeps its text and loads the script',/<b>Hello<\/b><script src="\/passkey\/login.js/.test(l));
 ok('enabling twice changes nothing',(()=>{const a=sh('cat /etc/webmin/miniserv.conf /etc/webmin/custom-lang*');W('enable_passkeys()');return a===sh('cat /etc/webmin/miniserv.conf /etc/webmin/custom-lang*')})());
 // Registration
 no('registration, wrong origin',reg({origin:'https://evil.test'}));no('registration, wrong type',reg({type:'webauthn.get'}));no('registration, wrong host',reg({rp:'evil.test'}));
 no('registration, no touch',reg({flags:0x40}));no('registration, other key type',reg({alg:1}));no('registration, cut off',reg({cut:120}));no('registration, only header',reg({cut:37}));
 no('registration, login challenge',reg({chal:(await json('root')).challenge}));
 no('registration, other user\'s challenge',reg({chal:core('print pk_b64enc(pk_new_challenge("register\\0anna"))')[1]}));
 const rc=core('print pk_b64enc(pk_new_challenge("register\\0root"))')[1];yes('registration',reg({chal:rc}));no('registration, same key again',reg());
 // Login
 const g=await tok();yes('login',v(g));no('replay',v(g));no('other user',v(await tok(),'anna'));no('wrong origin',v(await tok({origin:'https://evil.test:10000'})));
 no('origin with other port',v(await tok({origin:'https://webmin.test'})));no('wrong host',v(await tok({rp:'evil.test'})));no('wrong type',v(await tok({type:'webauthn.create'})));
 no('no touch',v(await tok({flags:0})));no('foreign signature',v(await tok({key:k2})));no('changed browser data',v(await tok({cd2:JSON.stringify({type:'webauthn.get',challenge:(await json('root')).challenge,origin:O})})));
 no('other site',v(await tok({cross:true})));no('counter not increased',v(await tok({cnt:3})));no('made up challenge',v(await tok({chal:b(cr.randomBytes(52))})));
 no('expired challenge',v(await tok({chal:core('my $b=pack("N",time-121).pk_random(16);print pk_b64enc($b.hmac_sha256("challenge\\0login\\0$b",pk_secret()))')[1]})));
 no('challenge from the future',v(await tok({chal:core('my $b=pack("N",time+60).pk_random(16);print pk_b64enc($b.hmac_sha256("challenge\\0login\\0$b",pk_secret()))')[1]})));
 no('registration challenge',v(await tok({chal:core('print pk_b64enc(pk_new_challenge("register\\0root"))')[1]})));
 no('no JSON',v(await tok({raw:'nonsense'})));no('JSON of wrong shape',v(await tok({raw:'{"type":["webauthn.get"],"origin":{},"challenge":1}'})));no('JSON list',v(await tok({raw:'[]'})));
 no('garbage token',v('wa1.a.b.c.d'));no('incomplete token',v('wa1.'));no('shell characters',v('$(id);`id`'));no('shell characters in passkey token',v('wa1.$(id).a.b.c'));no('unknown key',v(await tok({id:b('nokey')})));no('huge token',v('wa1.'+'a'.repeat(9000)+'.a.b.c'));
 const t=await tok(),r=await Promise.all([...Array(8)].map(()=>new Promise(r=>execFile('docker',['exec','-e','WEBMIN_CONFIG=/etc/webmin','-e','WEBMIN_VAR=/var/webmin','wm','/etc/webmin/passkey/twofactor.pl',...args(t)],e=>r(e?0:1)))));ok('8 parallel uses of one answer, 1 accepted',r.reduce((a,c)=>a+c)==1);
 // Challenge page
 const A=await json('nobody'),B=await json('NOBODY'),C=await json('other'),R=await json('root');
 ok('unknown user looks like a real one',A.ids.length==1&&A.ids[0].length==R.ids[0].length&&A.ids[0]==B.ids[0]&&A.ids[0]!=C.ids[0]);
 for(const [q,o] of [['user=<script>'],['x=1'],[''],['user='+'a'.repeat(2000)],['',{m:'GET'}]])ok('challenge page refuses '+JSON.stringify(q.slice(0,16)),(await req('/passkey/challenge.cgi',q,o||{})).d.trim()=='{"error":1}');
 for(const p of ['','index.cgi','add_form.cgi','add_key.cgi','save_keys.cgi','save_settings.cgi','verify.pl','core-lib.pl','config','login.js/../index.cgi']){const r=await req('/passkey/'+p,'',{m:'GET'});ok('/passkey/'+p+' needs a login',/name="pass"/.test(r.d))}
 // Over HTTP, including a user without management rights
 const h=await tok();const S=await req('/session_login.cgi','user=root&pass=Test-pw-123&twofactor='+h);ok('HTTP login',!!S.sid);ok('HTTP replay rejected',!(await req('/session_login.cgi','user=root&pass=Test-pw-123&twofactor='+h)).sid);
 ok('HTTP wrong password rejected',!(await req('/session_login.cgi','user=root&pass=wrong&twofactor='+await tok())).sid);
 const code=()=>{const K=Buffer.from('48656c6c6f21deadbeef','hex'),z=Buffer.alloc(8);z.writeUInt32BE(Math.floor(Date.now()/30000),4);const h=cr.createHmac('sha1',K).update(z).digest(),o=h[19]&15;return String((h.readUInt32BE(o)&0x7fffffff)%1e6).padStart(6,'0')};
 sh(`grep -q '^anna:.*passkey' /etc/webmin/webmin.acl || sed -i 's/^anna:/anna: passkey/' /etc/webmin/webmin.acl; printf 'manage=0\\nnoconfig=1\\n' > /etc/webmin/passkey/anna.acl; /etc/webmin/restart`);
 const an=await req('/session_login.cgi','user=anna&pass=Anna-pw-123&twofactor='+code());const c={c:'testing=1; sid='+an.sid};ok('restricted user logs in with code',!!an.sid);
 l=(await req('/passkey/index.cgi','',{...c,m:'GET'})).d;ok('restricted user sees no foreign keys or settings',/add_form.cgi/.test(l)&&!/save_settings|name_/.test(l));
 await req('/passkey/save_keys.cgi','delete=1&confirm=1&d='+b(raw),c);await req('/passkey/save_keys.cgi','save=1&name_'+b(raw)+'=Hacked',c);
 ok('restricted user cannot delete or rename foreign keys',/\tTest$/m.test(sh('cat /etc/webmin/passkey/keys')));
 await req('/passkey/save_settings.cgi','disable=1',c);ok('restricted user cannot disable',/^twofactor_wrapper=.*passkey/m.test(sh('cat /etc/webmin/miniserv.conf')));
 // Module gone, reinstalled, removed
 sh('mv '+M+' /root/away');no('passkey without module',v(await tok({chal:'x'})));yes('code without module',v(code()));sh('mv /root/away '+M);
 sh('cd /usr/share/webmin && ./install-module.pl /root/passkey.wbm.gz /etc/webmin');sh('sleep 2');yes('login after module update',v(await tok()));
 ok('files are private',sh("stat -c %a /etc/webmin/passkey /etc/webmin/passkey/keys /etc/webmin/passkey/secret /var/webmin/passkey /var/webmin/passkey/used").replace(/\n/g,' ')=='700 600 600 700 600');
 ok('no temporary files left',sh('ls /var/webmin/passkey').replace(/\n/g,' ')=='lock used');
 D('perl','-e','$ENV{WEBMIN_CONFIG}="/etc/webmin";$ENV{WEBMIN_VAR}="/var/webmin";$main::no_acl_check=1;chdir "/usr/share/webmin/webmin";$0="/usr/share/webmin/webmin/x.pl";require "./webmin-lib.pl";print delete_webmin_module("passkey",1)');sh('sleep 1');
 const strip=s=>s.split('\n').filter(l=>!/^(websockets|error_handler)_/.test(l)).sort().join('\n');
 ok('removing the module restores the settings',strip(sh('cat /etc/webmin/miniserv.conf'))==strip(before)&&sh('test -d '+M+' && echo there')=='',sh('cat /etc/webmin/custom-lang*').replace(/\n/g,' | '));
 ok('login page text restored',sh('cat /etc/webmin/custom-lang /etc/webmin/custom-lang.de')=='session_postfix=<b>Hello</b>\nfoo=bar\nsession_postfix=<b>Hallo</b>');
 sh('/etc/webmin/restart');ok('HTTP login with code after removal',!!(await req('/session_login.cgi','user=root&pass=Test-pw-123&twofactor='+code())).sid);
 console.log(bad?bad+' failed':'all passed');process.exit(bad?1:0)})().catch(e=>{console.log('FAIL',e);process.exit(1)});
