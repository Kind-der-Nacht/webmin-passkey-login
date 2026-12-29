// End-to-end test with a simulated security key. Run by t/run.sh.
const {chromium}=require(process.env.PLAYWRIGHT||'playwright');const cr=require('crypto'),{execFileSync:x}=require('child_process');
const U='https://webmin.test:10000',shots=process.env.SHOTS||'/tmp';let bad=0;
const sh=c=>x('docker',['exec','wm','sh','-c',c]).toString().trim();
const ok=(n,v,i)=>{console.log((v?'ok     ':'NOT OK ')+n+(v?'':' '+(i||'')));if(!v)bad++};
const totp=()=>{const k=Buffer.from('48656c6c6f21deadbeef','hex'),b=Buffer.alloc(8);b.writeUInt32BE(Math.floor(Date.now()/30000),4);const h=cr.createHmac('sha1',k).update(b).digest(),o=h[19]&15;return String((h.readUInt32BE(o)&0x7fffffff)%1e6).padStart(6,'0')};
(async()=>{
 const b=await chromium.launch({args:['--ignore-certificate-errors-spki-list='+process.env.SPKI]});
 const mk=async()=>{const ctx=await b.newContext({locale:'de-DE',viewport:{width:1100,height:850}});const p=await ctx.newPage();p.setDefaultTimeout(8000);
  const c=await ctx.newCDPSession(p);await c.send('WebAuthn.enable');
  const {authenticatorId:id}=await c.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'usb',hasResidentKey:false,hasUserVerification:false,automaticPresenceSimulation:true}});return{ctx,p,c,id}};
 const start=async(p,u='root',pw='Test-pw-123')=>{await p.goto(U+'/');await p.fill('input[name=user]',u);await p.fill('input[name=pass]',pw);await p.click('[data-submit=login]')};
 const inside=async p=>{try{await p.waitForFunction(()=>!document.querySelector('input[name=pass]')&&location.pathname!='/',null,{timeout:6000});return true}catch(e){return false}};
 const code=async(p,c)=>{await p.waitForSelector('.session_login_flipper.twofactor');await p.waitForTimeout(700);await p.fill('input[name=twofactor]',c);await p.click('[data-submit="2fa"]')};
 const open=async p=>{await p.goto(U+'/passkey/');await p.waitForSelector('[name=rpid],form')};
 const a=await mk(),p=a.p;
 try{
 await start(p);await code(p,totp());ok('TOTP login before enabling',await inside(p));
 await open(p);await p.waitForTimeout(800);await p.screenshot({path:shots+'/1-off.png'});
 ok('address is not guessed',await p.inputValue('[name=rpid]')==''&&await p.inputValue('[name=origins]')=='');await p.fill('[name=rpid]','webmin.test');await p.fill('[name=origins]',U);await p.click('[name=enable]');await p.waitForSelector('[name=disable]',{timeout:15000});
 ok('enabled',/passkey\/twofactor.pl/.test(sh('grep ^twofactor_wrapper /etc/webmin/miniserv.conf')));
 await p.click('form[action*="add_form"] button, form[action*="add_form"] [type=submit]');await p.waitForSelector('#passkey_form');
 await p.fill('#passkey_form [name=name]','Blauer <Key>');await p.screenshot({path:shots+'/2-add.png'});
 await p.waitForTimeout(1500);await p.screenshot({path:shots+'/2-add.png'});if(process.env.DUMP)console.log(await p.evaluate(()=>document.querySelector('#passkey_form').outerHTML));await p.click('#passkey_form button:visible');await p.waitForSelector('input[name^=name_]');await p.waitForTimeout(500);
 ok('key registered',await p.inputValue('input[name^=name_]')=='Blauer <Key>');await p.screenshot({path:shots+'/3-list.png'});
 await a.ctx.clearCookies();await start(p);ok('login by touch, asked automatically',await inside(p));
 const cred=(await a.c.send('WebAuthn.getCredentials',{authenticatorId:a.id})).credentials[0];
 // Another browser that has never seen the key
 const n=await mk();await n.c.send('WebAuthn.addCredential',{authenticatorId:n.id,credential:cred});
 await start(n.p);await n.p.waitForSelector('.session_login_flipper.twofactor');await n.p.waitForTimeout(900);
 ok('new browser is not asked automatically',await n.p.textContent('#passkey_login_msg')=='');await n.p.screenshot({path:shots+'/4-login.png'});
 await n.p.click('#passkey_login');ok('login with the button',await inside(n.p));
 const w=await mk();await start(w.p);await w.p.waitForSelector('.session_login_flipper.twofactor');await w.p.waitForTimeout(900);
 await w.p.click('#passkey_login');await w.p.waitForFunction(()=>/not confirmed|nicht bestätigt/.test(document.querySelector('#passkey_login_msg').textContent));ok('foreign key gives a message',true);await w.p.screenshot({path:shots+'/5-failed.png'});
 await w.p.fill('input[name=twofactor]','000000');await w.p.click('[data-submit="2fa"]');await w.p.waitForSelector('.alert');ok('wrong code rejected, button still there',!!await w.p.$('#passkey_login'));
 await w.p.fill('input[name=twofactor]',totp());await w.p.click('[data-submit="2fa"]');ok('one-time code still works',await inside(w.p));
 // Unix user mapped to the Webmin user root
 const m=await mk();await start(m.p,'bob','Bob-pw-123');await code(m.p,totp());ok('mapped user logs in with code',await inside(m.p));
 await m.p.goto(U+'/passkey/');await m.p.click('form[action*="add_form"] button, form[action*="add_form"] [type=submit]');await m.p.waitForSelector('#passkey_form');
 await m.p.click('#passkey_form button:visible');await m.p.waitForFunction(()=>document.querySelectorAll('input[name^=name_]').length==2);
 await m.ctx.clearCookies();await start(m.p,'bob','Bob-pw-123');ok('mapped user logs in by touch',await inside(m.p));
 console.log(sh("cut -f1,2,5,8 /etc/webmin/passkey/keys"));
 // Rename and delete
 await open(p);await p.waitForSelector('input[name^=name_]');const names=p.locator('input[name^=name_]');
 await names.nth(1).fill('Reserve');await p.click('[name=save]');await p.waitForTimeout(1500);ok('renamed',/Reserve/.test(sh('cat /etc/webmin/passkey/keys')));
 await p.evaluate(()=>{document.querySelectorAll('input[name=d]')[0].click()});await p.click('[name=delete]');await p.waitForSelector('[name=confirm]');await p.waitForTimeout(700);await p.screenshot({path:shots+'/6-delete.png'});await p.click('[name=confirm]');await p.waitForTimeout(1500);
 ok('one key deleted',sh('wc -l < /etc/webmin/passkey/keys')=='1');
 await p.goto(U+'/passkey/');await p.click('[name=disable]');await p.waitForSelector('[name=enable]',{timeout:15000});
 const df=sh('grep -v "^websockets_\\|^error_handler_" /root/conf.before | sort > /tmp/a; grep -v "^websockets_\\|^error_handler_" /etc/webmin/miniserv.conf | sort | diff /tmp/a -; ls /etc/webmin/custom-lang* 2>/dev/null; true');
 ok('disabled, settings as before',df=='',df);
 }catch(e){bad++;console.log('FAIL',e.message.slice(0,500));await p.screenshot({path:shots+'/fail.png'})}
 await b.close();process.exit(bad?1:0)})();
