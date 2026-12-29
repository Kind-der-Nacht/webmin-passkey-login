// Loaded on the login page. Asks for the security key once the password was
// accepted, and sends its answer in the existing two-factor field.
(function() {
"use strict";
const base = document.currentScript.src.replace(/[^\/]*$/, "");
const store = "webmin_passkey_users";
const text = document.currentScript.dataset;
if (!window.PublicKeyCredential || !navigator.credentials) return;

// Keys can't work at other addresses, such as localhost. Codes still do.
if (text.origins && !text.origins.split(" ").includes(location.origin)) return;

const dec = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")),
				 c => c.charCodeAt(0));
const enc = b => btoa(String.fromCharCode(...new Uint8Array(b)))
		 .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
const field = n => document.querySelector('input[name="' + n + '"]');
const user = () => field("user").value.trim().toLowerCase();
let busy = false, shown = false;

// Users that have used a key in this browser before
function known()
{
try { return JSON.parse(localStorage.getItem(store)) || []; }
catch(e) { return []; }
}

function remember(u)
{
try {
	const l = known();
	if (!l.includes(u)) localStorage.setItem(store, JSON.stringify([...l, u]));
	}
catch(e) { }
}

function message(m)
{
const el = document.getElementById("passkey_login_msg");
if (el) el.textContent = m;
}

async function ask()
{
if (busy) return;
busy = true;
message(text.touch);
try {
	const u = user();
	const r = await fetch(base + "challenge.cgi", {
		method: "POST",
		headers: { "Content-Type": "application/x-www-form-urlencoded" },
		body: "user=" + encodeURIComponent(u) });
	const o = await r.json();
	if (!o.challenge) throw new Error("No challenge");
	const c = await navigator.credentials.get({ publicKey: {
		challenge: dec(o.challenge),
		rpId: o.rpId,
		allowCredentials: o.ids.map(i => ({ type: "public-key", id: dec(i) })),
		userVerification: "discouraged",
		hints: [ "security-key" ],
		timeout: 60000 } });
	const s = c.response;
	field("twofactor").value = [ "wa1", c.id, enc(s.authenticatorData),
		enc(s.clientDataJSON), enc(s.signature) ].join(".");
	remember(u);
	message("");
	const verify = document.querySelector('[data-submit="2fa"]');
	if (verify) verify.click();
	else field("twofactor").form.submit();
	}
catch(e) {
	message(text.failed);
	}
finally {
	busy = false;
	}
}

// The theme rebuilds the form after errors, so this runs on every change
function update()
{
const f = field("twofactor");
if (!f) return;
if (!document.getElementById("passkey_login")) {
	const b = document.createElement("button");
	b.type = "button";
	b.id = "passkey_login";
	b.className = "btn btn-primary btn-block ui_submit";
	b.textContent = text.button;
	b.addEventListener("click", () => { f.value = ""; ask(); });
	const m = document.createElement("div");
	m.id = "passkey_login_msg";
	m.setAttribute("role", "status");
	m.style.margin = "6px 0 10px";
	const box = document.createElement("div");
	box.className = "form-group form-signin-group";
	box.append(b, m);
	(f.closest(".input-group") || f).after(box);
	}
const flipper = document.querySelector(".session_login_flipper");
const visible = !!flipper && flipper.classList.contains("twofactor");
if (visible && !shown && known().includes(user())) ask();
shown = visible;
}

new MutationObserver(update).observe(document.documentElement,
	{ subtree: true, childList: true, attributes: true, attributeFilter: [ "class" ] });
update();
})();
