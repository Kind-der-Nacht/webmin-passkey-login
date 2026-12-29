#!/usr/bin/perl
# Ask for a name, and then for a touch of the new key

use strict;
use warnings;
no warnings 'uninitialized';
require './passkey-lib.pl';
our (%text, %in, %config, $remote_user);
$config{'rpid'} || &error($text{'add_esetup'});

&ui_print_header(undef, $text{'add_title'}, "");
print &ui_tag('p', &text('add_desc', "<tt>".&html_escape($remote_user)."</tt>",
			 "<tt>".&html_escape($config{'rpid'})."</tt>"));
print &ui_form_start("add_key.cgi", "post", undef, "id='passkey_form'");
print &ui_hidden("ad", ""), &ui_hidden("cd", "");
print &ui_table_start($text{'add_header'}, undef, 2);
print &ui_table_row($text{'index_name'},
	&ui_textbox("name", $text{'add_defname'}, 30, 0, 60));
print &ui_table_end();
print &ui_form_end([ [ undef, $text{'add_ok'} ] ]);
print &ui_tag('p', "", { 'id' => 'passkey_msg' });

# Everything the script needs, as JSON that is safe inside a script tag
my $data = &convert_to_json({
	'challenge' => &pk_b64enc(&pk_new_challenge("register\0$remote_user")),
	'rpId' => $config{'rpid'},
	'user' => $remote_user,
	'userId' => &pk_b64enc(&Digest::SHA::sha256("user\0$remote_user\0".&pk_secret())),
	'exclude' => [ map { $_->{'id'} } grep { $_->{'login'} eq $remote_user }
			   &pk_list_keys() ],
	'touch' => $text{'add_touch'},
	'unsupported' => $text{'add_eunsupported'},
	'cancelled' => $text{'add_ecancelled'},
	'exists' => $text{'add_eexists'},
	'failed' => $text{'add_efailed'} });
$data =~ s/</\\u003c/g;
print <<EOF;
<script>
(function() {
const o = $data;
const form = document.getElementById("passkey_form");
const msg = document.getElementById("passkey_msg");
const dec = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")),
				 c => c.charCodeAt(0));
const enc = b => btoa(String.fromCharCode(...new Uint8Array(b)))
		 .replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=/g, "");
let done = false;
// Capture phase, to run before the theme submits the form in its own way
document.addEventListener("submit", async function(ev) {
	if (ev.target !== form || done) return;
	ev.preventDefault();
	ev.stopImmediatePropagation();
	if (!window.PublicKeyCredential) {
		msg.textContent = o.unsupported;
		return;
		}
	msg.textContent = o.touch;
	try {
		const c = await navigator.credentials.create({ publicKey: {
			challenge: dec(o.challenge),
			rp: { id: o.rpId, name: "Webmin" },
			user: { id: dec(o.userId), name: o.user, displayName: o.user },
			pubKeyCredParams: [ { type: "public-key", alg: -7 } ],
			excludeCredentials: o.exclude.map(
				i => ({ type: "public-key", id: dec(i) })),
			authenticatorSelection: { userVerification: "discouraged",
						  residentKey: "discouraged",
						  requireResidentKey: false },
			hints: [ "security-key" ],
			attestation: "none",
			timeout: 60000 } });
		form.elements["ad"].value = enc(c.response.getAuthenticatorData());
		form.elements["cd"].value = enc(c.response.clientDataJSON);
		try {
			// This browser can ask for the key right away at login
			const k = "webmin_passkey_users";
			const l = JSON.parse(localStorage.getItem(k) || "[]");
			const u = o.user.toLowerCase();
			if (!l.includes(u)) localStorage.setItem(k, JSON.stringify([...l, u]));
			} catch(e) { }
		msg.textContent = "";
		done = true;
		form.querySelector("[type=submit]").click();
		}
	catch(e) {
		msg.textContent = e.name == "NotAllowedError" ? o.cancelled :
				  e.name == "InvalidStateError" ? o.exists :
				  o.failed + " " + e.message;
		}
	}, true);
})();
</script>
EOF
&ui_print_footer("", $text{'index_return'});
