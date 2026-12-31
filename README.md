# Passkey Login for Webmin

A Webmin module that confirms the second login factor by touching a security key (WebAuthn/FIDO2) instead of typing a one-time code. One-time codes keep working as a fallback. No Webmin files are changed.

> **Unofficial module.** It isn't made, reviewed or supported by the Webmin project. Please report problems here, not to Webmin.
>
> **Developed with AI.** Code, tests and documentation were written with Claude. The module has been tested, also with real security keys, but there was no independent security audit by people. It takes part in the login of a server administration tool, so please judge for yourself whether to use it.

In Webmin, the module is called **Passkey Login**, its directory is `passkey`.

German instructions: [ANLEITUNG.md](ANLEITUNG.md). Changes: [CHANGELOG.md](CHANGELOG.md)

## Requirements

- Webmin in SSL mode, opened by hostname with a certificate the browser accepts. Browsers don't allow passkeys for IP addresses.
- Two-factor authentication with one-time codes (TOTP) set up for each user. It stays the fallback.
- The `openssl` command.
- Authentic Theme, whose login page the module extends.

## Installation

Keep a root shell open until both ways to log in have been tested.

1. Download `passkey-*.wbm.gz` from the [releases](../../releases) and install it in **Webmin Configuration → Webmin Modules**. This doesn't change the login yet.
2. In **Webmin → Passkey Login**, enter the address exactly as the browser shows it. For `https://webmin.example.com:10000`, the hostname is `webmin.example.com` and the Webmin address is the full address with `https://` and port. The default port 443 can be left out.
3. Click **Enable at login**, then add a key.
4. In a private browser window, log in once with the key and once with a one-time code.

Updates are installed the same way and keep keys and settings. Changing the hostname later makes the registered keys unusable.

If something goes wrong, see [Emergency](#emergency).

## How it works

| Setting | Use |
|---|---|
| `twofactor_wrapper` in `miniserv.conf` | runs `/etc/webmin/passkey/twofactor.pl`, which sends passkey responses to `verify.pl` and everything else to Webmin's own check |
| `unauthcgi` in `miniserv.conf` | makes `challenge.cgi` and `login.js` available before login |
| `session_postfix` in `custom-lang` | loads `login.js` on the login page |

These are only set by **Enable at login** in the module, and undone by **Disable at login** or by deleting the module.

- Challenges are signed by the server, valid for two minutes, and can be used once.
- Origin, host, type, touch, signature and signature counter are checked. Any failure means no login.
- Signatures (ES256 only) are checked with the `openssl` command, without a shell.
- User names without a key get a constant made-up key ID, to not reveal which names exist. The number and length of IDs can still give hints.
- Keys are stored in `/etc/webmin/passkey/keys`, readable by root only.

## Emergency

To turn off passkeys at login without access to Webmin, run as root:

    sed -i '/^twofactor_wrapper=/d' /etc/webmin/miniserv.conf

    systemctl restart webmin

Password and one-time code still work, and registered keys are kept. To turn passkeys on again, use **Enable at login** in the module.

A lost key has to be deleted in the module. Turning two-factor authentication off and on again for a user doesn't remove it.

## Behind a reverse proxy or tunnel

This is supported but optional. Webmin itself has to work behind the proxy first. For passkeys:

- Enter the public address in the module, as shown in the browser. It may differ from the name and port Webmin listens on, and is never taken from the request.
- Don't block, cache or change `/passkey/challenge.cgi` and `/passkey/login.js`. Without them, login with a key isn't possible.
- At any other address, for example when opening Webmin directly, the login page only offers one-time codes.

If there is no security key button on the login page, the address in the browser isn't one of the Webmin addresses in the module.

## Permissions

Users with access to the module can manage their own keys. Changing the settings and managing other users' keys is limited to administrators who can change the permissions of all Webmin users, unless set otherwise for the module in **Webmin Users**.

## Known limitations

- Anyone who can reach the login page can find out which login names have a passkey. This doesn't help to log in.
- ES256 keys only. A touch is enough, no PIN is requested. The password is still required.
- One hostname per server. Several addresses are possible if only the port differs.
- Not for Usermin, and not for login without a password.
- Webmin without SSL is refused, even behind a proxy that provides HTTPS.

## Tested

| | |
|---|---|
| Automated, simulated key in Chromium | Debian 13, Webmin 2.690 and 2.691, Authentic Theme 26.90 and 26.91: login, attacks on the login check, permissions, updates, upgrading Webmin from 2.690 to 2.691, removal, turning off in an emergency, reverse proxy |
| By hand, hardware security key | Debian 12 and 13: Firefox and Chrome on the desktop, directly and through a tunnel; Chrome on Android with NFC |

Not tested: a path prefix such as `/webmin/` at the proxy, Safari, iPhone and iPad, other browsers on Android, passkeys stored on a device, users in LDAP or SQL databases, other themes and systems.

## Development

`./build.sh` creates the package, `t/run.sh` runs the tests in a container.

## Security

Please report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## License

[BSD-3-Clause](LICENSE)
