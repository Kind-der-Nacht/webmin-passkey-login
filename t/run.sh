#!/bin/sh
# Runs all tests against a fresh Webmin in a container named wm on port 10000.
# Needs docker, node, playwright with Chromium, openssl, and webmin.test and
# public.test pointing to 127.0.0.1 in /etc/hosts.
cd "$(dirname "$0")" || exit 1
T=$(mktemp -d); trap 'docker rm -f wm >/dev/null; rm -rf "$T"' EXIT
[ -n "$SKIP_BUILD" ] || { docker build -q -t webmin-passkey-test . &&
	docker build -q -t webmin-passkey-test-old --build-arg WEBMIN=2.690 --build-arg NEXT=2.691 .; } || exit 1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=webmin.test \
	-addext subjectAltName=DNS:webmin.test -keyout "$T/key" -out "$T/cert" 2>/dev/null
cat "$T/key" "$T/cert" > "$T/pem"
export PEM="$T/pem" SPKI=$(openssl x509 -in "$T/cert" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64)
cp "../$(../build.sh)" "$T/passkey.wbm.gz"
# The same module with an older version number, to test updates
cp -r ../passkey "$T/" && sed -i 's/^version=.*/version=0.0.1/' "$T/passkey/module.info" && tar czf "$T/old.wbm.gz" -C "$T" passkey
rc=0
for t in ${TESTS:-attacks.cjs browser.cjs update.cjs proxy.cjs recovery.cjs upgrade.cjs}; do
	echo "== $t"
	image=webmin-passkey-test; [ "$t" = upgrade.cjs ] && image=webmin-passkey-test-old
	docker run -d --name wm -p 127.0.0.1:10000:10000 --hostname webmin.test $image sleep infinity >/dev/null || exit 1
	docker cp -q "$T/pem" wm:/etc/webmin/miniserv.pem
	docker cp -q "$T/passkey.wbm.gz" wm:/root/
	docker cp -q "$T/old.wbm.gz" wm:/root/
	docker exec wm sh -c 'useradd -m bob; echo "bob:Bob-pw-123" | chpasswd; echo "root:Test-pw-123" | chpasswd; perl /root/users.pl
		/etc/webmin/start >/dev/null; cp /etc/webmin/miniserv.conf /root/conf.before
		cd /usr/share/webmin && ./install-module.pl /root/passkey.wbm.gz /etc/webmin; sleep 2'
	node "$t" || rc=1
	docker rm -f wm >/dev/null
done
exit $rc
