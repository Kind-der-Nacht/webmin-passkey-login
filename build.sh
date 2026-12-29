#!/bin/sh
# Creates the installable module package in dist/
cd "$(dirname "$0")" || exit 1
v=$(sed -n 's/^version=//p' passkey/module.info)
mkdir -p dist && tar --owner=root --group=root --transform 's,^LICENSE$,passkey/LICENSE,' \
	-czf "dist/passkey-$v.wbm.gz" passkey LICENSE && echo "dist/passkey-$v.wbm.gz"
