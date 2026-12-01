#!/bin/sh
# Waits until the identity providers of the integration tests are ready: Dex at DEX_ISSUER and
# authentik at AUTHENTIK_URL (with AUTHENTIK_TOKEN) once its worker has applied the default flows
# and scope mappings. An unset provider is not waited for.
#
#   DEX_ISSUER=... AUTHENTIK_URL=... AUTHENTIK_TOKEN=... ./integration/wait.sh
set -eu

# wait_for name deadline url [header]: polls url until it answers with an object that has a pk
# (or, without a header, any success) or the deadline (Unix seconds) passes.
wait_for() {
	name=$1
	deadline=$2
	echo "waiting for $name"
	while :; do
		if [ -n "${4:-}" ]; then
			wget -q -O- --header "$4" "$3" 2>/dev/null | grep -q '"pk"' && return 0
		else
			wget -q -O /dev/null "$3" 2>/dev/null && return 0
		fi
		if [ "$(date +%s)" -ge "$deadline" ]; then
			echo "$name is not ready" >&2
			exit 1
		fi
		sleep 3
	done
}

if [ -n "${DEX_ISSUER:-}" ]; then
	wait_for Dex $(($(date +%s) + 60)) "$DEX_ISSUER/.well-known/openid-configuration"
fi

if [ -n "${AUTHENTIK_URL:-}" ]; then
	: "${AUTHENTIK_TOKEN:?set AUTHENTIK_TOKEN (the authentik bootstrap token)}"
	deadline=$(($(date +%s) + 600))
	for path in \
		"/flows/instances/?slug=default-authentication-flow" \
		"/flows/instances/?slug=default-provider-authorization-implicit-consent" \
		"/propertymappings/provider/scope/?managed=goauthentik.io/providers/oauth2/scope-email"; do
		wait_for "authentik $path" "$deadline" "${AUTHENTIK_URL%/}/api/v3$path" "Authorization: Bearer $AUTHENTIK_TOKEN"
	done
fi
