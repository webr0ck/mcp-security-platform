#!/usr/bin/env bash
# Every-deploy realm configuration that --import-realm cannot do: the import
# runs only when the realm is new, so changes after the first boot go
# through kcadm here. Idempotent. Run on vm-mcp as `mcp` from the tier dir.
#
#   bash keycloak/configure.sh
#
# 1. `claude-code`: the public PKCE client /oauth/register hands to every MCP
#    client (Claude Code, Codex). Without it the OAuth flow ends at Keycloak.
# 2. Entra ID as an upstream IdP of realm `mcp`, only when state/entra.env
#    (ENTRA_TENANT_ID, ENTRA_CLIENT_ID) and state/entra-client-secret exist.
#    Keycloak stays the issuer the proxy trusts; Entra only authenticates.
#    The secret goes to kcadm on stdin, never in argv or output.
set -euo pipefail
cd "$(dirname "$0")/.."

KC=mcp-keycloak
CFG=/tmp/kcadm.config
kc() { podman exec -i "$KC" /opt/keycloak/bin/kcadm.sh "$@" --config "$CFG"; }

for _ in $(seq 60); do
    podman exec "$KC" sh -c '/opt/keycloak/bin/kcadm.sh config credentials --config '"$CFG"' \
        --server http://localhost:8080 --realm master --user kcadmin \
        --password "$KC_BOOTSTRAP_ADMIN_PASSWORD"' >/dev/null 2>&1 && break
    sleep 5
done
kc get realms/mcp --fields realm </dev/null >/dev/null

upsert() {   # collection json: create, or update the entry with the same name/alias
    local coll=$1 json=$2 key id
    key=$(jq -r '.clientId // .alias // .name' <<<"$json")
    id=$(kc get "$coll" -r mcp </dev/null | jq -r --arg k "$key" \
        '.[] | select((.clientId // .alias // .name) == $k) | (if .alias and (.id|not) then .alias else .id end)' | head -1)
    if [[ -n $id ]]; then
        # A mapper update reads its id from the body, not only from the path.
        [[ $coll == */mappers ]] && json=$(jq --arg id "$id" '. + {id: $id}' <<<"$json")
        kc update "$coll/$id" -r mcp -f - <<<"$json"
        echo "[kc] updated $coll $key"
    else
        kc create "$coll" -r mcp -f - <<<"$json" 2>&1 | grep -v '^Created' || true
        echo "[kc] created $coll $key"
    fi
}

upsert clients "$(jq -n '{
  clientId: "claude-code", name: "MCP clients (Claude Code, Codex)", enabled: true,
  protocol: "openid-connect", publicClient: true,
  redirectUris: ["http://localhost/*", "http://127.0.0.1/*"], webOrigins: ["+"],
  standardFlowEnabled: true, implicitFlowEnabled: false,
  directAccessGrantsEnabled: false, serviceAccountsEnabled: false,
  attributes: {"pkce.code.challenge.method": "S256"},
  defaultClientScopes: ["basic", "profile", "email", "roles"],
  optionalClientScopes: ["offline_access"],
  protocolMappers: [
    {name: "audience-mcp-proxy", protocol: "openid-connect", protocolMapper: "oidc-audience-mapper",
     config: {"included.client.audience": "mcp-proxy", "access.token.claim": "true", "id.token.claim": "false"}},
    {name: "roles-claim", protocol: "openid-connect", protocolMapper: "oidc-usermodel-realm-role-mapper",
     config: {"claim.name": "roles", "jsonType.label": "String", "multivalued": "true",
              "access.token.claim": "true", "id.token.claim": "true", "userinfo.token.claim": "true"}}
  ]}')"

if [[ ! -f state/entra.env || ! -f state/entra-client-secret ]]; then
    echo "[kc] Entra not configured (state/entra.env, state/entra-client-secret absent)"
    exit 0
fi
# shellcheck disable=SC1091
source state/entra.env
: "${ENTRA_TENANT_ID:?state/entra.env lacks ENTRA_TENANT_ID}"
: "${ENTRA_CLIENT_ID:?state/entra.env lacks ENTRA_CLIENT_ID}"
LOGIN="https://login.microsoftonline.com/$ENTRA_TENANT_ID"

# A wrong tenant id or a closed egress path fails here, not at first login.
issuer=$(curl -fsS -m 15 ${KC_EGRESS_PROXY:+-x "$KC_EGRESS_PROXY"} \
    "$LOGIN/v2.0/.well-known/openid-configuration" | jq -r .issuer)
[[ $issuer == "$LOGIN/v2.0" ]] || { echo "[kc] Entra discovery issuer mismatch: $issuer" >&2; exit 1; }

# Single-tenant issuer: only this tenant's tokens validate. The email the
# proxy keys identities on comes from preferred_username (UPN, set by the
# tenant admin), not Entra's `email` claim, which a user or guest can set
# (nOAuth); that is why trustEmail is safe here.
idp=$(jq -n --rawfile secret state/entra-client-secret \
      --arg tid "$ENTRA_TENANT_ID" --arg cid "$ENTRA_CLIENT_ID" --arg login "$LOGIN" '{
  alias: "entra", displayName: "Microsoft Entra ID", providerId: "oidc", enabled: true,
  trustEmail: true, storeToken: false, firstBrokerLoginFlowAlias: "first broker login",
  config: {
    issuer: "\($login)/v2.0",
    authorizationUrl: "\($login)/oauth2/v2.0/authorize",
    tokenUrl: "\($login)/oauth2/v2.0/token",
    logoutUrl: "\($login)/oauth2/v2.0/logout",
    jwksUrl: "\($login)/discovery/v2.0/keys",
    useJwksUrl: "true", validateSignature: "true",
    clientId: $cid, clientSecret: ($secret | rtrimstr("\n")),
    clientAuthMethod: "client_secret_post",
    defaultScope: "openid profile email",
    pkceEnabled: "true", pkceMethod: "S256",
    disableUserInfo: "true", syncMode: "FORCE"
  }}')
upsert identity-provider/instances "$idp"
unset idp

mapper() {   # name type config-json
    upsert identity-provider/instances/entra/mappers "$(jq -n --arg n "$1" --arg t "$2" --argjson c "$3" \
        '{name: $n, identityProviderAlias: "entra", identityProviderMapper: $t,
          config: ($c + {syncMode: "FORCE"})}')"
}
mapper email-from-upn oidc-user-attribute-idp-mapper \
    '{"claim": "preferred_username", "user.attribute": "email"}'
mapper username-from-upn oidc-username-idp-mapper \
    '{"template": "${CLAIM.preferred_username}"}'
# Entra app role value -> realm role. FORCE re-evaluates every login, so a
# role removed in Entra leaves Keycloak at the next login.
for pair in MCP.Admin:admin MCP.Reviewer:security_reviewer MCP.Auditor:auditor \
            MCP.Agent:agent MCP.ReadOnly:readonly; do
    mapper "role-${pair#*:}" oidc-role-idp-mapper \
        "$(jq -n --arg v "${pair%%:*}" --arg r "${pair#*:}" '{claim: "roles", "claim.value": $v, role: $r}')"
done
echo "[kc] Entra IdP ready: redirect URI https://${MCP_PUBLIC_HOST:-10.77.30.30}/realms/mcp/broker/entra/endpoint"
