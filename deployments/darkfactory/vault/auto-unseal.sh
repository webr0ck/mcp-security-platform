#!/usr/bin/env sh
# Vault entrypoint for the Dark Factory tier: start, init on first boot,
# unseal on every boot, then verify the existing proxy can read the KEK.
#
# Secret-zero trade-off, stated: the unseal key and root token live in
# /vault/data/.vault-init (0600) inside the Vault volume on vm-mcp, so a
# restart needs no operator. Whoever owns the host owns Vault - on a
# single-VM platform that was already true. What this still buys: the broker
# KEK is never plaintext on disk, a database dump alone decrypts nothing, and
# the proxy holds a token limited to its own paths, not root.
set -eu

INIT_FILE=/vault/data/.vault-init
export VAULT_ADDR=https://127.0.0.1:8200
export VAULT_CACERT=/vault/tls/ca.crt
PROXY_TOKEN="${VAULT_PROXY_TOKEN:?VAULT_PROXY_TOKEN must be set}"

log() { echo "[vault-df] $*"; }

vault server -config=/vault/config/df.hcl &
VPID=$!

trap 'kill "$VPID" 2>/dev/null || :' EXIT

i=0
while :; do
  code=0
  vault status >/dev/null 2>&1 || code=$?
  [ "$code" = 0 ] || [ "$code" = 2 ] && break
  i=$((i + 1)); [ "$i" -gt 60 ] && { log "Vault did not come up"; exit 1; }
  sleep 1
done

# Only an explicitly uninitialised server with no previous state may bootstrap.
fresh=0
init_status=0
vault operator init -status >/dev/null 2>&1 || init_status=$?
case "$init_status" in
  0) ;;
  2)
    [ "$code" = 2 ] && [ ! -e "$INIT_FILE" ] && [ ! -L "$INIT_FILE" ] || exit 1
    (umask 077; set -C; vault operator init -key-shares=1 -key-threshold=1 > "$INIT_FILE")
    fresh=1
    log "initialised"
    ;;
  *) log "Cannot determine initialisation state"; exit 1 ;;
esac

[ -f "$INIT_FILE" ] && [ ! -L "$INIT_FILE" ] && [ "$(stat -c %a "$INIT_FILE")" = 600 ] || exit 1
UNSEAL_KEY=$(awk '/^Unseal Key 1: / && NF == 4 {print $4}' "$INIT_FILE")
ROOT_TOKEN=$(awk '/^Initial Root Token: / && NF == 4 {print $4}' "$INIT_FILE")
case "$UNSEAL_KEY:$ROOT_TOKEN" in :*|*:|*[[:space:]]*) log "Invalid init file"; exit 1 ;; esac

if [ "$code" = 2 ]; then
  vault operator unseal "$UNSEAL_KEY" >/dev/null 2>&1
  vault status >/dev/null 2>&1
  log "unsealed"
fi

if [ "$fresh" = 1 ]; then
  export VAULT_TOKEN="$ROOT_TOKEN"
  vault secrets enable -path=secret kv-v2 >/dev/null
  vault policy write mcp-proxy /vault/config/proxy-policy.hcl >/dev/null
  vault token create -id="$PROXY_TOKEN" -policy=mcp-proxy -orphan -period=768h >/dev/null 2>&1
  KEK=$(head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n')
  [ "${#KEK}" = 64 ] || exit 1
  printf %s "$KEK" | vault kv put -cas=0 secret/mcp/broker-master value=- >/dev/null
  unset KEK
fi
unset VAULT_TOKEN ROOT_TOKEN UNSEAL_KEY

# A missing or unreadable KEK must never be replaced on restart.
KEK=$(VAULT_TOKEN="$PROXY_TOKEN" vault kv get -field=value secret/mcp/broker-master 2>/dev/null) ||
  { log "Cannot read broker master secret as proxy"; exit 1; }
case "$KEK" in *[!0-9a-f]*) exit 1 ;; esac
[ "${#KEK}" = 64 ] || exit 1
unset KEK
# A periodic token lives as long as someone renews it; this loop is that someone.
( while sleep 86400; do VAULT_TOKEN="$PROXY_TOKEN" vault token renew >/dev/null || log "renew failed"; done ) &
log "ready"
wait "$VPID"
