# Dark Factory tier

The platform as the single MCP ingress of the Dark Factory lab: one VM
(`vm-mcp`, `https://10.77.30.30`), reached by the factory's agents, the house
and the tailnet. Every internal MCP server is a private backend behind it.

Deployment, network and firewall live in the dark-factory repo (play
`69-mcp-platform.yml`, zone `mcp` in `factory-v1/poc/gen-firewall.py`). This
directory is what that play runs.

## Shape

```
client ──TCP──> vm-mcp host nginx (stream, PROXY v2) ──> 127.0.0.1:18443/18445
          gateway (nginx + ModSecurity CRS, TLS/mTLS) ──> proxy ──> backends
                                                     └──> keycloak (/realms)
```

| Service | Why it differs from engine/standard |
|---|---|
| host relay | Rootless podman forwarding hides the client address; the relay passes it in a PROXY v2 header so allow/deny and rate limits see the real client |
| gateway | `:443` OAuth/MCP/portal/Keycloak with no client-cert request (Schannel clients break on an optional one); `:8445` requires a step-ca client cert for `/api/v1/tools/` and accepts exact `/mcp` only from vm-dev with subject `CN=df-clean-publisher`. Admin surfaces of the platform and Keycloak: house, tailnet and vm-dev only |
| keycloak | `start` on its own Postgres, not `start-dev`/H2 (INSTALL.md H-04): users survive a restart |
| vault | File storage, self-unsealing, proxy token scoped to its own KV paths (`vault/proxy-policy.hcl`), not root (H-05) |
| opa | Signed bundle (INV-012) built on vm-mcp by `init.sh`. No API token: engine's `--authorization=basic` ships no `system.authz` and denies the proxy; OPA is instead only on `proxy-opa-net` |
| echo | Canary backend on its own pairwise net; the reverse path to the proxy is closed by SEC-05 |
| images | Staged on vm-dev (`stage-images.sh`), loaded by id-checked lock; vm-mcp pulls nothing |

Not run here: Ollama, MinIO, Prometheus/Alertmanager, Loki/Grafana, NetBox,
Gitea, scanner-worker. Audit stays in Postgres; logs go to the journal.

## Deploy

From vm-dev, in dark-factory's `deployments/ansible`:

```bash
ansible-playbook -i inventory/lab playbooks/69-mcp-platform.yml
```

`init.sh` generates every secret on vm-mcp into `.env` and `state/` (0600,
untracked) and never prints one. Read a value there only when a step below
needs it.

## First login

1. Trust the platform CA. There is no plain-HTTP listener: fetch
   `https://10.77.30.30/ca.crt` once with `curl -k`, compare its SHA-256
   fingerprint with `state/tls/ca.crt` on vm-mcp, then trust it (system store,
   or `NODE_EXTRA_CA_CERTS` for Claude Code).
2. Open `https://10.77.30.30/portal`, log in as `operator` with
   `KC_OPERATOR_INITIAL_PASSWORD` from `.env`; Keycloak forces a new password.
   The `admin` realm role syncs into the platform on login.
3. Server lifecycle endpoints need `platform_admin`, which Keycloak does not
   map. Grant it once, by the identity the login created:
   `podman exec mcp-db psql -U mcp_app -d mcp_security -c "INSERT INTO role_assignments (client_id, role, granted_by) VALUES ('<client_id>', 'platform_admin', 'operator')"`.
4. Approval is dual-control: create a second Keycloak user in group
   `mcp-reviewer` for the person who approves.

## Entra ID

Keycloak stays the issuer the proxy, Claude Code and Codex trust; Entra is
an upstream IdP of realm `mcp` (button "Microsoft Entra ID", or
`kc_idp_hint=entra`). `keycloak/configure.sh` sets it up on every deploy
when `state/entra.env` (`ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`) and
`state/entra-client-secret` exist; play 69 copies both from the controller.

- App registration: single tenant, Web redirect URI
  `https://<MCP_PUBLIC_HOST>/realms/mcp/broker/entra/endpoint`, a client
  secret, "Assignment required" on the enterprise app.
- App roles (value -> realm role): `MCP.Admin` admin, `MCP.Reviewer`
  security_reviewer, `MCP.Auditor` auditor, `MCP.Agent` agent,
  `MCP.ReadOnly` readonly. Re-read at every login (sync mode FORCE).
- The identity key is `preferred_username` (UPN), not Entra's `email`,
  which users and guests can set.
- Keycloak reaches `login.microsoftonline.com` through `KC_EGRESS_PROXY`
  only; browsers go to Entra directly.
- Removing a role in Entra removes it in Keycloak at the next login, but
  the platform's `role_assignments` are append-only: revoke there too.
- The local `operator` stays as break-glass.

## LLM auditor (llm-shim)

`llm-shim` serves the auditor's Ollama calls from the factory model gateway
as harness agent `mcp-auditor` (mTLS + task lease, self-renewing cert).
Its identity is installed into `state/llm-shim/pki` by
`factory-v1/poc/provision-mcp-auditor.sh` in dark-factory. Without it the
shim answers 503 and registration fails closed.

## Readiness (the canary)

Done when, without changing gateway code:

1. echo (`http://172.31.240.2:8000/mcp`) is onboarded through the API/portal;
2. its tools appear quarantined, and work after approve/release;
3. disable cuts access immediately;
4. state survives `systemctl --user restart mcp-platform` and a VM reboot;
5. a non-gateway peer gets `INGRESS_DENIED` from the proxy.

Registration needs the LLM auditor (`REQUIRE_LLM_AUDIT=true` in production).
Until `llm-shim` holds a factory LLM lease, registration answers 503 and
everything already registered keeps working.


### Clean publisher

The dedicated listener accepts the exact MCP path with no query. It forwards
only the verified certificate identity, removes alternate credentials and
disables upstream retries. The proxy still requires an assigned role,
entitlement and OPA authorization. A publisher is not a registry admin.
Confirm the unauthenticated request fails, the ordinary portal stays healthy
and a client without role assignment is denied by RBAC after TLS succeeds.

## Scanner staging

The scanner is separate from the live Compose stack. Build on vm-dev from
a reviewed revision with the base image already present. Use a private
temporary build directory and include only the worker, vendor and policy.

```sh
set -eu
umask 077
context=$(mktemp -d)
git archive HEAD scanner_worker proxy/vendor proxy/scan-config.yaml | tar -x -C "$context"
git show HEAD:deployments/darkfactory/Containerfile.scanner > "$context/Containerfile"
podman build --pull=never --layers -t localhost/df-scanner:candidate "$context"
id=$(podman image inspect --format '{{.Id}}' localhost/df-scanner:candidate)
scripts/check-darkfactory-scanner "$id"
```

Transfer the OCI archive via the existing deployment channel. Run
`scripts/check-darkfactory-scanner` with the same full image ID as the
rootless service user on vm-mcp. The smoke test has no network or database
access. It checks imports, the tool inventory and a synthetic local file.
The profile disables online credential verification and treats any retained
secret match as blocking. A failed or malformed secret report fails the scan.

Run `scripts/check-darkfactory-scanner-egress` on vm-mcp to diagnose the
gateway path. A successful TLS handshake does not establish repository
access or permission to submit dependency metadata. Keep the consumer stopped
until the approved isolated route is tested from its own network, the dedicated
read-only repository identity can resolve the reviewed revision, and database
access is limited to the worker role. Never reuse the proxy database credential.
Check the actual scanned commit against the release before independent review.
Staging neither starts a consumer nor grants publication rights.
