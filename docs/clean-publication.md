# Clean publication

This code is disabled without a site binding. The registry is not an
authorization source for an individual release. No startup code creates
an assignment, entitlement, secret or approval.

The proxy reserves both the registered name and the requested function
name `clean_publish`. Only direct MCP calls can supply the platform
binding. REST, test, alias, meta-tool and retry paths fail closed. The
ordinary status, maintenance, freshness, entitlement, taint and OPA stages
run first. The proxy never sends this call to the generic upstream URL.

## Deployment prerequisites

1. Include the reviewed Dark Factory adapter in the proxy image. Verify
   the adapter import in that image and run the adapter tests without skips.
2. Register a dedicated, server-linked tool under independent platform
   review. Verify the actual registry risk is critical. A metadata label
   alone does not set risk. Enable the taint floor and confirm server
   integrity and a clean session. Do not grant a shared server entitlement.
3. Trusted startup code must set `app.state.clean_publication` to a
   `Binding` from `app.services.clean_publication` on each worker. Pin
   the approved tool ID, server ID and typed mTLS principal ID. Use
   `dark_factory.clean_platform.assignment_resolver` with a read-only
   control store and the authenticated task lookup. Supply an authenticated
   HarnessLeases client and a protected assertion key. Never accept these
   dependencies from request parameters or registry metadata.
4. Bind forward to a single pinned, mutually authenticated private control
   endpoint. It must accept the function name and private arguments,
   return only the decoded receipt, suppress request bodies in logs and
   disable retries, redirects and proxy inheritance. Reject generic routing.
5. Confirm independent review, rollback readiness and operator entitlement
   before enabling the dedicated caller. Verify discovery and use an
   isolated canary before switching a stateful application.

An authorization audit event precedes submission. A second event records
the outcome. A timeout, invalid receipt or loss of the response after
submission requires reconciliation at control before another attempt.
The only public receipt fields are app, sha256 and status.

## Pinned private transport

Call `bind_private_control` from trusted worker startup after authenticating
the task and lease providers. Pass the reviewed tool and server IDs, the
gateway CA identifier, the fixed private IPv4 address and port, the protected
credential directory, read-only control store, lookup and harness client.
The helper installs one binding. No environment flag auto-enrolls a release.

The directory contains proxy.crt, proxy.key, the pinned server.crt and a
dedicated publication.key shared only with the private listener. Never reuse
the ordinary agent gateway signing key. PrivateControl verifies the control
IP SAN and the server leaf. Control pins the proxy leaf. Both certificates
require explicit non-CA basic constraints and a single matching TLS EKU.
The service uses TLS 1.3, stateless MCP and the dark-factory-clean-control
assertion audience. A failed receipt requires reconciliation before retry.

### Inactive image on vm-mcp

Run `python3 scripts/release.py` in a clean, pinned clean-publish checkout.
On vm-dev run `scripts/build-clean-proxy ADAPTER_CHECKOUT` from this repository.
The builder verifies the pinned archive digest and compares each adapter module
against its Git blob. The offline probe checks the exact adapter file inventory,
the embedded manifest and the proxy compatibility versions. The original
Dark Factory review remains a separate requirement for the control plane. The build checks
the deployed router and invocation files against the expected base.
It uses the running image ID as the parent, adds only pinned source
files and never pulls images or transfers a working tree.

The import check runs as UID 1001 with a read-only filesystem, no network,
no extra capabilities and no service credentials. The script tags a
candidate only after the check passes. It never replaces the running
container. Worker startup must still supply the trusted providers and
install the reviewed binding. Do not use the image tag as release approval.

### Reserved registration

Provision CLEAN_PUBLICATION_SERVER_ID as a canonical UUID and
CLEAN_PUBLICATION_PORT as the approved private control port on the proxy.
Use a dedicated server with a passed scan of the exact clean-publish
source commit and matching repository URL. The server must already be
approved. Generic discovery cannot onboard the reserved tool.

The reviewed registration body is bundled as app/services/clean-publish.json.
The build stamps the pinned clean-publish commit and the approved URL
https://clean-control.darkfabric.home.arpa:9443/mcp. Submit this document unchanged. Submit with the administrative registration workflow.
The image verifies the entire document and locks the server row before
creating the linked tool, signed SBOM and audit record. Registration and
subsequent audits apply a critical risk floor. Verify quarantine before
the independent onboarding decision. A registration does not install
a runtime binding or grant invocation rights.
