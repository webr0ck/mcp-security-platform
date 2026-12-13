"""
MCP Security Platform — Proxy Entry Point

Initializes the FastAPI application, registers middleware, routers,
and lifecycle event handlers.

See docs/ARCHITECTURE.md for service boundary definitions.
See docs/API.md for complete endpoint specifications.
"""
import asyncio
import logging
import mimetypes
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.middleware.audit import AuditMiddleware, IPRateLimitMiddleware
from app.middleware.auth import AuthMiddleware
from app.middleware.csp import CSPMiddleware
from app.middleware.rbac import RBACMiddleware
from app.routers import anomaly, audit, auth, compliance, health, integrations, mcp_server, oauth, oauth_metadata, policy, tools
from app.routers import metrics as metrics_router
from app.routers import oidc_browser, admin_credentials, admin_grants, admin_limits, admin_prompts, admin_llm, admin_git, admin_ops, portal, server_registry, catalog, lab_links, entitlements, profiles, submission, oauth_provider_profiles
from app.core.config import settings
from app.core.database import check_database_health
from app.core.log_filter import RedactingFilter
from app.core.hardening import apply_process_hardening
from app.core import startup_state
from app.core.redis_client import redis_pool
from app.core.telemetry import telemetry
from app.core.asyncpg_pool import asyncpg_pool
from app.credential_broker.factory import build_broker

logger = logging.getLogger(__name__)

# Configure structured logging
logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL, logging.INFO),
    format='{"time": "%(asctime)s", "level": "%(levelname)s", "logger": "%(name)s", "message": "%(message)s"}',
)

# INV-002: apply RedactingFilter to root logger and proxy app logger so that
# token-shaped strings are scrubbed from the entire Loki-shipped log surface,
# not just the structured audit stream.  This covers incidental leakage in
# exception messages, httpx error strings, and DEBUG-logged response bodies.
_redacting_filter = RedactingFilter()
logging.getLogger().addFilter(_redacting_filter)
logging.getLogger("app").addFilter(_redacting_filter)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application startup and shutdown lifecycle.

    Startup:
      1. Initialize Redis connection pool
      2. Initialize asyncpg connection pool
      3. Initialize credential broker (requires live Redis client)
      4. Initialize Registry and start 30s refresh loop
      5. Verify database connectivity

    Shutdown:
      1. Stop Registry refresh loop
      2. Zero credential broker master secret (CB-008)
      3. Close asyncpg pool
      4. Drain Redis connection pool
    """
    logger.info("MCP Security Proxy starting up", extra={"version": settings.PLATFORM_VERSION})

    # Step 0: Process hardening (mlock + no-core-dump + log-level enforcement)
    apply_process_hardening(settings.ENVIRONMENT)
    logger.info("Process hardening applied")

    # Step 0.5: Initialize telemetry before any instrumented code runs
    telemetry.initialize()
    logger.info("Telemetry initialized", extra={"otel_enabled": bool(settings.OTEL_EXPORTER_OTLP_ENDPOINT)})

    if settings.OIDC_ENABLED and not settings.OIDC_AUDIENCE:
        logger.warning(
            "SECURITY WARNING: OIDC_ENABLED=true but OIDC_AUDIENCE is not set. "
            "Audience validation is DISABLED — any RS256 token from the configured issuer "
            "will authenticate regardless of intended audience. "
            "Set OIDC_AUDIENCE to the proxy's client_id to enforce audience binding."
        )

    # Step 1: Initialize Redis pool (broker needs a live client immediately after)
    await redis_pool.initialize()
    logger.info("Redis pool initialized")

    # Step 2: Initialize asyncpg pool (needed by Registry, credential_storage, etc.)
    # Retry up to 5 times with backoff — DB container may not be accepting connections
    # yet even when compose reports service_healthy (pg_isready passes before tables load).
    for _attempt in range(5):
        try:
            await asyncpg_pool.initialize()
            logger.info("Asyncpg pool initialized (attempt %d)", _attempt + 1)
            break
        except Exception as exc:
            if _attempt == 4:
                logger.warning(
                    "Asyncpg pool initialization failed after 5 attempts — Registry refresh loop disabled",
                    extra={"error": str(exc)},
                )
            else:
                wait = 2 ** _attempt  # 1, 2, 4, 8 s
                logger.warning(
                    "Asyncpg pool init attempt %d failed, retrying in %ds: %s",
                    _attempt + 1, wait, exc,
                )
                await asyncio.sleep(wait)

    # Step 3: Initialize credential broker
    from app.services import invocation as inv_svc
    broker = build_broker(settings, redis_pool.client)
    inv_svc.broker_instance = broker
    if broker is None:
        logger.warning(
            "Credential broker disabled (VAULT_TOKEN empty) — "
            "tools with service_name + credential_approach set will fail-closed at call time"
        )
        startup_state.record(
            "credential_broker", "disabled",
            "VAULT_TOKEN empty — credential-injecting tools fail closed at call time",
            required=True,
        )
    else:
        logger.info("Credential broker initialized")
        startup_state.record("credential_broker", "ok", required=True)

    # Step 4: Initialize Registry with asyncpg pool and start auto-refresh loop
    from app.credential_broker.registry import Registry
    registry = None
    try:
        pool = asyncpg_pool.get()
        registry = Registry(db_pool=pool, refresh_interval_secs=30)
        inv_svc.registry_instance = registry
        await registry.start_refresh_loop()
        logger.info("Registry initialized with 30s auto-refresh")
        startup_state.record("registry", "ok", required=True)
    except Exception as exc:
        logger.warning(
            "Registry initialization failed — server discovery will be unavailable",
            extra={"error": str(exc)},
        )
        startup_state.record("registry", "degraded", str(exc), required=True)

    # Step 5: Initialize OPA data sync service (push grants to OPA immediately)
    from app.services.opa_data_sync import OPADataSync
    from app.services import opa_data_sync as opa_data_sync_svc
    opa_data_sync = None
    try:
        pool = asyncpg_pool.get()
        opa_data_sync = OPADataSync(db_pool=pool)
        opa_data_sync_svc.opa_data_sync_instance = opa_data_sync
        # Initial push of grants to OPA (fail-logged, continues on error)
        try:
            await opa_data_sync.push_grants()
        except Exception as exc:
            logger.warning(
                "Initial OPA grants push failed — OPA will deny until first reconcile",
                extra={"error": str(exc)},
            )
        # Start background reconciliation loop (60s interval)
        await opa_data_sync.start_reconcile_loop()
        logger.info("OPA data sync service initialized")
        startup_state.record("opa_data_sync", "ok", required=True)
    except Exception as exc:
        logger.warning(
            "OPA data sync initialization failed — grants will not be synced",
            extra={"error": str(exc)},
        )
        startup_state.record(
            "opa_data_sync", "degraded",
            f"grants are NOT reconciling — authorization data is stale: {exc}",
            required=True,
        )

    # Step 5.5: Start supply-chain re-scan loop (Stage 3 — periodic freshness check)
    from app.services import rescan_scheduler as _rescan_svc
    try:
        _rescan_svc.start(interval_hours=settings.RESCAN_INTERVAL_HOURS)
        startup_state.record("rescan_scheduler", "ok")
    except Exception as exc:
        logger.warning("Rescan scheduler failed to start: %s", exc)
        startup_state.record("rescan_scheduler", "degraded", str(exc))

    # Step 5.6 (CR-14 / WP-B1): start the scan evaluator loop — the trusted
    # side that reads scan_raw_results (written by the isolated
    # scanner-worker) and drives server_registry scan_status/submission_status.
    from app.services import scan_evaluator as _scan_evaluator
    try:
        _scan_evaluator.start()
        startup_state.record("scan_evaluator", "ok")
    except Exception as exc:
        logger.warning("Scan evaluator failed to start: %s", exc)
        startup_state.record("scan_evaluator", "degraded", str(exc))

    # Step 5.7 (CR-01 / WP-B3): start the build evaluator loop — the trusted
    # side that reads build_results (written by the isolated build-worker)
    # and drives server_registry.deployment_status for build_requested jobs.
    from app.services import build_evaluator as _build_evaluator
    try:
        _build_evaluator.start()
        startup_state.record("build_evaluator", "ok")
    except Exception as exc:
        logger.warning("Build evaluator failed to start: %s", exc)
        startup_state.record("build_evaluator", "degraded", str(exc))

    # Step 6: Initialize trust envelope labeler (PRD-0001 M3) — fail-graceful
    startup_state.record(
        "trust_labeler", "ok" if settings.TRUST_ENVELOPE_ENABLED else "disabled",
        "" if settings.TRUST_ENVELOPE_ENABLED else "TRUST_ENVELOPE_ENABLED=false",
    )
    if settings.TRUST_ENVELOPE_ENABLED:
        from app.services.trust_labeler import init_labeler as _init_labeler
        _init_labeler(
            cert_path=settings.LABELER_CERT_PATH,
            key_path=settings.LABELER_KEY_PATH,
            sub_ca_path=settings.LABELER_SUB_CA_PATH,
        )

    # Trust envelope observer (PRD-0001 M4 / W4.2) — passive, advisory only.
    # init_verifier does eager file I/O (unlike init_labeler above, which is
    # lazy) — wrap it so a missing/unreadable sub_ca.crt degrades the observer
    # instead of crash-looping the whole proxy (matches the fail-graceful
    # pattern used by every other optional Step 5.x/6 startup task here).
    if not settings.TRUST_OBSERVER_ENABLED:
        startup_state.record("trust_observer", "disabled", "TRUST_OBSERVER_ENABLED=false")
    if settings.TRUST_OBSERVER_ENABLED:
        try:
            from app.services.trust_verifier import init_verifier as _init_verifier
            _init_verifier(sub_ca_cert_path=settings.LABELER_SUB_CA_PATH)
            startup_state.record("trust_observer", "ok")
        except Exception as exc:
            logger.warning("TrustVerifier failed to initialise (observer disabled): %s", exc)
            # required: TRUST_ENVELOPE_ENFORCE denies on a bad verdict, so an observer
            # that never initialised silently removes an enforcement path.
            startup_state.record("trust_observer", "degraded", str(exc),
                                 required=settings.TRUST_ENVELOPE_ENFORCE)

    # Step 7: Verify database on startup (warn but don't crash)
    db_ok = await check_database_health()
    startup_state.record("database_startup_probe", "ok" if db_ok else "degraded",
                         "" if db_ok else "not reachable at startup", required=True)
    if not db_ok:
        logger.warning("Database not reachable at startup — health endpoint will report degraded")

    yield

    # Shutdown — stop rescan loop
    from app.services import rescan_scheduler as _rescan_svc
    await _rescan_svc.stop()

    # Shutdown — stop scan evaluator loop (CR-14 / WP-B1)
    from app.services import scan_evaluator as _scan_evaluator
    await _scan_evaluator.stop()

    # Shutdown — stop build evaluator loop (CR-01 / WP-B3)
    from app.services import build_evaluator as _build_evaluator
    await _build_evaluator.stop()

    # Shutdown — stop OPA data sync reconcile loop first
    if opa_data_sync is not None:
        await opa_data_sync.stop_reconcile_loop()
        logger.info("OPA data sync reconcile loop stopped")

    # Shutdown — stop registry refresh loop
    if registry is not None:
        await registry.stop_refresh_loop()
        logger.info("Registry refresh loop stopped")

    # Shutdown — zero broker master secret before releasing Redis
    if broker is not None:
        broker._zero(broker._master_secret)
        broker._master_secret = None
        logger.info("Credential broker master secret zeroed")

    logger.info("MCP Security Proxy shutting down")

    # Shutdown — telemetry before pool closure
    telemetry.shutdown()
    logger.info("Telemetry shut down")

    await redis_pool.close()
    logger.info("Redis pool closed")

    await asyncpg_pool.close()
    logger.info("Asyncpg pool closed")


app = FastAPI(
    title="MCP Security Platform Proxy",
    version=settings.PLATFORM_VERSION,
    description=(
        "Security proxy for the Model Context Protocol ecosystem. "
        "Provides authentication, RBAC, OPA policy enforcement, SBOM generation, "
        "anomaly detection, and compliance-grade audit logging."
    ),
    docs_url="/docs" if settings.ENVIRONMENT == "development" else None,
    redoc_url="/redoc" if settings.ENVIRONMENT == "development" else None,
    lifespan=lifespan,
)

# ============================================================================
# Middleware stack
# Starlette middleware executes in reverse registration order.
# So the LAST added runs FIRST on requests.
#
# Execution order on request:
#   1. IPRateLimitMiddleware (global per-IP flood guard, pre-auth) — registered first
#   2. AuditMiddleware       (request_id injection, INV-001 boundary)
#   3. AuthMiddleware        (identity resolution)
#   4. RBACMiddleware        (role enforcement)
#
# Registration order (reverse of above):
# ============================================================================
# CSP: registered first => outermost of this group, so the nonce is on
# request.state before any portal handler renders, and the header is applied
# to whatever response comes back (including auth redirects).
app.add_middleware(CSPMiddleware)
app.add_middleware(RBACMiddleware)
app.add_middleware(AuthMiddleware)
app.add_middleware(AuditMiddleware)
# IPRateLimitMiddleware runs first (outermost) — registered last so it fires
# before auth on every request, catching unauthenticated floods.
_ip_rl_limit = int(os.environ.get("IP_RATE_LIMIT_PER_MIN", "100"))
app.add_middleware(IPRateLimitMiddleware, limit=_ip_rl_limit)

# PYSEC-2026-161 defence-in-depth: TrustedHostMiddleware prevents Host header
# injection attacks. Registered last so it runs first (Starlette reverse order).
# In production, set ALLOWED_HOSTS env var (comma-separated) to restrict to
# known hostnames. Defaults to wildcard "*" which blocks only blatantly malformed
# Host headers; narrowing to specific hostnames is strongly recommended.
if settings.ENVIRONMENT == "production":
    allowed_hosts_raw = getattr(settings, "ALLOWED_HOSTS", "*") or "*"
    allowed_hosts = [h.strip() for h in allowed_hosts_raw.split(",") if h.strip()]
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)

if settings.ENVIRONMENT == "development":
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

# SEC-05: outermost guard — reject any inbound peer that isn't the gateway or
# loopback, so MCP backend containers cannot dial proxy:8000 back over their
# per-backend bridge network. Added last => runs first. Flag-gated (lab enables it).
if os.environ.get("PROXY_INGRESS_ALLOWLIST_ENABLED", "").lower() in ("1", "true", "yes"):
    from app.middleware.ingress import IngressAllowlistMiddleware
    app.add_middleware(IngressAllowlistMiddleware)
    logger.info("SEC-05 ingress allowlist ENABLED (trusted: gateway + loopback)")

# ============================================================================
# Router registration — all API endpoints under /api/v1
# Health endpoints are at root level (no prefix).
# ============================================================================
app.include_router(health.router, tags=["Health"])
app.include_router(metrics_router.router, tags=["Metrics"])  # CR-17 / WP-D1
app.include_router(tools.router, prefix="/api/v1", tags=["Tools"])
app.include_router(tools.servers_router, prefix="/api/v1", tags=["Tools"])
app.include_router(policy.router, prefix="/api/v1", tags=["Policy"])
app.include_router(compliance.router, prefix="/api/v1", tags=["Compliance"])
app.include_router(anomaly.router, prefix="/api/v1", tags=["Anomaly"])
app.include_router(audit.router, prefix="/api/v1", tags=["Audit"])
app.include_router(auth.router, prefix="/api/v1", tags=["Authentication"])
app.include_router(integrations.router, prefix="/api/v1", tags=["Integrations"])
app.include_router(mcp_server.router)
app.include_router(oauth.router)
app.include_router(oauth_metadata.router)
app.include_router(oidc_browser.router)        # Keycloak browser login flow
app.include_router(admin_credentials.router)   # Credential management UI
app.include_router(portal.router)              # Multi-role portal UI
app.include_router(server_registry.router)     # Server registry CRUD + approval
app.include_router(admin_grants.router)        # Client grants CRUD + OPA sync (Task 4.4b)
app.include_router(admin_limits.router)        # Per-client limits API (Task 5)
app.include_router(admin_prompts.router)       # Editable self-service wizard prompts
app.include_router(admin_llm.router)           # LLM provider config (PRD-0005 R-1)
app.include_router(admin_git.router)           # Git provider config (PRD-0005 R-2)
app.include_router(admin_ops.router)           # Server lifecycle: logs/restart/rebuild via ops-agent (WS-A)
app.include_router(catalog.router)            # Principal-scoped server catalog (discovery==invoke)
app.include_router(entitlements.router)       # Entitlement CRUD (Phase 2.2)
app.include_router(profiles.router)           # Profile CRUD — self-service + admin (Task 4.2)
app.include_router(submission.router)         # Self-service MCP server submission + review queue
app.include_router(oauth_provider_profiles.router)  # OAuth provider profile catalog (WP-A6, Finding 1)
app.include_router(lab_links.router)          # Lab convenience: / → portal, /netbox /grafana /keycloak

# Static assets — served at /static/* (no auth required; public JS/CSS only)
# .woff2 is unregistered in this image's system mime.types (StaticFiles falls
# back to text/plain via mimetypes.guess_type), so register it explicitly —
# needed for the self-hosted portal fonts under static/fonts/.
mimetypes.add_type("font/woff2", ".woff2")
_static_dir = os.path.join(os.path.dirname(__file__), "static")


class _RevalidatedStaticFiles(StaticFiles):
    # The URLs carry no version, so without this a browser keeps running a stale
    # portal.js after a deploy (found 2026-12-05: old approve flow still ran).
    def file_response(self, *args, **kwargs):
        resp = super().file_response(*args, **kwargs)
        resp.headers["Cache-Control"] = "no-cache"
        return resp


if os.path.isdir(_static_dir):
    app.mount("/static", _RevalidatedStaticFiles(directory=_static_dir), name="static")

# WP-D2 (CR-19): user/admin docs served read-only at /docs/* (bind-mounted
# from repo root docs/ — see docker-compose.yml's mcp-proxy volumes — with a
# Dockerfile COPY fallback for non-compose builds) so portal screens can link
# directly to the markdown source. No auth required — same posture as
# /static; nothing here is sensitive.
_docs_dir = os.path.join(os.path.dirname(__file__), "..", "docs")
if os.path.isdir(_docs_dir):
    app.mount("/docs", StaticFiles(directory=_docs_dir), name="docs")


# ============================================================================
# Global exception handler for unhandled errors
# Ensures machine-readable JSON error envelope on all 5xx responses.
# ============================================================================
@app.exception_handler(Exception)
async def global_exception_handler(request: object, exc: Exception) -> JSONResponse:
    logger.error("Unhandled exception", extra={"error": str(exc), "type": type(exc).__name__})
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "INTERNAL_ERROR",
                "message": "An unexpected error occurred.",
                "request_id": getattr(getattr(request, "state", None), "request_id", "unknown"),
            }
        },
    )
