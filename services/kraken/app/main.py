import json
import os
from pathlib import Path

from app.core.pil_guard import disable_pil_imagemath

disable_pil_imagemath()

from fastapi import FastAPI, Request, HTTPException, status, Depends
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
import asyncio
from contextlib import asynccontextmanager
from loguru import logger

from app.core.config import settings
from app.core.limiter import limiter
from app.core.security import decode_access_token, decode_refresh_payload
from app.core.metrics import MetricsMiddleware, metrics_endpoint
from app.api.v1.router import api_router, tags_metadata
from app.db.session import init_db
from app.db.redis import init_redis, close_redis
from app.services.plugin_manager import plugin_manager
from app.services.retention import retention_worker_loop
from app.services.outbox import start_outbox_worker, stop_outbox_worker
from app.core.event_bus import event_bus


async def verify_web_session(request: Request):
    token = request.cookies.get("kraken_token")
    if not token:
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth[7:]
    username = decode_access_token(token) if token else None
    if username is None:
        # The access token is short-lived (15 min). A valid refresh cookie may
        # still open the HTML shell; the page then rotates the session through
        # POST /api/v1/auth/refresh before loading data. API routes still
        # require a valid access token.
        refresh = request.cookies.get("kraken_refresh")
        refresh_payload = decode_refresh_payload(refresh) if refresh else None
        if refresh_payload is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
        username = refresh_payload.get("sub")
    request.state.user = username


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Kraken starting up...")
    settings.validate_secrets()
    settings.ensure_dirs()
    await init_db()
    await init_redis()
    # Scheduled retention job (KRAKEN-OPS-003): age window + disk quota for
    # samples, plus DB event rows, run at startup and then periodically.
    retention_stop = asyncio.Event()
    retention_task = None
    if settings.RETENTION_ENABLED:
        retention_task = asyncio.create_task(
            retention_worker_loop(retention_stop), name="kraken-retention-worker"
        )
    from app.services.file_analysis import analysis_worker_loop
    analysis_stop = asyncio.Event()
    analysis_task = asyncio.create_task(
        analysis_worker_loop(analysis_stop), name="kraken-analysis-worker"
    )
    await plugin_manager.initialize()
    await event_bus.emit_async("system.startup")
    start_outbox_worker()
    logger.info("All systems ready.")
    yield
    analysis_stop.set()
    analysis_task.cancel()
    try:
        await analysis_task
    except asyncio.CancelledError:
        pass
    await stop_outbox_worker()
    if retention_task is not None:
        retention_stop.set()
        retention_task.cancel()
        try:
            await retention_task
        except asyncio.CancelledError:
            pass
    await plugin_manager.shutdown()
    from app.services.lab_runtime import lab_runtime
    await lab_runtime.shutdown()
    await event_bus.emit_async("system.shutdown")
    await close_redis()
    logger.info("Kraken shut down cleanly.")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="""
**Kraken Honeypot & Threat Intelligence Platform**

A production-ready honeypot system with interactive sandbox analysis, real-time attack detection, and threat intelligence.

## Features

- **Multi-protocol honeypots**: SSH, Telnet, HTTP, FTP sensors
- **Interactive sandboxes**: Ephemeral containers for safe attack replay
- **Real-time dashboard**: Live attack visualization with geo-location
- **Malware capture**: Automatic extraction and SHA256 hashing
- **Export & Reporting**: CSV, JSON, PDF reports with rate limiting
- **JWT Authentication**: HttpOnly cookies with server-side validation
- **Prometheus Metrics**: Full observability stack with Grafana dashboards
- **Alerting**: Alertmanager with email, Slack, PagerDuty integrations

## Authentication

All API endpoints (except `/health`, `/login`, `/register`) require a valid JWT token.
Tokens can be provided via:
- `Authorization: Bearer <token>` header
- `kraken_token` HttpOnly cookie (set on login)

## Rate Limiting

- Login: 10 requests/minute
- Sensor ingestion: 200 requests/minute
- Export endpoints: 30 requests/minute
- Default: 60 requests/minute

## Sandbox Security

Sandboxes run with:
- Non-root user (`sandbox`)
- Read-only filesystem
- No network access (`network_mode: none`)
- Resource limits: 128MB RAM, 64 pids, 25% CPU
- No new privileges, all capabilities dropped
""",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    openapi_tags=tags_metadata,
    lifespan=lifespan,
)

# ── Middleware ────────────────────────────────────────────────────────────────
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]

app.add_middleware(MetricsMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.get_cors_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "PUT"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["X-Total-Count", "X-Page", "X-Page-Size"],
)

# ── Security Headers middleware ────────────────────────────────────────────────
@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Cache-Control"] = "no-store"
    return response

# ── Body size limit — reject payloads > MAX_BODY_SIZE ─────────────────────────
def _body_limit(request: Request) -> int:
    path = request.url.path.rstrip("/")
    base = settings.base_path()
    upload_paths = {"/api/v1/ops/analysis-jobs"}
    if base:
        upload_paths.add(f"{base}/api/v1/ops/analysis-jobs")
    if (
        request.method == "POST"
        and settings.FILE_ANALYSIS_ENABLED
        and path in upload_paths
    ):
        # The upload route streams the file and enforces FILE_ANALYSIS_MAX_BYTES.
        # Allow the multipart envelope within the generic body allowance.
        return settings.MAX_BODY_SIZE + settings.FILE_ANALYSIS_MAX_BYTES
    return settings.MAX_BODY_SIZE


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    max_body = _body_limit(request)
    content_length = request.headers.get("content-length")
    transfer_encoding = request.headers.get("transfer-encoding", "")
    if "chunked" in transfer_encoding.lower():
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "Transfer-Encoding not supported."}, status_code=413)
    if content_length:
        from fastapi.responses import JSONResponse
        try:
            declared_length = int(content_length)
        except ValueError:
            return JSONResponse({"detail": "Invalid Content-Length."}, status_code=400)
        if declared_length > max_body:
            return JSONResponse({"detail": "Request body too large."}, status_code=413)
    return await call_next(request)

# ── Static & templates ────────────────────────────────────────────────────────
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


def _source_checkout_token_candidates(module_file: Path | str) -> list[Path]:
    """Return checkout-relative token paths for every parent of ``module_file``.

    Iterating parents avoids indexing a fixed depth: the container path
    ``/app/app/main.py`` has fewer parents than a repository checkout and an
    index like ``parents[3]`` raised IndexError at import time in Compose CI.
    """
    return [
        parent / "frontend" / "src" / "lib" / "design-tokens.json"
        for parent in Path(module_file).resolve().parents
    ]


def _load_design_tokens() -> dict:
    """Read the one versioned palette shared with the React console (WS-U U5).

    The JSON file is the canonical source; Kraken never re-declares a colour.
    Compose mounts it at /app/design-tokens.json; a source checkout resolves the
    repository path directly so local tests and uvicorn need no copy.
    """
    candidates = []
    env_path = os.environ.get("DESIGN_TOKENS_PATH")
    if env_path:
        candidates.append(Path(env_path))
    candidates.append(Path("/app/design-tokens.json"))
    candidates.extend(_source_checkout_token_candidates(__file__))
    for candidate in candidates:
        if candidate.is_file():
            data = json.loads(candidate.read_text(encoding="utf-8"))
            if data.get("version") not in (1, 2, 3):
                raise RuntimeError(f"unsupported design tokens version in {candidate}")
            return data
    raise RuntimeError("design-tokens.json not found; set DESIGN_TOKENS_PATH")


def _design_tokens_css(tokens: dict) -> str:
    lines = [":root {"]
    severities = tokens["severities"]
    for key in ("critical", "high", "medium", "low", "info"):
        lines.append(f"  --k-severity-{key}: hsl({severities[key]['hsl']});")
    for key, token in tokens["colors"].items():
        dashed = "".join(f"-{ch.lower()}" if ch.isupper() else ch for ch in key)
        lines.append(f"  --k-{dashed}: hsl({token['hsl']});")
    charts = tokens["charts"]
    lines.append(f"  --k-chart-cpu: hsl({charts['cpu']});")
    lines.append(f"  --k-chart-ram: hsl({charts['ram']});")
    for index, value in enumerate(charts["palette"], start=1):
        lines.append(f"  --k-chart-{index}: hsl({value});")
    focus = tokens["focusRing"]
    lines.append(f"  --k-focus-ring-width: {focus['width']};")
    lines.append(f"  --k-focus-ring-offset: {focus['offset']};")
    for key, value in tokens["radius"].items():
        lines.append(f"  --k-radius-{key}: {value};")
    for key, value in tokens["spacing"].items():
        dashed = "".join(f"-{ch.lower()}" if ch.isupper() else ch for ch in key)
        lines.append(f"  --k-spacing{dashed}: {value};")
    for key, value in tokens["type"].items():
        dashed = "".join(f"-{ch.lower()}" if ch.isupper() else ch for ch in key)
        lines.append(f"  --k-type{dashed}: {value};")
    for key, value in tokens["elevation"].items():
        dashed = "".join(f"-{ch.lower()}" if ch.isupper() else ch for ch in key)
        lines.append(f"  --k-elevation{dashed}: {value};")
    lines.append("}")
    return "\n".join(lines)


DESIGN_TOKENS = _load_design_tokens()
DESIGN_TOKENS_CSS = _design_tokens_css(DESIGN_TOKENS)


def _page(name: str, request: Request):
    # Starlette's current signature is (request, name, context); the old
    # (name, context) form broke every HTML route on this dependency version.
    return templates.TemplateResponse(
        request, name, {
            "public_base_path": settings.base_path(),
            "setup_container": settings.SETUP_CONTAINER_NAME,
            "design_tokens_css": DESIGN_TOKENS_CSS,
        })

# ── API routes ────────────────────────────────────────────────────────────────
app.include_router(api_router)

# ── Metrics endpoint ──────────────────────────────────────────────────────────
@app.get("/metrics", include_in_schema=False)
async def metrics():
    return await metrics_endpoint()

# ── Dashboard HTML routes ─────────────────────────────────────────────────────
@app.get("/", include_in_schema=False)
async def dashboard(request: Request, _=Depends(verify_web_session)):
    return _page("dashboard.html", request)

@app.get("/login", include_in_schema=False)
async def login_page(request: Request):
    return _page("login.html", request)

@app.get("/sso", include_in_schema=False)
async def sso_page(request: Request):
    """Browser landing page for the Brain assertion (token stays in the hash)."""
    return _page("sso.html", request)

@app.get("/events", include_in_schema=False)
async def events_page(request: Request, _=Depends(verify_web_session)):
    return _page("events.html", request)

@app.get("/analysis", include_in_schema=False)
async def analysis_page(request: Request, _=Depends(verify_web_session)):
    return _page("analysis.html", request)

@app.get("/plugins", include_in_schema=False)
async def plugins_page(request: Request, _=Depends(verify_web_session)):
    return _page("plugins.html", request)

@app.get("/reports", include_in_schema=False)
async def reports_page(request: Request, _=Depends(verify_web_session)):
    return _page("reports.html", request)

@app.get("/operations", include_in_schema=False)
async def operations_page(request: Request, _=Depends(verify_web_session)):
    return _page("operations.html", request)

@app.get("/account", include_in_schema=False)
async def account_page(request: Request, _=Depends(verify_web_session)):
    return _page("account.html", request)

# Health endpoints are served via /api/v1/health (router)
