"""FastAPI application for the Cehpoint Phishing Link Checker Service."""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import Cookie, Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.auth import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    create_session_token,
    get_configured_admin_key,
    is_admin_authenticated,
    require_admin_key,
    verify_admin_secret,
)
from app.cache import PredictionCache
from app.database import (
    add_list_entry,
    create_report,
    delete_list_entry,
    get_active_model_version,
    get_connection,
    get_dashboard_stats,
    get_list_entries,
    init_db,
    list_model_versions,
    query_history,
    query_reports,
    record_verdict,
    update_report_review,
    upsert_model_version,
    upsert_url,
)
from app.features import (
    FEATURE_NAMES,
    classify_network_scope,
    extract_features,
    extract_hostname,
)
from app.policy import _inspect_embedded_redirect_targets, evaluate_policy
from app.predictor import (
    DEFAULT_METADATA_PATH,
    DEFAULT_MODEL_PATH,
    ModelNotFoundError,
    PhishingPredictor,
    count_corroborating_deception_signals,
)
from app.reputation import check_url_reputation
from app.security import (
    SlidingWindowRateLimiter,
    get_max_request_body_bytes,
    rate_limit_dependency,
)
from app.schemas import (
    AdminDiagnosticResponse,
    AdminListCreateRequest,
    AdminLoginRequest,
    AdminSessionResponse,
    CacheClearResponse,
    CacheStatsResponse,
    DashboardStatsResponse,
    HealthResponse,
    ListDeleteResponse,
    ListEntryCreateRequest,
    ListEntryResponse,
    MLPredictionInfo,
    ModelInfoResponse,
    ModelVersionResponse,
    PaginatedHistoryResponse,
    PaginatedReportsResponse,
    PolicyOverrideInfo,
    PredictRequest,
    PredictResponse,
    ReportCreateRequest,
    ReportResponse,
    ReportReviewRequest,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PUBLIC_CHECKER_DIR = PROJECT_ROOT / "public-checker"
ADMIN_CONSOLE_DIR = PROJECT_ROOT / "admin-console"
DEFAULT_METRICS_PATH = PROJECT_ROOT / "models" / "metrics.json"


def _load_env_file(env_path: Path) -> None:
    """Load key=value pairs from .env into os.environ without overriding existing vars."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if key:
            os.environ.setdefault(key, value)


_load_env_file(PROJECT_ROOT / ".env")


def _sync_active_model_record(db_path: Path, predictor: PhishingPredictor) -> None:
    """Ensure the loaded model artifact is registered in SQLite model_versions on fresh DBs."""
    if not predictor.is_loaded or not predictor.model_version:
        return
    metrics_data: dict[str, Any] = {}
    if DEFAULT_METRICS_PATH.exists():
        try:
            metrics_data = json.loads(DEFAULT_METRICS_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            metrics_data = {}

    algorithm = "Unknown"
    if predictor.metadata_path.exists():
        try:
            meta = json.loads(predictor.metadata_path.read_text(encoding="utf-8"))
            algorithm = str(meta.get("algorithm") or algorithm)
        except (OSError, json.JSONDecodeError):
            pass

    try:
        artifact_rel = str(predictor.model_path.relative_to(PROJECT_ROOT))
    except ValueError:
        artifact_rel = str(predictor.model_path)

    with get_connection(db_path) as conn:
        if get_active_model_version(conn) is None:
            upsert_model_version(
                conn=conn,
                version_name=predictor.model_version,
                algorithm=algorithm,
                artifact_path=artifact_rel,
                metrics=metrics_data,
                is_active=True,
            )
            conn.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize SQLite tables, bounded TTL cache, and ML model on startup."""
    db_path = init_db()
    app.state.db_path = db_path
    app.state.database_ready = True
    app.state.cache = PredictionCache()
    app.state.rate_limiter = SlidingWindowRateLimiter()

    predictor = PhishingPredictor()
    try:
        predictor.load()
        _sync_active_model_record(db_path, predictor)
    except ModelNotFoundError:
        # Allow the service to start so /health reports degraded state clearly.
        pass
    app.state.predictor = predictor
    yield


app = FastAPI(
    title="Cehpoint Phishing Link Checker API",
    description=(
        "REST API for lexical URL phishing detection with plain-English explanations, "
        "allowlist/blocklist policy overrides, bounded TTL caching, staff reports, and Admin Console."
    ),
    version="0.3.0",
    lifespan=lifespan,
)

# Allow local development servers and Chromium extensions without wildcard+credentials
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        "http://127.0.0.1:3000",
        "http://localhost:3000",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
    ],
    allow_origin_regex=r"^(chrome-extension://[a-z]{32}|http://(127\.0\.0\.1|localhost)(:\d+)?)$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-Admin-Key"],
)


@app.middleware("http")
async def security_hardening_middleware(request: Request, call_next):
    """Enforce bounded request body sizes and attach standard HTTP security headers."""
    max_bytes = get_max_request_body_bytes()
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > max_bytes:
                return JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={
                        "detail": f"Request body too large. Maximum allowed size is {max_bytes} bytes."
                    },
                )
        except ValueError:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": "Invalid Content-Length header."},
            )

    if request.method in {"POST", "PUT", "PATCH"}:
        body = await request.body()
        if len(body) > max_bytes:
            return JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content={
                    "detail": f"Request body too large. Maximum allowed size is {max_bytes} bytes."
                },
            )

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


_rate_limit_predict = rate_limit_dependency(
    scope="predict",
    env_var="PHISHING_RATE_LIMIT_PREDICT",
    default_spec="60/minute",
    default_count=60,
    default_window=60.0,
)
_rate_limit_reports = rate_limit_dependency(
    scope="reports",
    env_var="PHISHING_RATE_LIMIT_REPORTS",
    default_spec="20/minute",
    default_count=20,
    default_window=60.0,
)
_rate_limit_login = rate_limit_dependency(
    scope="admin_login",
    env_var="PHISHING_RATE_LIMIT_LOGIN",
    default_spec="10/minute",
    default_count=10,
    default_window=60.0,
)


def _get_predictor(request: Request) -> PhishingPredictor:
    """Retrieve or lazily instantiate the app predictor."""
    predictor = getattr(request.app.state, "predictor", None)
    if predictor is None:
        predictor = PhishingPredictor()
        request.app.state.predictor = predictor
    return predictor


def _get_cache(request: Request) -> PredictionCache:
    """Retrieve or lazily instantiate the bounded TTL cache."""
    cache = getattr(request.app.state, "cache", None)
    if cache is None:
        cache = PredictionCache()
        request.app.state.cache = cache
    return cache


def _resolve_metrics_path() -> Path:
    env_path = os.getenv("PHISHING_METRICS_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_METRICS_PATH


def _resolve_metadata_path() -> Path:
    env_path = os.getenv("PHISHING_MODEL_META_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_METADATA_PATH


# ---------------------------------------------------------------------------
# Health & Prediction Endpoints (Day 1 & Day 2 preserved)
# ---------------------------------------------------------------------------


@app.get("/health", response_model=HealthResponse, tags=["System"])
def health_check(request: Request) -> HealthResponse:
    """Return service health, model availability, database readiness, and cache size."""
    predictor = _get_predictor(request)
    if not predictor.is_loaded:
        try:
            predictor.load()
        except ModelNotFoundError:
            pass

    database_ready = bool(getattr(request.app.state, "database_ready", False))
    cache = _get_cache(request)
    service_status = "ok" if (predictor.is_loaded and database_ready) else "degraded"

    return HealthResponse(
        status=service_status,
        model_loaded=predictor.is_loaded,
        model_version=predictor.model_version,
        database_ready=database_ready,
        cache_size=cache.stats()["size"],
    )


def _run_ml_diagnostic(predictor: PhishingPredictor, normalized_url: str) -> dict[str, Any] | None:
    """Run raw ML model softly for diagnostics without failing policy/local-network paths."""
    try:
        return predictor.predict(normalized_url)
    except (ModelNotFoundError, ValueError):
        return None


def _build_local_loopback_assessment(
    normalized_url: str,
    hostname: str,
    features: dict[str, float | int],
    raw_ml: dict[str, Any] | None,
) -> dict[str, Any]:
    """Handle localhost / 127.0.0.1 / ::1 explicitly so local dev/admin URLs are not mislabeled public phishing."""
    parsed = urlsplit(normalized_url)
    is_own_admin = parsed.path.startswith(("/admin", "/model", "/docs"))
    deceptive_tokens = int(features.get("suspicious_keyword_count", 0)) >= 2 or int(
        features.get("brand_in_subdomain", 0)
    ) == 1 or int(features.get("has_suspicious_file_ext", 0)) == 1

    if deceptive_tokens:
        classification = "SUSPICIOUS"
        risk_level = "MEDIUM"
        review_required = True
        reasons = [
            "Local loopback address (localhost / 127.0.0.1) resolves only on your local machine rather than a public internet domain.",
            "The path or query contains suspicious account/credential terms; verify local process intent before proceeding.",
        ]
    else:
        classification = "LOCAL_NETWORK"
        risk_level = "LOW"
        review_required = False
        reasons = [
            "Loopback local development address (localhost / 127.0.0.1) — resolves exclusively on this machine rather than a public internet host.",
        ]
        if is_own_admin:
            reasons.append(
                "Detected local Admin Console / API path rather than an external internet website."
            )

    return {
        "url": normalized_url,
        "normalized_hostname": hostname,
        "verdict": "SAFE",
        "classification": classification,
        "risk_level": risk_level,
        "review_required": review_required,
        "is_local_or_private": True,
        "confidence": 1.0 if not review_required else 0.55,
        "phishing_probability": None,
        "model_version": raw_ml["model_version"] if raw_ml else None,
        "features": features,
        "reasons": reasons,
        "explanation_method": "local_network_policy",
        "verdict_source": "LOCAL_NETWORK",
    }


@app.post(
    "/predict",
    response_model=PredictResponse,
    dependencies=[Depends(_rate_limit_predict)],
    tags=["Prediction"],
)
def predict_url(payload: PredictRequest, request: Request) -> PredictResponse:
    """Evaluate policy overrides, local/private network scope, TTL cache, ML model, and log to SQLite."""
    normalized_url = payload.url
    db_path = getattr(request.app.state, "db_path", None)
    hostname = extract_hostname(normalized_url)
    network_scope = classify_network_scope(hostname)
    predictor = _get_predictor(request)

    # 1. Always evaluate allowlist/blocklist policies BEFORE cache or model inference
    with get_connection(db_path) as conn:
        entries = get_list_entries(conn)
        policy_match = evaluate_policy(normalized_url, entries)

        if policy_match is not None:
            features = extract_features(normalized_url)
            raw_ml = _run_ml_diagnostic(predictor, normalized_url)
            verdict: Literal["SAFE", "PHISHING"] = (
                "SAFE" if policy_match.list_type == "ALLOWLIST" else "PHISHING"
            )
            classification: Literal["SAFE", "PHISHING"] = verdict
            risk_level: Literal["LOW", "HIGH"] = "LOW" if verdict == "SAFE" else "HIGH"
            reason_note = policy_match.reason or "Configured administrative policy rule."
            reasons = [
                f"Policy override ({policy_match.list_type}): Matched pattern "
                f"'{policy_match.pattern}' — {reason_note}"
            ]

            url_id = upsert_url(conn, url=normalized_url, hostname=hostname, source="api")
            record_verdict(
                conn=conn,
                url_id=url_id,
                verdict=verdict,
                confidence=1.0,
                features=features,
                model_version_id=None,
                reasons=reasons,
                verdict_source=policy_match.list_type,
                phishing_probability=None,
                ml_verdict=raw_ml["verdict"] if raw_ml else None,
                ml_probability=raw_ml["phishing_probability"] if raw_ml else None,
                policy_rule=f"{policy_match.list_type}:{policy_match.pattern}",
                classification=classification,
            )
            conn.commit()

            return PredictResponse(
                url=normalized_url,
                normalized_hostname=hostname,
                verdict=verdict,
                classification=classification,
                risk_level=risk_level,
                review_required=False,
                is_local_or_private=network_scope != "public",
                confidence=1.0,
                phishing_probability=None,
                model_version=None,
                features=features,
                reasons=reasons,
                explanation_method="policy_override",
                verdict_source=policy_match.list_type,
                cached=False,
                policy_override=PolicyOverrideInfo(
                    list_type=policy_match.list_type,
                    pattern=policy_match.pattern,
                    reason=policy_match.reason,
                ),
                ml_prediction=None,
                reputation_check=None,
            )

        # 1b. Reject URLs carrying OAuth redirect targets that explicitly match a BLOCKLIST rule
        blocklist_entries = [e for e in entries if e.get("list_type") == "BLOCKLIST"]
        if blocklist_entries and "?" in normalized_url:
            clean_dest, redirect_reason = _inspect_embedded_redirect_targets(
                urlsplit(normalized_url).query, blocklist_entries=blocklist_entries
            )
            if not clean_dest:
                features = extract_features(normalized_url)
                raw_ml = _run_ml_diagnostic(predictor, normalized_url)
                reasons = [
                    redirect_reason or "Embedded authentication redirect parameter matched a configured BLOCKLIST rule."
                ]
                url_id = upsert_url(conn, url=normalized_url, hostname=hostname, source="api")
                record_verdict(
                    conn=conn,
                    url_id=url_id,
                    verdict="PHISHING",
                    confidence=1.0,
                    features=features,
                    model_version_id=None,
                    reasons=reasons,
                    verdict_source="BLOCKLIST",
                    phishing_probability=None,
                    ml_verdict=raw_ml.get("raw_verdict", raw_ml["verdict"]) if raw_ml else None,
                    ml_probability=raw_ml.get("raw_phishing_probability", raw_ml["phishing_probability"]) if raw_ml else None,
                    policy_rule="BLOCKLIST:embedded_redirect",
                    classification="PHISHING",
                )
                conn.commit()
                return PredictResponse(
                    url=normalized_url,
                    normalized_hostname=hostname,
                    verdict="PHISHING",
                    classification="PHISHING",
                    risk_level="HIGH",
                    review_required=False,
                    is_local_or_private=network_scope != "public",
                    confidence=1.0,
                    phishing_probability=None,
                    model_version=None,
                    features=features,
                    reasons=reasons,
                    explanation_method="policy_override",
                    verdict_source="BLOCKLIST",
                    cached=False,
                    policy_override=PolicyOverrideInfo(
                        list_type="BLOCKLIST",
                        pattern="embedded_redirect",
                        reason=redirect_reason,
                    ),
                    ml_prediction=None,
                    reputation_check=None,
                )

    # 2. Explicit local loopback handling (never classify localhost / 127.0.0.1 as confirmed public phishing)
    if network_scope == "loopback":
        features = extract_features(normalized_url)
        raw_ml = _run_ml_diagnostic(predictor, normalized_url)
        local_res = _build_local_loopback_assessment(normalized_url, hostname, features, raw_ml)
        with get_connection(db_path) as conn:
            url_id = upsert_url(conn, url=normalized_url, hostname=hostname, source="api")
            record_verdict(
                conn=conn,
                url_id=url_id,
                verdict=local_res["verdict"],
                confidence=local_res["confidence"],
                features=features,
                model_version_id=None,
                reasons=local_res["reasons"],
                verdict_source="LOCAL_NETWORK",
                phishing_probability=None,
                ml_verdict=raw_ml["verdict"] if raw_ml else None,
                ml_probability=raw_ml["phishing_probability"] if raw_ml else None,
                policy_rule="LOCAL_NETWORK:loopback",
                classification=local_res["classification"],
            )
            conn.commit()

        return PredictResponse(
            url=normalized_url,
            normalized_hostname=hostname,
            verdict=local_res["verdict"],
            classification=local_res["classification"],
            risk_level=local_res["risk_level"],
            review_required=local_res["review_required"],
            is_local_or_private=True,
            confidence=local_res["confidence"],
            phishing_probability=None,
            model_version=raw_ml["model_version"] if raw_ml else None,
            features=features,
            reasons=local_res["reasons"],
            explanation_method=local_res["explanation_method"],
            verdict_source="LOCAL_NETWORK",
            cached=False,
            policy_override=None,
            ml_prediction=(
                MLPredictionInfo(
                    verdict=raw_ml["verdict"],
                    confidence=raw_ml["confidence"],
                    phishing_probability=raw_ml["phishing_probability"],
                    model_version=raw_ml["model_version"],
                    explanation_method=raw_ml["explanation_method"],
                )
                if raw_ml
                else None
            ),
            reputation_check=None,
        )

    # 3. Check bounded TTL cache for an existing ML prediction
    cache = _get_cache(request)
    cached_result = cache.get(normalized_url)
    was_cached = cached_result is not None

    if cached_result is not None:
        ml_result = cached_result
    else:
        try:
            ml_result = predictor.predict(normalized_url)
        except ModelNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(exc),
            ) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc
        cache.set(normalized_url, ml_result)

    # 4. Optional privacy-preserving external reputation intelligence (disabled unless configured)
    rep = check_url_reputation(normalized_url)
    final_verdict: Literal["SAFE", "PHISHING"] = ml_result["verdict"]
    final_classification: Literal["SAFE", "SUSPICIOUS", "PHISHING", "LOCAL_NETWORK"] = ml_result[
        "classification"
    ]
    final_risk_level: Literal["LOW", "MEDIUM", "HIGH"] = ml_result["risk_level"]
    final_review_required: bool = bool(ml_result["review_required"])
    final_source: Literal["ML_MODEL", "REPUTATION_API"] = "ML_MODEL"
    final_confidence: float = float(ml_result["confidence"])
    final_reasons: list[str] = list(ml_result["reasons"])

    if rep.get("status") == "flagged":
        final_verdict = "PHISHING"
        final_classification = "PHISHING"
        final_risk_level = "HIGH"
        final_review_required = False
        final_source = "REPUTATION_API"
        final_confidence = max(final_confidence, 0.95)
        final_reasons.insert(
            0,
            f"External reputation intelligence ({rep.get('provider')}) flagged this URL ({rep.get('matched_threat')}).",
        )

    # 5. Log every prediction request to SQLite (even on cache hits)
    with get_connection(db_path) as conn:
        url_id = upsert_url(conn, url=ml_result["url"], hostname=hostname, source="api")
        model_row = None
        if ml_result["model_version"]:
            model_row = conn.execute(
                "SELECT id FROM model_versions WHERE version_name = ?;",
                (ml_result["model_version"],),
            ).fetchone()
        model_version_id = int(model_row["id"]) if model_row else None
        raw_ml_verdict = ml_result.get("raw_verdict", ml_result["verdict"])
        raw_ml_prob = ml_result.get("raw_phishing_probability", ml_result["phishing_probability"])
        record_verdict(
            conn=conn,
            url_id=url_id,
            verdict=final_verdict,
            confidence=final_confidence,
            features=ml_result["features"],
            model_version_id=model_version_id,
            reasons=final_reasons,
            verdict_source=final_source,
            phishing_probability=ml_result["phishing_probability"],
            ml_verdict=raw_ml_verdict,
            ml_probability=raw_ml_prob,
            policy_rule=None,
            classification=final_classification,
        )
        conn.commit()

    return PredictResponse(
        url=ml_result["url"],
        normalized_hostname=hostname,
        verdict=final_verdict,
        classification=final_classification,
        risk_level=final_risk_level,
        review_required=final_review_required,
        is_local_or_private=bool(ml_result.get("is_local_or_private")),
        confidence=final_confidence,
        phishing_probability=ml_result["phishing_probability"],
        model_version=ml_result["model_version"],
        features=ml_result["features"],
        reasons=final_reasons,
        explanation_method=ml_result["explanation_method"],
        verdict_source=final_source,
        cached=was_cached,
        policy_override=None,
        ml_prediction=MLPredictionInfo(
            verdict=ml_result.get("raw_verdict", ml_result["verdict"]),
            confidence=ml_result.get("raw_confidence", ml_result["confidence"]),
            phishing_probability=ml_result.get(
                "raw_phishing_probability", ml_result["phishing_probability"]
            ),
            model_version=ml_result["model_version"],
            explanation_method=ml_result["explanation_method"],
        ),
        reputation_check=rep if rep.get("enabled") else None,
    )


# ---------------------------------------------------------------------------
# Policy List & Cache Endpoints (Day 2 preserved + Day 3 /admin/lists aliases)
# ---------------------------------------------------------------------------


def _create_policy_entry(
    payload: ListEntryCreateRequest,
    list_type: Literal["ALLOWLIST", "BLOCKLIST"],
    request: Request,
) -> ListEntryResponse:
    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        url_id = None
        if "://" in payload.pattern:
            hostname = (urlsplit(payload.pattern).hostname or "").lower()
            url_id = upsert_url(conn, url=payload.pattern, hostname=hostname, source="policy")
        entry = add_list_entry(
            conn=conn,
            pattern=payload.pattern,
            list_type=list_type,
            reason=payload.reason,
            added_by=payload.added_by,
            url_id=url_id,
        )
        conn.commit()
    return ListEntryResponse(**entry)


@app.get("/lists", response_model=list[ListEntryResponse], tags=["Policy Lists"])
def list_policy_entries(
    request: Request,
    list_type: Literal["ALLOWLIST", "BLOCKLIST"] | None = Query(default=None),
) -> list[ListEntryResponse]:
    """List allowlist and/or blocklist policy entries."""
    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        entries = get_list_entries(conn, list_type=list_type)
    return [ListEntryResponse(**entry) for entry in entries]


@app.post(
    "/lists/allowlist",
    response_model=ListEntryResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_admin_key)],
    tags=["Policy Lists"],
)
def add_allowlist_entry(
    payload: ListEntryCreateRequest,
    request: Request,
) -> ListEntryResponse:
    """Add or update an allowlist domain or URL entry (admin auth required)."""
    return _create_policy_entry(payload, "ALLOWLIST", request)


@app.post(
    "/lists/blocklist",
    response_model=ListEntryResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_admin_key)],
    tags=["Policy Lists"],
)
def add_blocklist_entry(
    payload: ListEntryCreateRequest,
    request: Request,
) -> ListEntryResponse:
    """Add or update a blocklist domain or URL entry (admin auth required)."""
    return _create_policy_entry(payload, "BLOCKLIST", request)


@app.delete(
    "/lists/{entry_id}",
    response_model=ListDeleteResponse,
    dependencies=[Depends(require_admin_key)],
    tags=["Policy Lists"],
)
def remove_policy_entry(entry_id: int, request: Request) -> ListDeleteResponse:
    """Delete an allowlist or blocklist entry by ID (admin auth required)."""
    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        deleted = delete_list_entry(conn, entry_id)
        conn.commit()
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy list entry {entry_id} not found.",
        )
    return ListDeleteResponse(deleted=True, id=entry_id)


@app.get(
    "/admin/lists",
    response_model=list[ListEntryResponse],
    dependencies=[Depends(require_admin_key)],
    tags=["Admin Console"],
)
def admin_list_policy_entries(
    request: Request,
    list_type: Literal["ALLOWLIST", "BLOCKLIST"] | None = Query(default=None),
) -> list[ListEntryResponse]:
    """Protected admin endpoint returning allowlist and blocklist entries."""
    return list_policy_entries(request=request, list_type=list_type)


@app.post(
    "/admin/lists",
    response_model=ListEntryResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_admin_key)],
    tags=["Admin Console"],
)
def admin_create_policy_entry(
    payload: AdminListCreateRequest,
    request: Request,
) -> ListEntryResponse:
    """Protected admin endpoint to add an ALLOWLIST or BLOCKLIST entry."""
    return _create_policy_entry(payload, payload.list_type, request)


@app.delete(
    "/admin/lists/{entry_id}",
    response_model=ListDeleteResponse,
    dependencies=[Depends(require_admin_key)],
    tags=["Admin Console"],
)
def admin_delete_policy_entry(entry_id: int, request: Request) -> ListDeleteResponse:
    """Protected admin endpoint to delete an allowlist or blocklist entry."""
    return remove_policy_entry(entry_id=entry_id, request=request)


@app.get("/cache/stats", response_model=CacheStatsResponse, tags=["Cache"])
def cache_stats(request: Request) -> CacheStatsResponse:
    """Inspect bounded TTL prediction cache statistics."""
    cache = _get_cache(request)
    return CacheStatsResponse(**cache.stats())


@app.delete(
    "/cache",
    response_model=CacheClearResponse,
    dependencies=[Depends(require_admin_key)],
    tags=["Cache"],
)
def clear_prediction_cache(request: Request) -> CacheClearResponse:
    """Clear all entries from the in-memory prediction cache (admin auth required)."""
    cache = _get_cache(request)
    cleared = cache.clear()
    return CacheClearResponse(cleared_entries=cleared)


# ---------------------------------------------------------------------------
# Day 3: Admin Authentication (HttpOnly Session Cookie + Header)
# ---------------------------------------------------------------------------


@app.post(
    "/admin/login",
    response_model=AdminSessionResponse,
    dependencies=[Depends(_rate_limit_login)],
    tags=["Admin Auth"],
)
def admin_login(payload: AdminLoginRequest, response: Response) -> AdminSessionResponse:
    """Authenticate an admin with PHISHING_ADMIN_KEY and issue an HttpOnly session cookie."""
    configured = get_configured_admin_key()
    if not configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin login is disabled because PHISHING_ADMIN_KEY is not configured.",
        )

    if not verify_admin_secret(payload.admin_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid admin key.",
        )

    token = create_session_token(configured, ttl_seconds=SESSION_TTL_SECONDS)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=False,  # Local HTTP development; deploy behind HTTPS with secure=True in prod
        path="/",
    )
    return AdminSessionResponse(authenticated=True, auth_method="cookie")


@app.post("/admin/logout", response_model=AdminSessionResponse, tags=["Admin Auth"])
def admin_logout(response: Response) -> AdminSessionResponse:
    """Clear the admin HttpOnly session cookie."""
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return AdminSessionResponse(authenticated=False, auth_method=None)


@app.get(
    "/admin/session",
    response_model=AdminSessionResponse,
    dependencies=[Depends(require_admin_key)],
    tags=["Admin Auth"],
)
def admin_session_status(
    request: Request,
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
) -> AdminSessionResponse:
    """Verify whether the caller has a valid admin session or X-Admin-Key header."""
    has_header = bool(request.headers.get("X-Admin-Key"))
    return AdminSessionResponse(
        authenticated=True,
        auth_method="header" if has_header else ("cookie" if session_cookie else None),
    )


# ---------------------------------------------------------------------------
# Day 3: Dashboard Overview, History, Reports, and Model Metrics Endpoints
# ---------------------------------------------------------------------------


@app.post(
    "/admin/diagnostics",
    response_model=AdminDiagnosticResponse,
    dependencies=[Depends(require_admin_key)],
    tags=["Admin Console"],
)
def admin_url_diagnostics(payload: PredictRequest, request: Request) -> AdminDiagnosticResponse:
    """Admin-only diagnostic inspector showing raw ML scores alongside active policy & network layers."""
    normalized_url = payload.url
    hostname = extract_hostname(normalized_url)
    network_scope = classify_network_scope(hostname)
    features = extract_features(normalized_url)
    predictor = _get_predictor(request)
    raw_ml = _run_ml_diagnostic(predictor, normalized_url)

    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        entries = get_list_entries(conn)
        policy_match = evaluate_policy(normalized_url, entries)

    rep = check_url_reputation(normalized_url)
    applied_rule: PolicyOverrideInfo | None = None
    if policy_match is not None:
        applied_rule = PolicyOverrideInfo(
            list_type=policy_match.list_type,
            pattern=policy_match.pattern,
            reason=policy_match.reason,
        )
        final_verdict: Literal["SAFE", "PHISHING"] = (
            "SAFE" if policy_match.list_type == "ALLOWLIST" else "PHISHING"
        )
        final_classification: Literal["SAFE", "SUSPICIOUS", "PHISHING", "LOCAL_NETWORK"] = final_verdict
        decision_source = policy_match.list_type
        reasons = [
            f"Policy override ({policy_match.list_type}): Matched pattern '{policy_match.pattern}' — "
            f"{policy_match.reason or 'Configured administrative policy rule.'}"
        ]
        if raw_ml and raw_ml.get("reasons"):
            reasons.append(f"Raw ML assessment was {raw_ml['verdict']} ({round(raw_ml['phishing_probability'] * 100, 1)}% risk).")
    elif network_scope == "loopback":
        local_res = _build_local_loopback_assessment(normalized_url, hostname, features, raw_ml)
        final_verdict = local_res["verdict"]
        final_classification = local_res["classification"]
        decision_source = "LOCAL_NETWORK"
        reasons = local_res["reasons"]
    elif rep.get("status") == "flagged":
        final_verdict = "PHISHING"
        final_classification = "PHISHING"
        decision_source = "REPUTATION_API"
        reasons = [
            f"External reputation intelligence ({rep.get('provider')}) flagged this URL ({rep.get('matched_threat')}).",
            *(raw_ml["reasons"] if raw_ml else []),
        ]
    elif raw_ml is not None:
        final_verdict = raw_ml["verdict"]
        final_classification = raw_ml["classification"]
        decision_source = "ML_MODEL"
        reasons = raw_ml["reasons"]
    else:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Trained model artifact is unavailable for diagnostics.",
        )

    raw_ml_verdict = raw_ml.get("raw_verdict", raw_ml["verdict"]) if raw_ml else None
    raw_ml_prob = raw_ml.get("raw_phishing_probability", raw_ml["phishing_probability"]) if raw_ml else None

    return AdminDiagnosticResponse(
        submitted_url=normalized_url,
        normalized_url=normalized_url,
        normalized_hostname=hostname,
        network_scope=network_scope,
        raw_ml_verdict=raw_ml_verdict,
        raw_ml_probability=raw_ml_prob,
        raw_ml_classification=raw_ml["classification"] if raw_ml else None,
        final_verdict=final_verdict,
        final_classification=final_classification,
        decision_source=decision_source,
        applied_rule=applied_rule,
        reasons=reasons,
        reputation_check=rep if rep.get("enabled") else None,
        features=features,
    )


@app.get(
    "/admin/stats",
    response_model=DashboardStatsResponse,
    dependencies=[Depends(require_admin_key)],
    tags=["Admin Console"],
)
def admin_dashboard_stats(request: Request) -> DashboardStatsResponse:
    """Return real aggregated dashboard metrics and recent checks/reports."""
    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        stats = get_dashboard_stats(conn)
    return DashboardStatsResponse(**stats)


@app.get(
    "/history",
    response_model=PaginatedHistoryResponse,
    dependencies=[Depends(require_admin_key)],
    tags=["Admin Console"],
)
def get_url_history(
    request: Request,
    search: str | None = Query(default=None, max_length=256),
    verdict: Literal["SAFE", "PHISHING", "SUSPICIOUS"] | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
) -> PaginatedHistoryResponse:
    """Protected read-only URL checking history with search, filtering, and pagination."""
    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        result = query_history(
            conn=conn,
            search=search,
            verdict_filter=verdict,
            page=page,
            page_size=page_size,
        )
    return PaginatedHistoryResponse(**result)


@app.post(
    "/reports",
    response_model=ReportResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(_rate_limit_reports)],
    tags=["Reports"],
)
def submit_report(payload: ReportCreateRequest, request: Request) -> ReportResponse:
    """Public/staff endpoint to submit a suspicious or false-positive URL report."""
    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        report = create_report(
            conn=conn,
            url=payload.url,
            reported_label=payload.reported_label,
            reporter_note=payload.reporter_note,
            reporter_name=payload.reporter_name,
            source="staff_report" if payload.reporter_name else "extension_report",
        )
        conn.commit()
    return ReportResponse(**report)


@app.get(
    "/admin/reports",
    response_model=PaginatedReportsResponse,
    dependencies=[Depends(require_admin_key)],
    tags=["Admin Console"],
)
def admin_list_reports(
    request: Request,
    search: str | None = Query(default=None, max_length=256),
    status_filter: Literal["PENDING", "REVIEWED", "RESOLVED", "REJECTED", "DISMISSED"] | None = Query(
        default=None, alias="status"
    ),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
) -> PaginatedReportsResponse:
    """Protected admin endpoint to search, filter, and paginate staff/user reports."""
    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        result = query_reports(
            conn=conn,
            search=search,
            status_filter=status_filter,
            page=page,
            page_size=page_size,
        )
    return PaginatedReportsResponse(**result)


@app.patch(
    "/admin/reports/{report_id}",
    response_model=ReportResponse,
    dependencies=[Depends(require_admin_key)],
    tags=["Admin Console"],
)
def admin_review_report(
    report_id: int,
    payload: ReportReviewRequest,
    request: Request,
) -> ReportResponse:
    """Protected admin endpoint to update report status and add review notes."""
    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        updated = update_report_review(
            conn=conn,
            report_id=report_id,
            status=payload.status,
            admin_notes=payload.admin_notes,
        )
        conn.commit()
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report {report_id} not found.",
        )
    return ReportResponse(**updated)


@app.get(
    "/admin/model",
    response_model=ModelInfoResponse,
    dependencies=[Depends(require_admin_key)],
    tags=["Admin Console"],
)
def admin_model_info(request: Request) -> ModelInfoResponse:
    """Protected read-only endpoint returning actual model metadata, metrics, and versions."""
    metadata_path = _resolve_metadata_path()
    metrics_path = _resolve_metrics_path()

    metadata: dict[str, Any] = {}
    if metadata_path.exists():
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

    metrics_data: dict[str, Any] = {}
    if metrics_path.exists():
        metrics_data = json.loads(metrics_path.read_text(encoding="utf-8"))

    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        versions = [ModelVersionResponse(**row) for row in list_model_versions(conn)]

    active_ver = next((v for v in versions if v.is_active == 1), versions[0] if versions else None)
    feature_names = list(metadata.get("feature_names") or FEATURE_NAMES)
    dataset_summary = metadata.get("dataset_summary") or {}
    model_artifact_name = DEFAULT_MODEL_PATH.name

    accuracy = metrics_data.get("accuracy")
    if accuracy is None and active_ver is not None:
        accuracy = active_ver.accuracy
    precision = metrics_data.get("precision")
    if precision is None and active_ver is not None:
        precision = active_ver.precision_score
    recall = metrics_data.get("recall")
    if recall is None and active_ver is not None:
        recall = active_ver.recall_score
    f1_score = metrics_data.get("f1_score")
    if f1_score is None and active_ver is not None:
        f1_score = active_ver.f1_score

    return ModelInfoResponse(
        model_name=model_artifact_name,
        version_name=metadata.get("version_name") or (active_ver.version_name if active_ver else None),
        model_type=metadata.get("algorithm") or (active_ver.algorithm if active_ver else None),
        trained_at_utc=metadata.get("trained_at_utc") or (active_ver.created_at if active_ver else None),
        python_version=metadata.get("python_version"),
        scikit_learn_version=metadata.get("scikit_learn_version"),
        dataset_size=dataset_summary.get("total_urls"),
        num_features=len(feature_names),
        feature_names=feature_names,
        accuracy=accuracy,
        precision=precision,
        recall=recall,
        f1_score=f1_score,
        confusion_matrix=metrics_data.get("confusion_matrix"),
        feature_importances=dict(metadata.get("feature_importances") or {}),
        split_strategy=metadata.get("split_strategy") or metrics_data.get("split_strategy"),
        limitations=list(metadata.get("limitations") or []),
        versions=versions,
    )


@app.get(
    "/admin/model/versions",
    response_model=list[ModelVersionResponse],
    dependencies=[Depends(require_admin_key)],
    tags=["Admin Console"],
)
def admin_model_versions(request: Request) -> list[ModelVersionResponse]:
    """Protected read-only endpoint returning registered SQLite model_versions."""
    db_path = getattr(request.app.state, "db_path", None)
    with get_connection(db_path) as conn:
        rows = list_model_versions(conn)
    return [ModelVersionResponse(**row) for row in rows]


# ---------------------------------------------------------------------------
# Admin Console Static & Protected Page Hosting
# ---------------------------------------------------------------------------


def _serve_protected_admin_page(
    filename: str,
    session_cookie: str | None,
    next_path: str = "/admin/index.html",
):
    if not is_admin_authenticated(session_cookie=session_cookie):
        return RedirectResponse(
            url=f"/admin/login.html?next={next_path}",
            status_code=status.HTTP_302_FOUND,
        )
    page_path = ADMIN_CONSOLE_DIR / filename
    if not page_path.exists():
        raise HTTPException(status_code=404, detail=f"Admin console page '{filename}' not found.")
    return FileResponse(page_path)


@app.get("/", include_in_schema=False)
@app.get("/checker", include_in_schema=False)
def public_checker_page():
    """Serve the public-facing URL phishing checker without requiring admin auth."""
    page_path = PUBLIC_CHECKER_DIR / "index.html"
    if not page_path.exists():
        raise HTTPException(status_code=404, detail="Public phishing checker page not found.")
    return FileResponse(page_path)


if (PUBLIC_CHECKER_DIR / "css").exists():
    app.mount("/public/css", StaticFiles(directory=str(PUBLIC_CHECKER_DIR / "css")), name="public_css")

if (PUBLIC_CHECKER_DIR / "js").exists():
    app.mount("/public/js", StaticFiles(directory=str(PUBLIC_CHECKER_DIR / "js")), name="public_js")


@app.get("/admin", include_in_schema=False)
@app.get("/admin/", include_in_schema=False)
def admin_console_root(
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    """Redirect authenticated admins to dashboard or unauthenticated users to login."""
    if is_admin_authenticated(session_cookie=session_cookie):
        return RedirectResponse(url="/admin/index.html", status_code=status.HTTP_302_FOUND)
    return RedirectResponse(url="/admin/login.html", status_code=status.HTTP_302_FOUND)


@app.get("/admin/login.html", include_in_schema=False)
def admin_login_page():
    """Serve the admin login page."""
    login_path = ADMIN_CONSOLE_DIR / "login.html"
    if not login_path.exists():
        raise HTTPException(status_code=404, detail="Admin login page not found.")
    return FileResponse(login_path)


@app.get("/admin/index.html", include_in_schema=False)
def admin_dashboard_page(
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    """Serve the protected admin dashboard page."""
    return _serve_protected_admin_page("index.html", session_cookie, "/admin/index.html")


@app.get("/model", include_in_schema=False)
@app.get("/admin/model.html", include_in_schema=False)
def admin_model_page(
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
):
    """Serve the dedicated protected /model metrics and versions page."""
    return _serve_protected_admin_page("model.html", session_cookie, "/model")


if (ADMIN_CONSOLE_DIR / "css").exists():
    app.mount("/admin/css", StaticFiles(directory=str(ADMIN_CONSOLE_DIR / "css")), name="admin_css")
    app.mount("/css", StaticFiles(directory=str(ADMIN_CONSOLE_DIR / "css")), name="root_admin_css")

if (ADMIN_CONSOLE_DIR / "js").exists():
    app.mount("/admin/js", StaticFiles(directory=str(ADMIN_CONSOLE_DIR / "js")), name="admin_js")
    app.mount("/js", StaticFiles(directory=str(ADMIN_CONSOLE_DIR / "js")), name="root_admin_js")
