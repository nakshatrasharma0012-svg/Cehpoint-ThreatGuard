"""Pydantic request and response schemas for the Phishing Link Checker API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.features import validate_and_normalize_url
from app.policy import normalize_policy_pattern


class HealthResponse(BaseModel):
    """Response schema for GET /health."""

    status: Literal["ok", "degraded"]
    model_loaded: bool
    model_version: str | None = None
    database_ready: bool
    cache_size: int = 0


class PredictRequest(BaseModel):
    """Request schema for POST /predict with strict URL validation."""

    url: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="HTTP or HTTPS URL to classify as SAFE or PHISHING.",
        examples=["https://example.com/login"],
    )

    @field_validator("url")
    @classmethod
    def check_valid_url(cls, value: str) -> str:
        """Validate URL syntax without performing any network request."""
        return validate_and_normalize_url(value)


class PolicyOverrideInfo(BaseModel):
    """Details of an allowlist or blocklist policy match."""

    list_type: Literal["ALLOWLIST", "BLOCKLIST"]
    pattern: str
    reason: str | None = None


class MLPredictionInfo(BaseModel):
    """Model-only prediction details, kept separate from policy overrides."""

    verdict: Literal["SAFE", "PHISHING"]
    confidence: float = Field(..., ge=0.0, le=1.0)
    phishing_probability: float = Field(..., ge=0.0, le=1.0)
    model_version: str | None = None
    explanation_method: str


class PredictResponse(BaseModel):
    """Response schema for POST /predict."""

    url: str
    normalized_hostname: str | None = None
    verdict: Literal["SAFE", "PHISHING"]
    classification: Literal["SAFE", "SUSPICIOUS", "PHISHING", "LOCAL_NETWORK"] = "SAFE"
    risk_level: Literal["LOW", "MEDIUM", "HIGH"] = "LOW"
    review_required: bool = False
    is_local_or_private: bool = False
    confidence: float = Field(..., ge=0.0, le=1.0)
    phishing_probability: float | None = Field(default=None, ge=0.0, le=1.0)
    model_version: str | None = None
    features: dict[str, float | int]
    reasons: list[str] = Field(default_factory=list)
    explanation_method: str
    verdict_source: Literal[
        "ML_MODEL", "ALLOWLIST", "BLOCKLIST", "LOCAL_NETWORK", "REPUTATION_API"
    ] = "ML_MODEL"
    cached: bool = False
    policy_override: PolicyOverrideInfo | None = None
    ml_prediction: MLPredictionInfo | None = None
    reputation_check: dict[str, Any] | None = None


class ListEntryCreateRequest(BaseModel):
    """Request schema for adding a domain or URL to allowlist/blocklist."""

    pattern: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="Domain name (e.g., 'example.com') or full HTTP/HTTPS URL.",
        examples=["example.com"],
    )
    reason: str | None = Field(default=None, max_length=500)
    added_by: str = Field(default="admin", min_length=1, max_length=100)

    @field_validator("pattern")
    @classmethod
    def check_valid_pattern(cls, value: str) -> str:
        """Validate and normalize domain/URL policy pattern."""
        return normalize_policy_pattern(value)


class AdminListCreateRequest(ListEntryCreateRequest):
    """Request schema for unified POST /admin/lists endpoint."""

    list_type: Literal["ALLOWLIST", "BLOCKLIST"]


class ListEntryResponse(BaseModel):
    """Response schema representing a row from the SQLite lists table."""

    id: int
    url_id: int | None = None
    pattern: str
    list_type: Literal["ALLOWLIST", "BLOCKLIST"]
    reason: str | None = None
    added_by: str
    created_at: str


class ListDeleteResponse(BaseModel):
    """Response schema for deleting a policy list entry."""

    deleted: bool
    id: int


class CacheStatsResponse(BaseModel):
    """Response schema for GET /cache/stats."""

    size: int
    max_size: int
    ttl_seconds: float
    hits: int
    misses: int
    evictions: int


class CacheClearResponse(BaseModel):
    """Response schema for DELETE /cache."""

    cleared_entries: int


class AdminLoginRequest(BaseModel):
    """Request schema for POST /admin/login."""

    admin_key: str = Field(..., min_length=1, max_length=512)


class AdminSessionResponse(BaseModel):
    """Response schema for admin session status."""

    authenticated: bool
    auth_method: Literal["cookie", "header"] | None = None


class HistoryItemResponse(BaseModel):
    """Single URL check entry from SQLite history."""

    id: int
    url: str
    domain: str
    verdict: Literal["SAFE", "PHISHING"]
    classification: str = "SAFE"
    confidence: float
    phishing_probability: float | None = None
    ml_verdict: Literal["SAFE", "PHISHING"] | None = None
    ml_probability: float | None = None
    policy_rule: str | None = None
    verdict_source: str
    is_suspicious: bool = False
    reasons: list[str] = Field(default_factory=list)
    checked_at: str


class AdminDiagnosticResponse(BaseModel):
    """Admin-only diagnostic view comparing raw ML prediction vs policy & network layers."""

    submitted_url: str
    normalized_url: str
    normalized_hostname: str
    network_scope: Literal["loopback", "private_ip", "public"]
    raw_ml_verdict: Literal["SAFE", "PHISHING"] | None = None
    raw_ml_probability: float | None = None
    raw_ml_classification: str | None = None
    final_verdict: Literal["SAFE", "PHISHING"]
    final_classification: Literal["SAFE", "SUSPICIOUS", "PHISHING", "LOCAL_NETWORK"]
    decision_source: str
    applied_rule: PolicyOverrideInfo | None = None
    reasons: list[str] = Field(default_factory=list)
    reputation_check: dict[str, Any] | None = None
    features: dict[str, float | int] = Field(default_factory=dict)


class PaginatedHistoryResponse(BaseModel):
    """Paginated URL history response."""

    items: list[HistoryItemResponse]
    total: int
    page: int
    page_size: int


class ReportCreateRequest(BaseModel):
    """Public/staff request schema for submitting a suspicious or safe URL report."""

    url: str = Field(..., min_length=1, max_length=2048)
    reported_label: Literal["SAFE", "PHISHING"] = "PHISHING"
    reporter_note: str | None = Field(default=None, max_length=1000)
    reporter_name: str | None = Field(default=None, max_length=120)

    @field_validator("url")
    @classmethod
    def check_valid_url(cls, value: str) -> str:
        return validate_and_normalize_url(value)


class ReportReviewRequest(BaseModel):
    """Admin request schema for updating report status and review notes."""

    status: Literal["PENDING", "REVIEWED", "RESOLVED", "REJECTED"]
    admin_notes: str | None = Field(default=None, max_length=1000)


class ReportResponse(BaseModel):
    """Report entry joined with URL and domain."""

    id: int
    url_id: int
    url: str
    domain: str
    reported_label: Literal["SAFE", "PHISHING"]
    reporter_note: str | None = None
    reporter_name: str | None = None
    status: Literal["PENDING", "REVIEWED", "RESOLVED", "REJECTED", "DISMISSED"]
    admin_notes: str | None = None
    reviewed_at: str | None = None
    created_at: str


class PaginatedReportsResponse(BaseModel):
    """Paginated staff/user reports response."""

    items: list[ReportResponse]
    total: int
    page: int
    page_size: int


class DashboardStatsResponse(BaseModel):
    """Overview metrics aggregated directly from SQLite."""

    total_urls_checked: int
    unique_urls_checked: int
    total_phishing: int
    total_safe: int
    total_suspicious: int
    total_reports: int
    pending_reports: int
    active_model_version: str | None = None
    recent_checks: list[HistoryItemResponse] = Field(default_factory=list)
    recent_reports: list[ReportResponse] = Field(default_factory=list)


class ModelVersionResponse(BaseModel):
    """Registered model version row from SQLite model_versions."""

    id: int
    version_name: str
    algorithm: str
    artifact_path: str
    accuracy: float | None = None
    precision_score: float | None = None
    recall_score: float | None = None
    f1_score: float | None = None
    is_active: int
    created_at: str


class ModelInfoResponse(BaseModel):
    """Actual active model metadata, evaluation metrics, and version history."""

    model_name: str
    version_name: str | None = None
    model_type: str | None = None
    trained_at_utc: str | None = None
    python_version: str | None = None
    scikit_learn_version: str | None = None
    dataset_size: int | None = None
    num_features: int
    feature_names: list[str] = Field(default_factory=list)
    accuracy: float | None = None
    precision: float | None = None
    recall: float | None = None
    f1_score: float | None = None
    confusion_matrix: dict[str, Any] | None = None
    feature_importances: dict[str, float] = Field(default_factory=dict)
    split_strategy: str | None = None
    limitations: list[str] = Field(default_factory=list)
    versions: list[ModelVersionResponse] = Field(default_factory=list)
