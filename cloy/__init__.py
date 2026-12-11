"""
CLOY — Clovin Security Python SDK

Provides programmatic access to the Clovin Security platform including
pipeline agent scans, extensions, VPN, proxy, webhooks, finding routes,
MCP servers, SIEM operations, LLM provider key management, and more.

Modules:
  CloyClient             — Pipeline API (scans, ingest, webhooks, metrics)
  AsyncCloyClient        — Async version of CloyClient
  AgentsClient           — Ad-hoc agent runs (/api/v1/agents/{name}/runs)
  SkillsClient           — Persona skill listing and content
  PersonasClient         — Agent persona discovery
  ExtensionsClient       — Extension Platform (sessions, browser commands, CLI bridge)
  VpnClient              — VPN & Network Access
  ProxyClient            — Traffic intercept (intercept, inspect, forward, block, replay)
  FindingRoutesClient    — Finding routing rules (Jira, Slack, PagerDuty, etc.)
  WebhooksClient         — Platform-level webhook subscriptions
  McpClient              — MCP server catalog and connections
  McpProtocolClient      — MCP JSON-RPC (/api/v1/mcp/message) with cloy_mcp_* tokens
  McpTokensClient        — MCP token CRUD and rotation
  McpSessionClient       — External coding agent session snapshots
  ApiKeysClient          — Platform API key management
  CollaborationClient    — Enterprise collaboration connectors
  SiemClient             — SIEM operations (Elasticsearch, Wazuh)
  LlmProvidersClient     — BYOK LLM provider key management
  EnterpriseInfraClient  — Enterprise infrastructure connectors

Usage:
  from cloy import CloyClient
  client = CloyClient(api_key="cloy_live_...")
  result = client.run_and_wait(persona="pentester", target="https://example.com")

Note:
  All POST requests include an Idempotency-Key header
  to prevent duplicate execution on network retry.
"""

from .client import CloyClient, AsyncCloyClient
from .agents import AgentsClient, AsyncAgentsClient, AgentRunHandle, AgentRunStatus
from .skills import SkillsClient, AsyncSkillsClient, SkillInfo
from .personas import PersonasClient, AsyncPersonasClient, PersonaInfo
from .providers import toAnthropicTools, toOpenAITools
from .extensions import ExtensionsClient
from .vpn import VpnClient
from .proxy import ProxyClient, ProxyConfig
from .finding_routes import FindingRoutesClient, FindingRoutesApiError
from .webhooks import WebhooksClient, WebhooksApiError
from .mcp import McpClient, McpApiError
from .mcp_protocol import McpProtocolClient
from .mcp_tokens import McpTokensClient
from .mcp_session import McpSessionClient
from .api_keys import ApiKeysClient
from .formatters import (
    PipelineRunResult,
    from_run_result,
    sort_by_severity,
    to_markdown,
    to_slack_blocks,
    to_jira_description,
    to_sarif,
    to_csv,
    to_html,
)
from .auth import (
    is_pipeline_api_key,
    is_mcp_token,
    is_extension_token,
    build_auth_headers,
    build_mcp_auth_headers,
    classify_credential,
    validate_api_key,
    validate_bearer_token,
    KeyProviderAuth,
)
from .constants import SDK_VERSION, SDK_NAME
from .redaction import redact_secrets
from .http_utils import set_sdk_warning_handler
from .exceptions import CloyAuthError, CloySdkWarning
from .client import request_timeout
from .middleware import (
    POLL_MS,
    MAX_POLLS,
    SECURITY_HEADERS,
    SECURITY_HEADERS_JIRA,
    RateLimiter,
    SecurityHeadersMiddleware,
    CorsMiddleware,
    RateLimitMiddleware,
    make_rate_limiter,
    validate_target,
    safe_err,
    retry,
    verify_cloy_webhook_signature,
    fastapi_validate_cloy_webhook,
    flask_security_headers,
    flask_cors_headers,
    flask_handle_options,
    flask_rate_limit,
    flask_validate_cloy_webhook,
)
from .collaboration import CollaborationClient, CollaborationApiError
from .siem import SiemClient, SiemApiError
from .llm_providers import LlmProvidersClient, LlmProvidersApiError
from .enterprise_infra import EnterpriseInfraClient, EnterpriseInfraApiError, CONNECTOR_CATEGORIES
from .rasp import RaspSensorClient, RaspRegisterRequest, build_dlp_rasp_event, RaspApiError
from .identity import IdentityAdminClient
from .platform_areas import PLATFORM_AREAS, PlatformArea, PlatformAreaClient, api_key_access_table
from .entitlements import (
    ENTITLEMENT_MODULES,
    normalize_entitlement_module,
    extract_missing_module,
    sanitize_entitlement_detail,
    format_missing_module_message,
    format_monitor_only_message,
    format_entitlement_http_error,
)
from .proxy_identity import (
    ProxyIdentityAuth,
    PROXY_IDENTITY_SCOPE,
    PROXY_IDENTITY_REQUEST_SCHEMA,
    build_proxy_identity_headers,
    merge_proxy_identity_headers,
)
from .dpop import (
    DpopKey,
    canonicalize_htu,
    create_dpop_proof,
)
from .exceptions import (
    CloyNotSupportedError,
    CloyApiError,
    PipelineLimitExceededError,
    SubscriptionRequiredError,
    InsufficientPermissionsError,
    ExtensionsApiError,
    VpnApiError,
    ProxyError,
)

__version__ = SDK_VERSION
__all__ = [
    # Core
    "CloyClient",
    "AsyncCloyClient",
    "AgentsClient",
    "AsyncAgentsClient",
    "AgentRunHandle",
    "AgentRunStatus",
    "SkillsClient",
    "AsyncSkillsClient",
    "SkillInfo",
    "PersonasClient",
    "AsyncPersonasClient",
    "PersonaInfo",
    "toAnthropicTools",
    "toOpenAITools",
    "ExtensionsClient",
    "VpnClient",
    "ProxyClient",
    "ProxyConfig",
    # Integrations
    "FindingRoutesClient",
    "WebhooksClient",
    "McpClient",
    "McpProtocolClient",
    "McpTokensClient",
    "McpSessionClient",
    "ApiKeysClient",
    # Formatters
    "PipelineRunResult",
    "from_run_result",
    "sort_by_severity",
    "to_markdown",
    "to_slack_blocks",
    "to_jira_description",
    "to_sarif",
    "to_csv",
    "to_html",
    # Auth
    "is_pipeline_api_key",
    "is_mcp_token",
    "is_extension_token",
    "build_auth_headers",
    "build_mcp_auth_headers",
    "classify_credential",
    "validate_api_key",
    "validate_bearer_token",
    "KeyProviderAuth",
    "SDK_NAME",
    "redact_secrets",
    "set_sdk_warning_handler",
    "CloyAuthError",
    "CloySdkWarning",
    "request_timeout",
    # Plugin HTTP middleware (Flask / FastAPI)
    "POLL_MS",
    "MAX_POLLS",
    "SECURITY_HEADERS",
    "SECURITY_HEADERS_JIRA",
    "RateLimiter",
    "SecurityHeadersMiddleware",
    "CorsMiddleware",
    "RateLimitMiddleware",
    "make_rate_limiter",
    "validate_target",
    "safe_err",
    "retry",
    "verify_cloy_webhook_signature",
    "fastapi_validate_cloy_webhook",
    "flask_security_headers",
    "flask_cors_headers",
    "flask_handle_options",
    "flask_rate_limit",
    "flask_validate_cloy_webhook",
    "CollaborationClient",
    "SiemClient",
    "LlmProvidersClient",
    "EnterpriseInfraClient",
    "CONNECTOR_CATEGORIES",
    "RaspSensorClient",
    "IdentityAdminClient",
    "PLATFORM_AREAS",
    "PlatformArea",
    "PlatformAreaClient",
    "api_key_access_table",
    "RaspRegisterRequest",
    "RaspApiError",
    "build_dlp_rasp_event",
    "ENTITLEMENT_MODULES",
    "normalize_entitlement_module",
    "extract_missing_module",
    "sanitize_entitlement_detail",
    "format_missing_module_message",
    "format_monitor_only_message",
    "format_entitlement_http_error",
    "PROXY_IDENTITY_SCOPE",
    "PROXY_IDENTITY_REQUEST_SCHEMA",
    "ProxyIdentityAuth",
"build_proxy_identity_headers",
    "merge_proxy_identity_headers",
    "DpopKey",
    "canonicalize_htu",
    "create_dpop_proof",
    "SDK_VERSION",
    # Errors
    "CloyApiError",
    "CloyNotSupportedError",
    "PipelineLimitExceededError",
    "SubscriptionRequiredError",
    "InsufficientPermissionsError",
    "ExtensionsApiError",
    "VpnApiError",
    "ProxyError",
    "FindingRoutesApiError",
    "WebhooksApiError",
    "McpApiError",
    "CollaborationApiError",
    "SiemApiError",
    "LlmProvidersApiError",
    "EnterpriseInfraApiError",
]
