"""
McpProtocolClient — MCP JSON-RPC Protocol Client

Provides a JSON-RPC 2.0 client for communicating with the Cloy MCP
protocol endpoint at ``POST /api/v1/mcp/message``. Uses ``cloy_mcp_*``
tokens from Organization Settings.

Usage:
    from cloy import McpProtocolClient
    client = McpProtocolClient(mcp_token="cloy_mcp_...")
    info = client.get_info()
    tools = client.list_tools()
    result = client.call_tool("my_tool", {"param": "value"})

Note:
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

import os
import secrets
import time
from typing import Any, Callable, Optional

import httpx

from .auth import build_mcp_auth_headers
from .exceptions import CloyApiError

DEFAULT_BASE_URL = "https://api.clovinsec.com"
DEFAULT_TIMEOUT = 30.0
MCP_PROTOCOL_VERSION = "2024-11-05"
SDK_VERSION = "2.0.0"

_RETRY_STATUSES = {429, 503, 502, 504}
_MAX_RETRIES = 3
_RETRY_BASE_DELAY = 1.0
_IDEMPOTENT_METHODS = {"POST", "PUT", "PATCH"}
BASE_PATH = "/api/v1/mcp"


class McpProtocolClient:
    """Sync MCP protocol client for JSON-RPC 2.0 over HTTP.

    Mirrors ``@cloy/sdk McpProtocolClient``. Communicates with MCP
    servers using the standard Model Context Protocol via the Cloy
    backend proxy.

    Usage:
        client = McpProtocolClient(mcp_token="cloy_mcp_...")
        tools = client.list_tools()

    Note:
        Requires a ``cloy_mcp_*`` token from Organization Settings → API & Pipeline → MCP.
        All POST requests include an Idempotency-Key header.
    """

    def __init__(
        self,
        mcp_token: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        on_request: Optional[Callable[[str, str, dict[str, str]], None]] = None,
        on_response: Optional[Callable[[str, str, int, float, str], None]] = None,
    ) -> None:
        """Initialize the McpProtocolClient.

        Args:
            mcp_token: MCP protocol token (``cloy_mcp_*``). Can also be set via
                the ``CLOY_MCP_TOKEN`` environment variable.
            base_url: Base URL for the Cloy API. Defaults to
                ``https://api.clovinsec.com``. Can also be set via
                ``CLOY_BASE_URL`` or legacy ``CLOY_API_URL``.
            timeout: HTTP request timeout in seconds (default 30.0).
            on_request: Optional callback ``(method, path, headers)`` called before
                each request.
            on_response: Optional callback ``(method, path, status, duration, request_id)``
                called after each response.

        Raises:
            ValueError: If mcp_token is missing or invalid (does not start with ``cloy_mcp_``).
        """
        resolved_token = mcp_token or os.environ.get("CLOY_MCP_TOKEN", "")
        if not resolved_token:
            raise ValueError(
                "MCP token is required. Set CLOY_MCP_TOKEN or pass mcp_token="
            )
        if not resolved_token.startswith("cloy_mcp_"):
            raise ValueError("Invalid MCP token: must start with cloy_mcp_")
        env_base = os.environ.get("CLOY_BASE_URL") or os.environ.get("CLOY_API_URL")
        self._token = resolved_token
        self._base = (base_url or env_base or DEFAULT_BASE_URL).rstrip("/")
        self._timeout = timeout
        self._on_request = on_request
        self._on_response = on_response
        self._request_id = 0
        self._last_request_id: str = ""
        self._http = httpx.Client(
            base_url=self._base,
            headers={
                **build_mcp_auth_headers(self._token),
                "User-Agent": f"cloy-sdk-python/{SDK_VERSION}",
            },
            timeout=self._timeout,
        )

    @property
    def last_request_id(self) -> str:
        """Request ID of the most recent API call."""
        return self._last_request_id

    def close(self) -> None:
        """Close the underlying httpx client and release resources."""
        self._http.close()

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        params: Optional[dict[str, str]] = None,
    ) -> Any:
        url = f"{BASE_PATH}{path}"
        req_id = secrets.token_urlsafe(16)
        extra_headers: dict[str, str] = {
            "X-Cloy-Request-Id": req_id,
            "Accept": "application/json",
        }
        self._last_request_id = req_id
        if method in _IDEMPOTENT_METHODS:
            extra_headers["Idempotency-Key"] = secrets.token_urlsafe(24)

        if self._on_request:
            self._on_request(method, path, extra_headers)
        start = time.monotonic()

        delay = _RETRY_BASE_DELAY
        last_exc: Exception = CloyApiError("No attempts made", 0)
        for attempt in range(_MAX_RETRIES + 1):
            try:
                resp = self._http.request(method, url, json=body, params=params, headers=extra_headers)
            except httpx.TimeoutException as e:
                raise CloyApiError(f"Request timed out: {e}", 0) from e
            except httpx.RequestError as e:
                raise CloyApiError(f"Network error: {e}", 0) from e

            if resp.status_code not in _RETRY_STATUSES:
                break

            if attempt == _MAX_RETRIES:
                last_exc = CloyApiError(f"Server error after {_MAX_RETRIES} retries", resp.status_code, {})
                break

            retry_after = resp.headers.get("Retry-After", "")
            try:
                delay = float(retry_after)
            except (ValueError, TypeError):
                delay = min(delay * 2, 60.0)
            time.sleep(delay)
        else:
            if self._on_response:
                self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)
            raise last_exc

        try:
            data = resp.json()
        except Exception:
            data = {}

        if self._on_response:
            self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)

        if resp.is_error:
            msg = data.get("detail") or data.get("message") or resp.reason_phrase
            raise CloyApiError(str(msg), resp.status_code, data)

        return data

    def get_info(self) -> dict[str, Any]:
        """Get MCP protocol server info.

        Returns:
            dict with server info including protocol version and capabilities.
        """
        return self._request("GET", "/info")

    def initialize(
        self,
        client_info: Optional[dict[str, str]] = None,
    ) -> dict[str, Any]:
        """Initialize an MCP session.

        Sends the ``initialize`` JSON-RPC method with protocol version
        and client capabilities.

        Args:
            client_info: Optional dict with ``name`` and ``version``.
                Defaults to ``{"name": "cloy-sdk-python", "version": SDK_VERSION}``.

        Returns:
            dict with server capabilities and protocol version.
        """
        return self.rpc(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": client_info or {"name": "cloy-sdk-python", "version": SDK_VERSION},
            },
        )

    def list_tools(self) -> dict[str, Any]:
        """List available tools from the connected MCP server.

        Returns:
            dict with list of tool definitions.
        """
        return self.rpc("tools/list", {})

    def call_tool(self, name: str, arguments: Optional[dict[str, Any]] = None) -> Any:
        """Call a tool on the MCP server.

        Args:
            name: Tool name to invoke.
            arguments: Optional arguments to pass to the tool.

        Returns:
            Tool execution result.
        """
        return self.rpc("tools/call", {"name": name, "arguments": arguments or {}})

    def list_resources(self) -> dict[str, Any]:
        """List MCP resources available for the token's scopes.

        Returns:
            dict with a ``resources`` list.

        Example:
            >>> resources = client.list_resources()["resources"]
        """
        return self.rpc("resources/list", {})

    def read_resource(self, uri: str, params: Optional[dict[str, Any]] = None) -> Any:
        """Read a single MCP resource by URI.

        Args:
            uri: Resource URI from :meth:`list_resources`.
            params: Optional extra parameters for the read request.

        Returns:
            Resource contents from the MCP server.

        Example:
            >>> content = client.read_resource("cloy://findings/latest")
        """
        payload: dict[str, Any] = {"uri": uri}
        if params:
            payload.update(params)
        return self.rpc("resources/read", payload)

    def stream_sse(
        self,
        on_event: Callable[[dict[str, Any]], None],
        *,
        max_seconds: float = 300.0,
    ) -> None:
        """Subscribe to the MCP SSE stream at ``GET /api/v1/mcp/sse``.

        Parses ``data: {...}`` SSE frames and invokes ``on_event`` for each.

        Args:
            on_event: Callback receiving parsed JSON event payloads.
            max_seconds: Maximum stream duration in seconds.

        Raises:
            CloyApiError: On connection failure or timeout.

        Example:
            >>> client.stream_sse(lambda evt: print(evt.get("type")))
        """
        import json as _json

        path = f"{BASE_PATH}/sse"
        start = time.monotonic()
        buffer = ""
        with self._http.stream(
            "GET",
            path,
            headers={"Accept": "text/event-stream"},
            timeout=max_seconds,
        ) as resp:
            if resp.status_code >= 400:
                raise CloyApiError(f"SSE connect failed: {resp.status_code}", resp.status_code, {})
            for chunk in resp.iter_text():
                if time.monotonic() - start > max_seconds:
                    raise CloyApiError(f"MCP SSE stream timed out after {max_seconds}s", 0)
                buffer += chunk
                while "\n\n" in buffer:
                    part, buffer = buffer.split("\n\n", 1)
                    for line in part.split("\n"):
                        if not line.startswith("data: "):
                            continue
                        payload = _json.loads(line[6:])
                        on_event(payload)

    def rpc(self, method: str, params: Optional[dict[str, Any]] = None) -> Any:
        """Send a JSON-RPC 2.0 request to the MCP endpoint.

        Constructs a properly formatted JSON-RPC 2.0 request, posts it to
        the MCP message endpoint, and unwraps the response.

        Args:
            method: JSON-RPC method name.
            params: Optional method parameters.

        Returns:
            The ``result`` field from the JSON-RPC response.

        Raises:
            CloyApiError: If the JSON-RPC response contains an error object.
        """
        self._request_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._request_id,
            "method": method,
            "params": params or {},
        }
        data = self._request("POST", "/message", body=payload)
        if data.get("error"):
            err = data["error"]
            msg = err.get("message") or str(err)
            raise CloyApiError.from_response(str(msg), 0, data)
        return data.get("result", data)
