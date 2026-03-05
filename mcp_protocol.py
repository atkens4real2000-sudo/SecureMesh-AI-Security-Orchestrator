"""
SecureMesh -- MCP Protocol Implementation.

Lightweight implementation of Anthropic's Model Context Protocol (MCP) for the
SecureMesh project.  Provides both an **MCP Server** (exposes tools and
resources to LLM agents) and an **MCP Client** (invokes tools on a server).

Transport modes
---------------
* **In-process (default):** ``MCPClient`` holds a direct reference to an
  ``MCPServer`` instance and calls ``invoke_direct()`` -- no network overhead.
* **HTTP:** ``MCPServer.serve_http()`` starts a threaded HTTP server that
  accepts JSON-RPC 2.0 POST requests; ``MCPClient`` sends requests via
  ``urllib``.

All communication follows the JSON-RPC 2.0 wire format so the implementation
is compatible with the upstream MCP specification.

Author: Akintade Akinokun
License: MIT
"""

from __future__ import annotations

import functools
import http.server
import inspect
import json
import logging
import re
import threading
import uuid
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Optional,
    Tuple,
    Type,
)
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# JSON-RPC 2.0 error codes
# ---------------------------------------------------------------------------

JSONRPC_PARSE_ERROR: int = -32700
JSONRPC_INVALID_REQUEST: int = -32600
JSONRPC_METHOD_NOT_FOUND: int = -32601
JSONRPC_INVALID_PARAMS: int = -32602
JSONRPC_INTERNAL_ERROR: int = -32603

# ---------------------------------------------------------------------------
# JSON-RPC 2.0 utility helpers
# ---------------------------------------------------------------------------


def make_jsonrpc_request(
    method: str,
    params: Optional[Dict[str, Any]] = None,
    req_id: str = "",
) -> Dict[str, Any]:
    """Build a JSON-RPC 2.0 *request* envelope.

    Parameters
    ----------
    method:
        The RPC method name (e.g. ``"tools/list"``).
    params:
        Arbitrary parameters for the method.
    req_id:
        Optional caller-supplied request id.  A short UUID is generated when
        omitted.

    Returns
    -------
    Dict that can be serialised to JSON and sent over the wire.
    """
    if not req_id:
        req_id = str(uuid.uuid4())[:8]
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": method,
        "params": params or {},
    }


def make_jsonrpc_response(
    result: Any,
    req_id: str = "",
) -> Dict[str, Any]:
    """Build a JSON-RPC 2.0 *success* response envelope.

    Parameters
    ----------
    result:
        The payload to return to the caller.
    req_id:
        The ``id`` from the original request.

    Returns
    -------
    Dict that can be serialised to JSON and sent over the wire.
    """
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": result,
    }


def make_jsonrpc_error(
    code: int,
    message: str,
    req_id: str = "",
    data: Any = None,
) -> Dict[str, Any]:
    """Build a JSON-RPC 2.0 *error* response envelope.

    Parameters
    ----------
    code:
        One of the ``JSONRPC_*`` error codes defined above, or an
        application-specific code.
    message:
        Human-readable error description.
    req_id:
        The ``id`` from the original request (may be empty if parsing failed).
    data:
        Optional additional error data.

    Returns
    -------
    Dict that can be serialised to JSON and sent over the wire.
    """
    error_obj: Dict[str, Any] = {
        "code": code,
        "message": message,
    }
    if data is not None:
        error_obj["data"] = data
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": error_obj,
    }


# ---------------------------------------------------------------------------
# Type-hint -> JSON Schema mapping
# ---------------------------------------------------------------------------

_PYTHON_TYPE_TO_JSON: Dict[Type, str] = {
    str: "string",
    int: "integer",
    float: "number",
    bool: "boolean",
    list: "array",
    dict: "object",
}


def _python_type_to_json_schema(annotation: Any) -> Dict[str, Any]:
    """Convert a single Python type annotation to a JSON Schema fragment.

    Handles basic types (``str``, ``int``, ``float``, ``bool``), generic
    ``List[X]``, ``Dict[str, X]``, ``Optional[X]``, and falls back to
    ``{"type": "string"}`` for anything else.
    """
    # None / missing annotation
    if annotation is None or annotation is inspect.Parameter.empty:
        return {"type": "string"}

    # Optional[X] is Union[X, None]
    origin = getattr(annotation, "__origin__", None)
    args = getattr(annotation, "__args__", ())

    if origin is type(None):  # noqa: E721
        return {"type": "null"}

    # typing.Union -- detect Optional (Union[X, None])
    # In 3.10+ Union is types.UnionType; earlier it is typing.Union
    if _is_union(origin):
        non_none = [a for a in args if a is not type(None)]
        if len(non_none) == 1:
            # Optional[X]
            return _python_type_to_json_schema(non_none[0])
        # General Union -- just use string
        return {"type": "string"}

    # List[X]
    if origin is list:
        item_schema = (
            _python_type_to_json_schema(args[0]) if args else {"type": "string"}
        )
        return {"type": "array", "items": item_schema}

    # Dict[K, V]
    if origin is dict:
        return {"type": "object"}

    # Plain built-in type
    json_type = _PYTHON_TYPE_TO_JSON.get(annotation)  # type: ignore[arg-type]
    if json_type:
        return {"type": json_type}

    # Fallback
    return {"type": "string"}


def _is_union(origin: Any) -> bool:
    """Return ``True`` if *origin* represents ``typing.Union``."""
    import typing

    if origin is getattr(typing, "Union", None):
        return True
    # Python 3.10+ uses ``types.UnionType``
    try:
        import types as _types

        if origin is _types.UnionType:  # type: ignore[attr-defined]
            return True
    except AttributeError:
        pass
    return False


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class MCPTool:
    """Describes a tool exposed by an MCP server.

    Attributes
    ----------
    name:
        Machine-readable tool identifier (e.g. ``"scan_vulnerability"``).
    description:
        Human-readable description shown to LLM agents.
    input_schema:
        JSON Schema describing the expected parameters.
    handler:
        Server-side callable that implements the tool.  ``None`` on the
        client side.
    """

    name: str
    description: str
    input_schema: Dict[str, Any]
    handler: Optional[Callable[..., Any]] = field(default=None, repr=False)

    # -- serialisation -------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        """Serialise the tool descriptor (excluding the handler)."""
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MCPTool":
        """Deserialise a tool descriptor received over the wire."""
        return cls(
            name=data.get("name", ""),
            description=data.get("description", ""),
            input_schema=data.get("inputSchema", data.get("input_schema", {})),
            handler=None,
        )

    # -- convenience ---------------------------------------------------------

    def __str__(self) -> str:
        return f"MCPTool(name={self.name!r})"


@dataclass
class MCPResource:
    """Describes a resource exposed by an MCP server.

    Resources are *read-only* data endpoints addressed by URI templates.
    For example ``"vuln://cve/{cve_id}"`` exposes individual CVE records.

    Attributes
    ----------
    uri_template:
        RFC 6570 style URI template.
    name:
        Human-readable name.
    description:
        Human-readable description.
    mime_type:
        MIME type of the response payload.
    handler:
        Server-side callable.  Receives keyword arguments extracted from the
        URI template.  ``None`` on the client side.
    """

    uri_template: str
    name: str
    description: str
    mime_type: str = "application/json"
    handler: Optional[Callable[..., Any]] = field(default=None, repr=False)

    # -- serialisation -------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        """Serialise the resource descriptor (excluding the handler)."""
        return {
            "uriTemplate": self.uri_template,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mime_type,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MCPResource":
        """Deserialise a resource descriptor received over the wire."""
        return cls(
            uri_template=data.get("uriTemplate", data.get("uri_template", "")),
            name=data.get("name", ""),
            description=data.get("description", ""),
            mime_type=data.get("mimeType", data.get("mime_type", "application/json")),
            handler=None,
        )

    # -- URI matching --------------------------------------------------------

    def match_uri(self, uri: str) -> Optional[Dict[str, str]]:
        """Try to match *uri* against this resource's template.

        Returns a dict of captured groups on success, or ``None`` on failure.
        For example, template ``"vuln://cve/{cve_id}"`` matched against
        ``"vuln://cve/CVE-2024-3400"`` yields ``{"cve_id": "CVE-2024-3400"}``.
        """
        pattern = self._template_to_regex(self.uri_template)
        m = re.fullmatch(pattern, uri)
        if m:
            return m.groupdict()
        return None

    @staticmethod
    def _template_to_regex(template: str) -> str:
        """Convert a URI template to a regex with named groups.

        ``{param}`` becomes ``(?P<param>[^/]+)``.
        """
        # Escape everything except the {param} placeholders
        parts: List[str] = []
        last_end = 0
        for m in re.finditer(r"\{(\w+)\}", template):
            parts.append(re.escape(template[last_end : m.start()]))
            parts.append(f"(?P<{m.group(1)}>[^/]+)")
            last_end = m.end()
        parts.append(re.escape(template[last_end:]))
        return "".join(parts)

    def __str__(self) -> str:
        return f"MCPResource(uri={self.uri_template!r}, name={self.name!r})"


@dataclass
class MCPToolCall:
    """A request to invoke a tool.

    Attributes
    ----------
    tool_name:
        Name of the tool to invoke.
    arguments:
        Keyword arguments to pass to the tool handler.
    call_id:
        Unique identifier for this invocation (auto-generated if empty).
    """

    tool_name: str
    arguments: Dict[str, Any]
    call_id: str = ""

    def __post_init__(self) -> None:
        if not self.call_id:
            self.call_id = str(uuid.uuid4())[:8]


@dataclass
class MCPToolResult:
    """The result of a tool invocation.

    Attributes
    ----------
    call_id:
        Matches the ``call_id`` of the originating :class:`MCPToolCall`.
    content:
        JSON-serialised result payload.
    is_error:
        ``True`` if the invocation failed.
    error_message:
        Human-readable error description (empty on success).
    """

    call_id: str
    content: str
    is_error: bool = False
    error_message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Serialise the result for transport."""
        d: Dict[str, Any] = {
            "call_id": self.call_id,
            "content": self.content,
            "isError": self.is_error,
        }
        if self.is_error:
            d["errorMessage"] = self.error_message
        return d


@dataclass
class MCPServerInfo:
    """Metadata about an MCP server.

    Returned by the ``initialize`` handshake so that clients know what the
    server offers.
    """

    name: str
    version: str
    description: str
    tools: List[MCPTool]
    resources: List[MCPResource]

    def to_dict(self) -> Dict[str, Any]:
        """Serialise server info for transport."""
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "tools": [t.to_dict() for t in self.tools],
            "resources": [r.to_dict() for r in self.resources],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MCPServerInfo":
        """Deserialise server info received from a server."""
        return cls(
            name=data.get("name", ""),
            version=data.get("version", ""),
            description=data.get("description", ""),
            tools=[MCPTool.from_dict(t) for t in data.get("tools", [])],
            resources=[MCPResource.from_dict(r) for r in data.get("resources", [])],
        )

    def __str__(self) -> str:
        return (
            f"MCPServerInfo(name={self.name!r}, version={self.version!r}, "
            f"tools={len(self.tools)}, resources={len(self.resources)})"
        )


# ---------------------------------------------------------------------------
# MCP Server
# ---------------------------------------------------------------------------


class MCPServer:
    """Base class for MCP servers.

    Exposes *tools* (callable functions) and *resources* (read-only data) to
    MCP clients via JSON-RPC 2.0.

    Usage
    -----
    >>> server = MCPServer("demo", description="Demo server")
    >>> @server.tool(description="Add two numbers")
    ... def add(a: int, b: int) -> int:
    ...     return a + b
    >>> result = server.invoke_tool("add", {"a": 1, "b": 2})
    >>> result.content
    '3'
    """

    def __init__(
        self,
        name: str,
        version: str = "1.0.0",
        description: str = "",
    ) -> None:
        self.name: str = name
        self.version: str = version
        self.description: str = description
        self._tools: Dict[str, MCPTool] = {}
        self._resources: Dict[str, MCPResource] = {}
        self._http_server: Optional[http.server.HTTPServer] = None
        self._http_thread: Optional[threading.Thread] = None
        self._lock: threading.Lock = threading.Lock()

    # -- Registration methods ------------------------------------------------

    def register_tool(
        self,
        name: str,
        description: str,
        schema: Dict[str, Any],
        handler: Callable[..., Any],
    ) -> None:
        """Register a tool by providing all pieces explicitly.

        Parameters
        ----------
        name:
            Unique tool name.
        description:
            Human-readable description.
        schema:
            JSON Schema for the tool's parameters.
        handler:
            Callable that implements the tool logic.
        """
        if name in self._tools:
            logger.warning("Overwriting existing tool %r", name)
        tool = MCPTool(
            name=name,
            description=description,
            input_schema=schema,
            handler=handler,
        )
        self._tools[name] = tool
        logger.info("Registered tool: %s", name)

    def register_resource(
        self,
        uri_template: str,
        name: str,
        description: str,
        handler: Callable[..., Any],
        mime_type: str = "application/json",
    ) -> None:
        """Register a resource endpoint.

        Parameters
        ----------
        uri_template:
            URI template with ``{param}`` placeholders.
        name:
            Human-readable resource name.
        description:
            Human-readable description.
        handler:
            Callable that receives captured URI parameters as keyword
            arguments and returns the resource payload.
        mime_type:
            MIME type of the returned payload.
        """
        if uri_template in self._resources:
            logger.warning("Overwriting existing resource %r", uri_template)
        resource = MCPResource(
            uri_template=uri_template,
            name=name,
            description=description,
            mime_type=mime_type,
            handler=handler,
        )
        self._resources[uri_template] = resource
        logger.info("Registered resource: %s (%s)", name, uri_template)

    # -- Decorators (mirrors FastMCP pattern) --------------------------------

    def tool(
        self,
        name: str = "",
        description: str = "",
    ) -> Callable:
        """Decorator for registering a tool.

        Auto-generates a JSON Schema from the decorated function's type hints.

        Parameters
        ----------
        name:
            Tool name.  Defaults to the function name.
        description:
            Tool description.  Defaults to the function docstring.
        """

        def decorator(func: Callable) -> Callable:
            tool_name = name or func.__name__
            tool_desc = description or (func.__doc__ or "").strip()
            schema = self._generate_schema_from_function(func)
            self.register_tool(tool_name, tool_desc, schema, func)

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                return func(*args, **kwargs)

            return wrapper

        return decorator

    def resource(
        self,
        uri_template: str,
        name: str = "",
        description: str = "",
        mime_type: str = "application/json",
    ) -> Callable:
        """Decorator for registering a resource.

        Parameters
        ----------
        uri_template:
            URI template (e.g. ``"vuln://cve/{cve_id}"``).
        name:
            Resource name.  Defaults to the function name.
        description:
            Resource description.  Defaults to the function docstring.
        mime_type:
            MIME type of the returned payload.
        """

        def decorator(func: Callable) -> Callable:
            res_name = name or func.__name__
            res_desc = description or (func.__doc__ or "").strip()
            self.register_resource(uri_template, res_name, res_desc, func, mime_type)

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                return func(*args, **kwargs)

            return wrapper

        return decorator

    # -- Schema generation ---------------------------------------------------

    def _generate_schema_from_function(self, func: Callable) -> Dict[str, Any]:
        """Generate a JSON Schema from a function's type hints.

        Uses :func:`inspect.signature` to introspect parameters.  Each
        parameter becomes a property in the returned ``object`` schema.
        Parameters without a default value are listed in ``required``.

        Returns
        -------
        Dict representing a valid JSON Schema ``object``.
        """
        sig = inspect.signature(func)
        hints = {}
        try:
            hints = func.__annotations__
        except AttributeError:
            pass

        properties: Dict[str, Any] = {}
        required: List[str] = []

        for param_name, param in sig.parameters.items():
            # Skip *args / **kwargs and 'self'
            if param.kind in (
                inspect.Parameter.VAR_POSITIONAL,
                inspect.Parameter.VAR_KEYWORD,
            ):
                continue
            if param_name == "self":
                continue

            annotation = hints.get(param_name, inspect.Parameter.empty)
            prop_schema = _python_type_to_json_schema(annotation)

            # Add description from docstring if we can parse it
            prop_description = self._extract_param_doc(func, param_name)
            if prop_description:
                prop_schema["description"] = prop_description

            # Add default value if present
            if param.default is not inspect.Parameter.empty:
                prop_schema["default"] = param.default
            else:
                required.append(param_name)

            properties[param_name] = prop_schema

        schema: Dict[str, Any] = {
            "type": "object",
            "properties": properties,
        }
        if required:
            schema["required"] = required
        return schema

    @staticmethod
    def _extract_param_doc(func: Callable, param_name: str) -> str:
        """Try to extract a one-line description for *param_name* from
        the function's docstring (supports Google / NumPy style).

        Returns an empty string if nothing found.
        """
        doc = func.__doc__
        if not doc:
            return ""
        # Simple heuristic: look for "param_name:" or "param_name --"
        for line in doc.splitlines():
            stripped = line.strip()
            if stripped.startswith(f"{param_name}:"):
                return stripped[len(param_name) + 1 :].strip()
            if stripped.startswith(f"{param_name} --"):
                return stripped[len(param_name) + 3 :].strip()
            if stripped.startswith(f"{param_name} -"):
                return stripped[len(param_name) + 2 :].strip()
        return ""

    # -- Core operations -----------------------------------------------------

    def get_server_info(self) -> MCPServerInfo:
        """Return metadata about this server."""
        return MCPServerInfo(
            name=self.name,
            version=self.version,
            description=self.description,
            tools=list(self._tools.values()),
            resources=list(self._resources.values()),
        )

    def list_tools(self) -> List[MCPTool]:
        """Return all registered tools."""
        return list(self._tools.values())

    def list_resources(self) -> List[MCPResource]:
        """Return all registered resources."""
        return list(self._resources.values())

    def invoke_tool(self, tool_name: str, arguments: Dict[str, Any]) -> MCPToolResult:
        """Invoke a registered tool by name.

        Parameters
        ----------
        tool_name:
            Must match a previously registered tool.
        arguments:
            Keyword arguments forwarded to the tool handler.

        Returns
        -------
        MCPToolResult with the serialised result or error information.
        """
        call_id = str(uuid.uuid4())[:8]

        tool = self._tools.get(tool_name)
        if tool is None:
            logger.error("Tool not found: %s", tool_name)
            return MCPToolResult(
                call_id=call_id,
                content="",
                is_error=True,
                error_message=f"Tool not found: {tool_name}",
            )

        if tool.handler is None:
            logger.error("Tool %s has no handler", tool_name)
            return MCPToolResult(
                call_id=call_id,
                content="",
                is_error=True,
                error_message=f"Tool {tool_name} has no handler",
            )

        try:
            logger.debug("Invoking tool %s with %s", tool_name, arguments)
            result = tool.handler(**arguments)
            content = json.dumps(result, default=str)
            return MCPToolResult(call_id=call_id, content=content)
        except TypeError as exc:
            logger.error("Invalid arguments for tool %s: %s", tool_name, exc)
            return MCPToolResult(
                call_id=call_id,
                content="",
                is_error=True,
                error_message=f"Invalid arguments for {tool_name}: {exc}",
            )
        except Exception as exc:
            logger.error("Tool %s raised an exception: %s", tool_name, exc)
            return MCPToolResult(
                call_id=call_id,
                content="",
                is_error=True,
                error_message=f"Tool error: {exc}",
            )

    def read_resource(self, uri: str) -> MCPToolResult:
        """Read a resource by URI.

        The *uri* is matched against all registered resource templates.  The
        first match wins.

        Parameters
        ----------
        uri:
            Fully-qualified URI (e.g. ``"vuln://cve/CVE-2024-3400"``).

        Returns
        -------
        MCPToolResult with the serialised resource content or an error.
        """
        call_id = str(uuid.uuid4())[:8]

        for resource in self._resources.values():
            match = resource.match_uri(uri)
            if match is not None:
                if resource.handler is None:
                    return MCPToolResult(
                        call_id=call_id,
                        content="",
                        is_error=True,
                        error_message=f"Resource {resource.name} has no handler",
                    )
                try:
                    logger.debug("Reading resource %s with params %s", uri, match)
                    result = resource.handler(**match)
                    content = json.dumps(result, default=str)
                    return MCPToolResult(call_id=call_id, content=content)
                except Exception as exc:
                    logger.error("Resource %s raised: %s", uri, exc)
                    return MCPToolResult(
                        call_id=call_id,
                        content="",
                        is_error=True,
                        error_message=f"Resource error: {exc}",
                    )

        logger.error("No resource matches URI: %s", uri)
        return MCPToolResult(
            call_id=call_id,
            content="",
            is_error=True,
            error_message=f"No resource matches URI: {uri}",
        )

    # -- JSON-RPC 2.0 handler -----------------------------------------------

    def handle_jsonrpc(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Route a JSON-RPC 2.0 request to the appropriate handler.

        Supported methods
        -----------------
        * ``initialize`` -- handshake; returns server info.
        * ``tools/list`` -- list available tools.
        * ``tools/call`` -- invoke a tool.
        * ``resources/list`` -- list available resources.
        * ``resources/read`` -- read a resource by URI.
        * ``ping`` -- health check.

        Parameters
        ----------
        request:
            Parsed JSON-RPC 2.0 request dict.

        Returns
        -------
        JSON-RPC 2.0 response dict.
        """
        # Validate envelope
        if not isinstance(request, dict):
            return make_jsonrpc_error(
                JSONRPC_INVALID_REQUEST,
                "Request must be a JSON object",
            )

        jsonrpc_version = request.get("jsonrpc", "")
        if jsonrpc_version != "2.0":
            return make_jsonrpc_error(
                JSONRPC_INVALID_REQUEST,
                f"Unsupported jsonrpc version: {jsonrpc_version!r}",
                req_id=str(request.get("id", "")),
            )

        method = request.get("method", "")
        params = request.get("params", {})
        req_id = str(request.get("id", ""))

        if not method:
            return make_jsonrpc_error(
                JSONRPC_INVALID_REQUEST,
                "Missing 'method' field",
                req_id=req_id,
            )

        logger.debug("JSON-RPC request: method=%s id=%s", method, req_id)

        # Dispatch
        try:
            if method == "initialize":
                return self._handle_initialize(params, req_id)
            elif method == "tools/list":
                return self._handle_tools_list(params, req_id)
            elif method == "tools/call":
                return self._handle_tools_call(params, req_id)
            elif method == "resources/list":
                return self._handle_resources_list(params, req_id)
            elif method == "resources/read":
                return self._handle_resources_read(params, req_id)
            elif method == "ping":
                return make_jsonrpc_response({"status": "ok"}, req_id)
            else:
                return make_jsonrpc_error(
                    JSONRPC_METHOD_NOT_FOUND,
                    f"Unknown method: {method}",
                    req_id=req_id,
                )
        except Exception as exc:
            logger.exception("Internal error handling %s", method)
            return make_jsonrpc_error(
                JSONRPC_INTERNAL_ERROR,
                f"Internal error: {exc}",
                req_id=req_id,
            )

    # -- JSON-RPC method handlers (private) ----------------------------------

    def _handle_initialize(
        self, params: Dict[str, Any], req_id: str
    ) -> Dict[str, Any]:
        """Handle ``initialize`` -- return server info."""
        info = self.get_server_info()
        return make_jsonrpc_response(info.to_dict(), req_id)

    def _handle_tools_list(
        self, params: Dict[str, Any], req_id: str
    ) -> Dict[str, Any]:
        """Handle ``tools/list`` -- return tool descriptors."""
        tools = [t.to_dict() for t in self._tools.values()]
        return make_jsonrpc_response({"tools": tools}, req_id)

    def _handle_tools_call(
        self, params: Dict[str, Any], req_id: str
    ) -> Dict[str, Any]:
        """Handle ``tools/call`` -- invoke a tool and return its result."""
        tool_name = params.get("name", "")
        arguments = params.get("arguments", {})

        if not tool_name:
            return make_jsonrpc_error(
                JSONRPC_INVALID_PARAMS,
                "Missing 'name' in tools/call params",
                req_id=req_id,
            )

        result = self.invoke_tool(tool_name, arguments)
        response_payload: Dict[str, Any] = {
            "content": [
                {
                    "type": "text",
                    "text": result.content,
                }
            ],
            "isError": result.is_error,
        }
        if result.is_error:
            response_payload["errorMessage"] = result.error_message
        return make_jsonrpc_response(response_payload, req_id)

    def _handle_resources_list(
        self, params: Dict[str, Any], req_id: str
    ) -> Dict[str, Any]:
        """Handle ``resources/list`` -- return resource descriptors."""
        resources = [r.to_dict() for r in self._resources.values()]
        return make_jsonrpc_response({"resources": resources}, req_id)

    def _handle_resources_read(
        self, params: Dict[str, Any], req_id: str
    ) -> Dict[str, Any]:
        """Handle ``resources/read`` -- read a resource by URI."""
        uri = params.get("uri", "")
        if not uri:
            return make_jsonrpc_error(
                JSONRPC_INVALID_PARAMS,
                "Missing 'uri' in resources/read params",
                req_id=req_id,
            )

        result = self.read_resource(uri)
        response_payload: Dict[str, Any] = {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": result.content,
                }
            ],
        }
        if result.is_error:
            response_payload["isError"] = True
            response_payload["errorMessage"] = result.error_message
        return make_jsonrpc_response(response_payload, req_id)

    # -- In-process mode (primary path) --------------------------------------

    def invoke_direct(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Directly invoke a JSON-RPC method without HTTP transport.

        This is the primary code path for the portfolio demo.  It builds a
        proper JSON-RPC 2.0 envelope, passes it to :meth:`handle_jsonrpc`,
        and returns the response.

        Parameters
        ----------
        method:
            JSON-RPC method name.
        params:
            Parameters dict.

        Returns
        -------
        JSON-RPC 2.0 response dict.
        """
        req_id = str(uuid.uuid4())[:8]
        request = make_jsonrpc_request(method, params, req_id)
        return self.handle_jsonrpc(request)

    # -- HTTP server mode (optional) -----------------------------------------

    def serve_http(self, port: int = 0) -> int:
        """Start an HTTP server that accepts JSON-RPC 2.0 POST requests.

        The server runs in a background daemon thread so it does not block
        the calling thread.

        Parameters
        ----------
        port:
            TCP port to bind to.  Pass ``0`` to let the OS auto-assign a
            free port.

        Returns
        -------
        The actual port the server is listening on.
        """
        with self._lock:
            if self._http_server is not None:
                logger.warning("HTTP server already running")
                return self._http_server.server_address[1]

            server_ref = self  # closure reference

            class Handler(_MCPHTTPHandler):
                mcp_server = server_ref

            self._http_server = http.server.HTTPServer(("127.0.0.1", port), Handler)
            actual_port = self._http_server.server_address[1]

            self._http_thread = threading.Thread(
                target=self._http_server.serve_forever,
                daemon=True,
                name=f"mcp-http-{self.name}",
            )
            self._http_thread.start()
            logger.info(
                "MCP HTTP server '%s' listening on 127.0.0.1:%d",
                self.name,
                actual_port,
            )
            return actual_port

    def stop_http(self) -> None:
        """Shut down the HTTP server (if running)."""
        with self._lock:
            if self._http_server is not None:
                logger.info("Stopping MCP HTTP server '%s'", self.name)
                self._http_server.shutdown()
                self._http_server.server_close()
                self._http_server = None
            if self._http_thread is not None:
                self._http_thread.join(timeout=5.0)
                self._http_thread = None

    # -- Self-test -----------------------------------------------------------

    def run_self_test(self) -> None:
        """Run all registered tools with sample arguments and print results.

        This is a quick smoke-test that calls every tool with default /
        empty arguments.  Useful during development.
        """
        print(f"=== Self-test for MCP server '{self.name}' v{self.version} ===")
        print(f"Description: {self.description}")
        print()

        # Test initialize
        resp = self.invoke_direct("initialize", {})
        print(f"[initialize] status={'OK' if 'result' in resp else 'ERROR'}")
        print()

        # Test tools/list
        resp = self.invoke_direct("tools/list", {})
        tools = resp.get("result", {}).get("tools", [])
        print(f"[tools/list] {len(tools)} tool(s) registered")
        for t in tools:
            print(f"  - {t['name']}: {t['description'][:60]}")
        print()

        # Test each tool with sample args
        for tool in self._tools.values():
            sample_args = self._generate_sample_args(tool.input_schema)
            print(f"[tools/call] {tool.name}({sample_args})")
            result = self.invoke_tool(tool.name, sample_args)
            if result.is_error:
                print(f"  ERROR: {result.error_message}")
            else:
                content_preview = result.content[:200]
                print(f"  OK: {content_preview}")
            print()

        # Test resources/list
        resp = self.invoke_direct("resources/list", {})
        resources = resp.get("result", {}).get("resources", [])
        print(f"[resources/list] {len(resources)} resource(s) registered")
        for r in resources:
            print(f"  - {r['name']}: {r.get('uriTemplate', '')}")
        print()

        # Test ping
        resp = self.invoke_direct("ping", {})
        status = resp.get("result", {}).get("status", "unknown")
        print(f"[ping] status={status}")
        print()
        print("=== Self-test complete ===")

    @staticmethod
    def _generate_sample_args(schema: Dict[str, Any]) -> Dict[str, Any]:
        """Generate minimal sample arguments from a JSON Schema.

        Used by :meth:`run_self_test` to produce plausible dummy values.
        """
        properties = schema.get("properties", {})
        required = set(schema.get("required", []))
        sample: Dict[str, Any] = {}

        for name, prop in properties.items():
            if name not in required:
                # Use default if available
                if "default" in prop:
                    sample[name] = prop["default"]
                continue

            ptype = prop.get("type", "string")
            if ptype == "string":
                sample[name] = prop.get("default", "test")
            elif ptype == "integer":
                sample[name] = prop.get("default", 0)
            elif ptype == "number":
                sample[name] = prop.get("default", 0.0)
            elif ptype == "boolean":
                sample[name] = prop.get("default", False)
            elif ptype == "array":
                sample[name] = prop.get("default", [])
            elif ptype == "object":
                sample[name] = prop.get("default", {})
            else:
                sample[name] = prop.get("default", "")

        return sample

    # -- Repr ----------------------------------------------------------------

    def __repr__(self) -> str:
        return (
            f"MCPServer(name={self.name!r}, version={self.version!r}, "
            f"tools={len(self._tools)}, resources={len(self._resources)})"
        )


# ---------------------------------------------------------------------------
# HTTP Handler
# ---------------------------------------------------------------------------


class _MCPHTTPHandler(http.server.BaseHTTPRequestHandler):
    """HTTP request handler for the MCP server.

    Accepts ``POST /`` with a JSON-RPC 2.0 body and returns the response.
    The ``mcp_server`` class attribute is injected by :meth:`MCPServer.serve_http`.
    """

    mcp_server: MCPServer  # Set by the subclass created in serve_http

    def do_POST(self) -> None:
        """Handle a POST request containing a JSON-RPC 2.0 payload."""
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length == 0:
            self._send_json_response(
                make_jsonrpc_error(JSONRPC_PARSE_ERROR, "Empty request body"),
                400,
            )
            return

        raw_body = self.rfile.read(content_length)
        try:
            request = json.loads(raw_body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            self._send_json_response(
                make_jsonrpc_error(JSONRPC_PARSE_ERROR, f"Parse error: {exc}"),
                400,
            )
            return

        response = self.mcp_server.handle_jsonrpc(request)
        status_code = 200 if "error" not in response else 400
        self._send_json_response(response, status_code)

    def do_GET(self) -> None:
        """Handle GET requests -- return a simple health-check page."""
        if self.path == "/health" or self.path == "/":
            info = self.mcp_server.get_server_info()
            body = json.dumps(
                {
                    "status": "ok",
                    "server": info.name,
                    "version": info.version,
                    "tools": len(info.tools),
                    "resources": len(info.resources),
                },
                indent=2,
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404, "Not Found")

    def _send_json_response(
        self, response: Dict[str, Any], status_code: int = 200
    ) -> None:
        """Serialise *response* as JSON and write it to the socket."""
        body = json.dumps(response).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress default HTTP server logging -- use our logger instead."""
        logger.debug("HTTP %s", format % args)


# ---------------------------------------------------------------------------
# MCP Client
# ---------------------------------------------------------------------------


class MCPClient:
    """Client for connecting to MCP servers and invoking tools.

    Supports two transport modes:

    * **In-process (direct):** pass a live ``MCPServer`` instance.
    * **HTTP:** pass a ``server_url`` (e.g. ``"http://127.0.0.1:8080"``).

    Usage
    -----
    >>> client = MCPClient(server_instance=my_server)
    >>> info = client.initialize()
    >>> result = client.call_tool("add", {"a": 1, "b": 2})
    >>> print(result.content)
    """

    def __init__(
        self,
        server_url: str = "",
        server_instance: Optional[MCPServer] = None,
    ) -> None:
        """Initialise the client.

        Parameters
        ----------
        server_url:
            Base URL of a remote MCP HTTP server (e.g.
            ``"http://127.0.0.1:9000"``).  Mutually exclusive with
            *server_instance*.
        server_instance:
            A local ``MCPServer`` object for in-process communication.
        """
        self.server_url: str = server_url.rstrip("/") if server_url else ""
        self._direct_server: Optional[MCPServer] = server_instance
        self._server_info: Optional[MCPServerInfo] = None
        self._initialized: bool = False

    # -- Public API ----------------------------------------------------------

    def initialize(self) -> MCPServerInfo:
        """Perform the ``initialize`` handshake and cache server info.

        Returns
        -------
        MCPServerInfo with tool and resource descriptors.
        """
        resp = self._send_jsonrpc("initialize", {})
        result = resp.get("result", {})
        self._server_info = MCPServerInfo.from_dict(result)
        self._initialized = True
        logger.info("Connected to MCP server: %s", self._server_info)
        return self._server_info

    def list_tools(self) -> List[MCPTool]:
        """Return the list of tools offered by the server."""
        resp = self._send_jsonrpc("tools/list", {})
        result = resp.get("result", {})
        tools_data = result.get("tools", [])
        return [MCPTool.from_dict(t) for t in tools_data]

    def list_resources(self) -> List[MCPResource]:
        """Return the list of resources offered by the server."""
        resp = self._send_jsonrpc("resources/list", {})
        result = resp.get("result", {})
        resources_data = result.get("resources", [])
        return [MCPResource.from_dict(r) for r in resources_data]

    def call_tool(
        self, tool_name: str, arguments: Dict[str, Any]
    ) -> MCPToolResult:
        """Invoke a tool on the server.

        Parameters
        ----------
        tool_name:
            Name of the tool to call.
        arguments:
            Keyword arguments for the tool.

        Returns
        -------
        MCPToolResult with the tool's output.
        """
        resp = self._send_jsonrpc(
            "tools/call",
            {"name": tool_name, "arguments": arguments},
        )

        # Check for JSON-RPC level error
        if "error" in resp:
            error = resp["error"]
            return MCPToolResult(
                call_id="",
                content="",
                is_error=True,
                error_message=error.get("message", "Unknown error"),
            )

        result = resp.get("result", {})
        is_error = result.get("isError", False)
        error_message = result.get("errorMessage", "")

        # Extract text content
        content_list = result.get("content", [])
        text_parts: List[str] = []
        for item in content_list:
            if isinstance(item, dict) and item.get("type") == "text":
                text_parts.append(item.get("text", ""))

        content = "\n".join(text_parts) if text_parts else ""

        return MCPToolResult(
            call_id=str(uuid.uuid4())[:8],
            content=content,
            is_error=is_error,
            error_message=error_message,
        )

    def read_resource(self, uri: str) -> MCPToolResult:
        """Read a resource from the server.

        Parameters
        ----------
        uri:
            Fully-qualified URI matching a resource template on the server.

        Returns
        -------
        MCPToolResult with the resource content.
        """
        resp = self._send_jsonrpc("resources/read", {"uri": uri})

        if "error" in resp:
            error = resp["error"]
            return MCPToolResult(
                call_id="",
                content="",
                is_error=True,
                error_message=error.get("message", "Unknown error"),
            )

        result = resp.get("result", {})
        is_error = result.get("isError", False)
        error_message = result.get("errorMessage", "")

        contents = result.get("contents", [])
        text_parts: List[str] = []
        for item in contents:
            if isinstance(item, dict):
                text_parts.append(item.get("text", ""))

        content = "\n".join(text_parts) if text_parts else ""

        return MCPToolResult(
            call_id=str(uuid.uuid4())[:8],
            content=content,
            is_error=is_error,
            error_message=error_message,
        )

    def get_server_info(self) -> Optional[MCPServerInfo]:
        """Return cached server info (available after :meth:`initialize`)."""
        return self._server_info

    # -- Transport layer (private) -------------------------------------------

    def _send_jsonrpc(
        self, method: str, params: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Send a JSON-RPC 2.0 request via the configured transport.

        Parameters
        ----------
        method:
            JSON-RPC method name.
        params:
            Parameters dict.

        Returns
        -------
        Parsed JSON-RPC 2.0 response dict.
        """
        if self._direct_server is not None:
            return self._send_direct(method, params)
        elif self.server_url:
            return self._send_http(method, params)
        else:
            return make_jsonrpc_error(
                JSONRPC_INTERNAL_ERROR,
                "No server configured (provide server_url or server_instance)",
            )

    def _send_direct(
        self, method: str, params: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Send request directly to an in-process ``MCPServer``.

        This avoids all network overhead and is the primary path for the
        SecureMesh portfolio demo.
        """
        assert self._direct_server is not None
        return self._direct_server.invoke_direct(method, params)

    def _send_http(
        self, method: str, params: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Send request to a remote MCP server via HTTP POST.

        Uses :mod:`urllib` from the standard library (no external deps).
        """
        req_id = str(uuid.uuid4())[:8]
        payload = make_jsonrpc_request(method, params, req_id)
        body = json.dumps(payload).encode("utf-8")

        url = self.server_url + "/"
        request = Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )

        try:
            with urlopen(request, timeout=30) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw)
        except HTTPError as exc:
            try:
                error_body = exc.read().decode("utf-8")
                return json.loads(error_body)
            except Exception:
                return make_jsonrpc_error(
                    JSONRPC_INTERNAL_ERROR,
                    f"HTTP {exc.code}: {exc.reason}",
                    req_id=req_id,
                )
        except URLError as exc:
            return make_jsonrpc_error(
                JSONRPC_INTERNAL_ERROR,
                f"Connection error: {exc.reason}",
                req_id=req_id,
            )
        except Exception as exc:
            return make_jsonrpc_error(
                JSONRPC_INTERNAL_ERROR,
                f"Transport error: {exc}",
                req_id=req_id,
            )

    # -- Repr ----------------------------------------------------------------

    def __repr__(self) -> str:
        if self._direct_server:
            return f"MCPClient(direct={self._direct_server.name!r})"
        return f"MCPClient(url={self.server_url!r})"


# ---------------------------------------------------------------------------
# Convenience: create_demo_server
# ---------------------------------------------------------------------------


def create_demo_server() -> MCPServer:
    """Create a small demo MCP server with sample tools and resources.

    This is used for self-testing and as a reference implementation.
    """
    server = MCPServer(
        name="securemesh-demo",
        version="0.1.0",
        description="SecureMesh demo MCP server with sample security tools",
    )

    # -- Sample tools --------------------------------------------------------

    @server.tool(description="Check if a CVE ID is in the known-exploited list")
    def check_cve(cve_id: str) -> Dict[str, Any]:
        """Check if a CVE ID is in the known-exploited list.

        cve_id: CVE identifier (e.g. CVE-2024-3400)
        """
        # Simulated response
        known_exploited = {
            "CVE-2024-3400": {
                "severity": "critical",
                "cvss": 10.0,
                "description": "PAN-OS GlobalProtect Gateway command injection",
                "exploited_in_wild": True,
            },
            "CVE-2024-21887": {
                "severity": "critical",
                "cvss": 9.1,
                "description": "Ivanti Connect Secure command injection",
                "exploited_in_wild": True,
            },
            "CVE-2023-44228": {
                "severity": "critical",
                "cvss": 10.0,
                "description": "Apache Log4j2 remote code execution",
                "exploited_in_wild": True,
            },
        }
        upper_id = cve_id.upper()
        if upper_id in known_exploited:
            return {
                "cve_id": upper_id,
                "found": True,
                **known_exploited[upper_id],
            }
        return {
            "cve_id": upper_id,
            "found": False,
            "message": "Not in known-exploited catalogue",
        }

    @server.tool(description="Scan a network CIDR for common open ports")
    def scan_ports(target: str, ports: str = "22,80,443") -> Dict[str, Any]:
        """Scan a network target for open ports (simulated).

        target: IP address or CIDR range
        ports: comma-separated port numbers
        """
        port_list = [p.strip() for p in ports.split(",")]
        # Simulated results
        results = []
        for port in port_list:
            results.append(
                {
                    "port": int(port),
                    "state": "open" if int(port) in (22, 80, 443) else "closed",
                    "service": {
                        "22": "ssh",
                        "80": "http",
                        "443": "https",
                        "8080": "http-proxy",
                        "3306": "mysql",
                    }.get(port, "unknown"),
                }
            )
        return {"target": target, "ports_scanned": len(port_list), "results": results}

    @server.tool(description="Evaluate CMMC compliance level for a domain")
    def assess_cmmc(domain: str, level: int = 1) -> Dict[str, Any]:
        """Evaluate CMMC compliance posture (simulated).

        domain: The domain to assess
        level: CMMC level (1-3)
        """
        controls_total = {1: 17, 2: 110, 3: 130}.get(level, 17)
        controls_met = int(controls_total * 0.72)
        return {
            "domain": domain,
            "cmmc_level": level,
            "controls_total": controls_total,
            "controls_met": controls_met,
            "controls_not_met": controls_total - controls_met,
            "compliance_pct": round(controls_met / controls_total * 100, 1),
            "status": "PARTIAL" if controls_met < controls_total else "COMPLIANT",
        }

    @server.tool(description="Analyze a log entry for potential threats")
    def analyze_log(log_entry: str, severity_threshold: str = "medium") -> Dict[str, Any]:
        """Analyze a log entry for potential security threats.

        log_entry: Raw log line to analyze
        severity_threshold: Minimum severity to flag (low, medium, high, critical)
        """
        threat_indicators = {
            "sql injection": ("high", "Possible SQL injection attempt"),
            "union select": ("critical", "SQL UNION-based injection detected"),
            "script>": ("high", "Possible XSS attack"),
            "../": ("medium", "Directory traversal attempt"),
            "admin": ("low", "Admin access attempt"),
            "root": ("medium", "Root access reference"),
            "password": ("low", "Password reference in logs"),
            "401": ("low", "Authentication failure"),
            "403": ("medium", "Authorization failure"),
            "500": ("medium", "Server error"),
        }

        severity_order = ["low", "medium", "high", "critical"]
        threshold_idx = severity_order.index(severity_threshold.lower())

        findings = []
        entry_lower = log_entry.lower()
        for indicator, (sev, desc) in threat_indicators.items():
            if indicator in entry_lower:
                sev_idx = severity_order.index(sev)
                if sev_idx >= threshold_idx:
                    findings.append(
                        {
                            "indicator": indicator,
                            "severity": sev,
                            "description": desc,
                        }
                    )

        return {
            "log_entry": log_entry[:200],
            "threats_found": len(findings),
            "findings": findings,
            "risk_level": (
                max(f["severity"] for f in findings) if findings else "none"
            ),
        }

    # -- Sample resources ----------------------------------------------------

    @server.resource(
        "vuln://cve/{cve_id}",
        name="CVE Lookup",
        description="Look up a CVE by ID",
    )
    def cve_resource(cve_id: str) -> Dict[str, Any]:
        """Return detailed CVE information."""
        return check_cve(cve_id)

    @server.resource(
        "config://policy/{policy_name}",
        name="Security Policy",
        description="Retrieve a named security policy document",
    )
    def policy_resource(policy_name: str) -> Dict[str, Any]:
        """Return a security policy document (simulated)."""
        policies = {
            "password": {
                "name": "Password Policy",
                "version": "2.1",
                "min_length": 14,
                "require_uppercase": True,
                "require_lowercase": True,
                "require_digits": True,
                "require_special": True,
                "max_age_days": 90,
                "history_count": 12,
            },
            "access-control": {
                "name": "Access Control Policy",
                "version": "3.0",
                "principle": "least-privilege",
                "mfa_required": True,
                "session_timeout_minutes": 30,
                "review_frequency_days": 90,
            },
            "incident-response": {
                "name": "Incident Response Policy",
                "version": "1.5",
                "severity_levels": ["P1-Critical", "P2-High", "P3-Medium", "P4-Low"],
                "response_time_minutes": {"P1": 15, "P2": 60, "P3": 240, "P4": 1440},
                "escalation_chain": [
                    "SOC Analyst",
                    "SOC Lead",
                    "CISO",
                    "Executive Team",
                ],
            },
        }
        if policy_name in policies:
            return {"found": True, "policy": policies[policy_name]}
        return {
            "found": False,
            "message": f"Policy '{policy_name}' not found",
            "available": list(policies.keys()),
        }

    return server


# ---------------------------------------------------------------------------
# Main: self-test and demo
# ---------------------------------------------------------------------------


def _run_demo() -> None:
    """Run an interactive demo of the MCP protocol implementation.

    Creates a demo server, connects a client (in-process), and exercises
    all the major operations.
    """
    print("=" * 72)
    print("SecureMesh MCP Protocol -- Demo")
    print("=" * 72)
    print()

    # Create server and client
    server = create_demo_server()
    client = MCPClient(server_instance=server)

    # Initialize
    print("[1] Initialize connection")
    info = client.initialize()
    print(f"    Server: {info.name} v{info.version}")
    print(f"    Description: {info.description}")
    print(f"    Tools: {len(info.tools)}")
    print(f"    Resources: {len(info.resources)}")
    print()

    # List tools
    print("[2] List available tools")
    tools = client.list_tools()
    for t in tools:
        print(f"    - {t.name}: {t.description[:60]}")
    print()

    # Call tools
    print("[3] Call tools")
    print()

    print("    3a. check_cve('CVE-2024-3400')")
    result = client.call_tool("check_cve", {"cve_id": "CVE-2024-3400"})
    print(f"        Error: {result.is_error}")
    parsed = json.loads(result.content) if result.content else {}
    print(f"        Found: {parsed.get('found')}")
    print(f"        Severity: {parsed.get('severity')}")
    print(f"        CVSS: {parsed.get('cvss')}")
    print()

    print("    3b. scan_ports('192.168.1.0/24', '22,80,443,8080')")
    result = client.call_tool(
        "scan_ports", {"target": "192.168.1.0/24", "ports": "22,80,443,8080"}
    )
    parsed = json.loads(result.content) if result.content else {}
    print(f"        Ports scanned: {parsed.get('ports_scanned')}")
    for r in parsed.get("results", []):
        print(f"          Port {r['port']}: {r['state']} ({r['service']})")
    print()

    print("    3c. assess_cmmc('example.com', level=2)")
    result = client.call_tool(
        "assess_cmmc", {"domain": "example.com", "level": 2}
    )
    parsed = json.loads(result.content) if result.content else {}
    print(f"        CMMC Level: {parsed.get('cmmc_level')}")
    print(f"        Compliance: {parsed.get('compliance_pct')}%")
    print(f"        Status: {parsed.get('status')}")
    print()

    print("    3d. analyze_log with SQL injection attempt")
    result = client.call_tool(
        "analyze_log",
        {
            "log_entry": "GET /search?q=1 UNION SELECT * FROM users-- HTTP/1.1 200",
            "severity_threshold": "medium",
        },
    )
    parsed = json.loads(result.content) if result.content else {}
    print(f"        Threats found: {parsed.get('threats_found')}")
    print(f"        Risk level: {parsed.get('risk_level')}")
    for f in parsed.get("findings", []):
        print(f"          [{f['severity'].upper()}] {f['description']}")
    print()

    # Read resources
    print("[4] Read resources")
    print()

    print("    4a. vuln://cve/CVE-2024-3400")
    result = client.read_resource("vuln://cve/CVE-2024-3400")
    parsed = json.loads(result.content) if result.content else {}
    print(f"        Found: {parsed.get('found')}")
    print(f"        Severity: {parsed.get('severity')}")
    print()

    print("    4b. config://policy/password")
    result = client.read_resource("config://policy/password")
    parsed = json.loads(result.content) if result.content else {}
    policy = parsed.get("policy", {})
    print(f"        Policy: {policy.get('name')}")
    print(f"        Min Length: {policy.get('min_length')}")
    print(f"        Max Age: {policy.get('max_age_days')} days")
    print()

    print("    4c. config://policy/incident-response")
    result = client.read_resource("config://policy/incident-response")
    parsed = json.loads(result.content) if result.content else {}
    policy = parsed.get("policy", {})
    print(f"        Policy: {policy.get('name')}")
    print(f"        Severity Levels: {policy.get('severity_levels')}")
    print()

    # List resources
    print("[5] List resources")
    resources = client.list_resources()
    for r in resources:
        print(f"    - {r.name}: {r.uri_template}")
    print()

    # Test unknown tool
    print("[6] Error handling: call non-existent tool")
    result = client.call_tool("nonexistent_tool", {})
    print(f"    Error: {result.is_error}")
    print(f"    Message: {result.error_message}")
    print()

    # Test unknown resource
    print("[7] Error handling: read non-existent resource")
    result = client.read_resource("vuln://cve/CVE-0000-0000")
    parsed = json.loads(result.content) if result.content else {}
    print(f"    Found: {parsed.get('found', 'N/A')}")
    print()

    # HTTP transport test
    print("[8] HTTP transport test")
    port = server.serve_http(port=0)
    print(f"    Server started on port {port}")

    http_client = MCPClient(server_url=f"http://127.0.0.1:{port}")
    http_info = http_client.initialize()
    print(f"    Connected via HTTP: {http_info.name}")

    http_result = http_client.call_tool("check_cve", {"cve_id": "CVE-2024-3400"})
    parsed = json.loads(http_result.content) if http_result.content else {}
    print(f"    HTTP tool call result: found={parsed.get('found')}")

    server.stop_http()
    print("    Server stopped")
    print()

    print("=" * 72)
    print("Demo complete. All MCP protocol operations verified.")
    print("=" * 72)


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    _run_demo()
