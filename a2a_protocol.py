"""
SecureMesh -- A2A Protocol Implementation.

Lightweight implementation of Google's Agent-to-Agent (A2A) protocol for the
SecureMesh cybersecurity platform.  Covers Agent Cards, Task lifecycle,
Message format, and agent-to-agent communication via JSON-RPC 2.0.

Relies *only* on the Python standard library.

Author: Akintade Akinokun
"""

from __future__ import annotations

import copy
import datetime
import json
import logging
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

# ---------------------------------------------------------------------------
# Optional dependency -- ActivityFeed from the companion module
# ---------------------------------------------------------------------------

try:
    from activity_feed import ActivityFeed
except ImportError:
    ActivityFeed = None  # type: ignore[assignment,misc]

# ---------------------------------------------------------------------------
# Logger
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Task state constants
# ---------------------------------------------------------------------------

TASK_SUBMITTED: str = "submitted"
TASK_WORKING: str = "working"
TASK_INPUT_REQUIRED: str = "input-required"
TASK_COMPLETED: str = "completed"
TASK_FAILED: str = "failed"
TASK_CANCELED: str = "canceled"

TERMINAL_STATES: Set[str] = {TASK_COMPLETED, TASK_FAILED, TASK_CANCELED}

# ---------------------------------------------------------------------------
# Valid state transitions
# ---------------------------------------------------------------------------

VALID_TRANSITIONS: Dict[str, Set[str]] = {
    TASK_SUBMITTED: {TASK_WORKING, TASK_FAILED, TASK_CANCELED},
    TASK_WORKING: {TASK_COMPLETED, TASK_FAILED, TASK_INPUT_REQUIRED, TASK_CANCELED},
    TASK_INPUT_REQUIRED: {TASK_WORKING, TASK_CANCELED},
}


def validate_transition(current: str, new: str) -> bool:
    """Return *True* if transitioning from *current* to *new* is allowed."""
    if current in TERMINAL_STATES:
        logger.warning("Cannot transition from terminal state '%s' to '%s'", current, new)
        return False
    allowed = VALID_TRANSITIONS.get(current)
    if allowed is None:
        logger.warning("Unknown task state '%s'", current)
        return False
    if new not in allowed:
        logger.warning("Invalid transition: '%s' -> '%s' (allowed: %s)", current, new, allowed)
        return False
    return True


# ---------------------------------------------------------------------------
# JSON-RPC error codes
# ---------------------------------------------------------------------------

JSONRPC_PARSE_ERROR: int = -32700
JSONRPC_INVALID_REQUEST: int = -32600
JSONRPC_METHOD_NOT_FOUND: int = -32601
JSONRPC_INVALID_PARAMS: int = -32602
JSONRPC_INTERNAL_ERROR: int = -32603

A2A_TASK_NOT_FOUND: int = -32001
A2A_TASK_NOT_CANCELABLE: int = -32002
A2A_INVALID_STATE: int = -32003
A2A_AGENT_ERROR: int = -32004


# =========================================================================
#  Data classes
# =========================================================================

# ---------------------------------------------------------------------------
# AgentSkill
# ---------------------------------------------------------------------------

@dataclass
class AgentSkill:
    """A skill advertised in the Agent Card."""

    id: str                     # "vuln-scan"
    name: str                   # "Vulnerability Scanning"
    description: str
    tags: List[str]             # ["security", "scanning"]
    examples: List[str]         # ["Scan 10.0.1.0/24 for open ports"]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "tags": list(self.tags),
            "examples": list(self.examples),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgentSkill":
        return cls(
            id=data["id"],
            name=data["name"],
            description=data.get("description", ""),
            tags=list(data.get("tags", [])),
            examples=list(data.get("examples", [])),
        )


# ---------------------------------------------------------------------------
# AgentCapabilities
# ---------------------------------------------------------------------------

@dataclass
class AgentCapabilities:
    """Capabilities block inside an Agent Card."""

    streaming: bool = False
    push_notifications: bool = False
    state_transition_history: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "streaming": self.streaming,
            "pushNotifications": self.push_notifications,
            "stateTransitionHistory": self.state_transition_history,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgentCapabilities":
        return cls(
            streaming=bool(data.get("streaming", False)),
            push_notifications=bool(data.get("pushNotifications", False)),
            state_transition_history=bool(data.get("stateTransitionHistory", True)),
        )


# ---------------------------------------------------------------------------
# AgentCard
# ---------------------------------------------------------------------------

@dataclass
class AgentCard:
    """Agent Card per A2A spec."""

    name: str
    description: str
    version: str
    url: str                    # Base URL / identifier for this agent
    capabilities: AgentCapabilities
    skills: List[AgentSkill]
    default_input_modes: List[str] = field(
        default_factory=lambda: ["text/plain", "application/json"]
    )
    default_output_modes: List[str] = field(
        default_factory=lambda: ["text/plain", "application/json"]
    )
    provider: Dict[str, str] = field(
        default_factory=lambda: {"name": "SecureMesh", "version": "1.0.0"}
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "url": self.url,
            "capabilities": self.capabilities.to_dict(),
            "skills": [s.to_dict() for s in self.skills],
            "defaultInputModes": list(self.default_input_modes),
            "defaultOutputModes": list(self.default_output_modes),
            "provider": dict(self.provider),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgentCard":
        return cls(
            name=data["name"],
            description=data.get("description", ""),
            version=data.get("version", "1.0.0"),
            url=data.get("url", ""),
            capabilities=AgentCapabilities.from_dict(data.get("capabilities", {})),
            skills=[AgentSkill.from_dict(s) for s in data.get("skills", [])],
            default_input_modes=list(
                data.get("defaultInputModes", ["text/plain", "application/json"])
            ),
            default_output_modes=list(
                data.get("defaultOutputModes", ["text/plain", "application/json"])
            ),
            provider=dict(
                data.get("provider", {"name": "SecureMesh", "version": "1.0.0"})
            ),
        )

    def has_skill(self, skill_id: str) -> bool:
        """Return *True* if the card advertises a skill with the given id."""
        return any(s.id == skill_id for s in self.skills)

    def find_skills_by_tag(self, tag: str) -> List[AgentSkill]:
        """Return all skills whose tags contain *tag*."""
        return [s for s in self.skills if tag in s.tags]


# ---------------------------------------------------------------------------
# MessagePart
# ---------------------------------------------------------------------------

@dataclass
class MessagePart:
    """A part within a Message."""

    kind: str                   # "text", "data", "file"
    text: str = ""              # For kind="text"
    data: Optional[Dict[str, Any]] = None  # For kind="data"
    mime_type: str = "text/plain"
    name: str = ""              # For kind="file"

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {"kind": self.kind, "mimeType": self.mime_type}
        if self.kind == "text":
            result["text"] = self.text
        elif self.kind == "data":
            result["data"] = self.data if self.data is not None else {}
        elif self.kind == "file":
            result["name"] = self.name
            if self.text:
                result["text"] = self.text
        else:
            if self.text:
                result["text"] = self.text
            if self.data is not None:
                result["data"] = self.data
            if self.name:
                result["name"] = self.name
        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MessagePart":
        return cls(
            kind=data.get("kind", "text"),
            text=data.get("text", ""),
            data=data.get("data"),
            mime_type=data.get("mimeType", data.get("mime_type", "text/plain")),
            name=data.get("name", ""),
        )


# ---------------------------------------------------------------------------
# Message
# ---------------------------------------------------------------------------

@dataclass
class Message:
    """A message in the A2A protocol."""

    role: str                   # "user" or "agent"
    parts: List[MessagePart]
    message_id: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.message_id:
            self.message_id = f"msg-{uuid.uuid4().hex[:8]}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "role": self.role,
            "parts": [p.to_dict() for p in self.parts],
            "messageId": self.message_id,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Message":
        return cls(
            role=data["role"],
            parts=[MessagePart.from_dict(p) for p in data.get("parts", [])],
            message_id=data.get("messageId", data.get("message_id", "")),
            metadata=dict(data.get("metadata", {})),
        )

    # Convenience constructors -----------------------------------------------

    @classmethod
    def text(cls, role: str, text: str) -> "Message":
        """Create a simple text message."""
        return cls(role=role, parts=[MessagePart(kind="text", text=text)])

    @classmethod
    def data(cls, role: str, data: Dict[str, Any], description: str = "") -> "Message":
        """Create a message carrying structured data."""
        parts: List[MessagePart] = []
        if description:
            parts.append(MessagePart(kind="text", text=description))
        parts.append(MessagePart(kind="data", data=data, mime_type="application/json"))
        return cls(role=role, parts=parts)

    # Helpers ----------------------------------------------------------------

    def get_text(self) -> str:
        """Return concatenated text from all text parts."""
        return " ".join(p.text for p in self.parts if p.kind == "text" and p.text)

    def get_data(self) -> Optional[Dict[str, Any]]:
        """Return the first data part payload, or *None*."""
        for p in self.parts:
            if p.kind == "data" and p.data is not None:
                return p.data
        return None


# ---------------------------------------------------------------------------
# TaskStatus
# ---------------------------------------------------------------------------

@dataclass
class TaskStatus:
    """Snapshot of a task's state at a point in time."""

    state: str                  # "submitted", "working", "input-required", "completed", "failed", "canceled"
    message: Optional[Message] = None
    timestamp: str = ""

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = datetime.datetime.now().isoformat()

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {"state": self.state, "timestamp": self.timestamp}
        if self.message is not None:
            result["message"] = self.message.to_dict()
        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskStatus":
        msg = None
        if "message" in data and data["message"] is not None:
            msg = Message.from_dict(data["message"])
        return cls(
            state=data["state"],
            message=msg,
            timestamp=data.get("timestamp", ""),
        )

    def is_terminal(self) -> bool:
        return self.state in TERMINAL_STATES


# ---------------------------------------------------------------------------
# Artifact
# ---------------------------------------------------------------------------

@dataclass
class Artifact:
    """Task output artifact."""

    artifact_id: str
    name: str
    parts: List[MessagePart]
    description: str = ""
    mime_type: str = "application/json"

    def __post_init__(self) -> None:
        if not self.artifact_id:
            self.artifact_id = f"artifact-{uuid.uuid4().hex[:8]}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "artifactId": self.artifact_id,
            "name": self.name,
            "parts": [p.to_dict() for p in self.parts],
            "description": self.description,
            "mimeType": self.mime_type,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Artifact":
        return cls(
            artifact_id=data.get("artifactId", data.get("artifact_id", "")),
            name=data.get("name", ""),
            parts=[MessagePart.from_dict(p) for p in data.get("parts", [])],
            description=data.get("description", ""),
            mime_type=data.get("mimeType", data.get("mime_type", "application/json")),
        )

    # Convenience constructors -----------------------------------------------

    @classmethod
    def from_data(cls, name: str, data: Dict[str, Any], description: str = "") -> "Artifact":
        """Create an artifact carrying structured JSON data."""
        return cls(
            artifact_id="",
            name=name,
            parts=[MessagePart(kind="data", data=data, mime_type="application/json")],
            description=description,
            mime_type="application/json",
        )

    @classmethod
    def from_text(cls, name: str, text: str, description: str = "") -> "Artifact":
        """Create an artifact carrying plain text."""
        return cls(
            artifact_id="",
            name=name,
            parts=[MessagePart(kind="text", text=text, mime_type="text/plain")],
            description=description,
            mime_type="text/plain",
        )

    def get_data(self) -> Optional[Dict[str, Any]]:
        for p in self.parts:
            if p.kind == "data" and p.data is not None:
                return p.data
        return None

    def get_text(self) -> str:
        return " ".join(p.text for p in self.parts if p.kind == "text" and p.text)


# ---------------------------------------------------------------------------
# A2ATask
# ---------------------------------------------------------------------------

@dataclass
class A2ATask:
    """A task in the A2A protocol."""

    id: str
    context_id: str
    status: TaskStatus
    messages: List[Message] = field(default_factory=list)
    artifacts: List[Artifact] = field(default_factory=list)
    history: List[TaskStatus] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.id:
            self.id = f"task-{uuid.uuid4().hex[:8]}"
        if not self.context_id:
            self.context_id = f"ctx-{uuid.uuid4().hex[:8]}"

    # -- state management ----------------------------------------------------

    def update_status(self, new_state: str, message: Optional[Message] = None) -> None:
        """Update task status and record the previous status in history."""
        if not validate_transition(self.status.state, new_state):
            raise ValueError(
                f"Invalid state transition: {self.status.state!r} -> {new_state!r}"
            )
        self.history.append(copy.deepcopy(self.status))
        self.status = TaskStatus(state=new_state, message=message)

    def add_artifact(self, artifact: Artifact) -> None:
        """Append an artifact to the task's output list."""
        self.artifacts.append(artifact)

    def add_message(self, message: Message) -> None:
        """Append a message to the task's conversation."""
        self.messages.append(message)

    def is_terminal(self) -> bool:
        return self.status.is_terminal()

    # -- serialisation -------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "contextId": self.context_id,
            "status": self.status.to_dict(),
            "messages": [m.to_dict() for m in self.messages],
            "artifacts": [a.to_dict() for a in self.artifacts],
            "history": [h.to_dict() for h in self.history],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "A2ATask":
        return cls(
            id=data.get("id", ""),
            context_id=data.get("contextId", data.get("context_id", "")),
            status=TaskStatus.from_dict(data["status"]),
            messages=[Message.from_dict(m) for m in data.get("messages", [])],
            artifacts=[Artifact.from_dict(a) for a in data.get("artifacts", [])],
            history=[TaskStatus.from_dict(h) for h in data.get("history", [])],
        )


# =========================================================================
#  JSON-RPC 2.0 helpers
# =========================================================================

# ---------------------------------------------------------------------------
# Request / Response builders
# ---------------------------------------------------------------------------

def make_a2a_request(method: str, params: Dict[str, Any], req_id: str = "") -> Dict[str, Any]:
    """Build a JSON-RPC 2.0 request envelope."""
    if not req_id:
        req_id = f"req-{uuid.uuid4().hex[:8]}"
    return {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}


def make_a2a_response(result: Dict[str, Any], req_id: str = "") -> Dict[str, Any]:
    """Build a JSON-RPC 2.0 success response envelope."""
    if not req_id:
        req_id = f"res-{uuid.uuid4().hex[:8]}"
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def make_a2a_error(code: int, message: str, req_id: str = "") -> Dict[str, Any]:
    """Build a JSON-RPC 2.0 error response envelope."""
    if not req_id:
        req_id = f"err-{uuid.uuid4().hex[:8]}"
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def validate_jsonrpc_request(data: Dict[str, Any]) -> Optional[str]:
    """Return an error string if *data* is not a valid JSON-RPC 2.0 request, else None."""
    if not isinstance(data, dict):
        return "Request must be a JSON object"
    if data.get("jsonrpc") != "2.0":
        return "Missing or invalid 'jsonrpc' version"
    if "method" not in data or not isinstance(data["method"], str):
        return "Missing or invalid 'method' field"
    if "id" not in data:
        return "Missing 'id' field"
    return None


# =========================================================================
#  A2AAgent -- abstract base class
# =========================================================================

class A2AAgent(ABC):
    """Abstract base class for A2A-capable agents.

    Subclasses *must* implement :meth:`process_task` with their domain-
    specific logic.  The base class handles JSON-RPC routing, task lifecycle,
    MCP client integration, and inter-agent dispatch.
    """

    def __init__(self, card: AgentCard, feed: Any = None) -> None:
        self.card: AgentCard = card
        self.feed: Any = feed
        self._tasks: Dict[str, A2ATask] = {}
        self._mcp_clients: Dict[str, Any] = {}
        logger.info("A2AAgent initialised: %s (v%s)", card.name, card.version)

    # -- Agent Card ----------------------------------------------------------

    def get_agent_card(self) -> AgentCard:
        """Return this agent's public Agent Card."""
        return self.card

    # -- JSON-RPC 2.0 dispatcher ---------------------------------------------

    def handle_jsonrpc(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Route JSON-RPC 2.0 requests: tasks/send, tasks/get, tasks/cancel, agent/card."""
        req_id = request.get("id", "")

        validation_error = validate_jsonrpc_request(request)
        if validation_error:
            logger.warning("Invalid JSON-RPC request: %s", validation_error)
            return make_a2a_error(JSONRPC_INVALID_REQUEST, validation_error, req_id)

        method: str = request["method"]
        params: Dict[str, Any] = request.get("params", {})
        self._log("handle_jsonrpc", method=method, req_id=req_id)

        try:
            if method == "agent/card":
                result = self.card.to_dict()
            elif method == "tasks/send":
                result = self.handle_task_send(params)
            elif method == "tasks/get":
                result = self.handle_task_get(params)
            elif method == "tasks/cancel":
                result = self.handle_task_cancel(params)
            else:
                return make_a2a_error(JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}", req_id)
        except Exception as exc:
            logger.exception("Error handling %s: %s", method, exc)
            return make_a2a_error(JSONRPC_INTERNAL_ERROR, f"Internal error: {exc}", req_id)

        return make_a2a_response(result, req_id)

    # -- Task handlers -------------------------------------------------------

    def handle_task_send(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Handle tasks/send -- create new task, call process_task, return result."""
        msg_data = params.get("message")
        if msg_data is None:
            raise ValueError("Missing 'message' in tasks/send params")
        message = Message.from_dict(msg_data)

        task_id = params.get("task_id", params.get("taskId", ""))
        context_id = params.get("context_id", params.get("contextId", ""))

        # Create task in submitted state
        task = A2ATask(
            id=task_id or f"task-{uuid.uuid4().hex[:8]}",
            context_id=context_id or f"ctx-{uuid.uuid4().hex[:8]}",
            status=TaskStatus(state=TASK_SUBMITTED),
        )
        task.add_message(message)
        self._tasks[task.id] = task

        self._log("handle_task_send", task_id=task.id, context_id=task.context_id)
        self._feed_log(
            "task_received",
            f"Task {task.id} received by {self.card.name}",
            data={"task_id": task.id, "agent": self.card.name, "message": message.get_text()[:200]},
        )

        # Transition to working
        try:
            task.update_status(TASK_WORKING)
        except ValueError as exc:
            logger.error("State transition failed: %s", exc)
            task.history.append(copy.deepcopy(task.status))
            task.status = TaskStatus(state=TASK_FAILED, message=Message.text("agent", str(exc)))
            return task.to_dict()

        # Delegate to subclass
        try:
            task = self.process_task(task)
        except Exception as exc:
            logger.exception("process_task failed for task %s: %s", task.id, exc)
            if not task.is_terminal():
                try:
                    task.update_status(TASK_FAILED, Message.text("agent", f"Processing error: {exc}"))
                except ValueError:
                    task.history.append(copy.deepcopy(task.status))
                    task.status = TaskStatus(
                        state=TASK_FAILED, message=Message.text("agent", f"Processing error: {exc}")
                    )

        self._feed_log(
            "task_completed",
            f"Task {task.id} finished: {task.status.state}",
            data={"task_id": task.id, "agent": self.card.name, "final_state": task.status.state},
        )
        self._tasks[task.id] = task
        return task.to_dict()

    def handle_task_get(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Handle tasks/get -- retrieve an existing task by id."""
        task_id = params.get("task_id", params.get("taskId", ""))
        if not task_id:
            raise ValueError("Missing 'task_id' in tasks/get params")
        task = self._tasks.get(task_id)
        if task is None:
            raise KeyError(f"Task not found: {task_id}")
        return task.to_dict()

    def handle_task_cancel(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Handle tasks/cancel -- cancel a running task."""
        task_id = params.get("task_id", params.get("taskId", ""))
        if not task_id:
            raise ValueError("Missing 'task_id' in tasks/cancel params")
        task = self._tasks.get(task_id)
        if task is None:
            raise KeyError(f"Task not found: {task_id}")
        if task.is_terminal():
            raise ValueError(f"Task {task_id} is already in terminal state '{task.status.state}'")
        try:
            task.update_status(TASK_CANCELED, Message.text("agent", "Task canceled by request"))
        except ValueError as exc:
            raise ValueError(f"Cannot cancel task {task_id}: {exc}") from exc
        self._feed_log("task_canceled", f"Task {task_id} canceled", data={"task_id": task_id})
        self._tasks[task_id] = task
        return task.to_dict()

    # -- Abstract method -----------------------------------------------------

    @abstractmethod
    def process_task(self, task: A2ATask) -> A2ATask:
        """Process a task. Subclasses implement their domain logic here.
        Should update task status and add artifacts."""
        ...

    # -- MCP integration -----------------------------------------------------

    def connect_mcp(self, name: str, client: Any) -> None:
        """Connect an MCP client to this agent."""
        self._mcp_clients[name] = client
        logger.info("Agent %s: connected MCP client '%s'", self.card.name, name)
        self._feed_log("mcp_connected", f"MCP client '{name}' connected to {self.card.name}")

    def call_mcp_tool(self, server_name: str, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Call a tool on a connected MCP server.  Logs to activity feed."""
        client = self._mcp_clients.get(server_name)
        if client is None:
            raise KeyError(f"MCP server '{server_name}' not connected. Available: {list(self._mcp_clients.keys())}")

        self._log("call_mcp_tool", server=server_name, tool=tool_name)
        self._feed_log(
            "mcp_call",
            f"{self.card.name} -> MCP:{server_name}.{tool_name}",
            data={"agent": self.card.name, "mcp_server": server_name, "tool": tool_name, "arguments": arguments},
        )

        start_time = time.monotonic()
        try:
            if hasattr(client, "call_tool"):
                result = client.call_tool(tool_name, arguments)
            elif callable(client):
                result = client(tool_name, arguments)
            else:
                raise RuntimeError(f"MCP client '{server_name}' has no call_tool() or __call__()")
        except Exception as exc:
            elapsed = time.monotonic() - start_time
            self._feed_log(
                "mcp_error",
                f"MCP:{server_name}.{tool_name} failed ({elapsed:.2f}s): {exc}",
                data={"agent": self.card.name, "mcp_server": server_name, "tool": tool_name, "error": str(exc)},
            )
            raise RuntimeError(f"MCP call {server_name}.{tool_name} failed: {exc}") from exc

        elapsed = time.monotonic() - start_time
        if not isinstance(result, dict):
            result = {"result": result}

        self._feed_log(
            "mcp_response",
            f"MCP:{server_name}.{tool_name} responded ({elapsed:.2f}s)",
            data={"agent": self.card.name, "mcp_server": server_name, "tool": tool_name, "elapsed_seconds": round(elapsed, 3)},
        )
        return result

    def list_mcp_tools(self, server_name: str) -> List[Dict[str, Any]]:
        """List available tools on a connected MCP server."""
        client = self._mcp_clients.get(server_name)
        if client is None:
            raise KeyError(f"MCP server '{server_name}' not connected")
        if hasattr(client, "list_tools"):
            tools = client.list_tools()
            return tools if isinstance(tools, list) else []
        return []

    # -- Agent-to-agent communication ----------------------------------------

    def send_task_to_agent(
        self, target_client: "A2AClient", message: Message, context_id: str = ""
    ) -> A2ATask:
        """Send a task to another agent via A2AClient."""
        self._log("send_task_to_agent", target=target_client.agent_url or "<direct>")
        self._feed_log(
            "a2a_send",
            f"{self.card.name} -> agent task",
            data={"source_agent": self.card.name, "target_url": target_client.agent_url},
        )
        result_task = target_client.send_task(message, context_id)
        self._feed_log(
            "a2a_response",
            f"Agent responded: {result_task.status.state}",
            data={"source_agent": self.card.name, "task_id": result_task.id, "final_state": result_task.status.state},
        )
        return result_task

    # -- Logging helpers -----------------------------------------------------

    def _log(self, caller: str, **kwargs: Any) -> None:
        extra = ", ".join(f"{k}={v!r}" for k, v in kwargs.items())
        logger.debug("[%s.%s] %s", self.card.name, caller, extra)

    def _feed_log(self, event_type: str, summary: str, data: Optional[Dict[str, Any]] = None) -> None:
        """Log an event to the activity feed (if available)."""
        if self.feed is None:
            return
        try:
            if hasattr(self.feed, "log"):
                self.feed.log(event_type, summary, data=data or {})
            elif hasattr(self.feed, "add"):
                self.feed.add(event_type, summary, data=data or {})
        except Exception as exc:
            logger.warning("Failed to write to activity feed: %s", exc)


# =========================================================================
#  A2AClient -- client for sending tasks to A2A agents
# =========================================================================

class A2AClient:
    """Client for sending tasks to A2A agents.

    Supports two modes:
    * **Direct (in-process)** -- calls A2AAgent.handle_jsonrpc directly.
    * **HTTP (network)** -- sends JSON-RPC over HTTP (stub for future).
    """

    def __init__(self, agent_url: str = "", agent_instance: Optional["A2AAgent"] = None) -> None:
        """Can connect via URL or directly to an in-process agent instance."""
        self.agent_url: str = agent_url
        self._direct_agent: Optional[A2AAgent] = agent_instance

    # -- Public API ----------------------------------------------------------

    def get_agent_card(self) -> AgentCard:
        """Retrieve the target agent's Agent Card."""
        response = self._send_jsonrpc("agent/card", {})
        if "error" in response:
            raise RuntimeError(f"Failed to get agent card: {response['error']}")
        return AgentCard.from_dict(response["result"])

    def send_task(self, message: Message, context_id: str = "") -> A2ATask:
        """Send a task to the target agent."""
        params: Dict[str, Any] = {"message": message.to_dict()}
        if context_id:
            params["contextId"] = context_id
        response = self._send_jsonrpc("tasks/send", params)
        if "error" in response:
            err = response["error"]
            raise RuntimeError(f"tasks/send failed: [{err.get('code', '?')}] {err.get('message', 'Unknown')}")
        return A2ATask.from_dict(response["result"])

    def get_task(self, task_id: str) -> A2ATask:
        """Retrieve a task from the target agent by id."""
        response = self._send_jsonrpc("tasks/get", {"taskId": task_id})
        if "error" in response:
            err = response["error"]
            raise RuntimeError(f"tasks/get failed: [{err.get('code', '?')}] {err.get('message', 'Unknown')}")
        return A2ATask.from_dict(response["result"])

    def cancel_task(self, task_id: str) -> A2ATask:
        """Cancel a task on the target agent."""
        response = self._send_jsonrpc("tasks/cancel", {"taskId": task_id})
        if "error" in response:
            err = response["error"]
            raise RuntimeError(f"tasks/cancel failed: [{err.get('code', '?')}] {err.get('message', 'Unknown')}")
        return A2ATask.from_dict(response["result"])

    # -- JSON-RPC transport --------------------------------------------------

    def _send_jsonrpc(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Send JSON-RPC via direct in-process call or HTTP."""
        request = make_a2a_request(method, params)

        # In-process mode (primary)
        if self._direct_agent is not None:
            logger.debug("A2AClient: direct call %s on %s", method, self._direct_agent.card.name)
            return self._direct_agent.handle_jsonrpc(request)

        # HTTP mode (fallback)
        return self._send_http(request)

    def _send_http(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Send a JSON-RPC request over HTTP (uses urllib from stdlib)."""
        if not self.agent_url:
            return make_a2a_error(
                JSONRPC_INTERNAL_ERROR,
                "No agent URL configured and no direct agent instance",
                request.get("id", ""),
            )

        try:
            import urllib.request
            import urllib.error

            payload = json.dumps(request).encode("utf-8")
            http_req = urllib.request.Request(
                self.agent_url,
                data=payload,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(http_req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            logger.error("HTTP request to %s failed: %s", self.agent_url, exc)
            return make_a2a_error(JSONRPC_INTERNAL_ERROR, f"HTTP request failed: {exc}", request.get("id", ""))

    def is_direct(self) -> bool:
        """Return *True* if this client uses in-process direct mode."""
        return self._direct_agent is not None


# =========================================================================
#  Helper factory functions
# =========================================================================

# ---------------------------------------------------------------------------
# Agent Card builders
# ---------------------------------------------------------------------------

def create_security_skill(
    skill_id: str,
    name: str,
    description: str,
    tags: Optional[List[str]] = None,
    examples: Optional[List[str]] = None,
) -> AgentSkill:
    """Convenience factory for creating security-domain skills."""
    tag_list = list(tags or [])
    if "security" not in tag_list:
        tag_list.insert(0, "security")
    return AgentSkill(id=skill_id, name=name, description=description, tags=tag_list, examples=list(examples or []))


def create_agent_card(
    name: str,
    description: str,
    skills: List[AgentSkill],
    version: str = "1.0.0",
    url: str = "",
    streaming: bool = False,
    push_notifications: bool = False,
) -> AgentCard:
    """Convenience factory for creating an Agent Card with SecureMesh defaults."""
    return AgentCard(
        name=name,
        description=description,
        version=version,
        url=url or f"agent://{name.lower().replace(' ', '-')}",
        capabilities=AgentCapabilities(
            streaming=streaming,
            push_notifications=push_notifications,
            state_transition_history=True,
        ),
        skills=skills,
    )


# ---------------------------------------------------------------------------
# Task builders
# ---------------------------------------------------------------------------

def create_task(
    message: Optional[Message] = None,
    task_id: str = "",
    context_id: str = "",
) -> A2ATask:
    """Create a new task in *submitted* state."""
    task = A2ATask(id=task_id, context_id=context_id, status=TaskStatus(state=TASK_SUBMITTED))
    if message is not None:
        task.add_message(message)
    return task


# ---------------------------------------------------------------------------
# Serialisation round-trip helpers
# ---------------------------------------------------------------------------

def task_to_json(task: A2ATask, indent: int = 2) -> str:
    """Serialise a task to a formatted JSON string."""
    return json.dumps(task.to_dict(), indent=indent, default=str)


def task_from_json(raw: str) -> A2ATask:
    """Deserialise a task from a JSON string."""
    return A2ATask.from_dict(json.loads(raw))


def card_to_json(card: AgentCard, indent: int = 2) -> str:
    """Serialise an Agent Card to a formatted JSON string."""
    return json.dumps(card.to_dict(), indent=indent, default=str)


def card_from_json(raw: str) -> AgentCard:
    """Deserialise an Agent Card from a JSON string."""
    return AgentCard.from_dict(json.loads(raw))


# =========================================================================
#  Module-level exports
# =========================================================================

__all__ = [
    # Constants
    "TASK_SUBMITTED",
    "TASK_WORKING",
    "TASK_INPUT_REQUIRED",
    "TASK_COMPLETED",
    "TASK_FAILED",
    "TASK_CANCELED",
    "TERMINAL_STATES",
    "VALID_TRANSITIONS",
    # JSON-RPC error codes
    "JSONRPC_PARSE_ERROR",
    "JSONRPC_INVALID_REQUEST",
    "JSONRPC_METHOD_NOT_FOUND",
    "JSONRPC_INVALID_PARAMS",
    "JSONRPC_INTERNAL_ERROR",
    "A2A_TASK_NOT_FOUND",
    "A2A_TASK_NOT_CANCELABLE",
    "A2A_INVALID_STATE",
    "A2A_AGENT_ERROR",
    # Functions
    "validate_transition",
    "make_a2a_request",
    "make_a2a_response",
    "make_a2a_error",
    "validate_jsonrpc_request",
    "create_security_skill",
    "create_agent_card",
    "create_task",
    "task_to_json",
    "task_from_json",
    "card_to_json",
    "card_from_json",
    # Data classes
    "AgentSkill",
    "AgentCapabilities",
    "AgentCard",
    "MessagePart",
    "Message",
    "TaskStatus",
    "Artifact",
    "A2ATask",
    # Classes
    "A2AAgent",
    "A2AClient",
]
