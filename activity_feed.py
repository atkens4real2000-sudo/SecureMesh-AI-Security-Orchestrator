"""
SecureMesh Activity Feed
========================

Real-time terminal activity feed for SecureMesh -- an Enterprise AI Security
Orchestrator.  Displays color-coded agent communications, MCP tool calls, and
task state transitions as they happen.

Protocols rendered:
    * A2A  -- Agent-to-Agent protocol messages (sends / receives)
    * MCP  -- Model Context Protocol tool calls and responses
    * SYS  -- Internal system events (state changes, discovery, info/warn/err)

All rendering uses ANSI escape codes so the feed works in any modern terminal.
No external dependencies -- only the Python standard library.

Author: Akintade Akinokun
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional

# ---------------------------------------------------------------------------
#  Terminal Colors
# ---------------------------------------------------------------------------


class Colors:
    """ANSI escape sequences for terminal coloring."""

    RED = "\033[91m"
    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    CYAN = "\033[96m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    UNDERLINE = "\033[4m"
    RESET = "\033[0m"
    WHITE = "\033[97m"
    BG_BLUE = "\033[44m"
    BG_GREEN = "\033[42m"
    BG_RED = "\033[41m"
    BG_YELLOW = "\033[43m"


# ---------------------------------------------------------------------------
#  Agent Identity Colors
# ---------------------------------------------------------------------------

AGENT_COLORS: Dict[str, str] = {
    "RECON": Colors.CYAN,
    "COMPLIANCE": Colors.GREEN,
    "THREAT_INTEL": Colors.MAGENTA,
    "RISK_ANALYST": Colors.YELLOW,
    "ORCHESTRATOR": Colors.BLUE,
    "SYSTEM": Colors.DIM,
}

# Protocol tag colors
_PROTOCOL_COLORS: Dict[str, str] = {
    "A2A": Colors.CYAN,
    "MCP": Colors.MAGENTA,
    "SYSTEM": Colors.DIM,
}

# State colors for task transitions
_STATE_COLORS: Dict[str, str] = {
    "submitted": Colors.BLUE,
    "working": Colors.YELLOW,
    "input-required": Colors.MAGENTA,
    "completed": Colors.GREEN,
    "failed": Colors.RED,
    "canceled": Colors.DIM,
}

# Status colors for agent status bar
_STATUS_COLORS: Dict[str, str] = {
    "online": Colors.GREEN,
    "busy": Colors.YELLOW,
    "offline": Colors.RED,
    "idle": Colors.DIM,
}

# ---------------------------------------------------------------------------
#  FeedEvent Dataclass
# ---------------------------------------------------------------------------


@dataclass
class FeedEvent:
    """A single event in the activity feed.

    Attributes:
        timestamp:    ISO-style time string (HH:MM:SS).
        event_type:   One of ``a2a_send``, ``a2a_receive``, ``mcp_call``,
                      ``mcp_response``, ``task_state``, ``agent_discovery``,
                      ``info``, ``warning``, ``error``.
        source_agent: Agent that originated the event.
        target_agent: Destination agent (empty string if not applicable).
        message:      Human-readable description of the event.
        protocol:     High-level protocol -- ``A2A``, ``MCP``, or ``SYSTEM``.
        detail:       Optional dictionary with extra structured data.
    """

    timestamp: str
    event_type: str
    source_agent: str
    target_agent: str
    message: str
    protocol: str
    detail: Optional[Dict] = field(default=None)

    def to_dict(self) -> Dict:
        """Serialize the event to a plain dictionary."""
        return {
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "source_agent": self.source_agent,
            "target_agent": self.target_agent,
            "message": self.message,
            "protocol": self.protocol,
            "detail": self.detail if self.detail is not None else {},
        }


# ---------------------------------------------------------------------------
#  Helpers
# ---------------------------------------------------------------------------


def _now_stamp() -> str:
    """Return the current time as ``HH:MM:SS``."""
    return datetime.now().strftime("%H:%M:%S")


def _agent_color(agent: str) -> str:
    """Return the ANSI color code for *agent*, falling back to WHITE."""
    return AGENT_COLORS.get(agent.upper(), Colors.WHITE)


def _colorize(text: str, color: str) -> str:
    """Wrap *text* in the given ANSI *color* and reset afterward."""
    return f"{color}{text}{Colors.RESET}"


def _truncate(text: str, max_len: int = 80) -> str:
    """Truncate *text* to *max_len* characters, appending an ellipsis."""
    if len(text) <= max_len:
        return text
    return text[: max_len - 1] + "\u2026"


# ---------------------------------------------------------------------------
#  ActivityFeed
# ---------------------------------------------------------------------------


class ActivityFeed:
    """Thread-safe, color-coded terminal activity feed.

    Parameters:
        max_events: Maximum number of events to retain in the ring buffer.
        verbose:    When ``True`` every event is printed to stdout immediately.
    """

    def __init__(self, max_events: int = 500, verbose: bool = True) -> None:
        self.events: List[FeedEvent] = []
        self.max_events: int = max_events
        self.verbose: bool = verbose
        self.paused: bool = False
        self._event_count: int = 0
        self._lock: threading.Lock = threading.Lock()

    # -- internal helpers ----------------------------------------------------

    def _add_event(self, event: FeedEvent) -> None:
        """Append *event* to the buffer (thread-safe) and optionally render."""
        with self._lock:
            self.events.append(event)
            self._event_count += 1
            if len(self.events) > self.max_events:
                self.events = self.events[-self.max_events :]
        if self.verbose and not self.paused:
            self._render_event(event)

    # -- A2A logging --------------------------------------------------------

    def log_a2a_send(
        self,
        from_agent: str,
        to_agent: str,
        method: str,
        task_id: str = "",
        summary: str = "",
    ) -> None:
        """Log an outbound A2A message from *from_agent* to *to_agent*."""
        parts = [method]
        if task_id:
            parts.append(f"task={task_id[:8]}")
        if summary:
            parts.append(summary)
        msg = " | ".join(parts)
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="a2a_send",
            source_agent=from_agent,
            target_agent=to_agent,
            message=msg,
            protocol="A2A",
            detail={"method": method, "task_id": task_id, "summary": summary},
        )
        self._add_event(event)

    def log_a2a_receive(
        self, agent: str, method: str, result_summary: str
    ) -> None:
        """Log an inbound A2A response received by *agent*."""
        msg = f"{method} | {result_summary}" if result_summary else method
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="a2a_receive",
            source_agent=agent,
            target_agent="",
            message=msg,
            protocol="A2A",
            detail={"method": method, "result_summary": result_summary},
        )
        self._add_event(event)

    # -- MCP logging --------------------------------------------------------

    def log_mcp_call(
        self, agent: str, server: str, tool_name: str, args_summary: str
    ) -> None:
        """Log an MCP tool invocation by *agent*."""
        msg = f"{server}/{tool_name}({_truncate(args_summary, 60)})"
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="mcp_call",
            source_agent=agent,
            target_agent=server,
            message=msg,
            protocol="MCP",
            detail={
                "server": server,
                "tool_name": tool_name,
                "args_summary": args_summary,
            },
        )
        self._add_event(event)

    def log_mcp_response(
        self, agent: str, server: str, tool_name: str, result_summary: str
    ) -> None:
        """Log the response from an MCP tool call."""
        msg = f"{server}/{tool_name} -> {_truncate(result_summary, 60)}"
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="mcp_response",
            source_agent=agent,
            target_agent=server,
            message=msg,
            protocol="MCP",
            detail={
                "server": server,
                "tool_name": tool_name,
                "result_summary": result_summary,
            },
        )
        self._add_event(event)

    # -- Task / Pipeline logging --------------------------------------------

    def log_task_state(
        self, task_id: str, old_state: str, new_state: str, agent: str
    ) -> None:
        """Log a task state transition."""
        msg = f"task {task_id[:8]} : {old_state} -> {new_state}"
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="task_state",
            source_agent=agent,
            target_agent="",
            message=msg,
            protocol="SYSTEM",
            detail={
                "task_id": task_id,
                "old_state": old_state,
                "new_state": new_state,
            },
        )
        self._add_event(event)

    def log_agent_discovery(
        self, discoverer: str, discovered: str, skills: List[str]
    ) -> None:
        """Log when one agent discovers another."""
        skills_str = ", ".join(skills[:5])
        if len(skills) > 5:
            skills_str += f" (+{len(skills) - 5} more)"
        msg = f"discovered {discovered} with skills: [{skills_str}]"
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="agent_discovery",
            source_agent=discoverer,
            target_agent=discovered,
            message=msg,
            protocol="SYSTEM",
            detail={"discovered": discovered, "skills": skills},
        )
        self._add_event(event)

    def log_agent_registered(self, agent_name: str, skill_count: int) -> None:
        """Log when a new agent registers with the platform."""
        msg = f"agent registered with {skill_count} skill(s)"
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="info",
            source_agent=agent_name,
            target_agent="",
            message=msg,
            protocol="SYSTEM",
            detail={"agent_name": agent_name, "skill_count": skill_count},
        )
        self._add_event(event)

    def log_pipeline_start(self, pipeline_name: str, steps: int) -> None:
        """Log the start of a multi-step pipeline."""
        msg = f"pipeline '{pipeline_name}' started ({steps} steps)"
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="info",
            source_agent="ORCHESTRATOR",
            target_agent="",
            message=msg,
            protocol="SYSTEM",
            detail={"pipeline_name": pipeline_name, "steps": steps},
        )
        self._add_event(event)

    def log_pipeline_step(
        self, step_num: int, total: int, agent: str, skill: str
    ) -> None:
        """Log an individual pipeline step."""
        msg = f"step {step_num}/{total} -- {agent}/{skill}"
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="info",
            source_agent=agent,
            target_agent="",
            message=msg,
            protocol="SYSTEM",
            detail={
                "step_num": step_num,
                "total": total,
                "skill": skill,
            },
        )
        self._add_event(event)

    def log_pipeline_complete(
        self, pipeline_name: str, duration_seconds: float
    ) -> None:
        """Log the completion of a pipeline."""
        msg = (
            f"pipeline '{pipeline_name}' complete "
            f"({duration_seconds:.1f}s)"
        )
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="info",
            source_agent="ORCHESTRATOR",
            target_agent="",
            message=msg,
            protocol="SYSTEM",
            detail={
                "pipeline_name": pipeline_name,
                "duration_seconds": duration_seconds,
            },
        )
        self._add_event(event)

    # -- Generic logging ----------------------------------------------------

    def log_info(self, source: str, message: str) -> None:
        """Log an informational event."""
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="info",
            source_agent=source,
            target_agent="",
            message=message,
            protocol="SYSTEM",
        )
        self._add_event(event)

    def log_warning(self, source: str, message: str) -> None:
        """Log a warning event."""
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="warning",
            source_agent=source,
            target_agent="",
            message=message,
            protocol="SYSTEM",
        )
        self._add_event(event)

    def log_error(self, source: str, message: str) -> None:
        """Log an error event."""
        event = FeedEvent(
            timestamp=_now_stamp(),
            event_type="error",
            source_agent=source,
            target_agent="",
            message=message,
            protocol="SYSTEM",
        )
        self._add_event(event)

    # -----------------------------------------------------------------------
    #  Rendering
    # -----------------------------------------------------------------------

    def _render_event(self, event: FeedEvent) -> None:
        """Print a single event line to stdout with colors and formatting.

        Output format examples::

            14:23:01 [A2A] RECON -> COMPLIANCE : tasks/send | scan complete
            14:23:02 [MCP] RECON -> nmap_server : nmap/scan(target=10.0.0.1)
            14:23:03 [SYS] ORCHESTRATOR : pipeline 'full_audit' started (4 steps)
            14:23:04 [SYS] RECON : task a1b2c3d4 : submitted -> working
        """
        # Timestamp
        ts = _colorize(event.timestamp, Colors.DIM)

        # Protocol tag
        proto_short = {"A2A": "A2A", "MCP": "MCP", "SYSTEM": "SYS"}.get(
            event.protocol, "SYS"
        )
        proto_color = _PROTOCOL_COLORS.get(event.protocol, Colors.DIM)
        tag = _colorize(f"[{proto_short}]", proto_color)

        # Source agent
        src_color = _agent_color(event.source_agent)
        src = _colorize(event.source_agent, src_color + Colors.BOLD)

        # Direction arrow and target
        if event.event_type == "a2a_send" and event.target_agent:
            tgt_color = _agent_color(event.target_agent)
            arrow = _colorize("->", Colors.WHITE)
            tgt = _colorize(event.target_agent, tgt_color + Colors.BOLD)
            agent_part = f"{src} {arrow} {tgt}"
        elif event.event_type == "a2a_receive":
            arrow = _colorize("<-", Colors.WHITE)
            agent_part = f"{src} {arrow}"
        elif event.event_type in ("mcp_call", "mcp_response") and event.target_agent:
            tgt = _colorize(event.target_agent, Colors.MAGENTA)
            if event.event_type == "mcp_call":
                arrow = _colorize("->", Colors.WHITE)
            else:
                arrow = _colorize("<-", Colors.WHITE)
            agent_part = f"{src} {arrow} {tgt}"
        else:
            agent_part = src

        # Message color by event type
        if event.event_type == "error":
            msg = _colorize(event.message, Colors.RED)
        elif event.event_type == "warning":
            msg = _colorize(event.message, Colors.YELLOW)
        elif event.event_type == "task_state":
            # Highlight the new state
            detail = event.detail or {}
            new_state = detail.get("new_state", "")
            state_color = _STATE_COLORS.get(new_state, Colors.WHITE)
            msg = _colorize(event.message, state_color)
        elif event.event_type in ("mcp_call", "mcp_response"):
            msg = _colorize(event.message, Colors.MAGENTA)
        elif event.event_type == "agent_discovery":
            msg = _colorize(event.message, Colors.CYAN)
        else:
            msg = event.message

        line = f"  {ts} {tag} {agent_part} : {msg}"
        print(line)

    # -----------------------------------------------------------------------
    #  Box / Dashboard Rendering
    # -----------------------------------------------------------------------

    def render_feed_box(self, last_n: int = 20) -> None:
        """Draw a bordered box showing the last *last_n* events.

        Uses Unicode box-drawing characters::

            +========================================+
            |     SecureMesh Activity Feed           |
            +========================================+
            | ...events...                           |
            +----------------------------------------+
        """
        with self._lock:
            recent = self.events[-last_n:] if self.events else []

        width = 90
        inner = width - 2
        title = "SecureMesh Activity Feed"

        # Top border
        print(
            f"{Colors.CYAN}\u2554{'=' * inner}\u2557{Colors.RESET}"
        )

        # Title line
        pad_title = title.center(inner)
        print(
            f"{Colors.CYAN}\u2551{Colors.BOLD}{Colors.WHITE}"
            f"{pad_title}{Colors.RESET}{Colors.CYAN}\u2551{Colors.RESET}"
        )

        # Separator
        hbar = "\u2550" * inner
        print(
            f"{Colors.CYAN}\u2560{hbar}\u2563{Colors.RESET}"
        )

        if not recent:
            empty = "(no events)".center(inner)
            print(
                f"{Colors.CYAN}\u2551{Colors.DIM}"
                f"{empty}{Colors.RESET}{Colors.CYAN}\u2551{Colors.RESET}"
            )
        else:
            for ev in recent:
                self._render_feed_box_line(ev, inner)

        # Bottom border
        print(
            f"{Colors.CYAN}\u255a{hbar}\u255d{Colors.RESET}"
        )

    def _render_feed_box_line(self, event: FeedEvent, inner_width: int) -> None:
        """Render one event as a line inside the feed box."""
        proto_short = {"A2A": "A2A", "MCP": "MCP", "SYSTEM": "SYS"}.get(
            event.protocol, "SYS"
        )

        if event.target_agent:
            direction = (
                "->" if event.event_type in ("a2a_send", "mcp_call") else "<-"
            )
            agent_str = (
                f"{event.source_agent} {direction} {event.target_agent}"
            )
        else:
            agent_str = event.source_agent

        raw_line = (
            f" {event.timestamp} [{proto_short}] "
            f"{agent_str} : {_truncate(event.message, 48)}"
        )

        # Determine color
        if event.event_type == "error":
            color = Colors.RED
        elif event.event_type == "warning":
            color = Colors.YELLOW
        elif event.event_type in ("mcp_call", "mcp_response"):
            color = Colors.MAGENTA
        elif event.event_type in ("a2a_send", "a2a_receive"):
            color = _agent_color(event.source_agent)
        elif event.event_type == "task_state":
            detail = event.detail or {}
            new_state = detail.get("new_state", "")
            color = _STATE_COLORS.get(new_state, Colors.WHITE)
        else:
            color = Colors.WHITE

        # Pad to inner width (use raw length for padding calc)
        visible_len = len(raw_line)
        if visible_len < inner_width:
            raw_line += " " * (inner_width - visible_len)
        elif visible_len > inner_width:
            raw_line = raw_line[: inner_width - 1] + "\u2026"

        print(
            f"{Colors.CYAN}\u2551{color}{raw_line}{Colors.RESET}"
            f"{Colors.CYAN}\u2551{Colors.RESET}"
        )

    def render_agent_status_bar(self, agents: Dict[str, str]) -> None:
        """Render a horizontal status bar for registered agents.

        Parameters:
            agents: Mapping of agent name to status string
                    (``online``, ``busy``, ``offline``, ``idle``).

        Example output::

            [RECON: online] [COMPLIANCE: busy] [THREAT_INTEL: online]
        """
        segments: List[str] = []
        for name, status in agents.items():
            agent_clr = _agent_color(name)
            status_clr = _STATUS_COLORS.get(status.lower(), Colors.DIM)
            segment = (
                f"{Colors.DIM}[{Colors.RESET}"
                f"{agent_clr}{Colors.BOLD}{name}{Colors.RESET}"
                f": "
                f"{status_clr}{status}{Colors.RESET}"
                f"{Colors.DIM}]{Colors.RESET}"
            )
            segments.append(segment)
        print("  " + "  ".join(segments))

    def render_summary_box(self, title: str, stats: Dict[str, str]) -> None:
        """Render a compact box displaying key-value statistics.

        Parameters:
            title: Box title.
            stats: Key-value pairs to display.
        """
        width = 50
        inner = width - 2

        # Determine max key length for alignment
        max_key = max((len(k) for k in stats), default=10)

        # Pre-compute horizontal bar
        hbar = "\u2550" * inner

        # Top border
        print(f"{Colors.BLUE}\u2554{hbar}\u2557{Colors.RESET}")

        # Title
        pad_title = title.center(inner)
        print(
            f"{Colors.BLUE}\u2551{Colors.BOLD}{Colors.WHITE}"
            f"{pad_title}{Colors.RESET}{Colors.BLUE}\u2551{Colors.RESET}"
        )

        # Separator
        print(f"{Colors.BLUE}\u2560{hbar}\u2563{Colors.RESET}")

        # Rows
        for key, val in stats.items():
            row = f"  {key:<{max_key}}  {val}"
            visible_len = len(row)
            if visible_len < inner:
                row += " " * (inner - visible_len)
            elif visible_len > inner:
                row = row[: inner - 1] + "\u2026"
            print(
                f"{Colors.BLUE}\u2551{Colors.WHITE}"
                f"{row}{Colors.RESET}{Colors.BLUE}\u2551{Colors.RESET}"
            )

        # Bottom border
        print(f"{Colors.BLUE}\u255a{hbar}\u255d{Colors.RESET}")

    # -----------------------------------------------------------------------
    #  Data Access
    # -----------------------------------------------------------------------

    def get_events(
        self, last_n: int = 0, event_type: str = ""
    ) -> List[FeedEvent]:
        """Return events, optionally filtered by count and type.

        Parameters:
            last_n:     If > 0, return only the most recent *last_n* events.
            event_type: If non-empty, return only events matching this type.

        Returns:
            A list of :class:`FeedEvent` instances.
        """
        with self._lock:
            result = list(self.events)

        if event_type:
            result = [e for e in result if e.event_type == event_type]
        if last_n > 0:
            result = result[-last_n:]
        return result

    def get_summary(self) -> Dict:
        """Return aggregate statistics about the feed.

        Returns a dict with keys:

        * ``total_events`` -- Total number of events ever recorded.
        * ``events_by_type`` -- Count per ``event_type``.
        * ``events_by_agent`` -- Count per ``source_agent``.
        * ``events_by_protocol`` -- Count per ``protocol``.
        """
        with self._lock:
            snapshot = list(self.events)

        by_type: Dict[str, int] = {}
        by_agent: Dict[str, int] = {}
        by_proto: Dict[str, int] = {}

        for ev in snapshot:
            by_type[ev.event_type] = by_type.get(ev.event_type, 0) + 1
            by_agent[ev.source_agent] = by_agent.get(ev.source_agent, 0) + 1
            by_proto[ev.protocol] = by_proto.get(ev.protocol, 0) + 1

        return {
            "total_events": self._event_count,
            "events_by_type": by_type,
            "events_by_agent": by_agent,
            "events_by_protocol": by_proto,
        }

    def export_events(self) -> List[Dict]:
        """Serialize all buffered events to a list of dicts."""
        with self._lock:
            return [e.to_dict() for e in self.events]

    def clear(self) -> None:
        """Remove all buffered events. The event counter is preserved."""
        with self._lock:
            self.events.clear()


# ---------------------------------------------------------------------------
#  Banner
# ---------------------------------------------------------------------------


def print_banner() -> None:
    """Print the SecureMesh ASCII art banner to the terminal."""
    BANNER = r"""
   ____                            __  __           _
  / ___|  ___  ___ _   _ _ __ ___|  \/  | ___  ___| |__
  \___ \ / _ \/ __| | | | '__/ _ \ |\/| |/ _ \/ __| '_ \
   ___) |  __/ (__| |_| | | |  __/ |  | |  __/\__ \ | | |
  |____/ \___|\___|\__,_|_|  \___|_|  |_|\___||___/_| |_|

  Enterprise AI Security Orchestrator
  A2A + MCP Multi-Agent Platform
    """
    print(f"{Colors.BOLD}{Colors.CYAN}{BANNER}{Colors.RESET}")


# ---------------------------------------------------------------------------
#  Utility Display Functions
# ---------------------------------------------------------------------------


def format_table(
    headers: List[str],
    rows: List[List[str]],
    col_widths: Optional[List[int]] = None,
) -> str:
    """Format data as a terminal table with box-drawing characters.

    Parameters:
        headers:    Column header strings.
        rows:       List of rows, each row a list of cell strings.
        col_widths: Optional explicit column widths.  When ``None`` widths are
                    calculated from the data.

    Returns:
        A multi-line string ready to print.
    """
    num_cols = len(headers)

    # Ensure every row has the right number of columns
    normalized_rows: List[List[str]] = []
    for row in rows:
        padded = list(row) + [""] * max(0, num_cols - len(row))
        normalized_rows.append(padded[:num_cols])

    # Determine column widths
    if col_widths is None:
        col_widths = [len(h) for h in headers]
        for row in normalized_rows:
            for i, cell in enumerate(row):
                if len(cell) > col_widths[i]:
                    col_widths[i] = len(cell)
    # Add a little padding
    col_widths = [w + 2 for w in col_widths]

    def _hline(left: str, mid: str, right: str, fill: str = "\u2550") -> str:
        segments = [fill * w for w in col_widths]
        return left + mid.join(segments) + right

    def _row(cells: List[str]) -> str:
        parts: List[str] = []
        for i, cell in enumerate(cells):
            parts.append(f" {cell:<{col_widths[i] - 1}}")
        return "\u2551" + "\u2502".join(parts) + "\u2551"

    lines: List[str] = []
    lines.append(_hline("\u2554", "\u2564", "\u2557"))
    lines.append(_row(headers))
    lines.append(_hline("\u2560", "\u256a", "\u2563"))
    for row in normalized_rows:
        lines.append(_row(row))
    lines.append(_hline("\u255a", "\u2567", "\u255d"))

    return "\n".join(lines)


def format_progress_bar(
    current: int, total: int, width: int = 40, label: str = ""
) -> str:
    """Format a terminal progress bar.

    Parameters:
        current: Current progress value.
        total:   Maximum value (100 %).
        width:   Character width of the bar (not including label).
        label:   Optional label prepended to the bar.

    Returns:
        A single-line string, e.g.::

            Scanning  [################--------]  67%
    """
    if total <= 0:
        fraction = 0.0
    else:
        fraction = min(current / total, 1.0)
    filled = int(width * fraction)
    empty = width - filled

    pct = int(fraction * 100)

    # Color the filled portion
    if pct >= 80:
        bar_color = Colors.GREEN
    elif pct >= 40:
        bar_color = Colors.YELLOW
    else:
        bar_color = Colors.RED

    bar = (
        f"{bar_color}{'#' * filled}{Colors.DIM}{'-' * empty}{Colors.RESET}"
    )
    prefix = f"{label}  " if label else ""
    return f"{prefix}[{bar}]  {pct}%"


def format_risk_gauge(score: float, label: str = "Risk Score") -> str:
    """Format a visual risk gauge from 0 to 100.

    Parameters:
        score: Risk score between 0 and 100.
        label: Label displayed alongside the gauge.

    Returns:
        A multi-line string showing the gauge, e.g.::

            Risk Score : 72 / 100
            [##############------]  HIGH
    """
    clamped = max(0.0, min(score, 100.0))
    bar_width = 30
    filled = int(bar_width * (clamped / 100.0))
    empty = bar_width - filled

    # Severity thresholds
    if clamped >= 80:
        severity = "CRITICAL"
        color = Colors.RED
    elif clamped >= 60:
        severity = "HIGH"
        color = Colors.YELLOW
    elif clamped >= 40:
        severity = "MEDIUM"
        color = Colors.YELLOW
    elif clamped >= 20:
        severity = "LOW"
        color = Colors.GREEN
    else:
        severity = "MINIMAL"
        color = Colors.GREEN

    score_line = f"  {Colors.BOLD}{label}{Colors.RESET} : {color}{clamped:.0f}{Colors.RESET} / 100"
    bar = (
        f"  [{color}{'#' * filled}{Colors.DIM}{'-' * empty}{Colors.RESET}]"
        f"  {color}{Colors.BOLD}{severity}{Colors.RESET}"
    )
    return f"{score_line}\n{bar}"


def format_grade_badge(grade: str) -> str:
    """Format a letter grade with appropriate color.

    Grade coloring:
        * A, B -- green
        * C, D -- yellow
        * F    -- red

    Parameters:
        grade: A single letter grade (``A``, ``B``, ``C``, ``D``, ``F``).

    Returns:
        A colored badge string, e.g. ``[ A ]``.
    """
    grade_upper = grade.strip().upper()[:1] if grade else "?"

    if grade_upper in ("A", "B"):
        color = Colors.GREEN
    elif grade_upper in ("C", "D"):
        color = Colors.YELLOW
    elif grade_upper == "F":
        color = Colors.RED
    else:
        color = Colors.WHITE

    return (
        f"{Colors.BOLD}{color}[ {grade_upper} ]{Colors.RESET}"
    )


# ---------------------------------------------------------------------------
#  Demonstration / Self-Test
# ---------------------------------------------------------------------------


def _demo() -> None:
    """Run a quick demonstration of the activity feed."""
    import time

    print_banner()
    print()

    feed = ActivityFeed(verbose=True)

    # Simulated agent registration
    feed.log_agent_registered("RECON", 4)
    feed.log_agent_registered("COMPLIANCE", 3)
    feed.log_agent_registered("THREAT_INTEL", 5)
    feed.log_agent_registered("RISK_ANALYST", 2)
    time.sleep(0.05)

    # Agent discovery
    feed.log_agent_discovery(
        "ORCHESTRATOR",
        "RECON",
        ["network_scan", "port_scan", "vuln_scan", "asset_enum"],
    )
    feed.log_agent_discovery(
        "ORCHESTRATOR",
        "COMPLIANCE",
        ["nist_check", "cmmc_audit", "policy_review"],
    )
    time.sleep(0.05)

    # Pipeline start
    feed.log_pipeline_start("full_security_audit", 4)
    time.sleep(0.05)

    # A2A communications
    feed.log_a2a_send(
        "ORCHESTRATOR",
        "RECON",
        "tasks/send",
        task_id="a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        summary="initiate network scan",
    )
    feed.log_task_state(
        "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        "submitted",
        "working",
        "RECON",
    )
    time.sleep(0.05)

    # MCP tool calls
    feed.log_mcp_call(
        "RECON", "nmap_server", "network_scan", "target=10.0.0.0/24"
    )
    feed.log_mcp_response(
        "RECON",
        "nmap_server",
        "network_scan",
        "found 23 hosts, 147 open ports",
    )
    time.sleep(0.05)

    # Pipeline step
    feed.log_pipeline_step(1, 4, "RECON", "network_scan")
    feed.log_a2a_receive("ORCHESTRATOR", "tasks/get", "scan complete, 23 hosts found")
    time.sleep(0.05)

    # Threat intel
    feed.log_a2a_send(
        "ORCHESTRATOR",
        "THREAT_INTEL",
        "tasks/send",
        task_id="b2c3d4e5-f6a7-8901-bcde-f23456789012",
        summary="correlate findings with threat feeds",
    )
    feed.log_mcp_call(
        "THREAT_INTEL",
        "mitre_server",
        "attack_lookup",
        "techniques=T1046,T1059",
    )
    feed.log_mcp_response(
        "THREAT_INTEL",
        "mitre_server",
        "attack_lookup",
        "matched 3 ATT&CK techniques",
    )
    time.sleep(0.05)

    # Compliance check
    feed.log_pipeline_step(2, 4, "THREAT_INTEL", "attack_lookup")
    feed.log_a2a_send(
        "ORCHESTRATOR",
        "COMPLIANCE",
        "tasks/send",
        task_id="c3d4e5f6-a7b8-9012-cdef-345678901234",
        summary="run CMMC Level 2 audit",
    )
    feed.log_mcp_call(
        "COMPLIANCE",
        "policy_server",
        "cmmc_check",
        "level=2, scope=network",
    )
    feed.log_mcp_response(
        "COMPLIANCE",
        "policy_server",
        "cmmc_check",
        "72/110 controls satisfied",
    )
    feed.log_pipeline_step(3, 4, "COMPLIANCE", "cmmc_check")
    time.sleep(0.05)

    # Risk assessment
    feed.log_a2a_send(
        "ORCHESTRATOR",
        "RISK_ANALYST",
        "tasks/send",
        task_id="d4e5f6a7-b8c9-0123-defa-456789012345",
        summary="calculate aggregate risk",
    )
    feed.log_task_state(
        "d4e5f6a7-b8c9-0123-defa-456789012345",
        "submitted",
        "working",
        "RISK_ANALYST",
    )
    feed.log_task_state(
        "d4e5f6a7-b8c9-0123-defa-456789012345",
        "working",
        "completed",
        "RISK_ANALYST",
    )
    feed.log_pipeline_step(4, 4, "RISK_ANALYST", "risk_calc")
    feed.log_pipeline_complete("full_security_audit", 12.7)
    time.sleep(0.05)

    # A warning and an error for demonstration
    feed.log_warning(
        "COMPLIANCE",
        "3 controls have incomplete evidence -- manual review required",
    )
    feed.log_error(
        "THREAT_INTEL",
        "failed to reach AlienVault OTX feed (timeout after 30s)",
    )

    # ---------------------------------------------------------------
    print()
    feed.render_feed_box(last_n=15)
    print()

    # Agent status bar
    feed.render_agent_status_bar(
        {
            "RECON": "online",
            "COMPLIANCE": "busy",
            "THREAT_INTEL": "online",
            "RISK_ANALYST": "idle",
            "ORCHESTRATOR": "online",
        }
    )
    print()

    # Summary box
    summary = feed.get_summary()
    feed.render_summary_box(
        "Feed Summary",
        {
            "Total Events": str(summary["total_events"]),
            "A2A Events": str(summary["events_by_protocol"].get("A2A", 0)),
            "MCP Events": str(summary["events_by_protocol"].get("MCP", 0)),
            "System Events": str(
                summary["events_by_protocol"].get("SYSTEM", 0)
            ),
            "Agents Active": str(len(summary["events_by_agent"])),
        },
    )
    print()

    # Utility function demos
    print(f"{Colors.BOLD}  Table Demo:{Colors.RESET}")
    table = format_table(
        headers=["Agent", "Role", "Status", "Tasks"],
        rows=[
            ["RECON", "Network Scanner", "online", "14"],
            ["COMPLIANCE", "Audit Engine", "busy", "7"],
            ["THREAT_INTEL", "Threat Correlator", "online", "9"],
            ["RISK_ANALYST", "Risk Calculator", "idle", "3"],
        ],
    )
    for line in table.split("\n"):
        print(f"  {line}")
    print()

    print(f"{Colors.BOLD}  Progress Bars:{Colors.RESET}")
    print(f"  {format_progress_bar(17, 23, label='Scanning')}")
    print(f"  {format_progress_bar(72, 110, label='Controls')}")
    print(f"  {format_progress_bar(4, 4, label='Pipeline')}")
    print()

    print(f"{Colors.BOLD}  Risk Gauge:{Colors.RESET}")
    print(format_risk_gauge(72.0))
    print()

    print(f"{Colors.BOLD}  Grade Badges:{Colors.RESET}")
    for g in ["A", "B", "C", "D", "F"]:
        print(f"    {format_grade_badge(g)}  Grade {g}")
    print()


# ---------------------------------------------------------------------------
#  Entrypoint
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    _demo()
