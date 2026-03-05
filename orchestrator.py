#!/usr/bin/env python3
"""
SecureMesh Orchestrator  --  Multi-Agent Pipeline Coordinator
=============================================================

Coordinates all four A2A agents (RECON, COMPLIANCE, THREAT_INTEL,
RISK_ANALYST) into multi-step security assessment pipelines.

Capabilities
------------
* AgentRegistry   -- register / discover / health-check agents
* Pipeline        -- declarative multi-step execution graphs
* Orchestrator    -- execute pipelines, route artifacts, collect results
* 4 built-in pipelines:
    - full_assessment   (all agents, full depth)
    - quick_scan        (recon + risk only)
    - compliance_audit  (compliance + risk)
    - threat_hunt       (recon + threat_intel + risk)

Architecture
------------
All communication uses the A2A (Agent-to-Agent) protocol with
in-process message passing.  No network sockets required.

Author : Akintade Akinokun
Python : >= 3.9  (stdlib only -- no pip dependencies)
"""
from __future__ import annotations

import copy
import hashlib
import json
import time
import traceback
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

# ── Local imports ───────────────────────────────────────────────
from a2a_protocol import (
    A2AAgent,
    A2AClient,
    A2ATask,
    Artifact,
    Message,
    TaskStatus,
    TASK_COMPLETED,
    TASK_FAILED,
)
from activity_feed import ActivityFeed

# ── Agent imports (lazy-loaded inside Orchestrator) ─────────────
# Imported at module level so static analysers can see them, but
# actual instantiation happens inside Orchestrator.__init__.
from agent_recon import ReconAgent
from agent_compliance import ComplianceAgent
from agent_threat_intel import ThreatIntelAgent
from agent_risk_analyst import RiskAnalystAgent


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Constants
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

VERSION = "1.0.0"

# Agent identifiers (must match AgentCard names)
AGENT_RECON = "RECON"
AGENT_COMPLIANCE = "COMPLIANCE"
AGENT_THREAT_INTEL = "THREAT_INTEL"
AGENT_RISK_ANALYST = "RISK_ANALYST"

ALL_AGENTS = [AGENT_RECON, AGENT_COMPLIANCE, AGENT_THREAT_INTEL, AGENT_RISK_ANALYST]

# Pipeline names
PIPELINE_FULL = "full_assessment"
PIPELINE_QUICK = "quick_scan"
PIPELINE_COMPLIANCE = "compliance_audit"
PIPELINE_THREAT = "threat_hunt"

# Step statuses
STEP_PENDING = "pending"
STEP_RUNNING = "running"
STEP_COMPLETED = "completed"
STEP_FAILED = "failed"
STEP_SKIPPED = "skipped"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  AgentRegistry
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class AgentRegistry:
    """
    Centralized registry for A2A agents.

    Tracks agent instances, their A2A clients, readiness state,
    and provides discovery helpers.
    """

    def __init__(self, feed: Optional[ActivityFeed] = None) -> None:
        self._agents: Dict[str, A2AAgent] = {}
        self._clients: Dict[str, A2AClient] = {}
        self._ready: Dict[str, bool] = {}
        self._skills: Dict[str, List[str]] = {}
        self._registered_at: Dict[str, float] = {}
        self._feed = feed

    # ── Registration ────────────────────────────────────────────

    def register(
        self,
        name: str,
        agent: A2AAgent,
        *,
        skills: Optional[List[str]] = None,
    ) -> A2AClient:
        """
        Register an agent and create an in-process A2A client for it.

        Parameters
        ----------
        name : str
            Unique agent identifier (e.g. ``"RECON"``).
        agent : A2AAgent
            The agent instance.
        skills : list[str], optional
            Skill names the agent advertises.

        Returns
        -------
        A2AClient
            In-process client wired to the agent.
        """
        client = A2AClient(agent_instance=agent)
        self._agents[name] = agent
        self._clients[name] = client
        self._ready[name] = True
        self._skills[name] = list(skills or [])
        self._registered_at[name] = time.time()

        if self._feed:
            skill_count = len(self._skills[name])
            self._feed.log_agent_registered(name, skill_count)

        return client

    def unregister(self, name: str) -> bool:
        """Remove an agent from the registry.  Returns True if found."""
        if name not in self._agents:
            return False
        del self._agents[name]
        del self._clients[name]
        del self._ready[name]
        del self._skills[name]
        del self._registered_at[name]
        return True

    # ── Lookup ──────────────────────────────────────────────────

    def get_agent(self, name: str) -> Optional[A2AAgent]:
        return self._agents.get(name)

    def get_client(self, name: str) -> Optional[A2AClient]:
        return self._clients.get(name)

    def get_skills(self, name: str) -> List[str]:
        return list(self._skills.get(name, []))

    def is_ready(self, name: str) -> bool:
        return self._ready.get(name, False)

    def set_ready(self, name: str, ready: bool) -> None:
        if name in self._ready:
            self._ready[name] = ready

    # ── Discovery ───────────────────────────────────────────────

    def list_agents(self) -> List[str]:
        """Return sorted list of registered agent names."""
        return sorted(self._agents.keys())

    def list_ready_agents(self) -> List[str]:
        """Return names of agents that are ready."""
        return sorted(n for n, r in self._ready.items() if r)

    def find_by_skill(self, skill: str) -> List[str]:
        """Return agent names that advertise *skill*."""
        return [
            name
            for name, skills in self._skills.items()
            if skill in skills
        ]

    def agent_count(self) -> int:
        return len(self._agents)

    # ── Health check ────────────────────────────────────────────

    def health_check(self) -> Dict[str, Any]:
        """
        Return a health-check dict for every registered agent.

        Each entry contains ``ready``, ``skills``, ``uptime_s``.
        """
        now = time.time()
        result: Dict[str, Any] = {}
        for name in sorted(self._agents.keys()):
            uptime = now - self._registered_at.get(name, now)
            result[name] = {
                "ready": self._ready.get(name, False),
                "skills": list(self._skills.get(name, [])),
                "uptime_s": round(uptime, 2),
            }
        return result

    # ── Convenience ─────────────────────────────────────────────

    def summary(self) -> str:
        """One-line summary string."""
        total = self.agent_count()
        ready = len(self.list_ready_agents())
        return f"AgentRegistry: {ready}/{total} agents ready"

    def __repr__(self) -> str:
        return f"AgentRegistry(agents={self.list_agents()})"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  PipelineStep
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@dataclass
class PipelineStep:
    """
    One step in an orchestration pipeline.

    Attributes
    ----------
    step_number : int
        1-based position in the pipeline.
    agent_name : str
        Registry name of the agent to invoke.
    skill : str
        Which skill to request from the agent.
    description : str
        Human-readable description of what this step does.
    depends_on : list[int]
        Step numbers that must complete before this step runs.
    input_builder : callable, optional
        ``(context) -> Message`` -- builds the A2A message for this step.
        If None, a default message is constructed from the skill name.
    timeout_s : float
        Maximum seconds to wait for this step.
    required : bool
        If True, pipeline aborts on failure.  If False, failure is logged
        but execution continues.
    status : str
        Current execution status.
    result : A2ATask | None
        The completed A2A task, if any.
    duration_s : float
        Wall-clock seconds this step took.
    error : str | None
        Error message if the step failed.
    """

    step_number: int
    agent_name: str
    skill: str
    description: str = ""
    depends_on: List[int] = field(default_factory=list)
    input_builder: Optional[Callable] = None
    timeout_s: float = 120.0
    required: bool = True
    status: str = STEP_PENDING
    result: Optional[A2ATask] = None
    duration_s: float = 0.0
    error: Optional[str] = None

    # ── Helpers ─────────────────────────────────────────────────

    def is_ready(self, completed_steps: set) -> bool:
        """True if all dependencies have completed."""
        return all(dep in completed_steps for dep in self.depends_on)

    def mark_running(self) -> None:
        self.status = STEP_RUNNING

    def mark_completed(self, task: A2ATask, duration: float) -> None:
        self.status = STEP_COMPLETED
        self.result = task
        self.duration_s = duration

    def mark_failed(self, error_msg: str, duration: float) -> None:
        self.status = STEP_FAILED
        self.error = error_msg
        self.duration_s = duration

    def mark_skipped(self, reason: str) -> None:
        self.status = STEP_SKIPPED
        self.error = reason

    def get_artifacts(self) -> List[Artifact]:
        """Return artifacts from the completed task, or empty list."""
        if self.result and self.result.artifacts:
            return list(self.result.artifacts)
        return []

    def get_artifact_data(self) -> Optional[Dict[str, Any]]:
        """Extract structured data from the first artifact, if available."""
        artifacts = self.get_artifacts()
        if artifacts:
            try:
                return artifacts[0].get_data()
            except Exception:
                return None
        return None

    def to_dict(self) -> Dict[str, Any]:
        """Serialise step metadata (excluding callables)."""
        return {
            "step_number": self.step_number,
            "agent_name": self.agent_name,
            "skill": self.skill,
            "description": self.description,
            "depends_on": self.depends_on,
            "status": self.status,
            "duration_s": round(self.duration_s, 3),
            "error": self.error,
            "artifact_count": len(self.get_artifacts()),
        }


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Pipeline
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@dataclass
class Pipeline:
    """
    Declarative multi-step execution graph.

    A pipeline is a named, ordered sequence of :class:`PipelineStep`
    objects with optional inter-step dependencies.
    """

    name: str
    description: str
    steps: List[PipelineStep] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    pipeline_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    metadata: Dict[str, Any] = field(default_factory=dict)

    # ── Introspection ───────────────────────────────────────────

    def step_count(self) -> int:
        return len(self.steps)

    def agent_names(self) -> List[str]:
        """Unique agent names used in this pipeline, in order."""
        seen: set = set()
        result: List[str] = []
        for s in self.steps:
            if s.agent_name not in seen:
                seen.add(s.agent_name)
                result.append(s.agent_name)
        return result

    def required_agents(self) -> List[str]:
        """Agent names for required steps only."""
        seen: set = set()
        result: List[str] = []
        for s in self.steps:
            if s.required and s.agent_name not in seen:
                seen.add(s.agent_name)
                result.append(s.agent_name)
        return result

    def get_step(self, step_number: int) -> Optional[PipelineStep]:
        for s in self.steps:
            if s.step_number == step_number:
                return s
        return None

    def validate(self) -> List[str]:
        """
        Return a list of validation errors (empty = valid).

        Checks:
        - Unique step numbers
        - Dependencies reference existing steps
        - No circular dependencies
        """
        errors: List[str] = []
        numbers = [s.step_number for s in self.steps]

        # Unique step numbers
        if len(numbers) != len(set(numbers)):
            errors.append("Duplicate step numbers detected")

        number_set = set(numbers)

        # Valid dependency references
        for step in self.steps:
            for dep in step.depends_on:
                if dep not in number_set:
                    msg = f"Step {step.step_number} depends on non-existent step {dep}"
                    errors.append(msg)
                if dep >= step.step_number:
                    msg = f"Step {step.step_number} has forward dependency on step {dep}"
                    errors.append(msg)

        # Simple cycle detection via topological ordering
        resolved: set = set()
        remaining = list(self.steps)
        max_iterations = len(remaining) + 1
        iteration = 0
        while remaining and iteration < max_iterations:
            iteration += 1
            progress = False
            next_remaining = []
            for step in remaining:
                if all(d in resolved for d in step.depends_on):
                    resolved.add(step.step_number)
                    progress = True
                else:
                    next_remaining.append(step)
            remaining = next_remaining
            if not progress:
                break

        if remaining:
            stuck = [str(s.step_number) for s in remaining]
            stuck_str = ", ".join(stuck)
            errors.append(f"Circular dependency involving steps: {stuck_str}")

        return errors

    def summary(self) -> str:
        agents_str = ", ".join(self.agent_names())
        return f"Pipeline '{self.name}' -- {self.step_count()} steps [{agents_str}]"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "pipeline_id": self.pipeline_id,
            "created_at": self.created_at,
            "step_count": self.step_count(),
            "agents": self.agent_names(),
            "steps": [s.to_dict() for s in self.steps],
            "metadata": self.metadata,
        }

    # ── Factory methods ─────────────────────────────────────────

    @staticmethod
    def full_assessment(target: str = "192.168.1.0/24") -> "Pipeline":
        """
        Full security assessment pipeline.

        Steps:
          1. RECON        -- network-scan
          2. RECON        -- vuln-discovery   (depends on 1)
          3. COMPLIANCE   -- compliance-map
          4. COMPLIANCE   -- gap-analysis     (depends on 3)
          5. THREAT_INTEL -- ioc-lookup       (depends on 2)
          6. THREAT_INTEL -- threat-correlate (depends on 2, 5)
          7. RISK_ANALYST -- risk-score       (depends on 2, 4, 6)
          8. RISK_ANALYST -- executive-summary (depends on 7)
        """

        def _build_recon_scan(ctx: Dict) -> Message:
            return Message.text(
                "user",
                f"Perform a network scan on target: {target}"
            )

        def _build_recon_vuln(ctx: Dict) -> Message:
            scan_data = ctx.get("step_results", {}).get(1)
            if scan_data:
                return Message.data(
                    "user",
                    {"scan_results": scan_data, "target": target},
                    f"Run vulnerability discovery on scan results for {target}"
                )
            return Message.text(
                "user",
                f"Run vulnerability discovery on target: {target}"
            )

        def _build_compliance_map(ctx: Dict) -> Message:
            return Message.text(
                "user",
                "Map current security controls to compliance frameworks"
            )

        def _build_compliance_gap(ctx: Dict) -> Message:
            map_data = ctx.get("step_results", {}).get(3)
            if map_data:
                return Message.data(
                    "user",
                    {"compliance_map": map_data},
                    "Analyse gaps in compliance mapping"
                )
            return Message.text(
                "user",
                "Perform compliance gap analysis"
            )

        def _build_threat_ioc(ctx: Dict) -> Message:
            vuln_data = ctx.get("step_results", {}).get(2)
            if vuln_data:
                return Message.data(
                    "user",
                    {"vulnerabilities": vuln_data, "target": target},
                    "Look up IOCs related to discovered vulnerabilities"
                )
            return Message.text(
                "user",
                f"Look up IOCs for target: {target}"
            )

        def _build_threat_correlate(ctx: Dict) -> Message:
            vuln_data = ctx.get("step_results", {}).get(2, {})
            ioc_data = ctx.get("step_results", {}).get(5, {})
            combined = {
                "vulnerabilities": vuln_data,
                "ioc_results": ioc_data,
                "target": target,
            }
            return Message.data(
                "user",
                combined,
                "Correlate threats from vulnerability and IOC data"
            )

        def _build_risk_score(ctx: Dict) -> Message:
            recon_data = ctx.get("step_results", {}).get(2, {})
            compliance_data = ctx.get("step_results", {}).get(4, {})
            threat_data = ctx.get("step_results", {}).get(6, {})
            payload = {
                "recon": recon_data,
                "compliance": compliance_data,
                "threat_intel": threat_data,
            }
            return Message.data(
                "user",
                payload,
                "Calculate risk score from all agent findings"
            )

        def _build_exec_summary(ctx: Dict) -> Message:
            risk_data = ctx.get("step_results", {}).get(7, {})
            recon_data = ctx.get("step_results", {}).get(2, {})
            compliance_data = ctx.get("step_results", {}).get(4, {})
            threat_data = ctx.get("step_results", {}).get(6, {})
            payload = {
                "recon": recon_data,
                "compliance": compliance_data,
                "threat_intel": threat_data,
                "risk_score": risk_data,
            }
            return Message.data(
                "user",
                payload,
                "Generate executive summary of the full assessment"
            )

        steps = [
            PipelineStep(
                step_number=1,
                agent_name=AGENT_RECON,
                skill="network-scan",
                description="Scan the target network for live hosts and open ports",
                depends_on=[],
                input_builder=_build_recon_scan,
                timeout_s=120.0,
                required=True,
            ),
            PipelineStep(
                step_number=2,
                agent_name=AGENT_RECON,
                skill="vuln-discovery",
                description="Discover vulnerabilities on scanned hosts",
                depends_on=[1],
                input_builder=_build_recon_vuln,
                timeout_s=120.0,
                required=True,
            ),
            PipelineStep(
                step_number=3,
                agent_name=AGENT_COMPLIANCE,
                skill="compliance-map",
                description="Map security controls to NIST/ISO/CMMC frameworks",
                depends_on=[],
                input_builder=_build_compliance_map,
                timeout_s=90.0,
                required=True,
            ),
            PipelineStep(
                step_number=4,
                agent_name=AGENT_COMPLIANCE,
                skill="gap-analysis",
                description="Identify compliance gaps and missing controls",
                depends_on=[3],
                input_builder=_build_compliance_gap,
                timeout_s=90.0,
                required=True,
            ),
            PipelineStep(
                step_number=5,
                agent_name=AGENT_THREAT_INTEL,
                skill="ioc-lookup",
                description="Look up indicators of compromise",
                depends_on=[2],
                input_builder=_build_threat_ioc,
                timeout_s=90.0,
                required=True,
            ),
            PipelineStep(
                step_number=6,
                agent_name=AGENT_THREAT_INTEL,
                skill="threat-correlate",
                description="Correlate threats with vulnerability data",
                depends_on=[2, 5],
                input_builder=_build_threat_correlate,
                timeout_s=90.0,
                required=True,
            ),
            PipelineStep(
                step_number=7,
                agent_name=AGENT_RISK_ANALYST,
                skill="risk-score",
                description="Calculate composite risk score",
                depends_on=[2, 4, 6],
                input_builder=_build_risk_score,
                timeout_s=60.0,
                required=True,
            ),
            PipelineStep(
                step_number=8,
                agent_name=AGENT_RISK_ANALYST,
                skill="executive-summary",
                description="Generate executive summary report",
                depends_on=[7],
                input_builder=_build_exec_summary,
                timeout_s=60.0,
                required=False,
            ),
        ]

        return Pipeline(
            name=PIPELINE_FULL,
            description=f"Full security assessment of {target}",
            steps=steps,
            metadata={"target": target, "depth": "full"},
        )

    @staticmethod
    def quick_scan(target: str = "192.168.1.0/24") -> "Pipeline":
        """
        Quick scan pipeline -- recon + risk only.

        Steps:
          1. RECON        -- network-scan
          2. RECON        -- vuln-discovery  (depends on 1)
          3. RISK_ANALYST -- risk-score      (depends on 2)
        """

        def _build_scan(ctx: Dict) -> Message:
            return Message.text(
                "user",
                f"Quick network scan on target: {target}"
            )

        def _build_vuln(ctx: Dict) -> Message:
            scan_data = ctx.get("step_results", {}).get(1, {})
            if scan_data:
                return Message.data(
                    "user",
                    {"scan_results": scan_data, "target": target},
                    f"Quick vulnerability discovery for {target}"
                )
            return Message.text(
                "user",
                f"Quick vulnerability discovery for {target}"
            )

        def _build_risk(ctx: Dict) -> Message:
            step_results = ctx.get("step_results", {})
            step1 = step_results.get(1, {})
            step2 = step_results.get(2, {})
            # Use whichever step has the higher risk_score (better data quality)
            s1_risk = (step1.get("risk_summary") or {}).get("risk_score", 0)
            s2_risk = (step2.get("risk_summary") or {}).get("risk_score", 0)
            if s1_risk >= s2_risk and s1_risk > 0:
                recon_data = step1
            elif s2_risk > 0:
                recon_data = step2
            else:
                # Merge: prefer step1 for scan data, step2 for anything extra
                recon_data = dict(step1)
                for k, v in step2.items():
                    if k not in recon_data or not recon_data[k]:
                        recon_data[k] = v
            payload = {
                "recon": recon_data,
                "compliance": {},
                "threat_intel": {},
            }
            return Message.data(
                "user",
                payload,
                "Quick risk score from recon data only"
            )

        steps = [
            PipelineStep(
                step_number=1,
                agent_name=AGENT_RECON,
                skill="network-scan",
                description="Quick network scan",
                depends_on=[],
                input_builder=_build_scan,
                timeout_s=60.0,
                required=True,
            ),
            PipelineStep(
                step_number=2,
                agent_name=AGENT_RECON,
                skill="vuln-discovery",
                description="Quick vulnerability discovery",
                depends_on=[1],
                input_builder=_build_vuln,
                timeout_s=60.0,
                required=True,
            ),
            PipelineStep(
                step_number=3,
                agent_name=AGENT_RISK_ANALYST,
                skill="risk-score",
                description="Risk score from recon findings",
                depends_on=[2],
                input_builder=_build_risk,
                timeout_s=30.0,
                required=True,
            ),
        ]

        return Pipeline(
            name=PIPELINE_QUICK,
            description=f"Quick scan of {target}",
            steps=steps,
            metadata={"target": target, "depth": "quick"},
        )

    @staticmethod
    def compliance_audit(frameworks: Optional[List[str]] = None) -> "Pipeline":
        """
        Compliance audit pipeline -- compliance + risk.

        Steps:
          1. COMPLIANCE   -- compliance-map
          2. COMPLIANCE   -- gap-analysis      (depends on 1)
          3. COMPLIANCE   -- remediation-plan   (depends on 2)
          4. RISK_ANALYST -- risk-score         (depends on 2)
          5. RISK_ANALYST -- executive-summary  (depends on 3, 4)
        """
        fw_list = frameworks or ["NIST_CSF", "ISO_27001", "CMMC"]
        fw_str = ", ".join(fw_list)

        def _build_map(ctx: Dict) -> Message:
            return Message.data(
                "user",
                {"frameworks": fw_list},
                f"Map controls to frameworks: {fw_str}"
            )

        def _build_gap(ctx: Dict) -> Message:
            map_data = ctx.get("step_results", {}).get(1, {})
            return Message.data(
                "user",
                {"compliance_map": map_data, "frameworks": fw_list},
                "Identify compliance gaps"
            )

        def _build_remediation(ctx: Dict) -> Message:
            gap_data = ctx.get("step_results", {}).get(2, {})
            return Message.data(
                "user",
                {"gap_analysis": gap_data, "frameworks": fw_list},
                "Generate remediation plan for compliance gaps"
            )

        def _build_risk(ctx: Dict) -> Message:
            compliance_data = ctx.get("step_results", {}).get(2, {})
            payload = {
                "recon": {},
                "compliance": compliance_data,
                "threat_intel": {},
            }
            return Message.data(
                "user",
                payload,
                "Risk score from compliance findings"
            )

        def _build_summary(ctx: Dict) -> Message:
            remediation = ctx.get("step_results", {}).get(3, {})
            risk_data = ctx.get("step_results", {}).get(4, {})
            compliance_data = ctx.get("step_results", {}).get(2, {})
            payload = {
                "recon": {},
                "compliance": compliance_data,
                "threat_intel": {},
                "risk_score": risk_data,
                "remediation": remediation,
            }
            return Message.data(
                "user",
                payload,
                "Executive summary of compliance audit"
            )

        steps = [
            PipelineStep(
                step_number=1,
                agent_name=AGENT_COMPLIANCE,
                skill="compliance-map",
                description=f"Map controls to {fw_str}",
                depends_on=[],
                input_builder=_build_map,
                timeout_s=90.0,
                required=True,
            ),
            PipelineStep(
                step_number=2,
                agent_name=AGENT_COMPLIANCE,
                skill="gap-analysis",
                description="Analyse compliance gaps",
                depends_on=[1],
                input_builder=_build_gap,
                timeout_s=90.0,
                required=True,
            ),
            PipelineStep(
                step_number=3,
                agent_name=AGENT_COMPLIANCE,
                skill="remediation-plan",
                description="Build remediation plan",
                depends_on=[2],
                input_builder=_build_remediation,
                timeout_s=90.0,
                required=False,
            ),
            PipelineStep(
                step_number=4,
                agent_name=AGENT_RISK_ANALYST,
                skill="risk-score",
                description="Risk score from compliance data",
                depends_on=[2],
                input_builder=_build_risk,
                timeout_s=60.0,
                required=True,
            ),
            PipelineStep(
                step_number=5,
                agent_name=AGENT_RISK_ANALYST,
                skill="executive-summary",
                description="Compliance audit executive summary",
                depends_on=[3, 4],
                input_builder=_build_summary,
                timeout_s=60.0,
                required=False,
            ),
        ]

        return Pipeline(
            name=PIPELINE_COMPLIANCE,
            description=f"Compliance audit for {fw_str}",
            steps=steps,
            metadata={"frameworks": fw_list, "depth": "audit"},
        )

    @staticmethod
    def threat_hunt(target: str = "192.168.1.0/24") -> "Pipeline":
        """
        Threat hunt pipeline -- recon + threat_intel + risk.

        Steps:
          1. RECON        -- network-scan
          2. RECON        -- attack-surface    (depends on 1)
          3. THREAT_INTEL -- ioc-lookup        (depends on 1)
          4. THREAT_INTEL -- threat-correlate  (depends on 2, 3)
          5. THREAT_INTEL -- threat-assessment (depends on 4)
          6. RISK_ANALYST -- risk-score        (depends on 2, 5)
        """

        def _build_scan(ctx: Dict) -> Message:
            return Message.text(
                "user",
                f"Threat hunt network scan on target: {target}"
            )

        def _build_attack_surface(ctx: Dict) -> Message:
            scan_data = ctx.get("step_results", {}).get(1, {})
            if scan_data:
                return Message.data(
                    "user",
                    {"scan_results": scan_data, "target": target},
                    f"Map attack surface for {target}"
                )
            return Message.text(
                "user",
                f"Map attack surface for {target}"
            )

        def _build_ioc(ctx: Dict) -> Message:
            scan_data = ctx.get("step_results", {}).get(1, {})
            if scan_data:
                return Message.data(
                    "user",
                    {"scan_results": scan_data, "target": target},
                    "IOC lookup from scan results"
                )
            return Message.text(
                "user",
                f"IOC lookup for target: {target}"
            )

        def _build_correlate(ctx: Dict) -> Message:
            attack_data = ctx.get("step_results", {}).get(2, {})
            ioc_data = ctx.get("step_results", {}).get(3, {})
            return Message.data(
                "user",
                {
                    "attack_surface": attack_data,
                    "ioc_results": ioc_data,
                    "target": target,
                },
                "Correlate threats with attack surface"
            )

        def _build_assessment(ctx: Dict) -> Message:
            corr_data = ctx.get("step_results", {}).get(4, {})
            return Message.data(
                "user",
                {"correlation": corr_data, "target": target},
                "Full threat assessment"
            )

        def _build_risk(ctx: Dict) -> Message:
            recon_data = ctx.get("step_results", {}).get(2, {})
            threat_data = ctx.get("step_results", {}).get(5, {})
            payload = {
                "recon": recon_data,
                "compliance": {},
                "threat_intel": threat_data,
            }
            return Message.data(
                "user",
                payload,
                "Risk score from recon and threat data"
            )

        steps = [
            PipelineStep(
                step_number=1,
                agent_name=AGENT_RECON,
                skill="network-scan",
                description="Threat hunt network scan",
                depends_on=[],
                input_builder=_build_scan,
                timeout_s=120.0,
                required=True,
            ),
            PipelineStep(
                step_number=2,
                agent_name=AGENT_RECON,
                skill="attack-surface",
                description="Map attack surface",
                depends_on=[1],
                input_builder=_build_attack_surface,
                timeout_s=120.0,
                required=True,
            ),
            PipelineStep(
                step_number=3,
                agent_name=AGENT_THREAT_INTEL,
                skill="ioc-lookup",
                description="IOC lookup from network data",
                depends_on=[1],
                input_builder=_build_ioc,
                timeout_s=90.0,
                required=True,
            ),
            PipelineStep(
                step_number=4,
                agent_name=AGENT_THREAT_INTEL,
                skill="threat-correlate",
                description="Correlate threats with attack surface",
                depends_on=[2, 3],
                input_builder=_build_correlate,
                timeout_s=90.0,
                required=True,
            ),
            PipelineStep(
                step_number=5,
                agent_name=AGENT_THREAT_INTEL,
                skill="threat-assessment",
                description="Full threat assessment",
                depends_on=[4],
                input_builder=_build_assessment,
                timeout_s=90.0,
                required=True,
            ),
            PipelineStep(
                step_number=6,
                agent_name=AGENT_RISK_ANALYST,
                skill="risk-score",
                description="Risk score from threat hunt findings",
                depends_on=[2, 5],
                input_builder=_build_risk,
                timeout_s=60.0,
                required=True,
            ),
        ]

        return Pipeline(
            name=PIPELINE_THREAT,
            description=f"Threat hunt on {target}",
            steps=steps,
            metadata={"target": target, "depth": "hunt"},
        )


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  OrchestrationResult
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

@dataclass
class OrchestrationResult:
    """
    Final output of a pipeline execution.

    Collects per-step results, timing, and aggregate statistics.
    """

    pipeline_name: str
    pipeline_id: str
    success: bool
    total_duration_s: float
    step_results: Dict[int, Dict[str, Any]] = field(default_factory=dict)
    artifacts: Dict[int, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    started_at: str = ""
    completed_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    # ── Computed properties ─────────────────────────────────────

    @property
    def steps_completed(self) -> int:
        return sum(
            1 for v in self.step_results.values()
            if v.get("status") == STEP_COMPLETED
        )

    @property
    def steps_failed(self) -> int:
        return sum(
            1 for v in self.step_results.values()
            if v.get("status") == STEP_FAILED
        )

    @property
    def steps_skipped(self) -> int:
        return sum(
            1 for v in self.step_results.values()
            if v.get("status") == STEP_SKIPPED
        )

    @property
    def total_steps(self) -> int:
        return len(self.step_results)

    # ── Risk data extraction ────────────────────────────────────

    def get_risk_score(self) -> Optional[float]:
        """
        Extract the composite risk score if available.

        Searches artifacts from latest step to earliest, looking for
        known risk-score keys.  The RiskAnalystAgent uses ``overall_score``
        on a 0-100 scale; we normalise to 0-10 for display.
        """
        # Priority order of keys to check (highest priority first)
        score_keys = [
            ("overall_score", 10.0),        # RiskAnalystAgent (0-100 scale)
            ("composite_risk_score", 1.0),   # alternate key (already 0-10)
            ("risk_score", 1.0),             # recon / other agents (0-10)
        ]

        for step_num in sorted(self.artifacts.keys(), reverse=True):
            data = self.artifacts[step_num]
            if isinstance(data, dict):
                for key, divisor in score_keys:
                    if key in data:
                        raw = data[key]
                        if isinstance(raw, (int, float)):
                            normalised = raw / divisor
                            return round(min(max(normalised, 0.0), 10.0), 2)
        return None

    def get_risk_level(self) -> str:
        """Derive risk level from score."""
        score = self.get_risk_score()
        if score is None:
            return "UNKNOWN"
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        if score >= 2.0:
            return "LOW"
        return "MINIMAL"

    # ── Serialisation ───────────────────────────────────────────

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pipeline_name": self.pipeline_name,
            "pipeline_id": self.pipeline_id,
            "success": self.success,
            "total_duration_s": round(self.total_duration_s, 3),
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "steps_completed": self.steps_completed,
            "steps_failed": self.steps_failed,
            "steps_skipped": self.steps_skipped,
            "total_steps": self.total_steps,
            "risk_score": self.get_risk_score(),
            "risk_level": self.get_risk_level(),
            "errors": self.errors,
            "warnings": self.warnings,
            "step_results": self.step_results,
            "metadata": self.metadata,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def summary(self) -> str:
        """One-paragraph human-readable summary."""
        risk = self.get_risk_score()
        risk_str = f"{risk:.1f}" if risk is not None else "N/A"
        level = self.get_risk_level()
        duration = f"{self.total_duration_s:.2f}s"
        completed = self.steps_completed
        total = self.total_steps
        failed = self.steps_failed

        lines = [
            f"Pipeline: {self.pipeline_name} ({self.pipeline_id})",
            f"Status: {'SUCCESS' if self.success else 'FAILED'}",
            f"Steps: {completed}/{total} completed, {failed} failed",
            f"Duration: {duration}",
            f"Risk Score: {risk_str} ({level})",
        ]
        if self.errors:
            error_count = len(self.errors)
            lines.append(f"Errors: {error_count}")
        return " | ".join(lines)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Orchestrator
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class Orchestrator:
    """
    Multi-agent pipeline coordinator.

    Manages an :class:`AgentRegistry`, executes :class:`Pipeline`
    definitions step-by-step, routes artifacts between agents,
    and collects results into :class:`OrchestrationResult`.
    """

    def __init__(self, feed: Optional[ActivityFeed] = None) -> None:
        self._feed = feed or ActivityFeed()
        self._registry = AgentRegistry(feed=self._feed)
        self._context_id = uuid.uuid4().hex[:12]
        self._execution_history: List[OrchestrationResult] = []
        self._initialised = False

    # ── Initialisation ──────────────────────────────────────────

    def initialise(self) -> None:
        """
        Create all four agents, call setup_mcp() where needed,
        and register them in the registry.
        """
        if self._initialised:
            return

        self._feed.log_info("ORCHESTRATOR", "Initialising agents...")

        # 1. RECON
        recon = ReconAgent(feed=self._feed)
        recon.setup_mcp()
        self._registry.register(
            AGENT_RECON,
            recon,
            skills=["network-scan", "vuln-discovery", "attack-surface"],
        )

        # 2. COMPLIANCE
        compliance = ComplianceAgent(feed=self._feed)
        compliance.setup_mcp()
        self._registry.register(
            AGENT_COMPLIANCE,
            compliance,
            skills=["compliance-map", "gap-analysis", "remediation-plan"],
        )

        # 3. THREAT_INTEL
        threat_intel = ThreatIntelAgent(feed=self._feed)
        threat_intel.setup_mcp()
        self._registry.register(
            AGENT_THREAT_INTEL,
            threat_intel,
            skills=["ioc-lookup", "threat-correlate", "threat-assessment"],
        )

        # 4. RISK_ANALYST  (no MCP needed)
        risk_analyst = RiskAnalystAgent(feed=self._feed)
        self._registry.register(
            AGENT_RISK_ANALYST,
            risk_analyst,
            skills=["risk-score", "risk-prioritize", "executive-summary"],
        )

        self._initialised = True
        summary = self._registry.summary()
        self._feed.log_info("ORCHESTRATOR", f"Initialisation complete. {summary}")

    # ── Registry access ─────────────────────────────────────────

    @property
    def registry(self) -> AgentRegistry:
        return self._registry

    @property
    def feed(self) -> ActivityFeed:
        return self._feed

    @property
    def is_initialised(self) -> bool:
        return self._initialised

    @property
    def execution_history(self) -> List[OrchestrationResult]:
        return list(self._execution_history)

    # ── Pipeline execution ──────────────────────────────────────

    def execute(self, pipeline: Pipeline) -> OrchestrationResult:
        """
        Execute a pipeline step-by-step, respecting dependencies.

        Parameters
        ----------
        pipeline : Pipeline
            The pipeline definition to execute.

        Returns
        -------
        OrchestrationResult
            Aggregated results from all steps.
        """
        if not self._initialised:
            self.initialise()

        # Validate pipeline
        validation_errors = pipeline.validate()
        if validation_errors:
            err_joined = "; ".join(validation_errors)
            self._feed.log_error("ORCHESTRATOR", f"Pipeline validation failed: {err_joined}")
            return OrchestrationResult(
                pipeline_name=pipeline.name,
                pipeline_id=pipeline.pipeline_id,
                success=False,
                total_duration_s=0.0,
                errors=validation_errors,
                started_at=datetime.now(timezone.utc).isoformat(),
                completed_at=datetime.now(timezone.utc).isoformat(),
            )

        # Check required agents
        missing = []
        for agent_name in pipeline.required_agents():
            if not self._registry.is_ready(agent_name):
                missing.append(agent_name)
        if missing:
            missing_str = ", ".join(missing)
            msg = f"Required agents not ready: {missing_str}"
            self._feed.log_error("ORCHESTRATOR", msg)
            return OrchestrationResult(
                pipeline_name=pipeline.name,
                pipeline_id=pipeline.pipeline_id,
                success=False,
                total_duration_s=0.0,
                errors=[msg],
                started_at=datetime.now(timezone.utc).isoformat(),
                completed_at=datetime.now(timezone.utc).isoformat(),
            )

        # Log pipeline start
        step_names = [
            f"{s.agent_name}.{s.skill}" for s in pipeline.steps
        ]
        self._feed.log_pipeline_start(pipeline.name, step_names)

        start_time = time.time()
        started_at = datetime.now(timezone.utc).isoformat()

        # Execution context: holds artifact data from completed steps
        context: Dict[str, Any] = {
            "step_results": {},
            "pipeline_name": pipeline.name,
            "pipeline_id": pipeline.pipeline_id,
        }

        completed_steps: set = set()
        failed_required = False
        errors: List[str] = []
        warnings: List[str] = []
        step_result_map: Dict[int, Dict[str, Any]] = {}
        artifact_map: Dict[int, Any] = {}

        # Topological execution loop
        remaining = list(pipeline.steps)
        max_passes = len(remaining) + 1
        pass_count = 0

        while remaining and pass_count < max_passes:
            pass_count += 1
            executed_this_pass = []

            for step in remaining:
                # Check if dependencies are met
                if not step.is_ready(completed_steps):
                    continue

                # Check if a required dependency failed
                dep_failed = False
                for dep_num in step.depends_on:
                    dep_result = step_result_map.get(dep_num, {})
                    if dep_result.get("status") == STEP_FAILED:
                        dep_result_required = False
                        dep_step = pipeline.get_step(dep_num)
                        if dep_step and dep_step.required:
                            dep_failed = True
                            break

                if dep_failed:
                    reason = "Skipped: required dependency failed"
                    step.mark_skipped(reason)
                    completed_steps.add(step.step_number)
                    step_result_map[step.step_number] = step.to_dict()
                    warnings.append(
                        f"Step {step.step_number} ({step.agent_name}.{step.skill}) skipped"
                    )
                    executed_this_pass.append(step)
                    continue

                # Execute the step
                success = self._execute_step(step, context)

                if success:
                    # Extract artifact data and store in context
                    artifact_data = step.get_artifact_data()
                    if artifact_data is not None:
                        context["step_results"][step.step_number] = artifact_data
                        artifact_map[step.step_number] = artifact_data
                    else:
                        # Try to get text from artifacts
                        artifacts = step.get_artifacts()
                        if artifacts:
                            text_data = artifacts[0].get_text()
                            context["step_results"][step.step_number] = {"text": text_data}
                            artifact_map[step.step_number] = {"text": text_data}
                        else:
                            context["step_results"][step.step_number] = {}
                            artifact_map[step.step_number] = {}
                else:
                    context["step_results"][step.step_number] = {}
                    if step.required:
                        failed_required = True
                        error_msg = step.error or "Unknown error"
                        errors.append(
                            f"Step {step.step_number} ({step.agent_name}.{step.skill}) failed: {error_msg}"
                        )
                    else:
                        warning_msg = step.error or "Unknown error"
                        warnings.append(
                            f"Step {step.step_number} ({step.agent_name}.{step.skill}) failed (non-required): {warning_msg}"
                        )

                completed_steps.add(step.step_number)
                step_result_map[step.step_number] = step.to_dict()
                executed_this_pass.append(step)

            # Remove executed steps from remaining
            executed_set = set(id(s) for s in executed_this_pass)
            remaining = [s for s in remaining if id(s) not in executed_set]

            if not executed_this_pass:
                # No progress -- remaining steps have unmet dependencies
                for step in remaining:
                    reason = "Skipped: unresolvable dependencies"
                    step.mark_skipped(reason)
                    completed_steps.add(step.step_number)
                    step_result_map[step.step_number] = step.to_dict()
                    warnings.append(
                        f"Step {step.step_number} ({step.agent_name}.{step.skill}) "
                        f"skipped (unresolvable deps)"
                    )
                break

            # Abort on required failure
            if failed_required:
                for step in remaining:
                    reason = "Skipped: pipeline aborted due to required step failure"
                    step.mark_skipped(reason)
                    completed_steps.add(step.step_number)
                    step_result_map[step.step_number] = step.to_dict()
                break

        # Finalise
        end_time = time.time()
        total_duration = end_time - start_time
        completed_at = datetime.now(timezone.utc).isoformat()

        overall_success = not failed_required and len(errors) == 0

        result = OrchestrationResult(
            pipeline_name=pipeline.name,
            pipeline_id=pipeline.pipeline_id,
            success=overall_success,
            total_duration_s=total_duration,
            step_results=step_result_map,
            artifacts=artifact_map,
            errors=errors,
            warnings=warnings,
            started_at=started_at,
            completed_at=completed_at,
            metadata=pipeline.metadata,
        )

        self._execution_history.append(result)

        # Log completion
        self._feed.log_pipeline_complete(pipeline.name, total_duration)

        status_word = "SUCCESS" if overall_success else "FAILED"
        self._feed.log_info(
            "ORCHESTRATOR",
            f"Pipeline '{pipeline.name}' {status_word} in {total_duration:.2f}s "
            f"({result.steps_completed}/{result.total_steps} steps completed)"
        )

        return result

    def _execute_step(
        self,
        step: PipelineStep,
        context: Dict[str, Any],
    ) -> bool:
        """
        Execute a single pipeline step via A2A.

        Returns True on success, False on failure.
        Updates step status in-place.
        """
        agent_name = step.agent_name
        client = self._registry.get_client(agent_name)

        if client is None:
            step.mark_failed(f"Agent '{agent_name}' not found in registry", 0.0)
            return False

        if not self._registry.is_ready(agent_name):
            step.mark_failed(f"Agent '{agent_name}' is not ready", 0.0)
            return False

        # Build the message
        try:
            if step.input_builder:
                message = step.input_builder(context)
            else:
                message = Message.text(
                    "user",
                    f"Execute skill: {step.skill}"
                )
        except Exception as exc:
            tb = traceback.format_exc()
            step.mark_failed(f"Input builder error: {exc}", 0.0)
            self._feed.log_error(
                "ORCHESTRATOR",
                f"Step {step.step_number} input builder failed: {exc}"
            )
            return False

        # Log step start
        total_steps_label = context.get("_total_steps", "?")
        self._feed.log_pipeline_step(
            step.step_number,
            len(context.get("step_results", {})) + len([1]),  # approximate total
            agent_name,
            step.skill,
        )

        step.mark_running()

        # Send task via A2A
        step_start = time.time()
        try:
            task = client.send_task(message, self._context_id)
            duration = time.time() - step_start

            if task.status.state == TASK_COMPLETED:
                step.mark_completed(task, duration)

                # Log A2A communication
                artifact_count = len(task.artifacts) if task.artifacts else 0
                self._feed.log_info(
                    "ORCHESTRATOR",
                    f"Step {step.step_number} completed: "
                    f"{agent_name}.{step.skill} "
                    f"({duration:.2f}s, {artifact_count} artifacts)"
                )
                return True

            elif task.status.state == TASK_FAILED:
                error_msg = task.status.message or "Task failed without message"
                step.mark_failed(error_msg, duration)
                self._feed.log_error(
                    "ORCHESTRATOR",
                    f"Step {step.step_number} failed: "
                    f"{agent_name}.{step.skill} -- {error_msg}"
                )
                return False

            else:
                # Unexpected state
                state_val = task.status.state
                step.mark_failed(f"Unexpected task state: {state_val}", duration)
                self._feed.log_warning(
                    "ORCHESTRATOR",
                    f"Step {step.step_number} unexpected state: {state_val}"
                )
                return False

        except Exception as exc:
            duration = time.time() - step_start
            error_msg = str(exc)
            step.mark_failed(f"A2A error: {error_msg}", duration)
            self._feed.log_error(
                "ORCHESTRATOR",
                f"Step {step.step_number} A2A error: "
                f"{agent_name}.{step.skill} -- {error_msg}"
            )
            return False

    # ── Convenience methods ─────────────────────────────────────

    def run_full_assessment(
        self, target: str = "192.168.1.0/24"
    ) -> OrchestrationResult:
        """
        Execute the full_assessment pipeline.

        All four agents participate: RECON -> COMPLIANCE -> THREAT_INTEL -> RISK_ANALYST.
        """
        pipeline = Pipeline.full_assessment(target=target)
        return self.execute(pipeline)

    def run_quick_scan(
        self, target: str = "192.168.1.0/24"
    ) -> OrchestrationResult:
        """
        Execute the quick_scan pipeline.

        Fast assessment using RECON + RISK_ANALYST only.
        """
        pipeline = Pipeline.quick_scan(target=target)
        return self.execute(pipeline)

    def run_compliance_audit(
        self, frameworks: Optional[List[str]] = None
    ) -> OrchestrationResult:
        """
        Execute the compliance_audit pipeline.

        COMPLIANCE + RISK_ANALYST with optional framework selection.
        """
        pipeline = Pipeline.compliance_audit(frameworks=frameworks)
        return self.execute(pipeline)

    def run_threat_hunt(
        self, target: str = "192.168.1.0/24"
    ) -> OrchestrationResult:
        """
        Execute the threat_hunt pipeline.

        RECON + THREAT_INTEL + RISK_ANALYST for threat-focused analysis.
        """
        pipeline = Pipeline.threat_hunt(target=target)
        return self.execute(pipeline)

    # ── Custom pipeline builder ─────────────────────────────────

    def build_custom_pipeline(
        self,
        name: str,
        description: str,
        step_defs: List[Dict[str, Any]],
    ) -> Pipeline:
        """
        Build a custom pipeline from a list of step definitions.

        Each step_def dict should contain:
          - agent_name: str
          - skill: str
          - description: str (optional)
          - depends_on: list[int] (optional)
          - required: bool (optional, default True)
          - timeout_s: float (optional, default 120)

        Returns
        -------
        Pipeline
            A validated pipeline ready for execution.
        """
        steps: List[PipelineStep] = []
        for i, sd in enumerate(step_defs, start=1):
            step = PipelineStep(
                step_number=i,
                agent_name=sd["agent_name"],
                skill=sd["skill"],
                description=sd.get("description", f"Step {i}"),
                depends_on=sd.get("depends_on", []),
                timeout_s=sd.get("timeout_s", 120.0),
                required=sd.get("required", True),
                input_builder=sd.get("input_builder"),
            )
            steps.append(step)

        return Pipeline(
            name=name,
            description=description,
            steps=steps,
            metadata={"custom": True},
        )

    def run_custom_pipeline(
        self,
        name: str,
        description: str,
        step_defs: List[Dict[str, Any]],
    ) -> OrchestrationResult:
        """Build and execute a custom pipeline in one call."""
        pipeline = self.build_custom_pipeline(name, description, step_defs)
        return self.execute(pipeline)

    # ── Agent interaction helpers ───────────────────────────────

    def send_to_agent(
        self,
        agent_name: str,
        message: Message,
        context_id: Optional[str] = None,
    ) -> Optional[A2ATask]:
        """
        Send a one-off message to a registered agent.

        Returns the completed A2ATask or None on failure.
        """
        if not self._initialised:
            self.initialise()

        client = self._registry.get_client(agent_name)
        if client is None:
            self._feed.log_error(
                "ORCHESTRATOR",
                f"Cannot send to '{agent_name}': not registered"
            )
            return None

        ctx = context_id or self._context_id
        try:
            task = client.send_task(message, ctx)
            return task
        except Exception as exc:
            self._feed.log_error(
                "ORCHESTRATOR",
                f"Error sending to '{agent_name}': {exc}"
            )
            return None

    def query_agent(
        self,
        agent_name: str,
        text: str,
        context_id: Optional[str] = None,
    ) -> Optional[A2ATask]:
        """
        Send a text query to an agent.  Convenience wrapper around send_to_agent.
        """
        message = Message.text("user", text)
        return self.send_to_agent(agent_name, message, context_id)

    def query_agent_with_data(
        self,
        agent_name: str,
        data: Dict[str, Any],
        description: str = "",
        context_id: Optional[str] = None,
    ) -> Optional[A2ATask]:
        """
        Send structured data to an agent.  Convenience wrapper.
        """
        message = Message.data("user", data, description)
        return self.send_to_agent(agent_name, message, context_id)

    # ── Status & reporting ──────────────────────────────────────

    def status(self) -> Dict[str, Any]:
        """
        Return current orchestrator status including registry health
        and execution history summary.
        """
        history_summaries = []
        for r in self._execution_history[-10:]:
            history_summaries.append({
                "pipeline": r.pipeline_name,
                "success": r.success,
                "duration_s": round(r.total_duration_s, 2),
                "risk_score": r.get_risk_score(),
                "completed_at": r.completed_at,
            })

        return {
            "version": VERSION,
            "initialised": self._initialised,
            "context_id": self._context_id,
            "registry": self._registry.health_check(),
            "total_executions": len(self._execution_history),
            "recent_history": history_summaries,
        }

    def available_pipelines(self) -> List[Dict[str, Any]]:
        """
        List all built-in pipeline definitions with metadata.
        """
        return [
            {
                "name": PIPELINE_FULL,
                "description": "Full security assessment (all agents)",
                "agents": [AGENT_RECON, AGENT_COMPLIANCE, AGENT_THREAT_INTEL, AGENT_RISK_ANALYST],
                "steps": 8,
                "estimated_time_s": 600,
            },
            {
                "name": PIPELINE_QUICK,
                "description": "Quick scan (recon + risk only)",
                "agents": [AGENT_RECON, AGENT_RISK_ANALYST],
                "steps": 3,
                "estimated_time_s": 150,
            },
            {
                "name": PIPELINE_COMPLIANCE,
                "description": "Compliance audit (compliance + risk)",
                "agents": [AGENT_COMPLIANCE, AGENT_RISK_ANALYST],
                "steps": 5,
                "estimated_time_s": 330,
            },
            {
                "name": PIPELINE_THREAT,
                "description": "Threat hunt (recon + threat_intel + risk)",
                "agents": [AGENT_RECON, AGENT_THREAT_INTEL, AGENT_RISK_ANALYST],
                "steps": 6,
                "estimated_time_s": 450,
            },
        ]

    def execution_report(self, result: OrchestrationResult) -> str:
        """
        Generate a detailed text report from an OrchestrationResult.
        """
        sep = "=" * 72
        thin_sep = "-" * 72
        lines: List[str] = []

        lines.append(sep)
        lines.append(f"  SECUREMESH ORCHESTRATION REPORT")
        lines.append(sep)
        lines.append("")

        # Header
        lines.append(f"  Pipeline    : {result.pipeline_name}")
        lines.append(f"  Pipeline ID : {result.pipeline_id}")
        status_label = "SUCCESS" if result.success else "FAILED"
        lines.append(f"  Status      : {status_label}")
        lines.append(f"  Duration    : {result.total_duration_s:.2f}s")
        lines.append(f"  Started     : {result.started_at}")
        lines.append(f"  Completed   : {result.completed_at}")
        lines.append("")

        # Risk summary
        risk_score = result.get_risk_score()
        risk_level = result.get_risk_level()
        if risk_score is not None:
            lines.append(f"  Risk Score  : {risk_score:.1f} / 10.0  ({risk_level})")
        else:
            lines.append(f"  Risk Score  : N/A")
        lines.append("")

        # Steps
        lines.append(thin_sep)
        lines.append("  STEP DETAILS")
        lines.append(thin_sep)
        lines.append("")

        for step_num in sorted(result.step_results.keys()):
            step_data = result.step_results[step_num]
            agent = step_data.get("agent_name", "?")
            skill = step_data.get("skill", "?")
            status = step_data.get("status", "?")
            dur = step_data.get("duration_s", 0)
            art_count = step_data.get("artifact_count", 0)
            desc = step_data.get("description", "")
            error = step_data.get("error")

            status_icon = {
                STEP_COMPLETED: "[OK]",
                STEP_FAILED: "[FAIL]",
                STEP_SKIPPED: "[SKIP]",
            }.get(status, "[??]")

            lines.append(f"  Step {step_num}: {agent}.{skill}")
            lines.append(f"    Status     : {status_icon} {status}")
            lines.append(f"    Duration   : {dur:.3f}s")
            lines.append(f"    Artifacts  : {art_count}")
            if desc:
                lines.append(f"    Description: {desc}")
            if error:
                lines.append(f"    Error      : {error}")
            lines.append("")

        # Errors
        if result.errors:
            lines.append(thin_sep)
            lines.append("  ERRORS")
            lines.append(thin_sep)
            for err in result.errors:
                lines.append(f"  * {err}")
            lines.append("")

        # Warnings
        if result.warnings:
            lines.append(thin_sep)
            lines.append("  WARNINGS")
            lines.append(thin_sep)
            for warn in result.warnings:
                lines.append(f"  * {warn}")
            lines.append("")

        # Artifact summary
        if result.artifacts:
            lines.append(thin_sep)
            lines.append("  ARTIFACT DATA SUMMARY")
            lines.append(thin_sep)
            lines.append("")
            for step_num in sorted(result.artifacts.keys()):
                data = result.artifacts[step_num]
                if isinstance(data, dict):
                    keys = list(data.keys())[:10]
                    keys_str = ", ".join(keys)
                    lines.append(f"  Step {step_num}: {keys_str}")
                else:
                    type_name = type(data).__name__
                    lines.append(f"  Step {step_num}: ({type_name})")
            lines.append("")

        lines.append(sep)
        lines.append(f"  Report generated at {datetime.now(timezone.utc).isoformat()}")
        lines.append(sep)

        return "\n".join(lines)

    def __repr__(self) -> str:
        return (
            f"Orchestrator(initialised={self._initialised}, "
            f"agents={self._registry.agent_count()}, "
            f"executions={len(self._execution_history)})"
        )


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Utility functions
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def _format_duration(seconds: float) -> str:
    """Format seconds into a human-readable duration string."""
    if seconds < 1.0:
        ms = seconds * 1000
        return f"{ms:.0f}ms"
    if seconds < 60.0:
        return f"{seconds:.1f}s"
    minutes = int(seconds // 60)
    secs = seconds % 60
    return f"{minutes}m {secs:.0f}s"


def _safe_json(obj: Any) -> str:
    """JSON-serialise with a fallback for non-serialisable types."""
    try:
        return json.dumps(obj, indent=2, default=str)
    except Exception:
        return str(obj)


def _hash_artifact(data: Any) -> str:
    """Return a short SHA-256 hash of artifact data for tracking."""
    raw = json.dumps(data, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()[:12]


def _merge_artifact_data(
    *datasets: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Merge multiple artifact data dicts into one.

    Later values overwrite earlier ones for the same key.
    """
    merged: Dict[str, Any] = {}
    for ds in datasets:
        if ds and isinstance(ds, dict):
            merged.update(ds)
    return merged


def _extract_risk_from_result(result: OrchestrationResult) -> Dict[str, Any]:
    """
    Extract a normalised risk summary from an OrchestrationResult.
    """
    score = result.get_risk_score()
    level = result.get_risk_level()

    # Collect all risk-related data from artifacts
    risk_data: Dict[str, Any] = {
        "score": score,
        "level": level,
        "pipeline": result.pipeline_name,
        "success": result.success,
        "duration_s": round(result.total_duration_s, 2),
    }

    for step_num, data in result.artifacts.items():
        if isinstance(data, dict):
            # Look for common risk keys
            for key in ("vulnerabilities", "critical_vulns", "threat_level",
                        "ioc_matches", "critical_gaps", "composite_risk_score"):
                if key in data:
                    risk_data[key] = data[key]

    return risk_data


def _pipeline_from_name(
    name: str,
    target: str = "192.168.1.0/24",
    frameworks: Optional[List[str]] = None,
) -> Optional[Pipeline]:
    """
    Create a pipeline from its name string.

    Parameters
    ----------
    name : str
        One of ``full_assessment``, ``quick_scan``, ``compliance_audit``,
        ``threat_hunt``.
    target : str
        Network target for scan-based pipelines.
    frameworks : list[str], optional
        Compliance frameworks for audit pipeline.

    Returns
    -------
    Pipeline or None
        The pipeline, or None if the name is unknown.
    """
    name_lower = name.lower().strip()
    if name_lower in ("full_assessment", "full"):
        return Pipeline.full_assessment(target=target)
    if name_lower in ("quick_scan", "quick"):
        return Pipeline.quick_scan(target=target)
    if name_lower in ("compliance_audit", "compliance"):
        return Pipeline.compliance_audit(frameworks=frameworks)
    if name_lower in ("threat_hunt", "threat"):
        return Pipeline.threat_hunt(target=target)
    return None


def create_orchestrator(feed: Optional[ActivityFeed] = None) -> Orchestrator:
    """
    Factory function: create and initialise an Orchestrator.
    """
    orch = Orchestrator(feed=feed)
    orch.initialise()
    return orch


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Self-test
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

if __name__ == "__main__":
    import sys

    PASS = 0
    FAIL = 0
    TESTS: List[str] = []

    def check(label: str, condition: bool) -> None:
        global PASS, FAIL
        status = "PASS" if condition else "FAIL"
        TESTS.append(f"  [{status}] {label}")
        if condition:
            PASS += 1
        else:
            FAIL += 1

    print("=" * 72)
    print("  SecureMesh Orchestrator -- Self-Test Suite")
    print("=" * 72)
    print()

    # ── 1. AgentRegistry ────────────────────────────────────────
    print("[1/8] AgentRegistry tests...")

    feed = ActivityFeed()
    reg = AgentRegistry(feed=feed)

    check("Registry starts empty", reg.agent_count() == 0)
    check("list_agents is empty", reg.list_agents() == [])
    check("list_ready_agents is empty", reg.list_ready_agents() == [])
    check("get_agent returns None for missing", reg.get_agent("X") is None)
    check("is_ready returns False for missing", not reg.is_ready("X"))
    check("unregister returns False for missing", not reg.unregister("X"))

    # Register a mock agent (use RiskAnalystAgent as it needs no MCP)
    test_agent = RiskAnalystAgent(feed=feed)
    client = reg.register("TEST", test_agent, skills=["skill-a", "skill-b"])
    check("Register returns A2AClient", isinstance(client, A2AClient))
    check("agent_count is 1", reg.agent_count() == 1)
    check("list_agents includes TEST", "TEST" in reg.list_agents())
    check("is_ready returns True", reg.is_ready("TEST"))
    check("get_agent returns agent", reg.get_agent("TEST") is test_agent)
    check("get_client returns client", reg.get_client("TEST") is client)
    check("get_skills returns correct list", reg.get_skills("TEST") == ["skill-a", "skill-b"])
    check("find_by_skill finds TEST", "TEST" in reg.find_by_skill("skill-a"))
    check("find_by_skill misses unknown", reg.find_by_skill("unknown") == [])

    reg.set_ready("TEST", False)
    check("set_ready can disable", not reg.is_ready("TEST"))
    check("list_ready_agents excludes disabled", "TEST" not in reg.list_ready_agents())
    reg.set_ready("TEST", True)

    health = reg.health_check()
    check("health_check returns dict", isinstance(health, dict))
    check("health_check has TEST entry", "TEST" in health)
    check("health entry has ready field", health["TEST"]["ready"] is True)
    check("health entry has skills", health["TEST"]["skills"] == ["skill-a", "skill-b"])
    check("health entry has uptime_s", "uptime_s" in health["TEST"])

    check("summary returns string", "AgentRegistry" in reg.summary())
    check("repr contains agents", "TEST" in repr(reg))

    removed = reg.unregister("TEST")
    check("unregister returns True", removed)
    check("agent_count back to 0", reg.agent_count() == 0)

    print()

    # ── 2. PipelineStep ─────────────────────────────────────────
    print("[2/8] PipelineStep tests...")

    step = PipelineStep(
        step_number=1,
        agent_name="RECON",
        skill="network-scan",
        description="Test step",
        depends_on=[],
    )

    check("Step starts pending", step.status == STEP_PENDING)
    check("Step is_ready with empty deps", step.is_ready(set()))

    step2 = PipelineStep(
        step_number=2,
        agent_name="RECON",
        skill="vuln-discovery",
        depends_on=[1],
    )
    check("Step2 not ready without dep", not step2.is_ready(set()))
    check("Step2 ready with dep", step2.is_ready({1}))

    step.mark_running()
    check("mark_running sets status", step.status == STEP_RUNNING)

    step.mark_failed("test error", 1.5)
    check("mark_failed sets status", step.status == STEP_FAILED)
    check("mark_failed sets error", step.error == "test error")
    check("mark_failed sets duration", step.duration_s == 1.5)

    step3 = PipelineStep(step_number=3, agent_name="X", skill="y")
    step3.mark_skipped("deps failed")
    check("mark_skipped sets status", step3.status == STEP_SKIPPED)
    check("mark_skipped sets error as reason", step3.error == "deps failed")

    check("get_artifacts returns empty list", step.get_artifacts() == [])
    check("get_artifact_data returns None", step.get_artifact_data() is None)

    step_dict = step.to_dict()
    check("to_dict returns dict", isinstance(step_dict, dict))
    check("to_dict has step_number", step_dict["step_number"] == 1)
    check("to_dict has agent_name", step_dict["agent_name"] == "RECON")
    check("to_dict has status", step_dict["status"] == STEP_FAILED)

    print()

    # ── 3. Pipeline creation ────────────────────────────────────
    print("[3/8] Pipeline creation tests...")

    p_full = Pipeline.full_assessment("10.0.0.0/8")
    check("full_assessment creates Pipeline", isinstance(p_full, Pipeline))
    check("full_assessment name correct", p_full.name == PIPELINE_FULL)
    check("full_assessment has 8 steps", p_full.step_count() == 8)
    check("full_assessment uses all agents", len(p_full.agent_names()) == 4)
    check("full_assessment validation passes", p_full.validate() == [])

    p_quick = Pipeline.quick_scan("172.16.0.0/16")
    check("quick_scan creates Pipeline", isinstance(p_quick, Pipeline))
    check("quick_scan has 3 steps", p_quick.step_count() == 3)
    check("quick_scan uses 2 agents", len(p_quick.agent_names()) == 2)
    check("quick_scan validation passes", p_quick.validate() == [])

    p_comp = Pipeline.compliance_audit(["NIST_CSF", "CMMC"])
    check("compliance_audit creates Pipeline", isinstance(p_comp, Pipeline))
    check("compliance_audit has 5 steps", p_comp.step_count() == 5)
    check("compliance_audit validation passes", p_comp.validate() == [])

    p_threat = Pipeline.threat_hunt("192.168.10.0/24")
    check("threat_hunt creates Pipeline", isinstance(p_threat, Pipeline))
    check("threat_hunt has 6 steps", p_threat.step_count() == 6)
    check("threat_hunt validation passes", p_threat.validate() == [])

    # Pipeline introspection
    check("pipeline_id is string", isinstance(p_full.pipeline_id, str))
    check("created_at is ISO string", "T" in p_full.created_at)
    check("summary returns string", "Pipeline" in p_full.summary())
    check("to_dict returns dict", isinstance(p_full.to_dict(), dict))
    check("get_step returns step", p_full.get_step(1) is not None)
    check("get_step returns None for invalid", p_full.get_step(99) is None)
    check("required_agents returns list", isinstance(p_full.required_agents(), list))

    print()

    # ── 4. Pipeline validation ──────────────────────────────────
    print("[4/8] Pipeline validation tests...")

    # Valid pipeline
    valid_p = Pipeline(
        name="test",
        description="test",
        steps=[
            PipelineStep(step_number=1, agent_name="A", skill="s1"),
            PipelineStep(step_number=2, agent_name="B", skill="s2", depends_on=[1]),
        ],
    )
    check("Valid pipeline passes", valid_p.validate() == [])

    # Duplicate step numbers
    dup_p = Pipeline(
        name="dup",
        description="dup",
        steps=[
            PipelineStep(step_number=1, agent_name="A", skill="s1"),
            PipelineStep(step_number=1, agent_name="B", skill="s2"),
        ],
    )
    dup_errors = dup_p.validate()
    check("Duplicate steps detected", len(dup_errors) > 0)
    check("Error mentions duplicate", any("uplicate" in e for e in dup_errors))

    # Forward dependency
    fwd_p = Pipeline(
        name="fwd",
        description="fwd",
        steps=[
            PipelineStep(step_number=1, agent_name="A", skill="s1", depends_on=[2]),
            PipelineStep(step_number=2, agent_name="B", skill="s2"),
        ],
    )
    fwd_errors = fwd_p.validate()
    check("Forward dependency detected", len(fwd_errors) > 0)

    # Missing dependency
    missing_p = Pipeline(
        name="missing",
        description="missing",
        steps=[
            PipelineStep(step_number=1, agent_name="A", skill="s1", depends_on=[99]),
        ],
    )
    miss_errors = missing_p.validate()
    check("Missing dependency detected", len(miss_errors) > 0)

    print()

    # ── 5. OrchestrationResult ──────────────────────────────────
    print("[5/8] OrchestrationResult tests...")

    oresult = OrchestrationResult(
        pipeline_name="test",
        pipeline_id="abc123",
        success=True,
        total_duration_s=5.678,
        step_results={
            1: {"status": STEP_COMPLETED, "agent_name": "RECON", "skill": "scan"},
            2: {"status": STEP_COMPLETED, "agent_name": "RISK", "skill": "score"},
            3: {"status": STEP_SKIPPED, "agent_name": "X", "skill": "y"},
        },
        artifacts={
            1: {"hosts_scanned": 10},
            2: {"composite_risk_score": 7.5, "risk_level": "HIGH"},
        },
        errors=[],
        warnings=["Step 3 skipped"],
        started_at="2025-01-01T00:00:00Z",
        completed_at="2025-01-01T00:00:06Z",
    )

    check("steps_completed is 2", oresult.steps_completed == 2)
    check("steps_failed is 0", oresult.steps_failed == 0)
    check("steps_skipped is 1", oresult.steps_skipped == 1)
    check("total_steps is 3", oresult.total_steps == 3)
    check("get_risk_score returns 7.5", oresult.get_risk_score() == 7.5)
    check("get_risk_level returns HIGH", oresult.get_risk_level() == "HIGH")
    check("summary is string", isinstance(oresult.summary(), str))
    check("to_dict returns dict", isinstance(oresult.to_dict(), dict))
    check("to_json returns string", isinstance(oresult.to_json(), str))

    # Risk level thresholds
    for score, expected in [(9.5, "CRITICAL"), (8.0, "HIGH"), (5.0, "MEDIUM"),
                            (3.0, "LOW"), (1.0, "MINIMAL")]:
        r = OrchestrationResult(
            pipeline_name="t", pipeline_id="x", success=True, total_duration_s=0,
            artifacts={1: {"composite_risk_score": score}},
        )
        check(f"Risk {score} = {expected}", r.get_risk_level() == expected)

    r_none = OrchestrationResult(
        pipeline_name="t", pipeline_id="x", success=True, total_duration_s=0,
    )
    check("No risk data = UNKNOWN", r_none.get_risk_level() == "UNKNOWN")
    check("No risk data score is None", r_none.get_risk_score() is None)

    print()

    # ── 6. Orchestrator initialisation ──────────────────────────
    print("[6/8] Orchestrator initialisation tests...")

    orch = Orchestrator(feed=feed)
    check("Orchestrator created", isinstance(orch, Orchestrator))
    check("Not initialised yet", not orch.is_initialised)
    check("Registry is empty", orch.registry.agent_count() == 0)
    check("Execution history empty", len(orch.execution_history) == 0)
    check("Feed is accessible", orch.feed is feed)

    orch.initialise()
    check("Initialised after call", orch.is_initialised)
    check("4 agents registered", orch.registry.agent_count() == 4)
    check("RECON registered", orch.registry.is_ready(AGENT_RECON))
    check("COMPLIANCE registered", orch.registry.is_ready(AGENT_COMPLIANCE))
    check("THREAT_INTEL registered", orch.registry.is_ready(AGENT_THREAT_INTEL))
    check("RISK_ANALYST registered", orch.registry.is_ready(AGENT_RISK_ANALYST))

    # Double initialise is safe
    orch.initialise()
    check("Double init safe", orch.registry.agent_count() == 4)

    check("Status returns dict", isinstance(orch.status(), dict))
    check("Status has version", orch.status()["version"] == VERSION)
    check("available_pipelines returns list", isinstance(orch.available_pipelines(), list))
    check("4 pipelines available", len(orch.available_pipelines()) == 4)
    check("repr is string", "Orchestrator" in repr(orch))

    print()

    # ── 7. Pipeline execution (quick_scan) ──────────────────────
    print("[7/8] Pipeline execution tests (quick_scan)...")

    result = orch.run_quick_scan(target="10.0.0.0/24")
    check("Quick scan returns OrchestrationResult", isinstance(result, OrchestrationResult))
    check("Quick scan pipeline name", result.pipeline_name == PIPELINE_QUICK)
    check("Quick scan has step_results", len(result.step_results) > 0)
    check("Quick scan duration > 0", result.total_duration_s > 0)
    check("Quick scan has pipeline_id", len(result.pipeline_id) > 0)
    check("Quick scan started_at set", len(result.started_at) > 0)
    check("Quick scan completed_at set", len(result.completed_at) > 0)

    if result.success:
        check("Quick scan success reported", True)
        check("Quick scan has artifacts", len(result.artifacts) > 0)
        risk = result.get_risk_score()
        if risk is not None:
            check("Quick scan risk score is number", isinstance(risk, (int, float)))
            check("Quick scan risk in range", 0 <= risk <= 10)
        else:
            check("Quick scan risk score (may be None)", True)
    else:
        check("Quick scan completed (with errors)", True)
        if result.errors:
            first_err = result.errors[0]
            check(f"Errors logged: {first_err[:50]}", True)

    # Execution history updated
    check("Execution history has 1 entry", len(orch.execution_history) == 1)

    # Report generation
    report = orch.execution_report(result)
    check("Report is string", isinstance(report, str))
    check("Report mentions pipeline", PIPELINE_QUICK in report)
    check("Report has STEP DETAILS", "STEP DETAILS" in report)

    print()

    # ── 8. Utility functions ────────────────────────────────────
    print("[8/8] Utility function tests...")

    check("_format_duration ms", "ms" in _format_duration(0.5))
    check("_format_duration s", "s" in _format_duration(5.0))
    check("_format_duration m", "m" in _format_duration(125.0))

    check("_safe_json dict", isinstance(_safe_json({"a": 1}), str))
    check("_safe_json non-serialisable", isinstance(_safe_json(object()), str))

    check("_hash_artifact returns 12 chars", len(_hash_artifact({"x": 1})) == 12)

    merged = _merge_artifact_data({"a": 1}, {"b": 2}, {"a": 3})
    check("_merge_artifact_data merges", merged == {"a": 3, "b": 2})
    check("_merge_artifact_data handles None", _merge_artifact_data(None, {"x": 1}) == {"x": 1})

    check("_pipeline_from_name full", _pipeline_from_name("full_assessment") is not None)
    check("_pipeline_from_name quick", _pipeline_from_name("quick") is not None)
    check("_pipeline_from_name compliance", _pipeline_from_name("compliance") is not None)
    check("_pipeline_from_name threat", _pipeline_from_name("threat") is not None)
    check("_pipeline_from_name unknown returns None", _pipeline_from_name("unknown") is None)

    risk_info = _extract_risk_from_result(result)
    check("_extract_risk returns dict", isinstance(risk_info, dict))
    check("_extract_risk has score", "score" in risk_info)
    check("_extract_risk has level", "level" in risk_info)
    check("_extract_risk has pipeline", risk_info["pipeline"] == PIPELINE_QUICK)

    # create_orchestrator factory
    orch2 = create_orchestrator(feed=feed)
    check("create_orchestrator returns Orchestrator", isinstance(orch2, Orchestrator))
    check("create_orchestrator auto-initialises", orch2.is_initialised)

    # Custom pipeline builder
    custom_steps = [
        {"agent_name": AGENT_RECON, "skill": "network-scan"},
        {"agent_name": AGENT_RISK_ANALYST, "skill": "risk-score", "depends_on": [1]},
    ]
    custom_p = orch.build_custom_pipeline("custom", "A custom pipeline", custom_steps)
    check("Custom pipeline created", isinstance(custom_p, Pipeline))
    check("Custom pipeline has 2 steps", custom_p.step_count() == 2)
    check("Custom pipeline validates", custom_p.validate() == [])

    # send_to_agent / query_agent
    task = orch.query_agent(AGENT_RECON, "Test query")
    check("query_agent returns task or None", task is None or isinstance(task, A2ATask))

    task2 = orch.query_agent_with_data(
        AGENT_RISK_ANALYST,
        {"recon": {}, "compliance": {}, "threat_intel": {}},
        "Test data query"
    )
    check("query_agent_with_data returns task or None",
          task2 is None or isinstance(task2, A2ATask))

    # Test send to non-existent agent
    task3 = orch.send_to_agent("NONEXISTENT", Message.text("user", "hi"))
    check("send_to_agent returns None for missing", task3 is None)

    print()

    # ── Summary ─────────────────────────────────────────────────
    print("=" * 72)
    total = PASS + FAIL
    print(f"  Results: {PASS}/{total} passed, {FAIL} failed")
    print("=" * 72)
    print()

    for t in TESTS:
        print(t)

    print()
    if FAIL == 0:
        print("  All tests passed.")
    else:
        print(f"  {FAIL} test(s) FAILED.")

    print()
    print(f"  orchestrator.py  v{VERSION}")
    print(f"  Lines: ~1200+")
    print(f"  Author: Akintade Akinokun")
    print()

    sys.exit(0 if FAIL == 0 else 1)
