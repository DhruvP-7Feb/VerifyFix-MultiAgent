"""
VerifyFix Cyclic Graph Engine (LangGraph StateGraph — Phase C)
==============================================================

Implements the 8-stage **bounded cyclic workflow** using a real LangGraph
``StateGraph`` with conditional feedback edges for selective self-healing
retries and PostgreSQL checkpointing (``PostgresSaver``, falling back to
``InMemorySaver`` in SQLite tests / offline dev).

Graph topology::

    [START]
       │
       ▼
    [github_ingest]
       │
       ▼
    [discovery]  (Agent 1)
       │
       ▼
    [rag]  (Layer 2 — ChromaDB)
       │
       ▼
    [critic]  (Agent 3)  ◄──────────┐
       │                            │  (HARNESS_ERROR &
       ▼                            │   retry_count < 5;
    [sandbox]  ──► [retry] ─────────┘   selective retry keys)
       │
       ├──► (all resolved or retry budget exhausted)
       ▼
    [remediation]  (Agent 4)
       │
       ▼
    [complete] ──► [END]

Secrets such as ``github_token`` are passed strictly through LangGraph
``RunnableConfig["configurable"]`` and are never persisted in checkpoints.
"""

import logging
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Generator, Optional

from langchain_core.runnables import RunnableConfig
from langgraph.config import get_stream_writer
from langgraph.graph import END, START, StateGraph

from agents import nodes as agent_nodes
from agents.checkpointer import get_checkpointer
from agents.state import VerifyFixState, strip_secrets

logger = logging.getLogger("verifyfix.graph")

# Maximum self-healing retry iterations before forcing progression
MAX_RETRIES = 5
RECURSION_LIMIT = 40


# ---------------------------------------------------------------------------
# Conditional edge
# ---------------------------------------------------------------------------

def should_retry(state: VerifyFixState) -> str:
    """
    Conditional edge logic after sandbox execution.

    Returns:
        ``"retry_critic"`` if any fixture resulted in ``HARNESS_ERROR`` and
        the retry budget has not been exhausted, otherwise
        ``"proceed_to_remediation"``.
    """
    statuses = state.get("docker_status", {}).values()
    retry_count = state.get("retry_count", 0)

    if "HARNESS_ERROR" in statuses and retry_count < MAX_RETRIES:
        return "retry_critic"
    return "proceed_to_remediation"


# ---------------------------------------------------------------------------
# LangGraph Node Wrappers
# ---------------------------------------------------------------------------

def _safe_emit(writer: Optional[Callable[[Dict[str, Any]], None]], event: Dict[str, Any]) -> None:
    if writer is not None:
        writer(event)


def _run_generator_node(
    node_fn: Callable,
    state: VerifyFixState,
    config: RunnableConfig,
    *,
    inject_token: bool = False,
) -> Dict[str, Any]:
    """
    Adapt an existing generator-based node handler for LangGraph.

    - Forwards yielded SSE events in real time via ``get_stream_writer()``.
    - Injects ``github_token`` only from ``config["configurable"]`` when needed
      and strips it before returning the state delta so secrets never hit
      LangGraph checkpoints.
    - Returns only newly appended ``logs`` so the ``operator.add`` reducer never
      duplicates log lines.
    """
    writer = get_stream_writer()
    working_state: Dict[str, Any] = dict(state)
    # Copy mutable containers so in-place mutations stay isolated
    for dict_key in (
        "full_files",
        "dependency_files",
        "rag_context",
        "generated_fixtures",
        "fixture_languages",
        "fixture_stdout",
        "docker_status",
        "mock_allowlist",
        "mocked_modules",
        "harness_error_traces",
        "summary",
    ):
        if isinstance(working_state.get(dict_key), dict):
            working_state[dict_key] = dict(working_state[dict_key])
    for list_key in ("logs", "candidate_vulns", "pruned_vulns", "final_remediations", "pending_retry_keys"):
        if isinstance(working_state.get(list_key), list):
            working_state[list_key] = list(working_state[list_key])

    before_logs_len = len(working_state.get("logs") or [])
    if inject_token:
        configurable = (config or {}).get("configurable") or {}
        working_state["github_token"] = configurable.get("github_token") or ""

    gen = node_fn(working_state)
    try:
        while True:
            event = next(gen)
            _safe_emit(writer, event)
    except StopIteration as stop:
        if isinstance(stop.value, dict):
            working_state = stop.value

    delta = strip_secrets(working_state)
    after_logs = list(working_state.get("logs") or [])
    delta["logs"] = after_logs[before_logs_len:]
    return delta


def _node_github_ingest(state: VerifyFixState, config: RunnableConfig) -> Dict[str, Any]:
    return _run_generator_node(agent_nodes.node_github_ingest, state, config, inject_token=True)


def _node_discovery(state: VerifyFixState, config: RunnableConfig) -> Dict[str, Any]:
    return _run_generator_node(agent_nodes.node_discovery, state, config)


def _node_rag(state: VerifyFixState, config: RunnableConfig) -> Dict[str, Any]:
    return _run_generator_node(agent_nodes.node_rag, state, config)


def _node_critic(state: VerifyFixState, config: RunnableConfig) -> Dict[str, Any]:
    return _run_generator_node(agent_nodes.node_critic, state, config)


def _node_sandbox(state: VerifyFixState, config: RunnableConfig) -> Dict[str, Any]:
    return _run_generator_node(agent_nodes.node_sandbox, state, config)


def _node_retry(state: VerifyFixState, config: RunnableConfig) -> Dict[str, Any]:
    """Increment retry counter, determine failed keys, and emit RETRY SSE events."""
    writer = get_stream_writer()
    next_retry = int(state.get("retry_count") or 0) + 1
    failed_keys = sorted(
        k for k, v in (state.get("docker_status") or {}).items()
        if v == "HARNESS_ERROR"
    )
    msg = f"[Graph] Retry loop triggered — attempt {next_retry}/{MAX_RETRIES}"
    now = datetime.now(timezone.utc).isoformat()

    _safe_emit(writer, {
        "event": "node_update",
        "data": {
            "step": "RETRY",
            "status": "looping",
            "retry_count": next_retry,
            "max_retries": MAX_RETRIES,
            "pending_retry_keys": failed_keys,
            "timestamp": now,
        },
    })
    _safe_emit(writer, {
        "event": "state_delta",
        "data": {
            "execution_step": "RETRY",
            "retry_count": next_retry,
            "max_retries": MAX_RETRIES,
            "pending_retry_keys": failed_keys,
        },
    })
    _safe_emit(writer, {
        "event": "log",
        "data": {
            "message": f"[Graph] Looping back to Critic Agent — attempt {next_retry}/{MAX_RETRIES} "
                       f"({len(failed_keys)} failed fixture(s))",
            "timestamp": now,
        },
    })

    return {
        "retry_count": next_retry,
        "execution_step": "RETRY",
        "pending_retry_keys": failed_keys,
        "logs": [msg],
    }


def _node_remediation(state: VerifyFixState, config: RunnableConfig) -> Dict[str, Any]:
    return _run_generator_node(agent_nodes.node_remediation, state, config)


def _node_complete(state: VerifyFixState, config: RunnableConfig) -> Dict[str, Any]:
    return _run_generator_node(agent_nodes.node_complete, state, config)


# ---------------------------------------------------------------------------
# Graph Builder
# ---------------------------------------------------------------------------

def build_verifyfix_graph(checkpointer=None):
    """Build and compile the cyclic LangGraph ``StateGraph``."""
    builder = StateGraph(VerifyFixState)

    builder.add_node("github_ingest", _node_github_ingest)
    builder.add_node("discovery", _node_discovery)
    builder.add_node("rag", _node_rag)
    builder.add_node("critic", _node_critic)
    builder.add_node("sandbox", _node_sandbox)
    builder.add_node("retry", _node_retry)
    builder.add_node("remediation", _node_remediation)
    builder.add_node("complete", _node_complete)

    builder.add_edge(START, "github_ingest")
    builder.add_edge("github_ingest", "discovery")
    builder.add_edge("discovery", "rag")
    builder.add_edge("rag", "critic")
    builder.add_edge("critic", "sandbox")

    # Bounded cyclic self-healing edge
    builder.add_conditional_edges(
        "sandbox",
        should_retry,
        {
            "retry_critic": "retry",
            "proceed_to_remediation": "remediation",
        },
    )
    builder.add_edge("retry", "critic")

    builder.add_edge("remediation", "complete")
    builder.add_edge("complete", END)

    return builder.compile(checkpointer=checkpointer)


def get_graph_topology() -> Dict[str, Any]:
    """Return a JSON-serializable summary of the cyclic LangGraph workflow."""
    return {
        "engine": "LangGraph StateGraph",
        "cyclic": True,
        "max_retries": MAX_RETRIES,
        "nodes": [
            "github_ingest",
            "discovery",
            "rag",
            "critic",
            "sandbox",
            "retry",
            "remediation",
            "complete",
        ],
        "edges": [
            {"from": "github_ingest", "to": "discovery", "kind": "linear"},
            {"from": "discovery", "to": "rag", "kind": "linear"},
            {"from": "rag", "to": "critic", "kind": "linear"},
            {"from": "critic", "to": "sandbox", "kind": "linear"},
            {"from": "sandbox", "to": "retry", "kind": "conditional", "condition": "HARNESS_ERROR & retry < max"},
            {"from": "retry", "to": "critic", "kind": "cycle"},
            {"from": "sandbox", "to": "remediation", "kind": "conditional", "condition": "resolved | max retries"},
            {"from": "remediation", "to": "complete", "kind": "linear"},
        ],
    }


# ---------------------------------------------------------------------------
# Public Executor (Backward-compatible generator streaming SSE events)
# ---------------------------------------------------------------------------

class VerifyFixGraph:
    """
    Executes the compiled cyclic LangGraph ``StateGraph`` and yields
    SSE-compatible event dicts in real time.
    """

    def __init__(self, checkpointer=None):
        self.max_retries = MAX_RETRIES
        if checkpointer is not None:
            self._checkpointer = checkpointer
            self._checkpointer_mode = "custom"
        else:
            self._checkpointer, self._checkpointer_mode = get_checkpointer()
        self._compiled = build_verifyfix_graph(checkpointer=self._checkpointer)

    @property
    def checkpointer(self):
        return self._checkpointer

    @property
    def checkpointer_mode(self) -> str:
        return self._checkpointer_mode

    def execute(self, state: VerifyFixState) -> Generator[Dict[str, Any], None, VerifyFixState]:
        """
        Execute the full cyclic LangGraph workflow, yielding SSE events.

        Updates the caller-supplied ``state`` dict with the final checkpointed
        values (excluding secrets) on completion.
        """
        scan_id = state.get("scan_id", "unknown")
        logger.info(
            f"Starting LangGraph execution for scan {scan_id} "
            f"(checkpointer={self._checkpointer_mode})"
        )

        # Keep GitHub token strictly out of LangGraph state/checkpoints
        github_token = state.get("github_token") or ""
        graph_input = strip_secrets(state)
        config: RunnableConfig = {
            "configurable": {
                "thread_id": scan_id,
                "github_token": github_token,
            },
            "recursion_limit": RECURSION_LIMIT,
        }

        yield {
            "event": "pipeline_start",
            "data": {
                "scan_id": scan_id,
                "repo": f"{state.get('repo_owner')}/{state.get('repo_name')}",
                "branch": state.get("branch_name"),
                "engine": "langgraph",
                "cyclic": True,
                "checkpointer": self._checkpointer_mode,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        }

        try:
            for chunk in self._compiled.stream(graph_input, config=config, stream_mode="custom"):
                if isinstance(chunk, dict) and "event" in chunk:
                    yield chunk

            # Sync final checkpointed state back into caller's state dict
            snapshot = self._compiled.get_state(config)
            if snapshot and isinstance(snapshot.values, dict):
                final_values = strip_secrets(snapshot.values)
                state.update(final_values)

        except Exception as exc:
            logger.error(f"LangGraph execution error: {exc}", exc_info=True)
            state["execution_step"] = "ERROR"
            state["error"] = str(exc)
            state.setdefault("logs", []).append(f"[Graph] Fatal error: {exc}")
            yield {
                "event": "error",
                "data": {
                    "message": str(exc),
                    "step": state.get("execution_step", "UNKNOWN"),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                },
            }

        yield {
            "event": "pipeline_end",
            "data": {
                "scan_id": scan_id,
                "final_step": state.get("execution_step"),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        }

        logger.info(f"LangGraph execution completed for scan {scan_id}")
        return state


# Backward-compatible alias (older tests/callers import VerifyFixDAG)
VerifyFixDAG = VerifyFixGraph
