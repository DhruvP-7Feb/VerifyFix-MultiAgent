"""
Phase C Unit Tests: Cyclic LangGraph StateGraph, Checkpointing,
Selective Retries, and Secret Isolation.
"""

import os
import sys

import pytest
from langgraph.checkpoint.memory import InMemorySaver

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import agents.nodes as agent_nodes  # noqa: E402
from agents.graph import (  # noqa: E402
    MAX_RETRIES,
    VerifyFixDAG,
    VerifyFixGraph,
    build_verifyfix_graph,
    get_graph_topology,
)
from agents.state import create_initial_state  # noqa: E402


@pytest.fixture(autouse=True)
def isolate_rag(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    from rag.chroma_service import ChromaService
    monkeypatch.setattr(ChromaService, "index_cwe", lambda self, cwe_id: True)
    monkeypatch.setattr(
        ChromaService,
        "query_cwe",
        lambda self, cwe_id, n_results=1: [
            {"cwe_id": cwe_id, "context": f"ctx {cwe_id}", "distance": 0.1}
        ],
    )


class TestLangGraphTopology:
    def test_alias_and_compiled_graph_structure(self):
        assert VerifyFixDAG is VerifyFixGraph
        compiled = build_verifyfix_graph(checkpointer=InMemorySaver())
        graph_obj = compiled.get_graph()
        node_ids = set(graph_obj.nodes.keys())
        for expected in (
            "github_ingest",
            "discovery",
            "rag",
            "critic",
            "sandbox",
            "retry",
            "remediation",
            "complete",
        ):
            assert expected in node_ids

        edge_pairs = {(e.source, e.target) for e in graph_obj.edges}
        assert ("sandbox", "retry") in edge_pairs
        assert ("retry", "critic") in edge_pairs
        assert ("sandbox", "remediation") in edge_pairs

    def test_topology_metadata_endpoint_helper(self):
        topo = get_graph_topology()
        assert topo["cyclic"] is True
        assert topo["max_retries"] == MAX_RETRIES
        assert any(e["kind"] == "cycle" for e in topo["edges"])


class TestSelectiveRetryAndCheckpointing:
    def test_selective_retry_only_regenerates_and_reruns_failed_fixture(self, monkeypatch):
        """
        With two vulnerabilities (vuln_a passes on try 1, vuln_b fails try 1 then passes try 2):
        - run_fixture_generation must run 3 times total (a, b, b), NOT 4.
        - run_fixture must run 3 times total (a, b, b), NOT 4.
        """
        vuln_a = {
            "cwe_id": "CWE-89",
            "vulnerability_name": "SQL Injection",
            "file_path": "a.py",
            "line_start": 1,
            "line_end": 2,
        }
        vuln_b = {
            "cwe_id": "CWE-78",
            "vulnerability_name": "Cmd Injection",
            "file_path": "b.py",
            "line_start": 3,
            "line_end": 4,
        }

        monkeypatch.setattr(agent_nodes, "run_discovery_agent", lambda *a, **kw: [vuln_a, vuln_b])
        monkeypatch.setattr(agent_nodes, "run_triage_pruning", lambda cands, *a, **kw: cands)

        gen_calls = []

        def fake_gen(vuln, *args, **kwargs):
            gen_calls.append(vuln["cwe_id"])
            return f"print('{vuln['cwe_id']}')"

        monkeypatch.setattr(agent_nodes, "run_fixture_generation", fake_gen)

        run_calls = []

        def fake_run(fixture_name, *args, **kwargs):
            run_calls.append(fixture_name)
            if fixture_name == "CWE-78_cmd_injection" and run_calls.count(fixture_name) == 1:
                return {
                    "verdict": "HARNESS_ERROR",
                    "stdout": "",
                    "stderr": "ImportError: boom",
                    "exit_code": 1,
                    "timed_out": False,
                }
            return {
                "verdict": "VULNERABILITY_CONFIRMED",
                "stdout": f"[VULNERABILITY_CONFIRMED] {fixture_name} exploited",
                "stderr": "",
                "exit_code": 0,
                "timed_out": False,
            }

        monkeypatch.setattr(agent_nodes, "run_fixture", fake_run)

        saver = InMemorySaver()
        graph = VerifyFixGraph(checkpointer=saver)
        state = create_initial_state(
            repo_owner="verifyfix-demo",
            repo_name="vulnerable-flask-auth",
            scan_id="phase-c-selective",
        )

        events = list(graph.execute(state))
        assert state["retry_count"] == 1
        assert state["execution_step"] == "COMPLETED"
        assert gen_calls == ["CWE-89", "CWE-78", "CWE-78"]
        assert run_calls == [
            "CWE-89_sql_injection",
            "CWE-78_cmd_injection",
            "CWE-78_cmd_injection",
        ]
        assert state["pending_retry_keys"] == []
        assert state["docker_status"]["CWE-89_sql_injection"] == "VULNERABILITY_CONFIRMED"
        assert state["docker_status"]["CWE-78_cmd_injection"] == "VULNERABILITY_CONFIRMED"

        # Confirm retry delta emitted retry_count=1
        retry_deltas = [
            e["data"] for e in events
            if e["event"] == "state_delta" and e["data"].get("execution_step") == "RETRY"
        ]
        assert len(retry_deltas) == 1
        assert retry_deltas[0]["retry_count"] == 1

    def test_github_token_never_enters_langgraph_checkpoint(self, monkeypatch):
        captured_token = {}

        def fake_build_ctx(**kwargs):
            captured_token["seen"] = kwargs.get("token")
            return {
                "full_files": {"app.py": "x = 1"},
                "dependency_files": {},
                "file_tree": "└── app.py",
                "analyzed_context_summary": "1 file",
            }

        monkeypatch.setattr(agent_nodes, "build_full_context", fake_build_ctx)
        monkeypatch.setattr(agent_nodes, "run_discovery_agent", lambda *a, **kw: [])

        saver = InMemorySaver()
        graph = VerifyFixGraph(checkpointer=saver)
        secret = "ghp_neverCheckpointMe123456"
        state = create_initial_state(
            repo_owner="acme",
            repo_name="private-app",
            github_token=secret,
            target_diff="diff --git a/app.py b/app.py\n+x = 1\n",
            scan_id="phase-c-secret-test",
        )

        list(graph.execute(state))

        # Node still received token via RunnableConfig["configurable"]
        assert captured_token["seen"] == secret

        # Checkpoint state must NOT contain github_token anywhere
        cfg = {"configurable": {"thread_id": "phase-c-secret-test"}}
        snap = graph._compiled.get_state(cfg)
        assert "github_token" not in snap.values
        assert secret not in str(snap.values)
        assert "github_token" not in state or state["github_token"] == secret

    def test_no_duplicate_logs_with_operator_add_reducer(self, monkeypatch):
        monkeypatch.setattr(agent_nodes, "run_discovery_agent", lambda *a, **kw: [])
        saver = InMemorySaver()
        graph = VerifyFixGraph(checkpointer=saver)
        state = create_initial_state(
            repo_owner="verifyfix-demo",
            repo_name="vulnerable-flask-auth",
            scan_id="phase-c-logs-test",
        )
        list(graph.execute(state))
        logs = state["logs"]
        assert len(logs) == len(set(logs))
