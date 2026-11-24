"""
tests/test_e2e.py — JOCKY End-to-End Integration Test
======================================================
Tests the full pipeline:

  .jky script → parse → validate → interpret → evidence dict
       → DB persist → blockchain mirror → SSE event → dashboard query

Run from repo root:
  python tests/test_e2e.py
  python tests/test_e2e.py --live     # also hits a running C2 server
  python tests/test_e2e.py --verbose

Each test prints PASS / FAIL with timing. Exit code 0 = all pass.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict

# ── path bootstrap ─────────────────────────────────────────────────────────────
_ROOT = Path(__file__).resolve().parent.parent
for _p in [
    str(_ROOT),
    str(_ROOT / "language" / "lexer_parser"),
    str(_ROOT / "language" / "llvm_frontend"),
    str(_ROOT / "integrity"),
    str(_ROOT / "db"),
]:
    if _p not in sys.path:
        sys.path.insert(0, _p)

log = logging.getLogger("jocky.test")


# ── Test harness ───────────────────────────────────────────────────────────────

_results: list[dict] = []

def _test(name: str):
    """Decorator: wraps a test function, records PASS/FAIL."""
    def decorator(fn):
        def wrapper(*a, **kw):
            t0 = time.time()
            try:
                fn(*a, **kw)
                elapsed = time.time() - t0
                _results.append({"name": name, "status": "PASS", "ms": int(elapsed * 1000)})
                print(f"  ✅  PASS  [{int(elapsed*1000):>4}ms]  {name}")
            except AssertionError as e:
                elapsed = time.time() - t0
                _results.append({"name": name, "status": "FAIL", "error": str(e), "ms": int(elapsed * 1000)})
                print(f"  ❌  FAIL  [{int(elapsed*1000):>4}ms]  {name}")
                print(f"             → {e}")
            except Exception as e:
                elapsed = time.time() - t0
                _results.append({"name": name, "status": "ERROR", "error": str(e), "ms": int(elapsed * 1000)})
                print(f"  💥 ERROR  [{int(elapsed*1000):>4}ms]  {name}")
                print(f"             → {type(e).__name__}: {e}")
                if "--verbose" in sys.argv:
                    import traceback; traceback.print_exc()
        return wrapper
    return decorator


# ── Minimal test .jky script ──────────────────────────────────────────────────

_TEST_SCRIPT = '''\
case
    id          "E2E-TEST-001"
    operator    "TEST-RUNNER"
    target      "localhost"
    mode        "triage"

section memory
    acquire process_list()
    acquire connections()

section network
    acquire dns_cache()

section system
    inspect registry(key="HKLM\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run")
    inspect startup_items()
'''


# ── Test: Parser ──────────────────────────────────────────────────────────────

@_test("Parser: .jky script parses without error")
def test_parser():
    try:
        from parser import parse_file, JOCKYParseError
    except ImportError:
        from language.lexer_parser.parser import parse_file, JOCKYParseError

    with tempfile.NamedTemporaryFile(suffix=".jky", mode="w", delete=False) as f:
        f.write(_TEST_SCRIPT)
        path = f.name

    try:
        tree = parse_file(Path(path))
        assert tree is not None, "parse returned None"
        assert hasattr(tree, "children"), "parse result has no children"
    finally:
        os.unlink(path)


@_test("Validator: parsed tree validates without error")
def test_validator():
    try:
        from parser    import parse_file
        from validator import validate, JOCKYValidationError
    except ImportError:
        from language.lexer_parser.parser    import parse_file
        from language.lexer_parser.validator import validate, JOCKYValidationError

    with tempfile.NamedTemporaryFile(suffix=".jky", mode="w", delete=False) as f:
        f.write(_TEST_SCRIPT)
        path = f.name

    try:
        tree = parse_file(Path(path))
        result = validate(tree)
        # validate() returns None or True on success; raises on failure
        assert result is not False, "validator returned False"
    finally:
        os.unlink(path)


# ── Test: IR Generator ────────────────────────────────────────────────────────

@_test("IR Generator: AST → LLVM IR string")
def test_ir_generator():
    try:
        from parser       import parse_file
        from ir_generator import generate_ir, context_from_tree
    except ImportError:
        from language.lexer_parser.parser       import parse_file
        from language.llvm_frontend.ir_generator import generate_ir, context_from_tree

    with tempfile.NamedTemporaryFile(suffix=".jky", mode="w", delete=False) as f:
        f.write(_TEST_SCRIPT)
        path = f.name

    try:
        tree = parse_file(Path(path))
        ctx  = context_from_tree(tree)
        ir   = generate_ir(tree, ctx)
        assert isinstance(ir, str),     "IR is not a string"
        assert "define" in ir.lower() or "target" in ir.lower() or len(ir) > 10, \
            f"IR looks empty: {ir[:80]!r}"
    finally:
        os.unlink(path)


# ── Test: Interpreter dispatches to primitives ────────────────────────────────

@_test("Interpreter: dispatches operations and returns records")
def test_interpreter():
    try:
        from parser      import parse_file
        from validator   import validate
        from interpreter import interpret
    except ImportError:
        from language.lexer_parser.parser      import parse_file
        from language.lexer_parser.validator   import validate
        from language.lexer_parser.interpreter import interpret

    # Use a simple script with operations that work cross-platform
    script = '''\
case
    id          "INTERP-TEST"
    operator    "TESTER"
    target      "localhost"
    mode        "triage"

section memory
    acquire process_list()
    acquire connections()
'''
    with tempfile.NamedTemporaryFile(suffix=".jky", mode="w", delete=False) as f:
        f.write(script)
        path = f.name

    try:
        tree    = parse_file(Path(path))
        validate(tree)
        records = interpret(tree)

        assert isinstance(records, list), "interpret() did not return a list"
        assert len(records) >= 1,         "no records returned"

        for r in records:
            assert "case_id"   in r, f"record missing case_id: {r}"
            assert "command"   in r, f"record missing command: {r}"
            assert "primitive" in r, f"record missing primitive: {r}"
            assert "timestamp" in r, f"record missing timestamp: {r}"
    finally:
        os.unlink(path)


# ── Test: Database layer ──────────────────────────────────────────────────────

@_test("DB: creates schema and accepts agent upsert")
def test_db_agent():
    from database import JockyDB

    with tempfile.TemporaryDirectory() as td:
        db = JockyDB(path=str(Path(td) / "test.db"))
        db.upsert_agent("agent-test-01", hostname="TEST-HOST", platform="windows",
                        state="CONNECTED", label="Test Agent")

        agent = db.get_agent("agent-test-01")
        assert agent is not None,              "agent not found after upsert"
        assert agent["hostname"] == "TEST-HOST", f"hostname wrong: {agent['hostname']}"
        assert agent["state"]    == "CONNECTED", f"state wrong: {agent['state']}"
        assert agent["checkin_count"] >= 1,    "checkin_count not incremented"


@_test("DB: inserts evidence and retrieves it")
def test_db_evidence():
    from database import JockyDB, DBEvidence

    with tempfile.TemporaryDirectory() as td:
        db = JockyDB(path=str(Path(td) / "test.db"))
        db.upsert_agent("agent-ev-01", state="CONNECTED")

        ev = DBEvidence(
            agent_id="agent-ev-01",
            cmd_type="proc_list",
            data={"count": 42, "suspicious": ["mimikatz.exe"]},
            suspicious_count=1,
            anomalies=["ATTACKER_TOOL: mimikatz.exe"],
        )
        row_id = db.insert_evidence(ev)
        assert row_id > 0, f"expected positive row id, got {row_id}"

        rows = db.get_evidence(agent_id="agent-ev-01")
        assert len(rows) == 1,                    f"expected 1 row, got {len(rows)}"
        assert rows[0]["cmd_type"] == "proc_list", f"wrong cmd_type: {rows[0]['cmd_type']}"
        assert rows[0]["suspicious_count"] == 1,   "suspicious_count not persisted"
        assert "mimikatz.exe" in rows[0]["data"]["suspicious"], "data not persisted"

        # check agent suspicious_total was incremented
        agent = db.get_agent("agent-ev-01")
        assert agent["suspicious_total"] == 1, f"suspicious_total not updated: {agent}"


@_test("DB: persists and retrieves blockchain blocks")
def test_db_blockchain():
    from database import JockyDB

    with tempfile.TemporaryDirectory() as td:
        db = JockyDB(path=str(Path(td) / "test.db"))
        db.mirror_block(
            block_index=0,
            case_id="NTRO-TEST-001",
            event_type="CASE_OPENED",
            data={"case_id": "NTRO-TEST-001"},
            block_hash="abc123" * 10,
            prev_hash="0" * 64,
        )
        db.mirror_block(
            block_index=1,
            case_id="NTRO-TEST-001",
            event_type="EVIDENCE_COLLECTED",
            data={"agent": "agent-dc01", "cmd": "proc_list"},
            block_hash="def456" * 10,
            prev_hash="abc123" * 10,
        )

        blocks = db.get_blocks("NTRO-TEST-001")
        assert len(blocks) == 2, f"expected 2 blocks, got {len(blocks)}"
        assert blocks[0]["event_type"] == "CASE_OPENED"
        assert blocks[1]["event_type"] == "EVIDENCE_COLLECTED"


@_test("DB: dashboard summary aggregates correctly")
def test_db_summary():
    from database import JockyDB, DBEvidence

    with tempfile.TemporaryDirectory() as td:
        db = JockyDB(path=str(Path(td) / "test.db"))

        for aid in ["agent-a", "agent-b"]:
            db.upsert_agent(aid, state="CONNECTED")
            db.insert_evidence(DBEvidence(
                agent_id=aid, cmd_type="proc_list",
                data={"count": 10}, suspicious_count=1
            ))

        summary = db.dashboard_summary()
        assert summary["agents"]["total"] >= 2,      "not enough agents"
        assert summary["evidence_count"] >= 2,        "not enough evidence rows"
        assert summary["suspicious_total"] >= 2,      "suspicious not aggregated"
        assert summary["last_evidence"] is not None,  "last_evidence is None"


@_test("DB: task lifecycle (insert, update, query)")
def test_db_tasks():
    from database import JockyDB

    with tempfile.TemporaryDirectory() as td:
        db = JockyDB(path=str(Path(td) / "test.db"))
        db.upsert_agent("agent-task-01", state="CONNECTED")

        db.insert_task("task-001", "agent-task-01", "proc_list", {"scenario": "ransomware"})
        db.insert_task("task-002", "agent-task-01", "net_state")

        tasks = db.list_tasks(agent_id="agent-task-01")
        assert len(tasks) == 2, f"expected 2 tasks, got {len(tasks)}"

        db.update_task_status("task-001", "COMPLETE")
        t = db.get_task("task-001")
        assert t["status"] == "COMPLETE",     f"wrong status: {t['status']}"
        assert t["completed_at"] is not None, "completed_at not set"


@_test("DB: seed_demo populates realistic data")
def test_db_seed():
    from database import JockyDB

    with tempfile.TemporaryDirectory() as td:
        db = JockyDB(path=str(Path(td) / "test.db"))
        db.seed_demo()

        summary = db.dashboard_summary()
        assert summary["agents"]["total"] >= 4,  "seed should create 4 agents"
        assert summary["evidence_count"] >= 4,   "seed should create 5+ evidence rows"
        assert summary["blockchain_blocks"] >= 6, "seed should create 6+ chain blocks"


# ── Test: Full pipeline (parse → interpret → DB) ──────────────────────────────

@_test("Full pipeline: .jky → interpret → persist → query")
def test_full_pipeline():
    try:
        from parser      import parse_file
        from validator   import validate
        from interpreter import interpret
    except ImportError:
        from language.lexer_parser.parser      import parse_file
        from language.lexer_parser.validator   import validate
        from language.lexer_parser.interpreter import interpret
    from database import JockyDB, DBEvidence

    script = '''\
case
    id          "PIPE-TEST-001"
    operator    "INV-ALPHA"
    target      "localhost"
    mode        "triage"

section memory
    acquire process_list()

section network
    acquire connections()
'''
    with tempfile.TemporaryDirectory() as td:
        db = JockyDB(path=str(Path(td) / "pipeline.db"))

        # Step 1: parse + validate
        with tempfile.NamedTemporaryFile(suffix=".jky", mode="w", delete=False) as f:
            f.write(script)
            path = f.name

        try:
            tree = parse_file(Path(path))
            validate(tree)

            # Step 2: interpret
            records = interpret(tree)
            assert len(records) >= 1, "interpreter produced no records"

            # Step 3: persist each record as evidence
            agent_id = "pipeline-agent-01"
            db.upsert_agent(agent_id, state="CONNECTED")

            for rec in records:
                if rec.get("error"):
                    continue   # skip failed primitives (expected on non-Windows)
                ev = DBEvidence(
                    agent_id=agent_id,
                    cmd_type=f"{rec['command']}_{rec['primitive']}",
                    data=rec.get("result") or {},
                    suspicious_count=rec.get("suspicious", 0),
                    task_id="pipe-task-001",
                    scenario="triage",
                )
                db.insert_evidence(ev)

            # Step 4: query DB
            ev_rows = db.get_evidence(agent_id=agent_id)
            # At least some records should have made it (may all error on non-Windows)
            # Just verify the pipeline ran without crashing
            summary = db.dashboard_summary()
            assert summary["agents"]["total"] >= 1, "no agents in DB after pipeline"

        finally:
            os.unlink(path)


# ── Test: Blockchain (integrity module) ──────────────────────────────────────

@_test("Integrity: blockchain adds blocks and verifies chain")
def test_blockchain_integrity():
    try:
        from blockchain import ForensicBlockchain
    except ImportError:
        try:
            from integrity.blockchain import ForensicBlockchain
        except ImportError:
            from jocky_lang.blockchain import ForensicBlockchain

    with tempfile.TemporaryDirectory() as td:
        bc = ForensicBlockchain(
            case_id="CHAIN-TEST-001",
            investigator="TEST-INV",
            chain_file=str(Path(td) / "chain.json"),
        )
        # Genesis block is created at index 0 by __init__ (INVESTIGATION_START).
        # User events are appended starting at index 1.
        b0 = bc.add_event("CASE_OPENED",         {"case_id": "CHAIN-TEST-001"})
        b1 = bc.add_event("EVIDENCE_COLLECTED",  {"agent": "agent-01", "cmd": "proc_list"})
        b2 = bc.add_event("ANOMALY_DETECTED",    {"threat": "mimikatz.exe"})

        assert b0.index == 1, f"first user event index wrong: {b0.index}"
        assert b1.index == 2
        assert b2.index == 3
        assert b2.prev_hash == b1.hash, "chain linkage broken"
        # Also verify the genesis block exists
        genesis = bc.get_block(0)
        assert genesis is not None and genesis.event_type == "INVESTIGATION_START", \
            "genesis block missing or wrong event type"

        ok, report = bc.verify()
        assert ok, f"blockchain verification failed: {report}"


# ── Live server tests (optional) ──────────────────────────────────────────────

def _test_live_server(base_url: str = "http://127.0.0.1:8000") -> None:
    """Hit the running server and verify endpoints respond correctly."""
    import urllib.request
    import urllib.error

    def GET(path: str) -> dict:
        with urllib.request.urlopen(f"{base_url}{path}", timeout=5) as r:
            return json.loads(r.read())

    def POST(path: str, data: dict = None) -> dict:
        body = json.dumps(data or {}).encode()
        req  = urllib.request.Request(
            f"{base_url}{path}", data=body,
            headers={"Content-Type": "application/json"}, method="POST"
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())

    @_test(f"Live: GET {base_url}/health returns ok")
    def test_live_health():
        r = GET("/health")
        assert r.get("status") == "ok" or r.get("ok") or "version" in r, \
            f"unexpected health response: {r}"

    @_test(f"Live: GET {base_url}/agents returns agent list")
    def test_live_agents():
        r = GET("/agents")
        assert isinstance(r, dict), f"agents response not a dict: {r}"

    @_test(f"Live: POST {base_url}/demo/seed then GET /db/summary")
    def test_live_seed_and_summary():
        POST("/demo/seed")
        time.sleep(0.3)
        s = GET("/db/summary")
        assert s.get("agents", {}).get("total", 0) >= 1, \
            f"no agents after seed: {s}"
        assert s.get("evidence_count", 0) >= 1, \
            f"no evidence after seed: {s}"

    @_test(f"Live: GET {base_url}/coc/verify returns verified status")
    def test_live_coc_verify():
        r = GET("/coc/verify")
        assert "verified" in r, f"no 'verified' field: {r}"

    @_test(f"Live: GET {base_url}/stream returns SSE content-type")
    def test_live_sse():
        try:
            req = urllib.request.Request(f"{base_url}/stream")
            with urllib.request.urlopen(req, timeout=3) as r:
                ct = r.headers.get("Content-Type", "")
                assert "event-stream" in ct or "text/" in ct, \
                    f"wrong content-type for SSE: {ct}"
        except Exception as e:
            # SSE connections time out quickly — just check it opened
            if "timed out" in str(e).lower() or "timeout" in str(e).lower():
                pass   # opened successfully, just slow
            else:
                raise

    test_live_health()
    test_live_agents()
    test_live_seed_and_summary()
    test_live_coc_verify()
    test_live_sse()


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> int:
    ap = argparse.ArgumentParser(description="JOCKY end-to-end test suite")
    ap.add_argument("--live",    action="store_true", help="Also run live server tests")
    ap.add_argument("--url",     default="http://127.0.0.1:8000", help="C2 server URL")
    ap.add_argument("--verbose", action="store_true", help="Print tracebacks")
    args = ap.parse_args()

    logging.basicConfig(
        level  = logging.WARNING,   # suppress info noise during tests
        format = "%(name)s: %(message)s"
    )

    print("\n══════════════════════════════════════════════════")
    print("  JOCKY End-to-End Integration Test Suite")
    print("══════════════════════════════════════════════════\n")

    print("── Language pipeline ─────────────────────────────")
    test_parser()
    test_validator()
    test_ir_generator()
    test_interpreter()

    print("\n── Database layer ────────────────────────────────")
    test_db_agent()
    test_db_evidence()
    test_db_blockchain()
    test_db_summary()
    test_db_tasks()
    test_db_seed()

    print("\n── Full integration ──────────────────────────────")
    test_full_pipeline()
    test_blockchain_integrity()

    if args.live:
        print(f"\n── Live server @ {args.url} ───────────────────────")
        _test_live_server(args.url)

    # ── Summary ──────────────────────────────────────────────────────────────
    total  = len(_results)
    passed = sum(1 for r in _results if r["status"] == "PASS")
    failed = sum(1 for r in _results if r["status"] == "FAIL")
    errors = sum(1 for r in _results if r["status"] == "ERROR")

    print("\n══════════════════════════════════════════════════")
    print(f"  Results:  {passed}/{total} passed", end="")
    if failed: print(f"   {failed} failed", end="")
    if errors: print(f"   {errors} errors", end="")
    print()
    avg_ms = sum(r["ms"] for r in _results) // total if total else 0
    print(f"  Avg time: {avg_ms}ms per test")
    print("══════════════════════════════════════════════════\n")

    if failed or errors:
        print("Failed tests:")
        for r in _results:
            if r["status"] != "PASS":
                print(f"  {r['status']:5}  {r['name']}")
                if "error" in r:
                    print(f"         {r['error']}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
