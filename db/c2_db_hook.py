"""
db/c2_db_hook.py — C2 Server ↔ Database Integration Hook
==========================================================
Patches JockyDB into c2_server.py without touching that file.

ADD THESE 3 LINES to the top of server/c2_server.py, after the imports:

    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from db.c2_db_hook import attach_db_to_c2

ADD THIS LINE inside the main() function, after uvicorn.run is called
(or in the FastAPI startup event):

    attach_db_to_c2(app)

That's it. The hook monkey-patches the existing SSE push + evidence routes
to also persist to SQLite.

Alternatively, copy the two functions below directly into c2_server.py.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict

log = logging.getLogger("jocky.c2.db_hook")


def attach_db_to_c2(app) -> None:
    """
    Call this after creating the FastAPI app in c2_server.py.
    Wraps the existing routes/startup to also write to SQLite.
    """
    from db.database import get_db

    @app.on_event("startup")
    async def _db_startup():
        db = get_db()
        log.info(f"[db-hook] database ready: {db._path}")

    # Wrap the /checkin POST endpoint to persist agent state
    for route in app.routes:
        if hasattr(route, "path") and route.path == "/checkin":
            _wrap_checkin(route, get_db)
            break

    log.info("[db-hook] attached to C2 app")


def _wrap_checkin(route, get_db_fn) -> None:
    """Wrap the /checkin endpoint to also write to DB."""
    original_endpoint = route.endpoint

    async def patched_checkin(request):
        from fastapi import Request
        body = await request.json() if hasattr(request, "json") else {}
        response = await original_endpoint(request)

        try:
            db = get_db_fn()
            agent_id = body.get("agent_id", "unknown")
            db.upsert_agent(
                agent_id=agent_id,
                hostname=body.get("hostname", ""),
                platform=body.get("platform", "windows"),
                state="CONNECTED",
            )
            db.log_checkin(
                agent_id=agent_id,
                state="CONNECTED",
                platform=body.get("platform", "windows"),
            )
        except Exception as e:
            log.warning(f"[db-hook] checkin persist failed: {e}")

        return response

    route.endpoint = patched_checkin


# ── Standalone helper: persist an evidence bundle from anywhere ───────────────

def persist_evidence(
    agent_id:        str,
    cmd_type:        str,
    data:            Dict[str, Any],
    task_id:         str = None,
    scenario:        str = "baseline",
    suspicious_count: int = 0,
    anomalies:       list = None,
    chain_entry_id:  str = None,
) -> int:
    """
    Persist one evidence bundle to the DB.
    Call this from c2_server.py wherever evidence is processed:

        from db.c2_db_hook import persist_evidence
        persist_evidence(agent_id, "proc_list", bundle_data, suspicious_count=sus)

    Returns the new evidence row id.
    """
    from db.database import DBEvidence, get_db

    ev = DBEvidence(
        agent_id=agent_id,
        cmd_type=cmd_type,
        data=data,
        task_id=task_id,
        scenario=scenario,
        suspicious_count=suspicious_count,
        anomalies=anomalies or [],
        chain_entry_id=chain_entry_id,
    )
    return get_db().insert_evidence(ev)


def persist_blockchain_block(
    block_index: int,
    case_id:     str,
    event_type:  str,
    data:        dict,
    block_hash:  str,
    prev_hash:   str = "",
) -> None:
    """
    Mirror a blockchain block into SQLite for fast dashboard queries.
    Call this from c2_server.py after blockchain.add_event():

        from db.c2_db_hook import persist_blockchain_block
        block = _blockchain.add_event("EVIDENCE_COLLECTED", {...})
        persist_blockchain_block(block.index, case_id, "EVIDENCE_COLLECTED",
                                  {...}, block.hash, block.prev_hash)
    """
    from db.database import get_db
    get_db().mirror_block(block_index, case_id, event_type, data, block_hash, prev_hash)
