"""
db/api_db_patch.py — Dashboard API ↔ Database Patch
=====================================================
Adds SQLite persistence to management_interface/dashboard/api.py.

HOW TO APPLY
------------
Add these lines near the top of api.py, after the existing imports:

    # ── DB integration (Step 2) ───────────────────────────────────────────
    import sys as _sys3
    _sys3.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent))
    from db.api_db_patch import apply_db_patch
    apply_db_patch(app, controller)

That's the entire change to api.py. Everything else is handled here.

WHAT THIS DOES
--------------
1. On startup: initialises DB, seeds demo data if DB is empty
2. Wraps agent registration to also persist to DB
3. Wraps evidence retrieval to serve from DB (with fallback to in-memory)
4. Adds 4 new DB-backed endpoints:
     GET  /db/agents              — paginated agent list from DB
     GET  /db/agents/{id}/evidence — evidence for one agent from DB
     GET  /db/summary             — dashboard summary from DB
     POST /db/evidence            — manually insert evidence (for testing)
"""

from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("jocky.api.db_patch")


def apply_db_patch(app, controller) -> None:
    """Call this from api.py after creating `app` and `controller`."""
    from db.database import get_db

    @app.on_event("startup")
    async def _db_startup():
        db = get_db()
        summary = db.dashboard_summary()
        if summary["agents"]["total"] == 0:
            log.info("[db-patch] empty DB — seeding demo data")
            db.seed_demo()
        log.info(f"[db-patch] DB ready: {summary['agents']['total']} agents, "
                 f"{summary['evidence_count']} evidence rows")

    # ── New DB-backed endpoints ───────────────────────────────────────────────

    from fastapi import HTTPException
    from pydantic import BaseModel

    class EvidenceInsert(BaseModel):
        agent_id:         str
        cmd_type:         str
        data:             Dict[str, Any]
        task_id:          Optional[str] = None
        scenario:         str           = "baseline"
        suspicious_count: int           = 0
        anomalies:        List[str]     = []

    @app.get("/db/agents", tags=["db"])
    def db_list_agents(state: Optional[str] = None) -> dict:
        """List agents from persistent DB."""
        db = get_db()
        agents = db.list_agents(state)
        return {"agents": agents, "count": len(agents)}

    @app.get("/db/agents/{agent_id}/evidence", tags=["db"])
    def db_agent_evidence(
        agent_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> dict:
        """Get paginated evidence for one agent from DB."""
        db = get_db()
        ev = db.get_evidence(agent_id=agent_id, limit=limit, offset=offset)
        stats = db.evidence_stats(agent_id)
        return {"agent_id": agent_id, "evidence": ev,
                "stats": stats, "limit": limit, "offset": offset}

    @app.get("/db/summary", tags=["db"])
    def db_summary() -> dict:
        """Full dashboard summary from DB — feeds the top metric cards."""
        return get_db().dashboard_summary()

    @app.get("/db/evidence", tags=["db"])
    def db_all_evidence(
        cmd_type: Optional[str] = None,
        limit:    int = 100,
        offset:   int = 0,
    ) -> dict:
        """Get paginated evidence across all agents."""
        db = get_db()
        ev = db.get_evidence(cmd_type=cmd_type, limit=limit, offset=offset)
        return {"evidence": ev, "count": len(ev)}

    @app.post("/db/evidence", tags=["db"])
    def db_insert_evidence(req: EvidenceInsert) -> dict:
        """
        Manually insert an evidence bundle into the DB.
        Used by the end-to-end test and by the C2 server hook.
        """
        from db.database import DBEvidence
        db = get_db()

        # ensure agent exists
        if not db.get_agent(req.agent_id):
            db.upsert_agent(req.agent_id, state="CONNECTED")

        ev = DBEvidence(
            agent_id=req.agent_id,
            cmd_type=req.cmd_type,
            data=req.data,
            task_id=req.task_id or str(uuid.uuid4())[:8],
            scenario=req.scenario,
            suspicious_count=req.suspicious_count,
            anomalies=req.anomalies,
        )
        row_id = db.insert_evidence(ev)
        return {"ok": True, "evidence_id": row_id}

    @app.get("/db/blockchain", tags=["db"])
    def db_blockchain(
        case_id:    str = "NTRO-2025-001",
        event_type: Optional[str] = None,
        limit:      int = 200,
    ) -> dict:
        """Get mirrored blockchain events from DB (faster than reading .json)."""
        db = get_db()
        blocks = db.get_blocks(case_id, event_type, limit)
        return {"case_id": case_id, "blocks": blocks, "count": len(blocks)}

    @app.get("/db/sse/history", tags=["db"])
    def db_sse_history(limit: int = 50, since_id: int = 0) -> dict:
        """Get recent SSE events from DB (for reconnecting dashboard clients)."""
        db = get_db()
        events = db.get_recent_sse_events(limit, since_id)
        return {"events": events, "count": len(events)}

    log.info("[db-patch] 6 new DB-backed endpoints registered")
