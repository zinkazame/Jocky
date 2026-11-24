"""
db/database.py — JOCKY Persistent Database Layer
==================================================
SQLite-backed persistence for:
  - Agent registrations and state
  - Evidence bundles (per agent, per task)
  - Task dispatch log
  - Blockchain event mirror (for fast queries without reading .json)
  - SSE event log (last N events for reconnecting dashboards)

Drop-in with zero changes to c2_server.py or api.py:
  from db.database import JockyDB
  db = JockyDB()                     # auto-creates jocky.db in evidence/
  db.upsert_agent(agent_id, ...)
  db.insert_evidence(agent_id, ...)

Schema version is embedded; migrations run automatically on startup.

Usage:
  python -m db.database               # creates DB and prints schema
  python -m db.database --seed        # inserts demo rows
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

log = logging.getLogger("jocky.db")

# ── Schema version — bump when you add columns ────────────────────────────────
_SCHEMA_VERSION = 3

# ── DDL ───────────────────────────────────────────────────────────────────────
_DDL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- ── Agents ──────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS agents (
    agent_id        TEXT PRIMARY KEY,
    hostname        TEXT,
    platform        TEXT DEFAULT 'windows',
    state           TEXT DEFAULT 'PENDING',
    label           TEXT,
    c2_backend      TEXT,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT,
    checkin_count   INTEGER DEFAULT 0,
    task_count      INTEGER DEFAULT 0,
    suspicious_total INTEGER DEFAULT 0,
    metadata        TEXT DEFAULT '{}'    -- JSON blob for extra fields
);

-- ── Tasks ───────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS tasks (
    task_id         TEXT PRIMARY KEY,
    agent_id        TEXT NOT NULL REFERENCES agents(agent_id),
    cmd_type        TEXT NOT NULL,
    args            TEXT DEFAULT '{}',   -- JSON
    status          TEXT DEFAULT 'PENDING',
    dispatched_at   TEXT NOT NULL,
    completed_at    TEXT,
    error           TEXT
);

CREATE INDEX IF NOT EXISTS idx_tasks_agent ON tasks(agent_id);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);

-- ── Evidence ─────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS evidence (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id        TEXT NOT NULL REFERENCES agents(agent_id),
    task_id         TEXT,
    cmd_type        TEXT NOT NULL,
    scenario        TEXT DEFAULT 'baseline',
    data            TEXT NOT NULL,       -- JSON blob (the full evidence dict)
    suspicious_count INTEGER DEFAULT 0,
    anomalies       TEXT DEFAULT '[]',   -- JSON list of anomaly strings
    byte_size       INTEGER DEFAULT 0,
    hash_sha256     TEXT,
    collected_at    TEXT NOT NULL,
    chain_entry_id  TEXT                 -- reference into hash-chain log
);

CREATE INDEX IF NOT EXISTS idx_evidence_agent ON evidence(agent_id);
CREATE INDEX IF NOT EXISTS idx_evidence_task  ON evidence(task_id);
CREATE INDEX IF NOT EXISTS idx_evidence_time  ON evidence(collected_at);

-- ── Blockchain events mirror ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS blockchain_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    block_index     INTEGER NOT NULL,
    case_id         TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    data            TEXT NOT NULL,       -- JSON
    block_hash      TEXT NOT NULL,
    prev_hash       TEXT,
    timestamp       TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_bc_block ON blockchain_events(case_id, block_index);

-- ── SSE event log (ring buffer — last 500 events) ────────────────────────────
CREATE TABLE IF NOT EXISTS sse_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type      TEXT NOT NULL,
    data            TEXT NOT NULL,       -- JSON
    created_at      TEXT NOT NULL
);

-- ── Agent check-in log ───────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS checkins (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id        TEXT NOT NULL REFERENCES agents(agent_id),
    state           TEXT,
    platform        TEXT,
    ip_address      TEXT,
    checked_in_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_checkins_agent ON checkins(agent_id);
"""

# ── Migrations (run in order, only if schema version < current) ───────────────
_MIGRATIONS: Dict[int, str] = {
    2: """
        ALTER TABLE agents ADD COLUMN suspicious_total INTEGER DEFAULT 0;
    """,
    3: """
        ALTER TABLE evidence ADD COLUMN chain_entry_id TEXT;
        ALTER TABLE agents   ADD COLUMN task_count INTEGER DEFAULT 0;
    """,
}


# ── Dataclasses (mirror what AgentController uses) ───────────────────────────

@dataclass
class DBAgent:
    agent_id:        str
    hostname:        str = ""
    platform:        str = "windows"
    state:           str = "PENDING"
    label:           str = ""
    c2_backend:      str = ""
    first_seen:      str = field(default_factory=lambda: _utcnow())
    last_seen:       Optional[str] = None
    checkin_count:   int = 0
    task_count:      int = 0
    suspicious_total: int = 0
    metadata:        dict = field(default_factory=dict)


@dataclass
class DBEvidence:
    agent_id:        str
    cmd_type:        str
    data:            dict
    task_id:         Optional[str] = None
    scenario:        str = "baseline"
    suspicious_count: int = 0
    anomalies:       list = field(default_factory=list)
    chain_entry_id:  Optional[str] = None
    collected_at:    str = field(default_factory=lambda: _utcnow())


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_dict(d: dict) -> str:
    import hashlib
    return hashlib.sha256(
        json.dumps(d, sort_keys=True, default=str).encode()
    ).hexdigest()


# ── Main DB class ─────────────────────────────────────────────────────────────

class JockyDB:
    """
    Thread-safe SQLite wrapper.
    Use as a module-level singleton:

        from db.database import JockyDB
        db = JockyDB()           # or JockyDB(path="my/path/jocky.db")
    """

    def __init__(self, path: Optional[str] = None) -> None:
        if path is None:
            # default: <repo_root>/evidence/jocky.db
            _root = Path(__file__).resolve().parent.parent
            path = str(_root / "evidence" / "jocky.db")

        self._path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)

        self._local = threading.local()   # per-thread connections
        self._lock  = threading.RLock()

        self._init_schema()
        log.info(f"[db] opened {path}")

    # ── connection management ─────────────────────────────────────────────────

    @property
    def _conn(self) -> sqlite3.Connection:
        if not hasattr(self._local, "conn") or self._local.conn is None:
            conn = sqlite3.connect(self._path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            self._local.conn = conn
        return self._local.conn

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._conn
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    # ── schema init + migrations ──────────────────────────────────────────────

    def _init_schema(self) -> None:
        with self._tx() as conn:
            conn.executescript(_DDL)

            # read stored version
            row = conn.execute(
                "SELECT value FROM schema_meta WHERE key='version'"
            ).fetchone()
            stored = int(row["value"]) if row else 1

            if stored < _SCHEMA_VERSION:
                for ver in range(stored + 1, _SCHEMA_VERSION + 1):
                    sql = _MIGRATIONS.get(ver)
                    if sql:
                        log.info(f"[db] running migration to schema v{ver}")
                        for stmt in sql.strip().split(";"):
                            stmt = stmt.strip()
                            if stmt:
                                try:
                                    conn.execute(stmt)
                                except sqlite3.OperationalError as e:
                                    # column already exists — idempotent
                                    if "duplicate column" not in str(e).lower():
                                        raise

                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta(key,value) VALUES('version',?)",
                    (str(_SCHEMA_VERSION),)
                )
                log.info(f"[db] schema at v{_SCHEMA_VERSION}")

    # ── Agents ────────────────────────────────────────────────────────────────

    def upsert_agent(
        self,
        agent_id:   str,
        hostname:   str  = "",
        platform:   str  = "windows",
        state:      str  = "PENDING",
        label:      str  = "",
        c2_backend: str  = "",
        metadata:   dict = None,
    ) -> None:
        """Create or update an agent row. Safe to call on every check-in."""
        now = _utcnow()
        meta_json = json.dumps(metadata or {})
        with self._tx() as conn:
            existing = conn.execute(
                "SELECT agent_id, first_seen FROM agents WHERE agent_id=?",
                (agent_id,)
            ).fetchone()

            if existing:
                conn.execute("""
                    UPDATE agents SET
                        hostname=COALESCE(NULLIF(?, ''), hostname),
                        platform=?,
                        state=?,
                        label=COALESCE(NULLIF(?, ''), label),
                        c2_backend=COALESCE(NULLIF(?, ''), c2_backend),
                        last_seen=?,
                        checkin_count=checkin_count+1,
                        metadata=?
                    WHERE agent_id=?
                """, (hostname, platform, state, label, c2_backend,
                      now, meta_json, agent_id))
            else:
                conn.execute("""
                    INSERT INTO agents
                        (agent_id, hostname, platform, state, label,
                         c2_backend, first_seen, last_seen, checkin_count, metadata)
                    VALUES (?,?,?,?,?,?,?,?,1,?)
                """, (agent_id, hostname, platform, state, label,
                      c2_backend, now, now, meta_json))

    def set_agent_state(self, agent_id: str, state: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "UPDATE agents SET state=?, last_seen=? WHERE agent_id=?",
                (state, _utcnow(), agent_id)
            )

    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        row = self._conn.execute(
            "SELECT * FROM agents WHERE agent_id=?", (agent_id,)
        ).fetchone()
        return dict(row) if row else None

    def list_agents(self, state: Optional[str] = None) -> List[Dict[str, Any]]:
        if state:
            rows = self._conn.execute(
                "SELECT * FROM agents WHERE state=? ORDER BY last_seen DESC",
                (state,)
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM agents ORDER BY last_seen DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def increment_suspicious(self, agent_id: str, count: int) -> None:
        with self._tx() as conn:
            conn.execute(
                "UPDATE agents SET suspicious_total=suspicious_total+? WHERE agent_id=?",
                (count, agent_id)
            )

    # ── Check-ins ─────────────────────────────────────────────────────────────

    def log_checkin(
        self,
        agent_id:   str,
        state:      str = "CONNECTED",
        platform:   str = "windows",
        ip_address: str = "",
    ) -> None:
        with self._tx() as conn:
            conn.execute("""
                INSERT INTO checkins (agent_id, state, platform, ip_address, checked_in_at)
                VALUES (?,?,?,?,?)
            """, (agent_id, state, platform, ip_address, _utcnow()))

    # ── Tasks ─────────────────────────────────────────────────────────────────

    def insert_task(
        self,
        task_id:  str,
        agent_id: str,
        cmd_type: str,
        args:     dict = None,
    ) -> None:
        with self._tx() as conn:
            conn.execute("""
                INSERT OR IGNORE INTO tasks
                    (task_id, agent_id, cmd_type, args, status, dispatched_at)
                VALUES (?,?,?,?,?,?)
            """, (task_id, agent_id, cmd_type,
                  json.dumps(args or {}), "PENDING", _utcnow()))
            conn.execute(
                "UPDATE agents SET task_count=task_count+1 WHERE agent_id=?",
                (agent_id,)
            )

    def update_task_status(
        self,
        task_id: str,
        status:  str,
        error:   Optional[str] = None,
    ) -> None:
        with self._tx() as conn:
            conn.execute("""
                UPDATE tasks SET status=?, completed_at=?, error=?
                WHERE task_id=?
            """, (status,
                  _utcnow() if status in ("COMPLETE", "FAILED") else None,
                  error, task_id))

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        row = self._conn.execute(
            "SELECT * FROM tasks WHERE task_id=?", (task_id,)
        ).fetchone()
        return dict(row) if row else None

    def list_tasks(
        self,
        agent_id: Optional[str] = None,
        status:   Optional[str] = None,
        limit:    int = 100,
    ) -> List[Dict[str, Any]]:
        q = "SELECT * FROM tasks WHERE 1=1"
        params: list = []
        if agent_id:
            q += " AND agent_id=?"
            params.append(agent_id)
        if status:
            q += " AND status=?"
            params.append(status)
        q += " ORDER BY dispatched_at DESC LIMIT ?"
        params.append(limit)
        return [dict(r) for r in self._conn.execute(q, params).fetchall()]

    # ── Evidence ──────────────────────────────────────────────────────────────

    def insert_evidence(self, ev: DBEvidence) -> int:
        """
        Insert one evidence bundle. Returns the new row id.
        Automatically increments agent's suspicious_total.
        """
        data_json = json.dumps(ev.data, default=str)
        byte_size = len(data_json.encode())
        h = _sha256_dict(ev.data)

        with self._tx() as conn:
            cur = conn.execute("""
                INSERT INTO evidence
                    (agent_id, task_id, cmd_type, scenario, data,
                     suspicious_count, anomalies, byte_size, hash_sha256,
                     collected_at, chain_entry_id)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """, (
                ev.agent_id,
                ev.task_id,
                ev.cmd_type,
                ev.scenario,
                data_json,
                ev.suspicious_count,
                json.dumps(ev.anomalies),
                byte_size,
                h,
                ev.collected_at,
                ev.chain_entry_id,
            ))
            row_id = cur.lastrowid

            if ev.suspicious_count:
                conn.execute(
                    "UPDATE agents SET suspicious_total=suspicious_total+? WHERE agent_id=?",
                    (ev.suspicious_count, ev.agent_id)
                )
        return row_id

    def get_evidence(
        self,
        agent_id:  Optional[str] = None,
        task_id:   Optional[str] = None,
        cmd_type:  Optional[str] = None,
        limit:     int = 200,
        offset:    int = 0,
    ) -> List[Dict[str, Any]]:
        q = "SELECT * FROM evidence WHERE 1=1"
        params: list = []
        if agent_id:
            q += " AND agent_id=?"
            params.append(agent_id)
        if task_id:
            q += " AND task_id=?"
            params.append(task_id)
        if cmd_type:
            q += " AND cmd_type=?"
            params.append(cmd_type)
        q += " ORDER BY collected_at DESC LIMIT ? OFFSET ?"
        params += [limit, offset]

        rows = self._conn.execute(q, params).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            # deserialize JSON fields
            d["data"]     = json.loads(d["data"])
            d["anomalies"] = json.loads(d["anomalies"])
            result.append(d)
        return result

    def evidence_stats(self, agent_id: Optional[str] = None) -> Dict[str, Any]:
        """Return aggregate evidence statistics."""
        base = "FROM evidence"
        params: list = []
        if agent_id:
            base += " WHERE agent_id=?"
            params.append(agent_id)

        row = self._conn.execute(
            f"SELECT COUNT(*) as cnt, "
            f"SUM(suspicious_count) as sus, "
            f"SUM(byte_size) as total_bytes "
            f"{base}", params
        ).fetchone()

        return {
            "count":        row["cnt"] or 0,
            "suspicious":   row["sus"] or 0,
            "total_bytes":  row["total_bytes"] or 0,
        }

    # ── Blockchain mirror ─────────────────────────────────────────────────────

    def mirror_block(
        self,
        block_index: int,
        case_id:     str,
        event_type:  str,
        data:        dict,
        block_hash:  str,
        prev_hash:   str = "",
        timestamp:   str = None,
    ) -> None:
        """Mirror a blockchain block into SQLite for fast queries."""
        with self._tx() as conn:
            conn.execute("""
                INSERT OR IGNORE INTO blockchain_events
                    (block_index, case_id, event_type, data,
                     block_hash, prev_hash, timestamp)
                VALUES (?,?,?,?,?,?,?)
            """, (
                block_index, case_id, event_type,
                json.dumps(data, default=str),
                block_hash, prev_hash,
                timestamp or _utcnow()
            ))

    def get_blocks(
        self,
        case_id:    str,
        event_type: Optional[str] = None,
        limit:      int = 500,
    ) -> List[Dict[str, Any]]:
        q = "SELECT * FROM blockchain_events WHERE case_id=?"
        params: list = [case_id]
        if event_type:
            q += " AND event_type=?"
            params.append(event_type)
        q += " ORDER BY block_index ASC LIMIT ?"
        params.append(limit)
        rows = self._conn.execute(q, params).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["data"] = json.loads(d["data"])
            result.append(d)
        return result

    # ── SSE event log ─────────────────────────────────────────────────────────

    def log_sse_event(self, event_type: str, data: dict) -> None:
        with self._tx() as conn:
            conn.execute("""
                INSERT INTO sse_events (event_type, data, created_at)
                VALUES (?,?,?)
            """, (event_type, json.dumps(data, default=str), _utcnow()))
            # keep only last 500 events (ring buffer)
            conn.execute("""
                DELETE FROM sse_events WHERE id NOT IN (
                    SELECT id FROM sse_events ORDER BY id DESC LIMIT 500
                )
            """)

    def get_recent_sse_events(
        self, limit: int = 50, since_id: int = 0
    ) -> List[Dict[str, Any]]:
        rows = self._conn.execute("""
            SELECT * FROM sse_events WHERE id > ?
            ORDER BY id DESC LIMIT ?
        """, (since_id, limit)).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["data"] = json.loads(d["data"])
            result.append(d)
        return list(reversed(result))

    # ── Dashboard summary ─────────────────────────────────────────────────────

    def dashboard_summary(self) -> Dict[str, Any]:
        """Single call to populate the top-row metric cards."""
        conn = self._conn
        agent_counts = {}
        for state in ("CONNECTED", "IDLE", "LOST", "PENDING", "TASKED"):
            row = conn.execute(
                "SELECT COUNT(*) as n FROM agents WHERE state=?", (state,)
            ).fetchone()
            agent_counts[state.lower()] = row["n"]

        agent_counts["total"] = sum(agent_counts.values())

        ev_row = conn.execute(
            "SELECT COUNT(*) as n, SUM(suspicious_count) as sus "
            "FROM evidence"
        ).fetchone()

        bc_row = conn.execute(
            "SELECT COUNT(*) as n FROM blockchain_events"
        ).fetchone()

        last_ev = conn.execute(
            "SELECT agent_id, cmd_type, collected_at FROM evidence "
            "ORDER BY collected_at DESC LIMIT 1"
        ).fetchone()

        return {
            "agents":           agent_counts,
            "evidence_count":   ev_row["n"] or 0,
            "suspicious_total": ev_row["sus"] or 0,
            "blockchain_blocks": bc_row["n"] or 0,
            "last_evidence":    dict(last_ev) if last_ev else None,
            "db_path":          self._path,
        }

    # ── Seed demo data ────────────────────────────────────────────────────────

    def seed_demo(self, case_id: str = "NTRO-2025-001") -> None:
        """Populate DB with realistic demo data for SIH presentation."""
        agents = [
            ("agent-dc01",  "TARGET-DC01",        "windows", "CONNECTED", "Domain Controller"),
            ("agent-ws01",  "TARGET-WS-FINANCE",   "windows", "IDLE",      "Finance Workstation"),
            ("agent-srv02", "TARGET-SERVER-02",    "windows", "CONNECTED", "File Server"),
            ("agent-mob01", "TARGET-MOBILE-CEO",   "android", "LOST",      "CEO Android Device"),
        ]
        for aid, host, plat, state, label in agents:
            self.upsert_agent(aid, host, plat, state, label)
            self.log_checkin(aid, state, plat, "10.0.0." + str(hash(aid) % 200 + 10))

        # Evidence bundles
        evidence_samples = [
            ("agent-dc01", "proc_list", "intrusion", {
                "count": 87,
                "suspicious": ["mimikatz.exe", "psexec.exe"],
                "processes": [
                    {"name": "mimikatz.exe", "pid": 4521, "parent": "cmd.exe"},
                    {"name": "psexec.exe",   "pid": 4388, "parent": "explorer.exe"},
                ]
            }, 2, ["ATTACKER_TOOL: mimikatz.exe", "ATTACKER_TOOL: psexec.exe"]),

            ("agent-dc01", "net_state", "intrusion", {
                "connections": 14,
                "external_ips": ["185.220.101.47", "92.118.36.213"],
                "suspicious_connections": [
                    {"local": "10.0.0.5:52341", "remote": "185.220.101.47:443", "proc": "mimikatz.exe"},
                ]
            }, 1, ["SUSPICIOUS_EXTERNAL_IP: 185.220.101.47"]),

            ("agent-ws01", "browser_hist", "insider", {
                "count": 342,
                "suspicious_urls": [
                    "https://mega.nz/upload",
                    "https://wetransfer.com",
                ],
                "browsers": ["Chrome", "Firefox"],
            }, 1, ["EXFILTRATION_SITE: mega.nz"]),

            ("agent-ws01", "usb_history", "insider", {
                "devices": [
                    {"vendor": "SanDisk", "product": "Ultra", "last_connected": "2025-10-01T14:23:00Z",
                     "serial": "AA00123456789", "drive_letter": "E:"},
                ],
                "count": 1
            }, 0, []),

            ("agent-srv02", "reg_persistence", "ransomware", {
                "suspicious_keys": [
                    {"key": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\svchost32",
                     "value": "C:\\ProgramData\\svchost32.exe"},
                ],
                "count": 1
            }, 1, ["PERSISTENCE_KEY: svchost32"]),
        ]

        import uuid
        for aid, cmd, scen, data, sus, anoms in evidence_samples:
            ev = DBEvidence(
                agent_id=aid, cmd_type=cmd, scenario=scen,
                data=data, suspicious_count=sus, anomalies=anoms,
                task_id=str(uuid.uuid4())[:8]
            )
            self.insert_evidence(ev)

        # Mirror some blockchain blocks
        import hashlib
        prev = "0" * 64
        for i, (etype, edata) in enumerate([
            ("CASE_OPENED",        {"case_id": case_id, "investigator": "INV-ALPHA"}),
            ("AGENT_DEPLOYED",     {"agent_id": "agent-dc01", "hostname": "TARGET-DC01"}),
            ("EVIDENCE_COLLECTED", {"agent_id": "agent-dc01", "cmd": "proc_list", "suspicious": 2}),
            ("ANOMALY_DETECTED",   {"type": "ATTACKER_TOOL_EXECUTION", "agent_id": "agent-dc01"}),
            ("EVIDENCE_COLLECTED", {"agent_id": "agent-ws01", "cmd": "browser_hist", "suspicious": 1}),
            ("ANOMALY_DETECTED",   {"type": "EXFILTRATION_INDICATOR", "agent_id": "agent-ws01"}),
        ]):
            blob = json.dumps({"index": i, "event": etype, "data": edata, "prev": prev})
            bhash = hashlib.sha256(blob.encode()).hexdigest()
            self.mirror_block(i, case_id, etype, edata, bhash, prev)
            prev = bhash

        log.info("[db] demo data seeded")
        print("[db] ✓ Demo data seeded successfully")


# ── Singleton accessor ────────────────────────────────────────────────────────

_instance: Optional[JockyDB] = None
_instance_lock = threading.Lock()


def get_db(path: Optional[str] = None) -> JockyDB:
    """Return the module-level singleton JockyDB instance."""
    global _instance
    if _instance is None:
        with _instance_lock:
            if _instance is None:
                _instance = JockyDB(path)
    return _instance


# ── CLI ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    ap = argparse.ArgumentParser(description="JOCKY DB utility")
    ap.add_argument("--seed",   action="store_true", help="Insert demo data")
    ap.add_argument("--status", action="store_true", help="Print DB summary")
    ap.add_argument("--path",   default=None,        help="Override DB path")
    args = ap.parse_args()

    db = JockyDB(args.path)

    if args.seed:
        db.seed_demo()

    if args.status or not args.seed:
        summary = db.dashboard_summary()
        print("\n── JOCKY DB Status ───────────────────────────────")
        print(f"  Path:           {summary['db_path']}")
        print(f"  Agents:         {summary['agents']['total']} total "
              f"({summary['agents']['connected']} connected, "
              f"{summary['agents']['idle']} idle, "
              f"{summary['agents']['lost']} lost)")
        print(f"  Evidence rows:  {summary['evidence_count']}")
        print(f"  Suspicious:     {summary['suspicious_total']}")
        print(f"  Chain blocks:   {summary['blockchain_blocks']}")
        if summary["last_evidence"]:
            le = summary["last_evidence"]
            print(f"  Last evidence:  {le['cmd_type']} from {le['agent_id']} at {le['collected_at']}")
        print("──────────────────────────────────────────────────\n")
