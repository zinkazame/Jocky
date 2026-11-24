# Applying the DB patches — exact diffs

These are the **only lines you need to add** to existing files.
Everything else lives in `db/` and `tests/`.

---

## 1. Copy the new files into your repo

```
db/
  __init__.py       ← create empty file
  database.py       ← the full DB layer
  c2_db_hook.py     ← C2 server hook
  api_db_patch.py   ← dashboard API patch

tests/
  test_e2e.py       ← end-to-end test suite
```

Create the empty `__init__.py`:
```bash
# Windows
echo. > db\__init__.py

# Linux/macOS
touch db/__init__.py
```

---

## 2. Patch `server/c2_server.py`

Find this block near the top (after the FastAPI app is created, around line 80):

```python
log = logging.getLogger("jocky.c2")
```

Add these 5 lines **immediately after** that line:

```python
# ── DB integration ────────────────────────────────────────────────────────────
import sys as _sys_db
_sys_db.path.insert(0, str(Path(__file__).resolve().parent.parent))
from db.c2_db_hook import persist_evidence, persist_blockchain_block
from db.database   import get_db
```

Then find the `_process_evidence` function (or wherever evidence bundles are
processed after decryption). It will look something like:

```python
def _process_evidence(agent_id: str, bundle: dict) -> None:
    # ... existing code ...
    anomalies = _detect_anomalies(agent_id, bundle)
    # ... blockchain append ...
```

Add this call **at the end** of that function:

```python
    # ── Persist to SQLite ─────────────────────────────────────────────────────
    try:
        sus_count = sum(1 for a in anomalies)
        persist_evidence(
            agent_id        = agent_id,
            cmd_type        = bundle.get("scenario", "baseline"),
            data            = bundle,
            scenario        = bundle.get("scenario", "baseline"),
            suspicious_count= sus_count,
            anomalies       = [a.get("type", str(a)) for a in anomalies],
        )
        get_db().upsert_agent(
            agent_id = agent_id,
            hostname = bundle.get("hostname", ""),
            platform = bundle.get("platform", "windows"),
            state    = "IDLE",
        )
    except Exception as _e:
        log.warning(f"[db] persist_evidence failed: {_e}")
```

Also find where `_blockchain.add_event(...)` is called and add after it:

```python
        # mirror into SQLite for fast dashboard queries
        try:
            persist_blockchain_block(
                block_index = block.index,
                case_id     = _CASE_ID,
                event_type  = event_type,
                data        = event_data,
                block_hash  = block.hash,
                prev_hash   = block.prev_hash,
            )
        except Exception as _e:
            log.warning(f"[db] mirror_block failed: {_e}")
```

---

## 3. Patch `management_interface/dashboard/api.py`

Find the import block at the top. Add these lines after all existing imports:

```python
# ── DB integration ────────────────────────────────────────────────────────────
import sys as _sys_db2, pathlib as _pl_db2
_sys_db2.path.insert(0, str(_pl_db2.Path(__file__).resolve().parent.parent.parent))
from db.api_db_patch import apply_db_patch
```

Then find the app startup event (around line 89):

```python
@app.on_event("startup")
async def on_startup() -> None:
    ...
```

Add this line **inside** `on_startup`, at the very end of the function:

```python
    apply_db_patch(app, controller)
```

---

## 4. Verify everything works

```bash
# From repo root — test the DB layer in isolation
python db/database.py --seed --status

# Run the full test suite
python tests/test_e2e.py

# Start the server
python server/c2_server.py

# In another terminal, run live tests
python tests/test_e2e.py --live
```

Expected output from `python db/database.py --seed --status`:
```
[db] ✓ Demo data seeded successfully

── JOCKY DB Status ───────────────────────────────
  Path:           evidence/jocky.db
  Agents:         4 total (2 connected, 1 idle, 1 lost)
  Evidence rows:  5
  Suspicious:     5
  Chain blocks:   6
  Last evidence:  reg_persistence from agent-srv02 at 2026-10-10T...
──────────────────────────────────────────────────
```

---

## 5. What still needs doing after this (Steps 3 & 4)

After these DB patches are in place, the remaining work is:

### Step 3 — Dashboard UI gaps (~3 days)
The existing `index.html` renders agents and blockchain correctly.
What's missing:
- **Evidence table per agent** — add a click handler on agent rows that calls
  `GET /db/agents/{id}/evidence` and renders results in a modal
- **Task dispatch UI** — a form that POSTs to `/agents/{id}/tasks`
- **Metric cards fed from DB** — change `refreshStatus()` to also call
  `GET /db/summary` and populate `m-evidence`, `m-agents` etc.

### Step 4 — End-to-end wire-up (~3 days)
1. Run `python agent/main.py --c2 http://localhost:8000 --interval 30`
2. Watch the dashboard at `http://localhost:8000`
3. Dispatch a task from `/docs` → POST `/agents/{id}/tasks` → `{"cmd_type": "proc_list"}`
4. Verify evidence appears in `/db/agents/{id}/evidence`
5. Verify blockchain block appears in `/coc/blocks`
6. Run `python tests/test_e2e.py --live` — all tests should pass
