#!/usr/bin/env python3
"""
run_demo.py — JOCKY One-Click Demo
====================================
Starts the C2 server + a local demo agent on the same machine.
Opens the dashboard in your default browser.

Usage
-----
    python run_demo.py                 # defaults: port 8000, 30 s interval
    python run_demo.py --port 9000
    python run_demo.py --interval 15   # agent collects every 15 s
    python run_demo.py --no-browser    # skip auto-open

What this does
--------------
  1. Seeds the SQLite DB with realistic demo data (agents, evidence, blockchain)
  2. Starts the C2 server   (FastAPI on localhost:<port>)
  3. Starts a demo agent    (polls C2, collects real local forensics)
  4. Opens the dashboard    (http://localhost:<port>/dashboard)

Stop with Ctrl-C — both server and agent are shut down cleanly.
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent


# ── helpers ───────────────────────────────────────────────────────────────────

def _python() -> str:
    """Return the path to the current Python interpreter."""
    return sys.executable


def _banner(msg: str) -> None:
    width = 56
    print("=" * width)
    print(f"  {msg}")
    print("=" * width)


def _wait_for_server(port: int, timeout: int = 15) -> bool:
    """Poll until the C2 server is accepting connections."""
    import socket
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.5)
    return False


# ── seed demo data ────────────────────────────────────────────────────────────

def _seed_db() -> None:
    """Pre-populate the DB with demo agents / evidence / blockchain blocks."""
    sys.path.insert(0, str(HERE))
    try:
        from db.database import JockyDB
        db = JockyDB()
        db.seed_demo()
        print("[demo] ✓ DB seeded with demo data")
    except Exception as exc:
        print(f"[demo] ⚠  DB seed skipped: {exc}")


# ── process management ────────────────────────────────────────────────────────

_procs: list[subprocess.Popen] = []

def _start(label: str, cmd: list[str], cwd: str | None = None,
           env: dict | None = None) -> subprocess.Popen:
    full_env = {**os.environ, **(env or {})}
    p = subprocess.Popen(
        cmd,
        cwd=cwd or str(HERE),
        env=full_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    _procs.append(p)
    print(f"[demo] started {label}  (pid {p.pid})")
    return p


def _stream(label: str, proc: subprocess.Popen) -> None:
    """Print the subprocess's stdout with a prefix label (runs in thread)."""
    import threading

    def _run():
        try:
            for line in proc.stdout:
                sys.stdout.write(f"  [{label}] {line}")
                sys.stdout.flush()
        except Exception:
            pass

    t = threading.Thread(target=_run, daemon=True)
    t.start()


def _shutdown(signum=None, frame=None) -> None:
    print("\n[demo] shutting down…")
    for p in reversed(_procs):
        try:
            p.terminate()
            p.wait(timeout=5)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
    print("[demo] all processes stopped. Goodbye.")
    sys.exit(0)


# ── main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    ap = argparse.ArgumentParser(
        prog="run_demo",
        description="JOCKY one-click demo — C2 + agent + dashboard"
    )
    ap.add_argument("--port",       type=int, default=8000,
                    help="C2 server port (default 8000)")
    ap.add_argument("--interval",   type=int, default=30,
                    help="Agent collection interval in seconds (default 30)")
    ap.add_argument("--no-browser", action="store_true",
                    help="Don't auto-open the dashboard in a browser")
    ap.add_argument("--psk",        default="JOCKY_DEMO_PSK_32_BYTES_12345678",
                    help="Pre-shared key (must match between agent and server)")
    args = ap.parse_args()

    signal.signal(signal.SIGINT,  _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    _banner("JOCKY Forensic Intelligence Framework — Demo Mode")
    print(f"  Port:     {args.port}")
    print(f"  Interval: {args.interval} s")
    print(f"  PSK:      {args.psk[:8]}…")
    print()

    # 1. Seed DB
    _seed_db()

    # 2. Start C2 server
    c2_cmd = [
        _python(), "-m", "uvicorn",
        "server.c2_server:app",
        "--host", "127.0.0.1",
        "--port", str(args.port),
        "--log-level", "warning",
    ]
    c2 = _start("c2", c2_cmd)
    _stream("c2", c2)

    # 3. Wait for server to be ready
    print(f"[demo] waiting for C2 server on port {args.port}…", end="", flush=True)
    if _wait_for_server(args.port):
        print(" ready ✓")
    else:
        print(" timeout — server may not have started")

    # 4. Start demo agent (dormant-mode: polls for tasks)
    agent_cmd = [
        _python(), "agent/agent_core.py",
        "--c2",   f"http://127.0.0.1:{args.port}",
        "--psk",  args.psk,
        "--id",   "demo-agent-local",
    ]
    agent = _start("agent", agent_cmd)
    _stream("agent", agent)

    # Small delay, then also start the continuous-collect agent for live evidence
    time.sleep(2)
    collect_cmd = [
        _python(), "agent/main.py",
        "--c2",      f"http://127.0.0.1:{args.port}",
        "--psk",     args.psk,
        "--interval", str(args.interval),
    ]
    collector = _start("collector", collect_cmd)
    _stream("collector", collector)

    # 5. Open dashboard
    dashboard_url = f"http://127.0.0.1:{args.port}/"
    print(f"\n[demo] dashboard → {dashboard_url}")
    if not args.no_browser:
        time.sleep(1)
        webbrowser.open(dashboard_url)

    _banner("Demo running — press Ctrl-C to stop")

    # 6. Keep alive and monitor child processes
    try:
        while True:
            time.sleep(2)
            dead = [p for p in _procs if p.poll() is not None]
            for p in dead:
                print(f"[demo] ⚠  process {p.pid} exited with code {p.returncode}")
                _procs.remove(p)
            if not _procs:
                print("[demo] all processes exited — stopping")
                break
    except KeyboardInterrupt:
        _shutdown()


if __name__ == "__main__":
    main()
