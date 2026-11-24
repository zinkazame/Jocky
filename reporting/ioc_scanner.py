#!/usr/bin/env python3
"""
reporting/ioc_scanner.py
JOCKY IOC Scanner — correlates collected evidence JSON files against
a local IOC feed (MISP-JSON, OpenIOC, or plain list) and annotates
findings with threat context.

Usage:
    python reporting/ioc_scanner.py \\
        --evidence-dir  evidence/20261002_case42 \\
        --ioc-file      iocs/feed.json \\
        --output        reports/ioc_hits.json \\
        [--ioc-format   misp|stix|plain]

IOC file formats supported:
  misp  — MISP event export JSON  (default)
  stix  — STIX 2.x bundle JSON
  plain — simple JSON: {"ips":["1.2.3.4",...],"domains":[...],"hashes":[...],
                        "strings":["mimikatz",...]}
"""

from __future__ import annotations
import argparse
import json
import re
import sys
import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ─── IOC container ────────────────────────────────────────────────────────
class IOCSet:
    def __init__(self):
        self.ips:      set[str] = set()
        self.domains:  set[str] = set()
        self.hashes:   set[str] = set()   # md5/sha1/sha256 (lower)
        self.strings:  list[tuple[str,str]] = []   # (regex_pattern, label)
        self.count = 0

    def add_ip(self, ip: str, *, label: str = ""):
        ip = ip.strip()
        try:
            ipaddress.ip_address(ip)
            self.ips.add(ip)
            self.count += 1
        except ValueError:
            pass

    def add_domain(self, d: str, *, label: str = ""):
        self.domains.add(d.strip().lower())
        self.count += 1

    def add_hash(self, h: str, *, label: str = ""):
        self.hashes.add(h.strip().lower())
        self.count += 1

    def add_string(self, pattern: str, label: str = ""):
        try:
            self.strings.append((pattern, label or pattern, re.compile(pattern, re.I)))
            self.count += 1
        except re.error:
            pass  # not a regex, treat as literal
        else:
            return
        self.strings.append((pattern, label or pattern,
                              re.compile(re.escape(pattern), re.I)))
        self.count += 1


# ─── IOC loaders ─────────────────────────────────────────────────────────
def load_misp(data: dict, iocs: IOCSet):
    """Load from MISP event export format."""
    events = data if isinstance(data, list) else [data]
    for event in events:
        for attr in event.get("Attribute", []):
            t   = attr.get("type","")
            val = attr.get("value","")
            info= attr.get("comment","") or event.get("info","")
            if t in ("ip-dst","ip-src","ip-dst|port","ip-src|port"):
                iocs.add_ip(val.split("|")[0], label=info)
            elif t in ("domain","hostname","domain|ip"):
                iocs.add_domain(val.split("|")[0], label=info)
            elif t in ("md5","sha1","sha256","sha512","filename|md5","filename|sha256"):
                h = val.split("|")[-1]
                if len(h) in (32,40,64,128):
                    iocs.add_hash(h, label=info)
            elif t in ("mutex","pipe","regkey","snort","yara"):
                iocs.add_string(val, label=f"{t}: {info}")

def load_stix(data: dict, iocs: IOCSet):
    """Load from STIX 2.x bundle."""
    for obj in data.get("objects", []):
        otype = obj.get("type","")
        if otype == "indicator":
            pattern = obj.get("pattern","")
            name    = obj.get("name","")
            # Extract values from STIX patterns like [ipv4-addr:value = '1.2.3.4']
            for m in re.finditer(r"ipv4-addr:value\s*=\s*'([^']+)'", pattern):
                iocs.add_ip(m.group(1), label=name)
            for m in re.finditer(r"domain-name:value\s*=\s*'([^']+)'", pattern):
                iocs.add_domain(m.group(1), label=name)
            for m in re.finditer(r"file:hashes\.'?(\w+)'?\s*=\s*'([^']+)'", pattern):
                iocs.add_hash(m.group(2), label=name)
        elif otype == "malware":
            for alias in obj.get("aliases",[]):
                iocs.add_string(alias, label=f"malware alias: {obj.get('name','')}")

def load_plain(data: dict, iocs: IOCSet):
    """Load from simple {ips:[...], domains:[...], hashes:[...], strings:[...]}."""
    for ip in data.get("ips",[]):
        iocs.add_ip(ip)
    for d in data.get("domains",[]):
        iocs.add_domain(d)
    for h in data.get("hashes",[]):
        iocs.add_hash(h)
    for s in data.get("strings",[]):
        if isinstance(s, str):
            iocs.add_string(s)
        elif isinstance(s, dict):
            iocs.add_string(s.get("pattern",""), s.get("label",""))

def load_ioc_file(path: Path, fmt: str) -> IOCSet:
    iocs = IOCSet()
    raw  = json.loads(path.read_text(encoding="utf-8"))
    if fmt == "misp":
        load_misp(raw, iocs)
    elif fmt == "stix":
        load_stix(raw, iocs)
    else:
        load_plain(raw, iocs)
    return iocs


# ─── Scanner ──────────────────────────────────────────────────────────────
_IP_RE = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')
_DOMAIN_RE = re.compile(r'\b([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z]{2,})+)\b', re.I)
_HASH_RE   = re.compile(r'\b([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})\b', re.I)


def _flatten(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Flatten a nested JSON object to (path, value) pairs."""
    pairs = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            pairs.extend(_flatten(v, f"{prefix}.{k}" if prefix else k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            pairs.extend(_flatten(v, f"{prefix}[{i}]"))
    elif obj is not None:
        pairs.append((prefix, str(obj)))
    return pairs


def scan_evidence(evidence_dir: Path, iocs: IOCSet) -> list[dict]:
    hits = []

    for jf in sorted(evidence_dir.glob("*.json")):
        try:
            data = json.loads(jf.read_text(encoding="utf-8"))
        except Exception:
            continue

        atype = data.get("artifact", jf.stem.rsplit("_", 2)[0])
        pairs  = _flatten(data)

        for path, val in pairs:
            v_lower = val.lower()

            # IP check
            for m in _IP_RE.finditer(val):
                ip = m.group(1)
                if ip in iocs.ips:
                    hits.append({
                        "type": "ip", "ioc": ip,
                        "artifact": atype, "field": path,
                        "value": val[:256], "file": jf.name,
                    })

            # Domain check
            for m in _DOMAIN_RE.finditer(val):
                d = m.group(1).lower()
                if d in iocs.domains:
                    hits.append({
                        "type": "domain", "ioc": d,
                        "artifact": atype, "field": path,
                        "value": val[:256], "file": jf.name,
                    })

            # Hash check (sha256 from hash_directory is the big one)
            for m in _HASH_RE.finditer(val):
                h = m.group(1).lower()
                if h in iocs.hashes:
                    hits.append({
                        "type": "hash", "ioc": h,
                        "artifact": atype, "field": path,
                        "value": val[:256], "file": jf.name,
                    })

            # String / regex patterns
            for pat, label, regex in iocs.strings:
                if regex.search(val):
                    hits.append({
                        "type": "string", "ioc": label,
                        "artifact": atype, "field": path,
                        "value": val[:256], "file": jf.name,
                    })

    # Deduplicate (same ioc + file + field)
    seen = set()
    unique = []
    for h in hits:
        key = (h["ioc"], h["file"], h["field"])
        if key not in seen:
            seen.add(key)
            unique.append(h)

    return unique


# ─── Report emitter ───────────────────────────────────────────────────────
def emit_report(hits: list[dict], iocs: IOCSet, evidence_dir: Path,
                out_path: Path):
    report = {
        "generated_at":  datetime.now(timezone.utc).isoformat(),
        "evidence_dir":  str(evidence_dir),
        "ioc_count":     iocs.count,
        "ioc_breakdown": {
            "ips": len(iocs.ips),
            "domains": len(iocs.domains),
            "hashes": len(iocs.hashes),
            "strings": len(iocs.strings),
        },
        "total_hits":    len(hits),
        "hits_by_type": {
            "ip":     sum(1 for h in hits if h["type"]=="ip"),
            "domain": sum(1 for h in hits if h["type"]=="domain"),
            "hash":   sum(1 for h in hits if h["type"]=="hash"),
            "string": sum(1 for h in hits if h["type"]=="string"),
        },
        "hits": hits,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Also print a console summary
    print(f"\n{'='*60}")
    print(f"  IOC SCAN RESULTS")
    print(f"  Evidence : {evidence_dir}")
    print(f"  IOC feed : {iocs.count} indicators")
    print(f"  {'='*56}")
    print(f"  TOTAL HITS : {len(hits)}")
    for htype in ("ip","domain","hash","string"):
        n = sum(1 for h in hits if h["type"]==htype)
        if n:
            print(f"    {htype.upper():<10} {n}")
    if hits:
        print(f"\n  TOP HITS:")
        for h in hits[:20]:
            print(f"    [{h['type'].upper():<6}] {h['ioc'][:50]:<52} "
                  f"in {h['artifact']} / {h['field'][:40]}")
    print(f"{'='*60}")
    print(f"  Full report: {out_path}\n")


# ─── CLI ──────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--evidence-dir",required=True,
                    help="Directory with JOCKY JSON evidence files")
    ap.add_argument("--ioc-file",    required=True,
                    help="Path to IOC feed (MISP JSON, STIX 2.x, or plain JSON)")
    ap.add_argument("--output",      default="ioc_hits.json",
                    help="Output JSON path (default: ioc_hits.json)")
    ap.add_argument("--ioc-format",  choices=["misp","stix","plain"],
                    default="misp",
                    help="IOC file format (default: misp)")
    args = ap.parse_args()

    evidence_dir = Path(args.evidence_dir)
    ioc_path     = Path(args.ioc_file)
    out_path     = Path(args.output)

    if not evidence_dir.is_dir():
        ap.error(f"Not a directory: {evidence_dir}")
    if not ioc_path.exists():
        ap.error(f"IOC file not found: {ioc_path}")

    print(f"[ioc] Loading IOCs from {ioc_path} (format={args.ioc_format}) ...")
    iocs = load_ioc_file(ioc_path, args.ioc_format)
    print(f"[ioc] {iocs.count} indicators loaded "
          f"({len(iocs.ips)} IPs, {len(iocs.domains)} domains, "
          f"{len(iocs.hashes)} hashes, {len(iocs.strings)} patterns)")

    print(f"[ioc] Scanning {evidence_dir} ...")
    hits = scan_evidence(evidence_dir, iocs)

    emit_report(hits, iocs, evidence_dir, out_path)

if __name__ == "__main__":
    main()