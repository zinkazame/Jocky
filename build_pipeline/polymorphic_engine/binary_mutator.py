"""
JOCKY — Binary Mutator Public API
===================================
Thin wrapper around PolymorphicPipeline that exposes a one-call interface
for the build system.

Usage
-----
    from binary_mutator import mutate_binary

    out_path = mutate_binary("agent.exe")          # returns "agent_mut.exe"
    out_path = mutate_binary("agent.exe", seed=42) # reproducible (testing only)
"""

from __future__ import annotations

from pathlib import Path
from .pipeline import PolymorphicPipeline


def mutate_binary(binary_path: str, seed: int | None = None) -> str:
    """
    Apply all polymorphic mutation passes to a compiled PE binary.

    Passes applied (in order):
      1. PE timestamp randomisation  — breaks time-correlation heuristics
      2. Entropy section append      — guarantees unique SHA-256 per build
      3. Section name randomisation  — breaks section-name static signatures
      4. Import table reordering     — changes imphash fingerprint
      5. PE checksum recalculation   — keeps binary structurally valid

    Parameters
    ----------
    binary_path : str
        Path to the compiled Windows PE (.exe / .dll) produced by Clang.
    seed : int | None
        RNG seed for reproducible output — use only in tests.
        Leave None in production (os.urandom-backed entropy).

    Returns
    -------
    str
        Path to the mutated output binary (sibling of input, ``_mut`` suffix).

    Raises
    ------
    FileNotFoundError
        If ``binary_path`` does not exist.
    RuntimeError
        If ``pefile`` is not installed.
    """
    pipeline = PolymorphicPipeline(binary_path, seed=seed)
    return pipeline.run()


def mutate_binary_safe(binary_path: str, seed: int | None = None) -> dict:
    """
    Non-raising wrapper around :func:`mutate_binary`.

    Returns a result dict::

        {"ok": True,  "path": "<out_path>"}
        {"ok": False, "error": "<message>"}

    Useful when the build pipeline should continue even if mutation fails
    (e.g., on Linux where pefile is unavailable).
    """
    try:
        out = mutate_binary(binary_path, seed=seed)
        return {"ok": True, "path": out}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


__all__ = ["mutate_binary", "mutate_binary_safe"]
