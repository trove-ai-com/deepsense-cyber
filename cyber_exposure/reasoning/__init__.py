"""Domain-agnostic Reasoning Engine (spec001 US3).

One engine, configured per domain by a DomainProfile; two execution modes
(interactive Q&A and continuous watch) over one deterministic pipeline:
Frame -> Plan -> Gather -> Analyze (adaptive fan-out) -> Synthesize -> Verify.
"""
from cyber_exposure.reasoning.harness import ReasoningEngine
from cyber_exposure.reasoning.models import Conclusion, DomainProfile

__all__ = ["Conclusion", "DomainProfile", "ReasoningEngine"]
