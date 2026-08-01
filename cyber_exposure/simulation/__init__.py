"""Upstream simulation layer for the reasoning agent demo.

Impersonates everything upstream of the reasoning agent at its documented
contract boundaries — never by modifying upstream code:

- scenario.py     fixture format + deterministic build (validated through the
                  REAL UnifiedEvent and monitoring finding models, import-only)
- seeder.py       writes what upstream would have written to Valkey
- core_sim_api.py serves the monitoring agent's read contract on port 8081

Swapping a demo to the live core is repointing MONITORING_AGENT_URL and
VALKEY_HOST at the real services; the reasoning agent code is unchanged.
"""
