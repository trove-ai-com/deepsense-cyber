"""Profile-selectable uvicorn entrypoint for the reasoning agent.

    DEEPSENSE_REASONING_PROFILE=cyber uvicorn cyber_exposure.reasoning.main:app --port 8090
    DEEPSENSE_REASONING_PROFILE=fleet uvicorn cyber_exposure.reasoning.main:app --port 8091

One engine, one config file per domain: the cyber profile reasons over a host's
scan streams (service/tls/http/database); the fleet profile reasons over an
org/ASN's hosts. Selection is by env var at process start.
"""
from __future__ import annotations

import os

from cyber_exposure.reasoning.api import create_reasoning_app
from cyber_exposure.reasoning.profiles import PROFILES

_profile_name = os.getenv("DEEPSENSE_REASONING_PROFILE", "cyber")
try:
    _profile = PROFILES[_profile_name]
except KeyError as exc:
    raise ValueError(
        f"Unknown DEEPSENSE_REASONING_PROFILE {_profile_name!r}; "
        f"available: {sorted(PROFILES)}"
    ) from exc

app = create_reasoning_app(_profile)
