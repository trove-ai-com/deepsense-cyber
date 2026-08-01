from cyber_exposure.reasoning.profiles.cyber import CYBER_PROFILE
from cyber_exposure.reasoning.profiles.fleet import FLEET_PROFILE

PROFILES = {p.name: p for p in (CYBER_PROFILE, FLEET_PROFILE)}

__all__ = [
    "CYBER_PROFILE",
    "FLEET_PROFILE",
    "PROFILES",
]
