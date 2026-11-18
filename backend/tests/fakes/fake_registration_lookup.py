from collections.abc import Mapping
from datetime import date
from typing import override

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import PhishingRadarError
from phishing_radar.evidence.interfaces.registration_lookup import RegistrationLookup
from phishing_radar.evidence.models.evidence import RegistrationRecord


class FakeRegistrationLookup(RegistrationLookup):
    """Knows the registration dates it is given; raises the errors it is given; else finds nothing."""

    def __init__(
        self,
        clock: Clock,
        *,
        registered_on_by_domain_name: Mapping[str, date] | None = None,
        error_by_domain_name: Mapping[str, PhishingRadarError] | None = None,
    ) -> None:
        self._clock = clock
        self._registered_on_by_domain_name = dict(registered_on_by_domain_name or {})
        self._error_by_domain_name = dict(error_by_domain_name or {})
        self.asked_domain_names: list[str] = []

    @override
    def find_registration(self, domain_name: DomainName) -> RegistrationRecord | None:
        self.asked_domain_names.append(str(domain_name))
        error = self._error_by_domain_name.get(str(domain_name))
        if error is not None:
            raise error
        registered_on = self._registered_on_by_domain_name.get(str(domain_name))
        if registered_on is None:
            return None
        return RegistrationRecord(
            domain_name=domain_name,
            registered_on=registered_on,
            registrar_name="Example Registrar",
            checked_at=self._clock.now(),
        )
