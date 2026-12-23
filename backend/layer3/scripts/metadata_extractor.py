"""Domain age for the Central Brain, using the lookup shared with Layer 2."""
from __future__ import annotations
import logging
from typing import Any, Dict, Optional

from layer2.shared.url_intelligence import lookup_domain_age_safe

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("metadata_extractor")

NO_DOMAIN_AGE = 99999   # value the Random Forest was trained with for "no link"
UNKNOWN_AGE = -1


def get_domain_age_info(domain: Optional[str], timeout: float = 4.0) -> Dict[str, Any]:
    """
    Bounded domain age lookup that distinguishes 'no_domain', 'known' and 'unknown'
    rather than collapsing a failed lookup to 0 days.
    """
    age, status = lookup_domain_age_safe(domain, timeout=timeout)
    if status == "no_domain":
        return {"domain_age_days": NO_DOMAIN_AGE, "domain_age_status": status}
    return {"domain_age_days": UNKNOWN_AGE if age is None else age, "domain_age_status": status}


def get_domain_age_days(domain: Optional[str]) -> int:
    """Age in days; -1 if it could not be determined, 99999 if there is no domain."""
    return int(get_domain_age_info(domain)["domain_age_days"])


if __name__ == "__main__":
    print(f"google.com age: {get_domain_age_days('google.com')} days")
