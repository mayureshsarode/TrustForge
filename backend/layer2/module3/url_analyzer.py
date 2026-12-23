"""
url_analyzer.py
===============
PRISM | Layer 2 | Module 3: URL analysis interface.
The implementation is shared with Module 1: see layer2/shared/url_intelligence.py.
"""

from layer2.shared.url_intelligence import (  # noqa: F401  (re-exported)
    HIGH_RISK_TLDS,
    HOSTED_PHISHING_PLATFORMS,
    PAYMENT_AND_CIVIC_DOMAINS,
    TRUSTED_DOMAIN_SET,
    TRUSTED_DOMAINS,
    URL_SHORTENERS,
    StaticUrlEvaluation,
    canonical_url_key,
    decode_idna_hostname,
    evaluate_url_static,
    extract_urls_from_text,
    get_effective_domain as get_effective_domain_safe,
    lookup_domain_age_safe,
    normalize_url,
    to_confusable_skeleton,
)
