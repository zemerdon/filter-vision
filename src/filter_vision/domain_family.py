"""Conservative, offline domain-family matching for REVIEWED rules.

This is deliberately not a general public-suffix implementation. Only
explicit common public suffix shapes can produce a family candidate; unknown
or shared-hosting suffixes never get guessed. No DNS lookup or remote fetch.
"""
from __future__ import annotations

import re

# Do not interpret a domain without a verified suffix shape as a safe
# organization boundary. Additional suffix shapes require a reviewed change.
SIMPLE_SUFFIXES = frozenset({
    "com", "net", "org", "info", "biz", "io", "co", "me",
    "app", "dev", "ai", "tech", "shop", "site", "online",
})
MULTI_SUFFIXES = frozenset({
    "com.au", "net.au", "org.au", "asn.au", "id.au",
    "co.uk", "org.uk", "me.uk",
    "co.nz", "net.nz", "org.nz",
    "co.jp", "or.jp", "ne.jp",
    "co.in", "net.in", "org.in",
    "com.br", "com.sg", "com.hk", "com.cn", "com.mx",
})
# Shared/tenant-controlled domains: *one* vendor's domain may host
# unrelated users and must never be offered as a whole-domain block.
SHARED_HOSTS = frozenset({
    "github.io", "blogspot.com", "wordpress.com", "tumblr.com",
    "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
    "appspot.com", "cloudfront.net", "amazonaws.com", "herokuapp.com",
    "vercel.app", "netlify.app", "azurewebsites.net",
    "onmicrosoft.com", "duckdns.org", "no-ip.org", "dynu.net",
    "wixsite.com", "weebly.com", "squarespace.com",
    "githubusercontent.com",
})
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def parent_domain(domain: str) -> str | None:
    """Return a conservatively recognized registered organization domain.

    Never return a public suffix, private/shared service or guessed
    organization. Returning None intentionally favors underblocking.
    """
    if not isinstance(domain, str) or len(domain) > 253:
        return None
    text = domain.lower()
    labels = text.split(".")
    if not 2 <= len(labels) <= 20 or any(
            not LABEL.fullmatch(label) for label in labels):
        return None
    suffix = ".".join(labels[-2:])
    if suffix in MULTI_SUFFIXES:
        if len(labels) < 3:
            return None
        parent = ".".join(labels[-3:])
    elif labels[-1] in SIMPLE_SUFFIXES:
        parent = ".".join(labels[-2:])
    else:
        return None
    if parent in SHARED_HOSTS:
        return None
    return parent


def in_domain_family(sender_domain: str, root_domain: str) -> bool:
    """Exact registrable root or a dot-delimited child. Never substring."""
    if not isinstance(root_domain, str) or parent_domain(root_domain) != root_domain:
        return False
    if not isinstance(sender_domain, str):
        return False
    sender = sender_domain.casefold()
    # Validate the sender as a real domain at the SAME recognized boundary.
    # Malformed/unknown suffixes and tenant-sharing domains fail closed.
    return (parent_domain(sender) == root_domain
            and (sender == root_domain or sender.endswith("." + root_domain)))
