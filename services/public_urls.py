"""
Trusted public URLs
===================
Absolute links that leave the application (e.g. password reset emails) must
never be derived from the incoming request's ``Host`` header, which an
attacker controls. They are built from ``settings.PUBLIC_BASE_URL``
(``TF_PUBLIC_BASE_URL``) instead.
"""

from django.conf import settings


def build_public_url(path: str) -> str:
    """Join an absolute application *path* (e.g. from ``reverse()``) onto the trusted base URL."""
    base = str(getattr(settings, "PUBLIC_BASE_URL", "") or "").rstrip("/")
    if not base:
        raise RuntimeError("PUBLIC_BASE_URL is not configured.")
    if not path.startswith("/"):
        path = "/" + path
    return base + path
