"""
SSRF-safe HTTP session for the scanner
======================================
``build_scan_session()`` returns a ``requests.Session`` whose connections are
checked at the moment they are opened:

* the destination host name is resolved once, every resolved IP is checked
  against ``target_policy.is_restricted_ip``, and the socket is connected to
  that exact, already-validated IP, so DNS rebinding between "check" and
  "connect" is not possible;
* because the check lives in the connection layer, it applies to every
  request the scanner makes: the initial fetch, every redirect hop, form
  ``action`` URLs on other hosts, and injected payload requests;
* environment proxies are ignored (a proxy would hide the real destination).

When ``ALLOW_PRIVATE_TARGETS=true`` (local lab only), a plain session is used.
"""

import socket
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NameResolutionError, NewConnectionError
from urllib3.util import connection as urllib3_connection

from services.target_policy import (
    is_restricted_hostname,
    is_restricted_ip,
    private_targets_allowed,
)


class TargetBlockedError(requests.exceptions.ConnectionError):
    """Raised (as a requests exception) when a request would reach a restricted address."""


class _BlockedDestination(Exception):
    """Internal signal raised inside urllib3; deliberately NOT an OSError so it is not retried/wrapped."""


class _GuardedConnectionMixin:
    def _new_conn(self) -> socket.socket:
        host = self._dns_host
        if is_restricted_hostname(host):
            raise _BlockedDestination(f"Blocked request to internal host '{host}'.")
        try:
            infos = socket.getaddrinfo(host.strip("[]"), self.port, 0, socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise NameResolutionError(self.host, self, e) from e
        if not infos:
            raise NameResolutionError(self.host, self, socket.gaierror("no addresses"))

        addresses = []
        for _family, _type, _proto, _canon, sockaddr in infos:
            ip = sockaddr[0]
            if is_restricted_ip(ip):
                raise _BlockedDestination(
                    f"Blocked request to '{host}': it resolves to private/internal address {ip}."
                )
            if ip not in addresses:
                addresses.append(ip)

        last_error: OSError | None = None
        for ip in addresses:
            try:
                sock = urllib3_connection.create_connection(
                    (ip, self.port),
                    self.timeout,
                    source_address=self.source_address,
                    socket_options=self.socket_options,
                )
                return sock
            except socket.timeout as e:
                raise ConnectTimeoutError(
                    self, f"Connection to {self.host} timed out. (connect timeout={self.timeout})"
                ) from e
            except OSError as e:
                last_error = e
        raise NewConnectionError(self, f"Failed to establish a new connection: {last_error}")


class GuardedHTTPConnection(_GuardedConnectionMixin, HTTPConnection):
    pass


class GuardedHTTPSConnection(_GuardedConnectionMixin, HTTPSConnection):
    # TLS SNI and certificate verification still use the original host name.
    pass


class GuardedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = GuardedHTTPConnection


class GuardedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = GuardedHTTPSConnection


class GuardedAdapter(HTTPAdapter):
    """Transport adapter that refuses connections to restricted addresses."""

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": GuardedHTTPConnectionPool,
            "https": GuardedHTTPSConnectionPool,
        }

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        raise TargetBlockedError("Proxies are disabled for scan requests.")

    def send(self, request, *args, **kwargs):
        parsed = urlparse(request.url or "")
        if parsed.scheme.lower() not in ("http", "https"):
            raise TargetBlockedError(
                f"Blocked request with disallowed scheme '{parsed.scheme}'.", request=request
            )
        hostname = (parsed.hostname or "").strip()
        if is_restricted_hostname(hostname):
            raise TargetBlockedError(
                f"Blocked request to internal host '{hostname}'.", request=request
            )
        kwargs["proxies"] = {}
        try:
            return super().send(request, *args, **kwargs)
        except _BlockedDestination as exc:
            raise TargetBlockedError(str(exc), request=request) from None


def build_scan_session(allow_private: bool | None = None) -> requests.Session:
    """Return a requests session that enforces the private-target policy on every connection."""
    if allow_private is None:
        allow_private = private_targets_allowed()
    session = requests.Session()
    if not allow_private:
        session.trust_env = False  # ignore HTTP(S)_PROXY / .netrc
        session.max_redirects = 10
        adapter = GuardedAdapter()
        session.mount("http://", adapter)
        session.mount("https://", adapter)
    return session
