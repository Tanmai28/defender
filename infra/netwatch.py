"""The outbound sensor: every connection one of the company's services opens to a place outside this computer.

A service of this company has no reason to connect out, so where it connects is where stolen data would go. The sensor sits inside each
service (`install`, called when the service starts) and hears from Python itself, through its audit events, before a connection is made
or a datagram sent: the address, the port, and the host name that was looked up for it. It writes one event, `outbound_connection`,
to the service's own log, and the shipper brings it to the SOC like any other. It reports; it stops nothing and reads no content.

What it does not see: programs other than these services, and code inside a service that calls the operating system without Python.
"""

import ipaddress
import sys
import threading
import time
from typing import Any, Callable

AGAIN = 300       # seconds before the same place is reported again
REMEMBER = 10     # seconds a looked-up name is taken as the name of the next connection
MOST = 500        # places remembered

_sink: Callable[..., None] | None = None
_installed = False
_told: dict[tuple[str, int], float] = {}
_here = threading.local()
_lock = threading.Lock()


def install(log: Callable[..., None]) -> None:
    """Report to this log from now on. Python's hook cannot be taken out again, so it is put in once."""
    global _sink, _installed
    with _lock:
        _sink = log
        if not _installed:
            _installed = True
            sys.addaudithook(watch)


def watch(event: str, args: tuple[Any, ...]) -> None:
    """Called by Python for every audited step of the process, so it leaves at once for all but these. It never raises: that would
    stop the service's own work."""
    if not event.startswith("socket."):
        return
    try:
        if event == "socket.getaddrinfo":
            _here.name, _here.at = str(args[0] or "")[:253], time.monotonic()
        elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
            place = args[1]
            if isinstance(place, tuple) and len(place) >= 2 and isinstance(place[0], str) and isinstance(place[1], int):
                _report(place[0], place[1], "udp" if event != "socket.connect" else "tcp")
    except Exception:  # noqa: BLE001
        pass


def _report(host: str, port: int, how: str) -> None:
    try:
        address = ipaddress.ip_address(host.split("%")[0])
        name = _here.name if time.monotonic() - getattr(_here, "at", -REMEMBER) < REMEMBER else ""
        if name.strip("[]") == host:
            name = ""  # it was given the address itself
    except ValueError:  # a name: Python looks it up below this point
        address, name = None, host[:253]
    if address is not None and (address.is_loopback or address.is_unspecified) or address is None and name.lower() == "localhost":
        return
    now = time.monotonic()
    key = (name.lower() or host, port)
    with _lock:
        if now - _told.get(key, -AGAIN) < AGAIN:
            return
        if len(_told) >= MOST:
            _told.clear()
        _told[key] = now
        sink = _sink
    if sink is not None:
        sink("outbound_connection", remote_address=str(address) if address is not None else "", remote_host=name.lower(), remote_port=port, transport=how)
