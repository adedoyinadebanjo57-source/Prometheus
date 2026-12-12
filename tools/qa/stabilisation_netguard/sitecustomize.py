# SPDX-License-Identifier: AGPL-3.0-only
"""Optional QA-only socket guard, enabled by adding this directory to PYTHONPATH.

Does not change Prometheus policy, production networking, or security review.
Only Python socket audit events are covered. Python children inherit this when
they honour PYTHONPATH; native subprocesses and native network APIs are NOT
contained. This is test hygiene, not a network sandbox or approval mechanism.
"""
import ipaddress
import sys


class QAOnlyNetworkViolation(BaseException):
    """Fail the check rather than resemble an expected transport/OSError result.

    Deliberately escapes ordinary application exception recovery. Only the guard's
    own explicit negative test should catch this QA-only signal.
    """


def _local_only(event, args):
    if event == "socket.getaddrinfo":
        host = args[0]
    elif event in {"socket.connect", "socket.sendto", "socket.sendmsg", "socket.bind"}:
        address = args[-1]
        if not isinstance(address, tuple):
            return  # Local Unix-domain sockets.
        host = address[0]
    else:
        return
    if isinstance(host, bytes):
        host = host.decode("ascii", errors="replace")
    if host in {None, "", "localhost"}:
        return
    try:
        if ipaddress.ip_address(host).is_loopback:
            return
    except ValueError:
        pass
    raise QAOnlyNetworkViolation("Stabilisation QA allows loopback sockets only")


sys.addaudithook(_local_only)
STABILISATION_QA_SOCKET_GUARD = True
