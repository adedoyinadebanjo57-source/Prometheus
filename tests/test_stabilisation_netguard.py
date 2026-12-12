# SPDX-License-Identifier: AGPL-3.0-only
import os
import subprocess
import sys
from pathlib import Path


def test_optional_python_guard_blocks_external_operations_and_allows_local_fixture():
    guard = Path(__file__).resolve().parents[1] / "tools/qa/stabilisation_netguard"
    env = dict(os.environ, PYTHONPATH=str(guard))
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sitecustomize, socket
assert sitecustomize.STABILISATION_QA_SOCKET_GUARD
assert not issubclass(sitecustomize.QAOnlyNetworkViolation, Exception)
for event, args in (
    ('socket.getaddrinfo', ('dc.services.visualstudio.com',443)),
    ('socket.connect', (None, ('192.0.2.1',443))),
    ('socket.sendto', (None, b'fixture', ('192.0.2.1',443))),
    ('socket.sendmsg', (None, ('192.0.2.1',443))),
    ('socket.bind', (None, ('0.0.0.0',0))),
):
    try:
        sitecustomize._local_only(event, args)
    except sitecustomize.QAOnlyNetworkViolation:
        pass
    else:
        raise AssertionError(event + ' was allowed')
with socket.socket() as listener:
    listener.bind(('127.0.0.1',0))
    listener.listen(1)
    with socket.create_connection(listener.getsockname(), timeout=2) as client:
        peer, _ = listener.accept()
        with peer:
            client.sendall(b'fixture')
            assert peer.recv(7) == b'fixture'
print('guard active; local fixture passed')
""",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "local fixture passed" in result.stdout
