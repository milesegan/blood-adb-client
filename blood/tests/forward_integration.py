"""Verify direct forwarding and reverse forwarding against loopback-only peers."""
from direct_integration import BINARY, exact, handshake, recv, send
import select
import socket
import subprocess
import threading
import time


def listener():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    sock.settimeout(8)
    return sock


def run_peer(server, handler, errors):
    try:
        sock, _ = server.accept()
        with sock:
            sock.settimeout(8)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            handler(sock)
    except BaseException as exc:
        errors.append(exc)


def forward_peer(sock):
    handshake(sock)
    # The first destination is unavailable. The listener must stay up.
    assert recv(sock) == (b"OPEN", 1, 0, b"tcp:9999\0")
    send(sock, b"CLSE", 0, 1)
    # The second local client closes while adbd has an in-flight write.
    assert recv(sock) == (b"OPEN", 2, 0, b"tcp:9999\0")
    send(sock, b"OKAY", 8, 2)
    assert recv(sock) == (b"CLSE", 2, 8, b"")
    send(sock, b"WRTE", 8, 2, b"late")
    # No CLSE acknowledgement is required to release the local channel.
    # A later client still opens and relays normally, under a distinct local ID.
    assert recv(sock) == (b"OPEN", 3, 0, b"tcp:9999\0")
    send(sock, b"OKAY", 9, 3)
    kind, local, remote, data = recv(sock)
    assert (kind, local, remote) == (b"WRTE", 3, 9)
    received = bytearray(data)
    # Both sides write several MiB before reading. A blocking relay deadlocks.
    for _ in range(24):
        send(sock, b"WRTE", 9, 3, b"o" * (1024 * 1024))
        assert recv(sock) == (b"OKAY", 3, 9, b"")
    send(sock, b"OKAY", 9, 3)
    while len(received) < 4 * 1024 * 1024:
        kind, local, remote, data = recv(sock)
        assert (kind, local, remote) == (b"WRTE", 3, 9)
        received.extend(data)
        send(sock, b"OKAY", 9, 3)
    assert received == b"i" * (4 * 1024 * 1024)
    send(sock, b"CLSE", 9, 3)
    assert recv(sock) == (b"CLSE", 3, 9, b"")


with listener() as device:
    errors = []
    t = threading.Thread(target=run_peer, args=(device, forward_peer, errors), daemon=True)
    t.start()
    address = f"127.0.0.1:{device.getsockname()[1]}"
    process = subprocess.Popen([BINARY, "tcp", address, "forward", "add", "tcp:0", "tcp:9999"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert select.select([process.stdout], [], [], 8)[0], "forward listener not ready"
        output = process.stdout.readline().decode().strip()
        assert output.startswith("tcp:"), (output, process.poll())
        endpoint = ("127.0.0.1", int(output[4:]))
        with socket.create_connection(endpoint, timeout=8) as client:
            assert client.recv(1) == b""
        with socket.create_connection(endpoint, timeout=8):
            pass
        with socket.create_connection(endpoint, timeout=8) as client:
            client.sendall(b"i" * (4 * 1024 * 1024))
            # Allow the peer to fill the receive queue before reading.
            time.sleep(0.25)
            assert exact(client, 24 * 1024 * 1024) == b"o" * (24 * 1024 * 1024)
        t.join(8)
        assert not t.is_alive()
        if errors:
            raise errors[0]
    finally:
        process.terminate()
        process.communicate(timeout=8)


with listener() as device, socket.socket() as host:
    host.bind(("127.0.0.1", 0))
    host.settimeout(8)
    errors = []
    refused = threading.Event()
    host_ready = threading.Event()
    endpoint = f"tcp:{host.getsockname()[1]}"

    def reverse_peer(sock):
        handshake(sock)
        assert recv(sock) == (b"OPEN", 1, 0, f"reverse:forward:tcp:7777;{endpoint}\0".encode())
        send(sock, b"OKAY", 8, 1)
        send(sock, b"WRTE", 8, 1, b"OKAY")
        assert recv(sock) == (b"OKAY", 1, 8, b"")
        send(sock, b"CLSE", 8, 1)
        assert recv(sock) == (b"CLSE", 1, 8, b"")
        send(sock, b"OPEN", 9, 0, endpoint.encode() + b"\0")
        assert recv(sock) == (b"CLSE", 0, 9, b"")
        refused.set()
        assert host_ready.wait(8)
        send(sock, b"OPEN", 10, 0, endpoint.encode() + b"\0")
        assert recv(sock) == (b"OKAY", 3, 10, b"")
        send(sock, b"WRTE", 10, 3, b"ping")
        assert recv(sock) == (b"OKAY", 3, 10, b"")
        assert recv(sock) == (b"WRTE", 3, 10, b"pong")
        send(sock, b"OKAY", 10, 3)
        send(sock, b"CLSE", 10, 3)
        assert recv(sock) == (b"CLSE", 3, 10, b"")

    t = threading.Thread(target=run_peer, args=(device, reverse_peer, errors), daemon=True)
    t.start()
    address = f"127.0.0.1:{device.getsockname()[1]}"
    process = subprocess.Popen([BINARY, "tcp", address, "reverse", "add", "tcp:7777", endpoint], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert refused.wait(8), "first reverse connection was not rejected"
        host.listen()
        host_ready.set()
        client, _ = host.accept()
        with client:
            client.settimeout(8)
            assert client.recv(4) == b"ping"
            client.sendall(b"pong")
            t.join(8)
        assert not t.is_alive()
        if errors:
            raise errors[0]
    finally:
        process.terminate()
        process.communicate(timeout=8)
print("Direct forwarding and reverse integration tests passed")
