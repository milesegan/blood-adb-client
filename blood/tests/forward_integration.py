"""Verify direct forwarding and reverse forwarding against loopback-only peers."""
from direct_integration import BINARY, handshake, recv, send
import select
import socket
import subprocess
import threading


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
            handler(sock)
    except BaseException as exc:
        errors.append(exc)


def forward_peer(sock):
    handshake(sock)
    assert recv(sock) == (b"OPEN", 1, 0, b"tcp:9999\0")
    send(sock, b"OKAY", 8, 1)
    assert recv(sock) == (b"WRTE", 1, 8, b"ping")
    send(sock, b"OKAY", 8, 1)
    send(sock, b"WRTE", 8, 1, b"pong")
    assert recv(sock) == (b"OKAY", 1, 8, b"")
    send(sock, b"CLSE", 8, 1)
    assert recv(sock) == (b"CLSE", 1, 8, b"")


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
        with socket.create_connection(("127.0.0.1", int(output[4:])), timeout=8) as client:
            client.sendall(b"ping")
            assert client.recv(4) == b"pong"
        t.join(8)
        assert not t.is_alive()
        if errors:
            raise errors[0]
    finally:
        process.terminate()
        process.communicate(timeout=8)


with listener() as device, listener() as host:
    errors = []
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
        assert recv(sock) == (b"OKAY", 2, 9, b"")
        send(sock, b"WRTE", 9, 2, b"ping")
        assert recv(sock) == (b"OKAY", 2, 9, b"")
        assert recv(sock) == (b"WRTE", 2, 9, b"pong")
        send(sock, b"OKAY", 9, 2)
        send(sock, b"CLSE", 9, 2)
        assert recv(sock) == (b"CLSE", 2, 9, b"")

    t = threading.Thread(target=run_peer, args=(device, reverse_peer, errors), daemon=True)
    t.start()
    address = f"127.0.0.1:{device.getsockname()[1]}"
    process = subprocess.Popen([BINARY, "tcp", address, "reverse", "add", "tcp:7777", endpoint], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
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
