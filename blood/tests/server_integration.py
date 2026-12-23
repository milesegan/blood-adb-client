"""Exercise the compiled Blood client against a deterministic ADB smart socket peer."""
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading


BINARY = str(pathlib.Path(sys.argv[1]).resolve())


def exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError(f"expected {count} bytes, received {len(data)}")
        data.extend(chunk)
    return bytes(data)


def command(sock, expected):
    actual = exact(sock, int(exact(sock, 4), 16))
    assert actual == expected, (actual, expected)
    sock.sendall(b"OK")
    sock.sendall(b"AY")


def text(sock, content):
    sock.sendall(f"{len(content):04x}".encode())
    sock.sendall(content)


def device(sock, service):
    command(sock, b"host:transport:serial")
    command(sock, service)


def sync_frame(sock, ident, body):
    assert exact(sock, 4) == ident
    assert exact(sock, struct.unpack("<I", exact(sock, 4))[0]) == body


def invoke(args, handlers, *, expected=0, stdin=b""):
    errors = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(8)
        address = f"127.0.0.1:{listener.getsockname()[1]}"

        def server():
            try:
                for handler in handlers:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(8)
                        handler(conn)
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        result = subprocess.run(
            [BINARY, args[0], "-a", address, *args[1:]],
            input=stdin,
            capture_output=True,
            timeout=10,
        )
        thread.join(10)
        assert not thread.is_alive(), "server handler stalled"
        if errors:
            raise errors[0]
        assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
        return result


def host_version(sock):
    command(sock, b"host:version")
    text(sock, b"0029")


def host_devices(sock):
    command(sock, b"host:devices-l")
    text(sock, b"serial device product:pixel model:Pixel device:pixel transport_id:17\n")


def features(sock):
    device(sock, b"host:features")
    text(sock, b"cmd,shell_v2")


def shell(sock):
    device(sock, b"shell,v2,raw:echo hello")
    for channel, data in [(1, b"hello\n"), (2, b"warning\n"), (3, b"\x07")]:
        header = struct.pack("<BI", channel, len(data))
        sock.sendall(header[:2])
        sock.sendall(header[2:] + data)


def interactive(sock):
    device(sock, b"shell,v2,pty:")
    sock.sendall(struct.pack("<BI", 1, 7) + b"prompt\n")
    header = exact(sock, 5)
    kind, size = struct.unpack("<BI", header)
    assert kind == 0 and exact(sock, size) == b"exit\n"
    header = exact(sock, 5)
    assert struct.unpack("<BI", header) == (4, 0)
    sock.sendall(struct.pack("<BI", 3, 1) + b"\x00")


def stat(sock):
    device(sock, b"sync:")
    sync_frame(sock, b"STAT", b"/remote")
    sock.sendall(b"STAT" + struct.pack("<III", 0o100644, 3, 77))
    sync_frame(sock, b"QUIT", b"")


def pull(sock):
    device(sock, b"sync:")
    sync_frame(sock, b"RECV", b"/remote")
    sock.sendall(b"DATA" + struct.pack("<I", 3) + b"abc")
    sock.sendall(b"DONE" + struct.pack("<I", 0))
    sync_frame(sock, b"QUIT", b"")


def push(sock):
    device(sock, b"sync:")
    assert exact(sock, 4) == b"SEND"
    path = exact(sock, struct.unpack("<I", exact(sock, 4))[0])
    assert path.startswith(b"/uploaded,"), path
    sync_frame(sock, b"DATA", b"abc")
    assert exact(sock, 4) == b"DONE"
    exact(sock, 4)
    sock.sendall(b"OKAY" + struct.pack("<I", 0))
    sync_frame(sock, b"QUIT", b"")


def fail(sock):
    actual = exact(sock, int(exact(sock, 4), 16))
    assert actual == b"host:version"
    sock.sendall(b"FAIL0006denied")


assert b"1.0.41" in invoke(["host", "version"], [host_version]).stdout
assert b"transport_id:17" in invoke(["host", "devices", "-l"], [host_devices]).stdout
assert b"denied" in invoke(["host", "version"], [fail], expected=1).stderr
result = invoke(["local", "-s", "serial", "shell", "echo", "hello"], [features, shell], expected=7)
assert result.stdout == b"hello\n" and result.stderr == b"warning\n", result
assert invoke(["local", "-s", "serial", "shell"], [features, interactive], stdin=b"exit\n").stdout == b"prompt\n"
assert b"size: 3" in invoke(["local", "-s", "serial", "stat", "/remote"], [stat]).stdout
with tempfile.TemporaryDirectory() as directory:
    path = pathlib.Path(directory, "test.bin")
    invoke(["local", "-s", "serial", "pull", "/remote", str(path)], [pull])
    assert path.read_bytes() == b"abc"
    invoke(["local", "-s", "serial", "push", str(path), "/uploaded"], [push])
print("ADB smart socket integration tests passed")
