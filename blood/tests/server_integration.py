"""Exercise the compiled Blood client against a deterministic ADB smart socket peer."""
import pathlib
import select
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


def invoke(args, handlers, *, expected=0, stdin=b"", stdin_file=None):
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
            input=stdin if stdin_file is None else None,
            stdin=stdin_file,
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
    assert path.startswith(b"/uploaded,with-comma,"), path
    sync_frame(sock, b"DATA", b"abc")
    assert exact(sock, 4) == b"DONE"
    exact(sock, 4)
    sock.sendall(b"OKAY" + struct.pack("<I", 0))
    sync_frame(sock, b"QUIT", b"")


def fail(sock):
    actual = exact(sock, int(exact(sock, 4), 16))
    assert actual == b"host:version"
    sock.sendall(b"FAIL0006denied")


def truncated_shell(sock):
    device(sock, b"shell,v2,raw:truncated")
    sock.sendall(struct.pack("<BI", 1, 4) + b"part")


def disconnected(sock):
    command(sock, b"host:disconnect:127.0.0.1:5555")
    text(sock, b"no such device")


def legacy_features(sock):
    device(sock, b"host:features")
    text(sock, b"cmd")


def duplex_exec(sock):
    device(sock, b"exec:duplex")
    sock.sendall(b"o" * (4 * 1024 * 1024))
    assert exact(sock, 4 * 1024 * 1024) == b"i" * (4 * 1024 * 1024)
    assert sock.recv(1) == b""
    sock.sendall(b"end")


def duplex_shell_v2(sock, service=b"shell,v2,raw:duplex"):
    device(sock, service)
    output = b"o" * (4 * 1024 * 1024)
    sock.sendall(struct.pack("<BI", 1, len(output)) + output)
    data = bytearray()
    while True:
        channel, size = struct.unpack("<BI", exact(sock, 5))
        if channel == 4:
            assert size == 0
            break
        assert channel == 0
        data.extend(exact(sock, size))
    assert data == b"i" * (4 * 1024 * 1024)
    sock.sendall(struct.pack("<BI", 1, 3) + b"end" + struct.pack("<BI", 3, 1) + b"\x00")


def install(sock):
    device(sock, b"exec:cmd package install -S 3")
    assert exact(sock, 3) == b"apk"
    sock.sendall(b"Success\n")


def rejected_install(sock):
    device(sock, b"exec:cmd package install -S 3")
    assert exact(sock, 3) == b"apk"
    sock.sendall(b"Failure [invalid APK]\n")


def streaming_shell():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(8)
        address = f"127.0.0.1:{listener.getsockname()[1]}"
        process = subprocess.Popen([BINARY, "local", "-a", address, "-s", "serial", "shell", "stream"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(8)
                features(conn)
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(8)
                device(conn, b"shell,v2,raw:stream")
                conn.sendall(struct.pack("<BI", 1, 5) + b"ready")
                assert select.select([process.stdout], [], [], 3)[0], "shell output buffered until exit"
                assert process.stdout.read(5) == b"ready"
                conn.sendall(struct.pack("<BI", 3, 1) + b"\x00")
            assert process.wait(timeout=8) == 0
        finally:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=8)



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
    invoke(["local", "-s", "serial", "push", str(path), "/uploaded,with-comma"], [push])
    apk = pathlib.Path(directory, "test.apk")
    apk.write_bytes(b"apk")
    assert b"Success" in invoke(["local", "-s", "serial", "install", str(apk)], [install]).stdout
    assert b"invalid APK" in invoke(["local", "-s", "serial", "install", str(apk)], [rejected_install], expected=1).stderr
assert b"exit status" in invoke(["local", "-s", "serial", "shell", "truncated"], [features, truncated_shell], expected=1).stderr
assert b"exit status" in invoke(["local", "-s", "serial", "shell-result", "truncated"], [features, truncated_shell], expected=1).stderr
assert b"no such device" in invoke(["host", "disconnect", "127.0.0.1:5555"], [disconnected], expected=1).stderr
assert invoke(["local", "-s", "serial", "exec", "duplex"], [legacy_features, duplex_exec], stdin=b"i" * (4 * 1024 * 1024)).stdout == b"o" * (4 * 1024 * 1024) + b"end"
assert invoke(["local", "-s", "serial", "exec", "duplex"], [features, duplex_shell_v2], stdin=b"i" * (4 * 1024 * 1024)).stdout == b"o" * (4 * 1024 * 1024) + b"end"
assert invoke(["local", "-s", "serial", "shell"], [features, lambda sock: duplex_shell_v2(sock, b"shell,v2,pty:")], stdin=b"i" * (4 * 1024 * 1024)).stdout == b"o" * (4 * 1024 * 1024) + b"end"
with tempfile.TemporaryFile() as source:
    source.write(b"i" * (4 * 1024 * 1024))
    source.seek(0)
    assert invoke(["local", "-s", "serial", "exec", "duplex"], [features, duplex_shell_v2], stdin_file=source).stdout == b"o" * (4 * 1024 * 1024) + b"end"
streaming_shell()
print("ADB smart socket integration tests passed")
