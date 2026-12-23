"""Test the emulator console banner, authentication, and command response."""
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading

binary = str(pathlib.Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory() as home, socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(8)
    pathlib.Path(home, ".emulator_console_auth_token").write_text("test-token\n")
    errors = []

    def peer():
        try:
            sock, _ = listener.accept()
            with sock, sock.makefile("rb") as stream:
                sock.settimeout(8)
                sock.sendall(b"Android Console: Authentication required\r\nOK\r\n")
                assert stream.readline() == b"auth test-token\n"
                sock.sendall(b"OK\r\n")
                assert stream.readline() == b"avd grpc\n"
                sock.sendall(b"8554\r\nOK\r\n")
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=peer, daemon=True)
    thread.start()
    result = subprocess.run([binary, "emu", "-s", f"emulator-{listener.getsockname()[1]}", "avd-grpc-port"], env={**os.environ, "HOME": home}, capture_output=True, timeout=10)
    thread.join(10)
    assert not thread.is_alive()
    if errors:
        raise errors[0]
    assert result.returncode == 0 and result.stdout.strip() == b"8554", result
print("Emulator console integration tests passed")
