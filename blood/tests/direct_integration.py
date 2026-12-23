"""Deterministic direct-adbd protocol peer, including legacy RSA authentication."""
import pathlib
import select
import time
import socket
import ctypes
import base64
import os
import struct
import subprocess
import sys
import tempfile
import threading

BINARY = str(pathlib.Path(sys.argv[1]).resolve())


def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        fragment = sock.recv(size - len(data))
        assert fragment, (size, data)
        data.extend(fragment)
    return bytes(data)


def recv(sock):
    tag, a, b, n, checksum, magic = struct.unpack("<6I", exact(sock, 24))
    assert magic == tag ^ 0xFFFFFFFF
    payload = exact(sock, n)
    assert checksum == sum(payload)
    return struct.pack("<I", tag), a, b, payload


def send(sock, kind, a, b, payload=b""):
    tag = struct.unpack("<I", kind)[0]
    header = struct.pack("<6I", tag, a, b, len(payload), sum(payload), tag ^ 0xFFFFFFFF)
    sock.sendall(header[:11])
    sock.sendall(header[11:] + payload)


def handshake(sock, key_public=None, token=None):
    tag, version, size, banner = recv(sock)
    assert tag == b"CNXN" and version == 0x01000000 and size == 1048576
    assert banner.startswith(b"host::")
    # A previous USB connection may leave CLSE messages in the endpoint buffers.
    send(sock, b"CLSE", 42, 999)
    if key_public is not None:
        send(sock, b"AUTH", 1, 0, token)
        tag, a, b, signature = recv(sock)
        assert (tag, a, b) == (b"AUTH", 2, 0)
        with tempfile.TemporaryDirectory() as directory:
            digest = pathlib.Path(directory, "token")
            signed = pathlib.Path(directory, "sig")
            digest.write_bytes(token)
            signed.write_bytes(signature)
            subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(key_public), "-in", str(digest), "-sigfile", str(signed), "-pkeyopt", "digest:sha1"], check=True, capture_output=True)
    send(sock, b"CNXN", 0x01000000, 4096, b"device::features=shell_v2,cmd;\x00")


def open_channel(sock, service):
    kind, local, remote, data = recv(sock)
    assert (kind, local, remote, data) == (b"OPEN", 1, 0, service + b"\x00")
    send(sock, b"OKAY", 8, 1)


def write(sock, data):
    send(sock, b"WRTE", 8, 1, data)
    assert recv(sock) == (b"OKAY", 1, 8, b"")


def shell(sock, key_public=None, token=None):
    handshake(sock, key_public, token)
    open_channel(sock, b"shell,v2,raw:echo test")
    write(sock, struct.pack("<BI", 1, 5) + b"test\n")
    write(sock, struct.pack("<BI", 3, 1) + b"\x00")
    assert recv(sock) == (b"CLSE", 1, 8, b"")


def authorize_unknown_key(sock):
    assert recv(sock)[0] == b"CNXN"
    token = b"01234567890123456789"
    send(sock, b"AUTH", 1, 0, token)
    tag, kind, _, signature = recv(sock)
    assert (tag, kind) == (b"AUTH", 2)
    send(sock, b"AUTH", 1, 0, token)
    tag, kind, _, announcement = recv(sock)
    assert (tag, kind) == (b"AUTH", 3)
    raw = base64.b64decode(announcement.split(b" ", 1)[0])
    assert len(raw) == 524 and announcement.endswith(b"\0")
    words, inverse = struct.unpack("<II", raw[:8])
    modulus = int.from_bytes(raw[8:264], "little")
    rr = int.from_bytes(raw[264:520], "little")
    exponent = struct.unpack("<I", raw[520:])[0]
    assert words == 64 and modulus.bit_length() == 2048
    assert (modulus * inverse) & 0xffffffff == 0xffffffff
    assert rr == pow(2, 4096, modulus)
    digest_info = bytes.fromhex("3021300906052b0e03021a05000414") + token
    encoded = pow(int.from_bytes(signature, "big"), exponent, modulus).to_bytes(256, "big")
    assert encoded == b"\x00\x01" + b"\xff" * (253 - len(digest_info)) + b"\x00" + digest_info
    send(sock, b"CNXN", 0x01000000, 4096, b"device::features=shell_v2;\x00")
    open_channel(sock, b"shell,v2,raw:echo test")
    write(sock, struct.pack("<BI", 1, 5) + b"test\n")
    write(sock, struct.pack("<BI", 3, 1) + b"\x00")
    assert recv(sock) == (b"CLSE", 1, 8, b"")


class TlsPeer:
    """Use OpenSSL's verify callback like adbd, which authenticates by public key."""

    def __init__(self, sock, certificate, key):
        candidates = [os.environ.get("ADBC_LIBSSL_PATH"), "/opt/homebrew/lib/libssl.dylib", "/usr/local/lib/libssl.dylib", "libssl.so.3", "libssl.so.4"]
        for candidate in candidates:
            if candidate:
                try:
                    self.lib = ctypes.CDLL(candidate)
                    break
                except OSError:
                    pass
        else:
            raise RuntimeError("OpenSSL runtime is required for the STLS test")
        self.socket = sock
        sock.setblocking(True)
        ptr = ctypes.c_void_p
        integer = ctypes.c_int
        cstr = ctypes.c_char_p
        self.method = self.function("TLS_server_method", ptr, [])
        self.new_ctx = self.function("SSL_CTX_new", ptr, [ptr])
        self.free_ctx = self.function("SSL_CTX_free", None, [ptr])
        self.use_cert = self.function("SSL_CTX_use_certificate_file", integer, [ptr, cstr, integer])
        self.use_key = self.function("SSL_CTX_use_PrivateKey_file", integer, [ptr, cstr, integer])
        self.get_key = self.function("SSL_CTX_get0_privatekey", ptr, [ptr])
        verify_type = ctypes.CFUNCTYPE(integer, integer, ptr)
        self.verify = verify_type(lambda _ok, _store: 1)
        self.set_verify = self.function("SSL_CTX_set_verify", None, [ptr, integer, verify_type])
        self.new = self.function("SSL_new", ptr, [ptr])
        self.free = self.function("SSL_free", None, [ptr])
        self.set_fd = self.function("SSL_set_fd", integer, [ptr, integer])
        self.accept = self.function("SSL_accept", integer, [ptr])
        self.read = self.function("SSL_read", integer, [ptr, ptr, integer])
        self.write = self.function("SSL_write", integer, [ptr, ptr, integer])
        self.get_peer = self.function("SSL_get1_peer_certificate", ptr, [ptr])
        self.peer_key = self.function("X509_get_pubkey", ptr, [ptr])
        self.equal_key = self.function("EVP_PKEY_eq", integer, [ptr, ptr])
        self.free_key = self.function("EVP_PKEY_free", None, [ptr])
        self.free_cert = self.function("X509_free", None, [ptr])
        self.ctx = self.new_ctx(self.method())
        assert self.ctx
        assert self.use_cert(self.ctx, os.fsencode(certificate), 1) == 1
        assert self.use_key(self.ctx, os.fsencode(key), 1) == 1
        # Request a certificate, then verify its key explicitly instead of requiring a CA chain.
        self.set_verify(self.ctx, 3, self.verify)
        self.ssl = self.new(self.ctx)
        assert self.ssl and self.set_fd(self.ssl, sock.fileno()) == 1
        assert self.accept(self.ssl) == 1
        cert = self.get_peer(self.ssl)
        assert cert, "client did not present a certificate"
        public = self.peer_key(cert)
        try:
            assert self.equal_key(public, self.get_key(self.ctx)) == 1, "wrong client public key"
        finally:
            self.free_key(public)
            self.free_cert(cert)

    def function(self, name, result, arguments):
        function = getattr(self.lib, name)
        function.restype = result
        function.argtypes = arguments
        return function

    def recv(self, size):
        buffer = ctypes.create_string_buffer(size)
        amount = self.read(self.ssl, buffer, size)
        return buffer.raw[:amount] if amount > 0 else b""

    def sendall(self, data):
        while data:
            buffer = ctypes.create_string_buffer(data)
            amount = self.write(self.ssl, buffer, len(data))
            assert amount > 0
            data = data[amount:]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.free(self.ssl)
        self.free_ctx(self.ctx)


def tls_shell(sock, certificate, key):
    tag, version, size, banner = recv(sock)
    assert tag == b"CNXN" and version == 0x01000000 and banner.startswith(b"host::")
    send(sock, b"STLS", 1, 0)
    assert recv(sock) == (b"STLS", 1, 0, b"")
    with TlsPeer(sock, certificate, key) as conn:
        send(conn, b"CNXN", 0x01000000, 4096, b"device::features=shell_v2,cmd;\x00")
        open_channel(conn, b"shell,v2,raw:echo test")
        write(conn, struct.pack("<BI", 1, 5) + b"test\n")
        write(conn, struct.pack("<BI", 3, 1) + b"\x00")
        assert recv(conn) == (b"CLSE", 1, 8, b"")


def stalled_tls_close(certificate, key):
    """A stalled write stays live until the owner closes, then releases promptly."""
    native = pathlib.Path(__file__).resolve().parents[1] / "native" / "tls.c"
    library = key.parent / ("tls-bridge.dylib" if sys.platform == "darwin" else "tls-bridge.so")
    flags = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC"]
    libs = [] if sys.platform == "darwin" else ["-ldl"]
    subprocess.run(["clang", "-std=c11", "-pthread", *flags, str(native), "-o", str(library), *libs], check=True, capture_output=True)
    bridge = ctypes.CDLL(str(library))
    upgrade = bridge.blood_adb_tls_upgrade
    upgrade.argtypes = [ctypes.c_int32, ctypes.c_char_p, ctypes.c_size_t]
    upgrade.restype = ctypes.c_int32
    errors = []
    stop = threading.Event()
    raw, remote = socket.socketpair()
    with raw, remote:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)

        def peer():
            try:
                with TlsPeer(remote, certificate, key):
                    assert stop.wait(20), "TLS close test did not complete"
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=peer, daemon=True)
        thread.start()
        encoded_key = os.fsencode(key)
        fd = upgrade(raw.fileno(), encoded_key, len(encoded_key))
        assert fd >= 0, fd
        raw.close()
        try:
            with socket.socket(fileno=fd) as owner:
                owner.setblocking(False)
                total = 0
                until = time.monotonic() + 4
                while time.monotonic() < until:
                    try:
                        total += owner.send(b"x" * 65536)
                    except BlockingIOError:
                        if not select.select([], [owner], [], 0.25)[1]:
                            break
                else:
                    raise AssertionError("could not stall native TLS write")
                assert total > 0
                assert not select.select([owner], [], [], 5.2)[0], "open TLS transfer timed out"
                owner.shutdown(socket.SHUT_WR)
                owner.settimeout(7)
                try:
                    assert owner.recv(1) == b"", "bridge did not acknowledge owner shutdown"
                except ConnectionResetError:
                    # Linux resets an AF_UNIX socket closed with unread input.
                    pass
        finally:
            stop.set()
            thread.join(3)
        assert not thread.is_alive()
        if errors:
            raise errors[0]


def stat(sock):
    handshake(sock)
    open_channel(sock, b"sync:")
    message = recv(sock)
    assert message == (b"WRTE", 1, 8, b"STAT\x04\x00\x00\x00/foo"), message
    send(sock, b"OKAY", 8, 1)
    write(sock, b"STAT" + struct.pack("<III", 0o100644, 9, 77))
    assert recv(sock) == (b"WRTE", 1, 8, b"QUIT\x00\x00\x00\x00")
    send(sock, b"OKAY", 8, 1)
    assert recv(sock) == (b"CLSE", 1, 8, b"")


def multiplex(sock):
    handshake(sock)
    assert recv(sock) == (b"OPEN", 1, 0, b"shell:first\x00")
    send(sock, b"OKAY", 8, 1)
    assert recv(sock) == (b"OPEN", 2, 0, b"shell:second\x00")
    send(sock, b"OKAY", 9, 2)
    send(sock, b"WRTE", 9, 2, b"second\n")
    assert recv(sock) == (b"OKAY", 2, 9, b"")
    send(sock, b"WRTE", 8, 1, b"first\n")
    assert recv(sock) == (b"OKAY", 1, 8, b"")
    send(sock, b"CLSE", 8, 1)
    assert recv(sock) == (b"CLSE", 1, 8, b"")
    send(sock, b"CLSE", 9, 2)
    assert recv(sock) == (b"CLSE", 2, 9, b"")


def restart(sock):
    handshake(sock)
    open_channel(sock, b"root:")
    write(sock, b"restarting adbd as root\n")


def bad_checksum(sock):
    handshake(sock)
    open_channel(sock, b"shell,v2,raw:bad")
    tag = struct.unpack("<I", b"WRTE")[0]
    payload = struct.pack("<BI", 3, 1) + b"\x00"
    sock.sendall(struct.pack("<6I", tag, 8, 1, len(payload), 0, tag ^ 0xffffffff) + payload)


def multiplex_large(sock):
    handshake(sock)
    assert recv(sock) == (b"OPEN", 1, 0, b"shell:first\x00")
    send(sock, b"OKAY", 8, 1)
    assert recv(sock) == (b"OPEN", 2, 0, b"shell:second\x00")
    send(sock, b"OKAY", 9, 2)
    chunk = b"x" * (1024 * 1024)
    for _ in range(17):
        send(sock, b"WRTE", 9, 2, chunk)
        assert recv(sock) == (b"OKAY", 2, 9, b"")
    send(sock, b"CLSE", 9, 2)
    assert recv(sock) == (b"CLSE", 2, 9, b"")
    write(sock, b"first")
    send(sock, b"CLSE", 8, 1)
    assert recv(sock) == (b"CLSE", 1, 8, b"")


def direct_exec(sock):
    handshake(sock)
    open_channel(sock, b"shell,v2,raw:cat")
    assert recv(sock) == (b"WRTE", 1, 8, struct.pack("<BI", 0, 3) + b"in\0")
    send(sock, b"OKAY", 8, 1)
    assert recv(sock) == (b"WRTE", 1, 8, struct.pack("<BI", 4, 0))
    send(sock, b"OKAY", 8, 1)
    write(sock, struct.pack("<BI", 1, 3) + b"in\0")
    write(sock, struct.pack("<BI", 3, 1) + b"\x00")
    assert recv(sock) == (b"CLSE", 1, 8, b"")


def direct_exec_large(sock):
    handshake(sock)
    open_channel(sock, b"shell,v2,raw:duplex")
    assert recv(sock) == (b"WRTE", 1, 8, struct.pack("<BI", 0, 3) + b"in\0")
    # Send more than the ordinary direct stream queue limit before acknowledging stdin.
    size = 17 * 1024 * 1024
    write(sock, struct.pack("<BI", 1, size))
    for _ in range(17):
        write(sock, b"x" * (1024 * 1024))
    send(sock, b"OKAY", 8, 1)
    assert recv(sock) == (b"WRTE", 1, 8, struct.pack("<BI", 4, 0))
    send(sock, b"OKAY", 8, 1)
    write(sock, struct.pack("<BI", 3, 1) + b"\x00")
    assert recv(sock) == (b"CLSE", 1, 8, b"")


def legacy_exec(sock):
    assert recv(sock)[0] == b"CNXN"
    send(sock, b"CNXN", 0x01000000, 4096, b"device::\x00")
    open_channel(sock, b"exec:legacy")
    assert recv(sock) == (b"WRTE", 1, 8, b"in\0")
    send(sock, b"OKAY", 8, 1)
    assert recv(sock) == (b"CLSE", 1, 8, b"")
    # No CLSE acknowledgement: the caller must still finish.
    assert sock.recv(1) == b""


def invoke(handler, args, *, expected=0, stdin=None):
    errors = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(10)
        address = f"127.0.0.1:{listener.getsockname()[1]}"

        def peer():
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(10)
                    handler(conn)
            except BaseException as exc:
                errors.append(exc)

        t = threading.Thread(target=peer, daemon=True)
        t.start()
        result = subprocess.run([BINARY, "tcp", address, *args], capture_output=True, timeout=20, input=stdin)
        t.join(10)
        assert not t.is_alive()
        if result.returncode != expected:
            raise AssertionError((result.stdout, result.stderr)) from (errors[0] if errors else None)
        if errors:
            raise errors[0]
        return result.stdout


if __name__ == "__main__":
    assert invoke(shell, ["shell", "echo", "test"]) == b"test\n"
    assert b"size: 9" in invoke(stat, ["stat", "/foo"])
    assert invoke(multiplex, ["shell-many", "first", "second"]) == b"first\nsecond\n"
    assert invoke(restart, ["root"]) == b"restarting adbd as root\n\n"
    invoke(bad_checksum, ["shell", "bad"], expected=1)
    assert invoke(multiplex_large, ["shell-many", "first", "second"]) == b"first" + b"x" * (17 * 1024 * 1024)
    assert invoke(direct_exec, ["exec", "cat"], stdin=b"in\0") == b"in\0"
    assert invoke(direct_exec_large, ["exec", "duplex"], stdin=b"in\0") == b"x" * (17 * 1024 * 1024)
    assert invoke(legacy_exec, ["exec", "legacy"], stdin=b"in\0") == b""
    with tempfile.TemporaryDirectory() as directory:
        assert invoke(authorize_unknown_key, ["-k", str(pathlib.Path(directory, "absent.key")), "shell", "echo", "test"]) == b"test\n"
        key = pathlib.Path(directory, "key.pem")
        public_key = pathlib.Path(directory, "public.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key)], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public_key)], check=True, capture_output=True)
        token = b"01234567890123456789"
        assert invoke(lambda conn: shell(conn, public_key, token), ["-k", str(key), "shell", "echo", "test"]) == b"test\n"
        certificate = pathlib.Path(directory, "server.crt")
        subprocess.run(["openssl", "req", "-x509", "-new", "-key", str(key), "-subj", "/CN=localhost", "-days", "1", "-out", str(certificate)], check=True, capture_output=True)
        assert invoke(lambda conn: tls_shell(conn, certificate, key), ["-k", str(key), "shell", "echo", "test"]) == b"test\n"
        stalled_tls_close(certificate, key)
    print("Direct ADB TCP integration tests passed")
