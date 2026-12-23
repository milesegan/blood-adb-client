"""Check that Python calls use the Blood executable and merge binary shell output."""
import os
import pathlib
import socket
import struct
import sys
import threading

os.environ["ADB_CLIENT_BINARY"] = str(pathlib.Path(sys.argv[1]).resolve())
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "python"))
from pyadb_client import PyADBServer, PyADBServerDevice, PyDeviceShort, PyADBTcpDevice, PyADBUSBDevice

assert isinstance(PyADBTcpDevice.new("127.0.0.1:5555"), PyADBTcpDevice)
usb = PyADBUSBDevice.new(0x1234, 0x5678)
assert usb.vendor_id() == 0x1234 and usb.product_id() == 0x5678


def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        fragment = sock.recv(size - len(data))
        assert fragment
        data.extend(fragment)
    return bytes(data)


def command(sock, expected):
    assert exact(sock, int(exact(sock, 4), 16)) == expected
    sock.sendall(b"OKAY")


with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(8)
    errors = []

    def peer():
        try:
            for expected in [b"host:devices", b"host:devices", b"host:features", b"shell,v2,raw:run command"]:
                sock, _ = listener.accept()
                with sock:
                    sock.settimeout(8)
                    if not expected.startswith(b"host:devices"):
                        command(sock, b"host:transport:test device")
                    command(sock, expected)
                    if expected == b"host:devices":
                        body = b"test device\tdevice\n"
                        sock.sendall(f"{len(body):04x}".encode() + body)
                    elif expected == b"host:features":
                        sock.sendall(b"0008shell_v2")
                    else:
                        for channel, data in [(2, b"err\0"), (1, b"out\0"), (3, b"\x05")]:
                            sock.sendall(struct.pack("<BI", channel, len(data)) + data)
        except BaseException as e:
            errors.append(e)

    t = threading.Thread(target=peer, daemon=True)
    t.start()
    server = PyADBServer(f"127.0.0.1:{listener.getsockname()[1]}")
    assert server.devices() == [PyDeviceShort("test device", "device")]
    device = server.get_device()
    assert isinstance(device, PyADBServerDevice) and device.identifier == "test device"
    assert device.shell_command("run command") == b"err\0out\0"
    t.join(8)
    assert not t.is_alive()
    if errors:
        raise errors[0]
print("Python API integration tests passed")
