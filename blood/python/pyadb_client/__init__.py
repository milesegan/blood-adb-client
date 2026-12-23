"""Python compatibility API backed by the Blood adb_cli executable."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess


class ADBError(RuntimeError):
    """A Blood client or ADB protocol error."""


def _run(*arguments: str | Path) -> bytes:
    executable = os.environ.get("ADB_CLIENT_BINARY", "adb_cli")
    result = subprocess.run(
        [executable, *(str(a) for a in arguments)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        raise ADBError(result.stderr.decode("utf-8", "replace").strip() or f"ADB client exited with status {result.returncode}")
    return result.stdout


@dataclass(frozen=True)
class PyDeviceShort:
    identifier: str
    state: str


class _Device:
    def __init__(self, prefix: list[str]):
        self._prefix = prefix

    def _command(self, *arguments: str | Path) -> bytes:
        return _run(*self._prefix, *arguments)

    def shell_command(self, command: str) -> bytes:
        """Return stdout and stderr in their wire order, regardless of remote exit status."""
        result = json.loads(self._command("shell-result", command))
        return base64.b64decode(result["merged"])

    def push(self, input: str | Path, dest: str | Path) -> None:
        self._command("push", input, dest)

    def pull(self, input: str | Path, dest: str | Path) -> None:
        self._command("pull", input, dest)

    def install(self, apk_path: str | Path, user: str | None = None) -> None:
        flags = [] if user is None else ["-u", str(user)]
        self._command("install", *flags, apk_path)

    def uninstall(self, package: str, user: str | None = None) -> None:
        flags = [] if user is None else ["-u", str(user)]
        self._command("uninstall", *flags, package)

    def root(self) -> None:
        self._command("root")


class PyADBServerDevice(_Device):
    def __init__(self, address: str, identifier: str | None = None):
        prefix = ["local", "-a", address]
        if identifier is not None:
            prefix.extend(["-s", identifier])
        super().__init__(prefix)
        self._identifier = identifier

    @property
    def identifier(self) -> str | None:
        return self._identifier


class PyADBServer:
    def __init__(self, address: str = "127.0.0.1:5037"):
        self._address = address

    def _command(self, *arguments: str) -> bytes:
        return _run("host", "-a", self._address, *arguments)

    def devices(self) -> list[PyDeviceShort]:
        result = []
        for line in self._command("devices").decode("utf-8").splitlines():
            if "\t" in line:
                identifier, state = line.split("\t", 1)
                result.append(PyDeviceShort(identifier, state))
        return result

    def get_device(self) -> PyADBServerDevice:
        devices = self.devices()
        if len(devices) != 1:
            raise ADBError(f"Expected one connected device; found {len(devices)}")
        return PyADBServerDevice(self._address, devices[0].identifier)

    def get_device_by_name(self, name: str) -> PyADBServerDevice:
        if sum(device.identifier == name for device in self.devices()) != 1:
            raise ADBError(f"Could not uniquely identify device {name!r}")
        return PyADBServerDevice(self._address, name)

    def connect_device(self, address: str) -> PyADBServerDevice:
        self._command("connect", address)
        return PyADBServerDevice(self._address, address)

    def disconnect_device(self, address: str) -> None:
        self._command("disconnect", address)


class PyADBTcpDevice(_Device):
    def __init__(self, address: str, private_key_path: str | Path | None = None):
        prefix = ["tcp", address]
        if private_key_path is not None:
            prefix.extend(["-k", str(private_key_path)])
        super().__init__(prefix)

    @classmethod
    def new(cls, address: str) -> PyADBTcpDevice:
        return cls(address)

    @classmethod
    def new_with_custom_private_key(cls, address: str, private_key_path: str | Path) -> PyADBTcpDevice:
        return cls(address, private_key_path)


class PyADBUSBDevice(_Device):
    def __init__(self, vendor_id: int, product_id: int, private_key_path: str | Path | None = None):
        if not (0 <= vendor_id <= 0xFFFF and 0 <= product_id <= 0xFFFF):
            raise ValueError("USB IDs must fit in 16 bits")
        prefix = ["usb", "-v", f"{vendor_id:04x}", "-p", f"{product_id:04x}"]
        if private_key_path is not None:
            prefix.extend(["-k", str(private_key_path)])
        super().__init__(prefix)
        self._vendor_id = vendor_id
        self._product_id = product_id

    def vendor_id(self) -> int:
        return self._vendor_id

    def product_id(self) -> int:
        return self._product_id

    @classmethod
    def new(cls, vendor_id: int, product_id: int) -> PyADBUSBDevice:
        return cls(vendor_id, product_id)

    @classmethod
    def autodetect(cls) -> PyADBUSBDevice:
        return cls._autodetect(None)

    @classmethod
    def autodetect_with_custom_private_key(cls, private_key_path: str | Path) -> PyADBUSBDevice:
        return cls._autodetect(private_key_path)

    @classmethod
    def new_with_custom_private_key(cls, vendor_id: int, product_id: int, private_key_path: str | Path) -> PyADBUSBDevice:
        return cls(vendor_id, product_id, private_key_path)

    @classmethod
    def _autodetect(cls, private_key_path: str | Path | None) -> PyADBUSBDevice:
        rows = _run("usb", "-l").decode("ascii").splitlines()
        if len(rows) != 1:
            raise ADBError(f"Expected one ADB USB device; found {len(rows)}")
        vendor, product = (int(value, 16) for value in rows[0].split(":"))
        return cls(vendor, product, private_key_path)


__all__ = ["ADBError", "PyADBServer", "PyADBServerDevice", "PyDeviceShort", "PyADBTcpDevice", "PyADBUSBDevice"]
