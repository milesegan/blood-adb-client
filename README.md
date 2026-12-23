# Blood ADB client

An Android Debug Bridge client written in [Blood](https://github.com/anomalyco/blood), ported from [cocool97/adb_client v4.0.1](https://github.com/cocool97/adb_client/tree/b7bd3a3). The Blood library implements the ADB smart socket protocol and direct adbd message protocol. The command-line client and a Python compatibility API use that library.

## Build

Requires Blood **0.0.19** and its Clang toolchain. On Apple Silicon macOS or Linux, run:

```sh
blood build -o adb_cli
./adb_cli --help
```

The server-proxy and plaintext TCP modes do not require libusb. For direct USB, install libusb development headers and its runtime before building (`brew install libusb` on macOS, or `sudo apt install libusb-1.0-0-dev` on Debian/Ubuntu). For a custom libusb installation, copy its `libusb.h` to the ignored local path `blood/native/libusb-local.h`, rebuild, and set `ADBC_LIBUSB_PATH` to its shared library's absolute path. Restart the ADB server when you finish direct USB use if it was previously running.

Authenticated direct TCP and USB connections use the `openssl` executable to sign legacy RSA challenges. The STLS upgrade and Android public-key encoding use the OpenSSL 3 or 4 shared library. Install OpenSSL if needed. `ADBC_LIBSSL_PATH` can point to a custom OpenSSL library. An existing Android private key (normally `~/.android/adbkey`) is preferred. If no key exists, the client generates a temporary RSA key for that connection and removes it afterward. The phone may prompt to authorize an unfamiliar key.

## Command line

Connect via the normal ADB server:

```sh
./adb_cli host start
./adb_cli host devices -l
./adb_cli local -s SERIAL shell 'id'
./adb_cli local -s SERIAL push ./input.bin /data/local/tmp/input.bin
./adb_cli local -s SERIAL pull /data/local/tmp/input.bin ./output.bin
./adb_cli local -s SERIAL stat /data/local/tmp/input.bin
./adb_cli local -s SERIAL framebuffer screenshot.png
./adb_cli host pair 192.0.2.10:37123 123456
./adb_cli host connect 192.0.2.10:5555
```

The client speaks the smart socket protocol directly. Only `host start` launches an installed `adb` executable.

Connect directly to adbd over TCP or USB:

```sh
./adb_cli tcp 192.0.2.10:5555 shell 'id'
./adb_cli tcp 192.0.2.10:5555 -k ~/.android/adbkey shell 'getprop ro.build.version.release'
./adb_cli usb -l
./adb_cli usb shell 'id'
./adb_cli usb -v 18d1 -p 4ee7 shell-many 'id' 'getprop ro.product.model'
./adb_cli mdns 3000
```

Direct USB requires the interface to be available. If an ADB server owns it, stop the server (`adb kill-server`) before connecting directly. The `shell-many` command opens several logical channels on one direct connection, with results in command order.

Interactive shells, binary exec, raw and shell-v2 output, stat/list, file transfers, framebuffer PNG, APK install/uninstall, root/remount/verity, forwarding and reverse forwarding are supported. Host-side forwarding supports arbitrary service endpoints through an ADB server. Direct forwarding uses a localhost TCP listener:

```sh
./adb_cli local forward add tcp:0 tcp:8080
./adb_cli local forward remove tcp:ALLOCATED_PORT
./adb_cli tcp 192.0.2.10:5555 forward add tcp:8000 tcp:8080
./adb_cli tcp 192.0.2.10:5555 reverse add tcp:8080 tcp:8000
```

`exec` uses shell v2 on devices that advertise it, which keeps the output channel open after stdin EOF. Legacy exec uses the original service and ends the direct logical channel upon stdin EOF.

Direct forwarding commands run in the foreground. Stop the owning process to end its listener. If a reverse rule persists on a directly connected device after interruption, use `reverse remove` to clear it. The emulator console is independent of the ADB server:

```sh
./adb_cli emu -s emulator-5554 avd-grpc-port
./adb_cli emu -s emulator-5554 raw 'help'
```

## Blood library

The package name is `adb.client`. `Server` manages smart-socket requests, `Device` selects a device by serial or transport ID, and `DirectDevice` connects directly over TCP or USB. `Stream`, `SyncSession`, and `Multiplexer` are linear resources that must be closed. `NativeTransport` supplies the optional USB and OpenSSL adapters.

```blood
pub fn main() -> u8 {
    provide { std.sys.Host } {
        try {
            let server = adb.client.Server.local()
            let device = server.get_device()?
            let result = device.shell("id")?
            std.sys.Stdio.write_out(result.stdout)?
            result.status ?? 0
        } catch {
            _ => 1
        }
    }
}
```

The native transport capability must be provided for direct operations. See the CLI entry point in `blood/main.blood` for a complete working example. The test suite also demonstrates the wire protocols and validates against simulated peers.

## Python

A compatibility module retains the upstream Python class names and common methods. It calls the compiled Blood client as a subprocess, so the executable must be installed or selected with `ADB_CLIENT_BINARY`.

```sh
python3 -m pip install ./blood/python
export ADB_CLIENT_BINARY="$PWD/adb_cli"
```

```python
from pyadb_client import PyADBServer

server = PyADBServer("127.0.0.1:5037")
device = server.get_device()
print(device.shell_command("id").decode())
```

## Tests

```sh
blood test
blood check
blood lint
blood build -o adb_cli
for test in blood/tests/*_integration.py; do
  python3 "$test" ./adb_cli
done
```

The integration tests use loopback-only simulated ADB peers, generated temporary RSA keys and TLS certificates. No Android phone is required for these tests.

## Port details and limitations

- Direct forwarding/reverse relays currently serve connections sequentially, with IPv4 loopback host endpoints. The multiplexing API independently supports several simultaneous ADB channels.
- Extended stat exposes the remote `stat` command output in the CLI. The basic sync stat API returns typed mode, size and modification time.
- The mDNS browser performs bounded IPv4 multicast queries and resolves advertised IPv4 and IPv6 addresses from the replies.
- The direct STLS path follows the upstream client's self-signed device certificate behavior. It presents the ADB RSA identity but does not verify the device certificate. Use direct wireless debugging only on a trusted network and pair through the ADB server when required.
- The native USB/STLS bridges target macOS and Linux. Windows and physical-device combinations beyond those tested require additional validation. Blood 0.x is pre-alpha.

## License

MIT. Original project copyright and license are included in [LICENSE](LICENSE). Upstream source: [cocool97/adb_client](https://github.com/cocool97/adb_client).
