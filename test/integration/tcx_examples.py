"""Run inside a fresh network namespace. Exercise the built example CLIs."""
import socket
import struct
import subprocess
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def binary(name):
    return EXAMPLES / name / "build" / "bin" / name


def query(name, qtype, flags=0x0100):
    header = struct.pack("!6H", 1, flags, 1, 0, 0, 0)
    return header + name + struct.pack("!HH", qtype, 1)


subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
bad = subprocess.run([binary("ping_count"), "missing0", "1"], capture_output=True)
assert bad.returncode and b"unknown network interface" in bad.stderr, bad.stderr

with subprocess.Popen([binary("dns_queries"), "lo"], stdout=subprocess.PIPE,
                      stderr=subprocess.PIPE, text=True) as logger:
    try:
        ready = logger.stderr.readline()
        assert "Observing outgoing" in ready, ready
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            name = b"\x05hello\x04test\x00"
            udp.sendto(query(name, 1), ("127.0.0.1", 5353))
            udp.sendto(query(name, 1, 0x8180), ("127.0.0.1", 53))
            udp.sendto(query(b"\x3fshort", 1), ("127.0.0.1", 53))
            udp.sendto(query(name, 1), ("127.0.0.1", 53))
        assert logger.stdout.readline().strip() == "dst=127.0.0.1 qname=hello.test. qtype=1"
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp6:
            udp6.sendto(query(b"\x03v\x0a6\x00", 28), ("::1", 53))
        assert logger.stdout.readline().strip() == r"dst=0:0:0:0:0:0:0:1 qname=v\0106. qtype=28"

        with subprocess.Popen([binary("ping_count"), "lo", "2"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as counter:
            ready = counter.stderr.readline()
            assert "Counting incoming" in ready, ready
            for addr in ("127.0.0.1", "::1"):
                subprocess.run(["ping", "-n", "-c", "1", "-W", "1", addr],
                               check=True, stdout=subprocess.DEVNULL)
            output, errors = counter.communicate(timeout=10)
            assert counter.returncode == 0 and output.strip() == "requests=2 replies=2", (output, errors)
    finally:
        logger.terminate()
        logger.wait(timeout=5)
print("TCX: IPv4/IPv6 ping and outgoing UDP/53 queries passed")
