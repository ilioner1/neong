"""Offline check of a NEOM ARM64 distribution, without installing or executing it."""
import hashlib
import ipaddress
import sys
from pathlib import Path
from zipfile import ZipFile

def check(condition, message):
    if not condition:
        raise SystemExit(message)

def verify(path, sums):
    checksums = {name.lstrip("*"): digest for digest, name in
                 (line.split(maxsplit=1) for line in sums.read_text().splitlines() if line.strip())}
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    check(checksums.get(path.name) == digest, "APK checksum mismatch")
    source = Path(__file__).with_name("neom-peers.txt")
    bank = [ipaddress.ip_address(line.strip()) for line in source.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")]
    check(len(set(bank)) == len(bank) == 601 and sum(ip.version == 4 for ip in bank) == 300,
          "Unexpected candidate bank")
    with ZipFile(path) as apk:
        check(apk.testzip() is None, "ZIP integrity failure")
        abis = {name.split('/')[1] for name in apk.namelist() if name.startswith('lib/')}
        check(abis == {'arm64-v8a'}, f"Unexpected architectures {abis}")
        core = apk.read("lib/arm64-v8a/libaether.so")
        check(core[:5] == b'\x7fELF\x02' and core[18:20] == b'\xb7\x00', "Expected AArch64 ELF")
        check(source.read_bytes() in core, "Embedded bank differs from source")
        check(b"NEOM discovery started" in core and b"admitted_total=" in core, "Missing NEOM markers")
    print(f"sha256={digest} arm64-v8a IPv4=300 IPv6=301 bank bytes matched")
    print("For signer verification, also run apksigner verify --print-certs on the APK.")

if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit("Usage: python3 neom/verify-apk.py neong-arm64-v8a.apk SHA256SUMS")
    verify(Path(sys.argv[1]), Path(sys.argv[2]))
