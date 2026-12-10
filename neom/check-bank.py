"""Check bank changes before embedding them into the Android executable."""
import ipaddress
import sys
from pathlib import Path

networks = tuple(map(ipaddress.ip_network, (
    "162.159.198.0/24", "162.159.199.0/24", "2606:4700:103::/48",
)))
addresses = set()
counts = {4: 0, 6: 0}
for line_no, raw in enumerate(Path(sys.argv[1]).read_text().splitlines(), 1):
    line = raw.partition("#")[0].strip()
    if not line:
        continue
    address = ipaddress.ip_address(line)
    if address in addresses or not any(address in network for network in networks):
        raise SystemExit(f"duplicate or outside the consumer candidate ranges on line {line_no}")
    addresses.add(address)
    counts[address.version] += 1
if not all(counts.values()):
    raise SystemExit("expected both IP families")
print(f"Validated candidate bank: IPv4={counts[4]} IPv6={counts[6]} unique={len(addresses)}")
