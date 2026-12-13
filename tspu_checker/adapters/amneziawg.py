"""Read AmneziaWG peer counters without requesting private or preshared keys."""

from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_network
import re
import subprocess

from ..model import Observation, label

INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
CONTAINER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


@dataclass(frozen=True)
class Peer:
    identity: str
    rx: int
    tx: int
    handshake: int


def peer_mapping(specs):
    mapping = {}
    for spec in specs:
        name, _, address = spec.partition("=")
        label(name, "profile")
        try:
            network = ip_network(address)
        except ValueError:
            raise ValueError("use --peer PROFILE=VPN_ADDRESS with a single host address") from None
        if network.num_addresses != 1 or name in mapping or network in mapping.values():
            raise ValueError("each --peer needs a unique profile and VPN host address")
        mapping[name] = network
    return mapping


def validate_source(interface, container):
    if not INTERFACE.fullmatch(interface) or (container and not CONTAINER.fullmatch(container)):
        raise ValueError("invalid AmneziaWG interface or container name")


def snapshot(interface, container, mapping):
    prefix = ["docker", "exec", container] if container else []

    def show(field):
        result = subprocess.run(
            [*prefix, "awg", "show", interface, field],
            check=True, capture_output=True, text=True, timeout=4,
        )
        return (line.split() for line in result.stdout.splitlines() if line.strip())

    wanted = set(mapping.values())
    identities = {}
    for key, *addresses in show("allowed-ips"):
        for address in addresses:
            if address == "(none)":
                continue
            network = ip_network(address.rstrip(","))
            if network in wanted:
                if network in identities:
                    raise ValueError("more than one AmneziaWG peer has a monitored address")
                identities[network] = key
    if not identities:
        return {}
    transfers = {key: (int(rx), int(tx)) for key, rx, tx in show("transfer")}
    handshakes = {key: int(when) for key, when in show("latest-handshakes")}
    peers = {}
    for name, address in mapping.items():
        key = identities.get(address)
        if key in transfers and key in handshakes:
            peers[name] = Peer(key, *transfers[key], handshakes[key])
    return peers


def windows(labels, before, after, start, end):
    for name, peer in after.items():
        reason, metrics = "peer_unavailable", {}
        if peer is not None:
            metrics["handshake_seen"] = int(peer.handshake > 0)
            if 0 < peer.handshake <= end.timestamp():
                metrics["handshake_age_ms"] = round((end.timestamp() - peer.handshake) * 1000)
            old = before.get(name)
            if old and old.identity == peer.identity and old.rx <= peer.rx and old.tx <= peer.tx:
                reason = "awg_counters"
                metrics.update(rx_bytes=peer.rx - old.rx, tx_bytes=peer.tx - old.tx)
            else:
                reason = "counter_discontinuity"
        yield Observation(
            labels, end, "telemetry", "awg_peer", "observed", reason, metrics,
            source="probe", profile=name, window_start=start,
        )


def sample(interface, container, mapping):
    peers = snapshot(interface, container, mapping)
    return datetime.now(timezone.utc), {name: peers.get(name) for name in mapping}
