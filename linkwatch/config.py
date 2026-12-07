import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path

LAN_NETWORKS = tuple(ipaddress.ip_network(net) for net in
                     ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


@dataclass(frozen=True)
class Endpoint:
    ip: str
    host: str


@dataclass(frozen=True)
class Isolation:
    namespace: str
    interface: str
    address: str
    interface_mac: str
    router_mac: str


@dataclass(frozen=True)
class Config:
    router: str = "192.168.1.254"
    ping_ips: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
    dns_ips: tuple[str, ...] = ("1.1.1.1", "8.8.8.8")
    https: tuple[Endpoint, ...] = (
        Endpoint("1.1.1.1", "cloudflare-dns.com"),
        Endpoint("8.8.8.8", "dns.google"),
    )
    dry_run: bool = True
    auto_reboot: bool = False
    isolation: Isolation | None = None


def ipv4(value: str) -> ipaddress.IPv4Address:
    if not isinstance(value, str):
        raise ValueError("IPv4 addresses must be strings")
    return ipaddress.IPv4Address(value)


def load(path: Path) -> Config:
    with path.open(encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, dict) or data.keys() - Config.__dataclass_fields__.keys():
        raise ValueError("invalid configuration keys")
    for name in ("dry_run", "auto_reboot"):
        if name in data and type(data[name]) is not bool:
            raise ValueError(f"{name} must be a boolean")
    if "https" in data:
        data["https"] = tuple(Endpoint(**entry) for entry in data["https"])
    for name in ("ping_ips", "dns_ips"):
        if name in data:
            if not isinstance(data[name], list):
                raise ValueError(f"{name} must be an array")
            data[name] = tuple(data[name])
    if data.get("isolation") is not None:
        data["isolation"] = Isolation(**data["isolation"])
    config = Config(**data)
    router = ipv4(config.router)
    if not any(router in net for net in LAN_NETWORKS):
        raise ValueError("router must use an RFC1918 IPv4 address")
    for targets, minimum in ((config.ping_ips, 3), (config.dns_ips, 2),
                             (tuple(endpoint.ip for endpoint in config.https), 2)):
        if not minimum <= len(targets) <= 8 or len(set(targets)) != len(targets):
            raise ValueError("insufficient distinct targets or too many targets")
        for ip in targets:
            address = ipv4(ip)
            if not address.is_global or address.is_multicast:
                raise ValueError("probe targets must use public unicast IPv4 addresses")
    hosts = {endpoint.host for endpoint in config.https}
    if (len(hosts) != len(config.https) or
            any(not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host) for host in hosts)):
        raise ValueError("HTTPS endpoints must have distinct DNS names")
    if config.isolation:
        isolation = config.isolation
        address = ipv4(isolation.address)
        if (not any(router in net and address in net for net in LAN_NETWORKS) or address == router or
                not re.fullmatch(r"/run/netns/[a-zA-Z0-9_-]+", isolation.namespace) or
                isolation.interface == "lo" or
                not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", isolation.interface)):
            raise ValueError("invalid network namespace, interface or address")
        for mac in (isolation.interface_mac, isolation.router_mac):
            if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                raise ValueError("MAC addresses must use lowercase colon notation")
    return config
