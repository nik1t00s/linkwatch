import json
import re
import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from .config import Config
from .probes import run

# RTNLGRP_LINK, IPv4/IPv6 IFADDR, ROUTE and RULE from linux/rtnetlink.h.
ROUTE_GROUPS = sum(1 << (group - 1) for group in (1, 5, 7, 8, 9, 11, 19))
STANDARD_RULES = {"local": 0, "main": 32766, "default": 32767}
VOLATILE_FIELDS = {"valid_life_time", "preferred_life_time", "expires"}


@contextmanager
def service_lock(path: Path):
    import fcntl

    with path.open("a") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError("another monitor owns this state directory") from error
        yield


def stable(output):
    if isinstance(output, dict):
        return {key: stable(value) for key, value in output.items() if key not in VOLATILE_FIELDS}
    if isinstance(output, list):
        return [stable(value) for value in output]
    return output


def ip_json(*arguments: str) -> list | dict:
    code, out, error = run("ip", "-j", *arguments, timeout=3)
    if code:
        return {"error": error, "exit": code}
    try:
        value = json.loads(out)
    except ValueError:
        return {"error": "invalid ip JSON"}
    return stable(value) if isinstance(value, list) else {"error": "unexpected ip JSON"}


class LinuxNetwork:
    def __init__(self, config: Config):
        self.config = config
        groups = ROUTE_GROUPS | (1 << 31)  # RTNLGRP_NEXTHOP
        if config.isolation:
            groups |= 1 << 2  # RTNLGRP_NEIGH, for changes to the pinned gateway
        self.listener = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 * 1024)
        self.listener.bind((0, groups))
        self.listener.setblocking(False)

    def close(self):
        self.listener.close()

    def changes(self) -> bool:
        changed = False
        for _ in range(1024):
            try:
                data, _, flags, _ = self.listener.recvmsg(65536)
            except BlockingIOError:
                return changed
            except OSError:
                # Includes ENOBUFS. The lost messages invalidate this sample.
                return True
            if flags & socket.MSG_TRUNC or len(data) < 16:
                return True
            message_type = struct.unpack_from("=H", data, 4)[0]
            if message_type != 1:  # NLMSG_NOOP
                changed = True
        return True

    def snapshot(self) -> dict:
        config = self.config
        ports = {(config.router, "tcp", 80), (config.router, "icmp", 0)}
        ports.update((ip, "icmp", 0) for ip in config.ping_ips)
        ports.update((ip, "udp", 53) for ip in config.dns_ips)
        ports.update((entry.ip, "tcp", 443) for entry in config.https)
        commands = {
            "links": ("-d", "link", "show"),
            "addresses": ("-4", "address", "show"),
            "addresses6": ("-6", "address", "show"),
            "routes": ("-4", "route", "show", "table", "all"),
            "routes6": ("-6", "route", "show", "table", "all"),
            "rules": ("-4", "rule", "show"),
            "rules6": ("-6", "rule", "show"),
            "nexthops": ("nexthop", "show"),
        }
        with ThreadPoolExecutor(max_workers=16) as pool:
            snapshots = {name: pool.submit(ip_json, *cmd) for name, cmd in commands.items()}
            lookups = {}
            for ip, protocol, port in sorted(ports):
                arguments = ("-4", "route", "get", ip, "ipproto", protocol)
                if port:
                    arguments += ("dport", str(port))
                lookups[f"{ip}/{protocol}/{port}"] = pool.submit(ip_json, *arguments)
            result = {name: job.result() for name, job in snapshots.items()}
            result["lookups"] = {key: job.result() for key, job in lookups.items()}
        if config.isolation:
            result["isolation"] = self.isolation_details()
            result["neighbor"] = ip_json("-4", "neigh", "show", "to", config.router,
                                         "dev", config.isolation.interface)
        return result

    def isolation_details(self) -> dict:
        isolation = self.config.isolation
        code, out, _ = run("ethtool", "-i", isolation.interface, timeout=3)
        driver = re.search(r"^driver: (\S+)$", out, re.M)
        bus = re.search(r"^bus-info: (\S+)$", out, re.M)
        try:
            current = Path("/proc/self/ns/net").stat()
            expected = Path(isolation.namespace).stat()
            host = Path("/run/netns/linkwatch-host").stat()
            current_id = (current.st_dev, current.st_ino)
            same_namespace = (current_id == (expected.st_dev, expected.st_ino) and
                              current_id != (host.st_dev, host.st_ino))
        except OSError:
            same_namespace = False
        return {"namespace_matches": same_namespace, "driver": driver[1] if driver else "",
                "bus": bus[1] if code == 0 and bus else ""}

    def direct(self, snapshot: dict) -> tuple[bool, str]:
        config = self.config
        isolation = config.isolation
        if isolation is None:
            return False, "host network namespace"
        details = snapshot["isolation"]
        if not details["namespace_matches"]:
            return False, "process is outside the configured namespace"
        if not details["driver"] or not re.fullmatch(
                r"(?:[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]|usb-[a-zA-Z0-9:_.-]+)",
                details["bus"]):
            return False, "physical PCI/USB Ethernet interface not verified"
        links = snapshot["links"]
        if not isinstance(links, list) or {link.get("ifname") for link in links} != {
                "lo", isolation.interface} or len(links) != 2:
            return False, "unexpected interfaces in namespace"
        link = next(link for link in links if link["ifname"] == isolation.interface)
        if (link.get("link_type") != "ether" or link.get("linkinfo") or link.get("master") or
                link.get("xdp") or
                link.get("address") != isolation.interface_mac or
                not {"UP", "LOWER_UP"}.issubset(link.get("flags", ()))):
            return False, "Ethernet link does not match the configured uplink"
        for field in ("addresses", "addresses6", "routes", "routes6", "rules", "rules6"):
            if not isinstance(snapshot[field], list):
                return False, f"could not inspect {field}"
        if any(route.get("dst") in ("default", "::/0") and
               route.get("type", "unicast") == "unicast" for route in snapshot["routes6"]):
            return False, "IPv6 default route present; outage scope not verified"
        if snapshot["nexthops"] != []:
            return False, "could not exclude custom nexthop objects"
        rules = snapshot["rules"]
        if (len(rules) != 3 or {rule.get("table") for rule in rules} != STANDARD_RULES.keys() or
                any(rule.keys() - {"priority", "src", "table", "protocol"} or
                    rule.get("src") != "all" or
                    rule.get("priority", 0) != STANDARD_RULES.get(rule.get("table"))
                    for rule in rules)):
            return False, "nonstandard IPv4 policy routing rules"
        neighbor = snapshot["neighbor"]
        if (not isinstance(neighbor, list) or len(neighbor) != 1 or
                neighbor[0].get("lladdr") != isolation.router_mac or
                "PERMANENT" not in neighbor[0].get("state", ())):
            return False, "pinned gateway MAC is missing or different"
        for name, entries in snapshot["lookups"].items():
            if not isinstance(entries, list) or len(entries) != 1:
                return False, f"no unambiguous route for {name}"
            entry = entries[0]
            expected_gateway = None if name.split("/")[0] == config.router else config.router
            if (entry.get("dev") != isolation.interface or entry.get("prefsrc") != isolation.address or
                    entry.get("gateway") != expected_gateway or entry.get("encap") or entry.get("via") or
                    entry.get("nhid") or entry.get("type", "unicast") != "unicast"):
                return False, f"route does not match the direct uplink for {name}"
        return True, "isolated Ethernet routes verified"
