import base64
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

from .config import Config, Endpoint

ENV = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}
QUERY = base64.urlsafe_b64encode(
    bytes.fromhex("000001000001000000000000") + b"\x07example\x03com\x00\x00\x01\x00\x01"
).decode().rstrip("=")


def run(*args: str, timeout: float = 6) -> tuple[int, str, str]:
    try:
        result = subprocess.run(args, env=ENV, stdin=subprocess.DEVNULL, capture_output=True,
                                encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "", "command deadline exceeded"
    except OSError as error:
        return 125, "", error.strerror or type(error).__name__
    return result.returncode, result.stdout, result.stderr.strip()[:500]


def ping(ip: str, count: int) -> dict:
    code, out, error = run("ping", "-4", "-n", "-q", "-c", str(count), "-w", "5", ip)
    match = re.search(r"(\d+) packets transmitted, (\d+) received", out)
    if code not in (0, 1) or not match or error:
        return {"status": "error", "exit": code, "detail": error or out.strip()[:500]}
    sent, received = map(int, match.groups())
    if sent != count or not 0 <= received <= sent:
        return {"status": "incomplete", "sent": sent, "received": received}
    return {"status": "measured", "sent": sent, "received": received,
            "loss": (sent - received) / sent}


def local_http(ip: str) -> dict:
    try:
        with socket.create_connection((ip, 80), timeout=3):
            return {"status": "connected"}
    except OSError as error:
        return {"status": "failed", "detail": str(error)}


def dns(ip: str) -> dict:
    code, out, error = run("dig", "-r", "-4", f"@{ip}", "example.com.", "A",
                           "+time=2", "+tries=1", "+ignore", "+noedns")
    reply = re.search(r"status: ([A-Z]+),", out)
    answer = re.search(r"^example\.com\.\s+\d+\s+IN\s+A\s+(\S+)$", out, re.M)
    latency = re.search(r"Query time: (\d+) msec", out)
    if code == 0 and reply:
        return {"status": "ok" if reply[1] == "NOERROR" and answer else "dns_error",
                "rcode": reply[1], "answer": answer[1] if answer else None,
                "latency_ms": int(latency[1]) if latency else None}
    return {"status": "timeout" if "timed out" in out + error else "error",
            "exit": code, "detail": (error or out.strip())[:500]}


def https(endpoint: Endpoint) -> dict:
    code, out, error = run(
        "curl", "--disable", "--silent", "--show-error", "--noproxy", "*", "--ipv4",
        "--proto", "=https", "--http1.1", "--connect-timeout", "3", "--max-time", "5",
        "--resolve", f"{endpoint.host}:443:{endpoint.ip}",
        "--header", "Accept: application/dns-message", "--max-filesize", "65536",
        "--output", "/dev/null", "--write-out",
        "%{http_code} %{remote_ip} %{time_connect} %{time_appconnect} %{time_total}\n",
        f"https://{endpoint.host}/dns-query?dns={QUERY}",
    )
    match = re.fullmatch(r"(\d{3}) (\S*) ([\d.]+) ([\d.]+) ([\d.]+)", out.strip())
    if not match:
        return {"status": "error", "exit": code, "detail": error}
    http, remote, tcp, tls, total = match.groups()
    tcp, tls, total = map(float, (tcp, tls, total))
    status = "protocol_error"
    if code == 0 and remote == endpoint.ip and http == "200":
        status = "ok"
    elif remote in ("", endpoint.ip) and http == "000" and tcp == 0 and code in (7, 28):
        status = "connect_failed"
    return {"status": status, "exit": code, "detail": error, "http": int(http),
            "remote_ip": remote, "tcp_seconds": tcp, "tls_seconds": tls, "seconds": total}


class Probes:
    def __init__(self, config: Config):
        self.config = config

    def collect(self) -> dict:
        config = self.config
        with ThreadPoolExecutor(max_workers=26) as pool:
            router = pool.submit(ping, config.router, 2)
            router_tcp = pool.submit(local_http, config.router)
            pings = {ip: pool.submit(ping, ip, 4) for ip in config.ping_ips}
            resolvers = {ip: pool.submit(dns, ip) for ip in config.dns_ips}
            web = {entry.host: pool.submit(https, entry) for entry in config.https}
            return {"router_icmp": router.result(), "router_tcp": router_tcp.result(),
                    "icmp": {ip: job.result() for ip, job in pings.items()},
                    "dns": {ip: job.result() for ip, job in resolvers.items()},
                    "https": {host: job.result() for host, job in web.items()}}
