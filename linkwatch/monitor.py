import logging
import time
from dataclasses import dataclass
from typing import Protocol

from .config import Config
from .router import RouterRebooter
from .storage import Store

INTERVAL = 30
STABILIZE = 60
OUTAGE_DURATION = 60
CONFIRM_DELAY = 10
RECOVERY_TIMEOUT = 300
REBOOT_COOLDOWN = 24 * 60 * 60
LOGGER = logging.getLogger("linkwatch")


def clock() -> float:
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


class Network(Protocol):
    def changes(self) -> bool: ...
    def snapshot(self) -> dict: ...
    def direct(self, snapshot: dict) -> tuple[bool, str]: ...


class ProbeSource(Protocol):
    def collect(self) -> dict: ...


def condition(checks: dict) -> str:
    icmp = list(checks["icmp"].values())
    https = list(checks["https"].values())
    dns = list(checks["dns"].values())
    if checks["router_tcp"]["status"] != "connected":
        return "router_unreachable"
    if (checks["router_icmp"]["status"] == "measured" and
            all(result["status"] == "measured" for result in icmp) and
            sum(result["loss"] > 0.5 for result in icmp) >= 2 and
            all(result["status"] == "connect_failed" for result in https)):
        return "outage"
    if any(result["status"] == "ok" for result in https):
        if not all(result["status"] == "ok" for result in https + dns):
            return "degraded"
        if any(result["status"] != "measured" or result["loss"] > 0 for result in icmp):
            return "degraded"
        return "healthy"
    return "inconclusive"


@dataclass
class Outage:
    since: float | None = None
    last: float | None = None
    confirmation: float | None = None
    reported: bool = False

    def update(self, now: float, state: str, stable: bool) -> str | None:
        if not stable or state != "outage" or (
                self.last is not None and now - self.last > INTERVAL + 15):
            self.since = self.last = self.confirmation = None
            if stable and state in ("healthy", "degraded"):
                self.reported = False
            if not stable or state != "outage":
                return None
        self.last = now
        if self.reported:
            return None
        if self.since is None:
            self.since = now
        if now - self.since < OUTAGE_DURATION:
            return None
        if self.confirmation is None:
            self.confirmation = now + CONFIRM_DELAY
            return "confirm"
        if now >= self.confirmation:
            self.confirmation = None
            self.reported = True
            return "confirmed"
        return None


class Monitor:
    def __init__(self, config: Config, network: Network, probes: ProbeSource, store: Store,
                 rebooter: RouterRebooter | None = None):
        self.config = config
        self.network = network
        self.probes = probes
        self.store = store
        self.rebooter = rebooter
        self.last_snapshot = None
        self.stable_after = float("inf")
        self.outage = Outage()
        self.last_condition = None
        self.recovery_samples = 0
        self.last_recovery_sample = None

    def event(self, kind: str, detail: dict):
        self.store.event(kind, detail)
        LOGGER.info("%s condition=%s path=%s reason=%s", kind, detail.get("condition"),
                    detail.get("direct"), detail.get("reason"))

    def sample(self, manual: bool = False, stopping=lambda: False):
        changed = self.network.changes()
        before = self.network.snapshot()
        checks = self.probes.collect()
        after = self.network.snapshot()
        during_checks = self.network.changes()
        now = clock()
        transition = changed or during_checks or before != after or before != self.last_snapshot
        self.last_snapshot = after
        if transition:
            self.stable_after = now + STABILIZE
            self.recovery_samples = 0
            self.outage.update(now, "", False)
        stable = now >= self.stable_after
        direct, reason = self.network.direct(after)
        state = condition(checks)
        detail = {"condition": state, "direct": direct and not transition, "reason": reason,
                  "stable": stable, "checks": checks, "network": after}
        if transition:
            detail["network_before"] = before
            self.event("network_changed", detail)
        self.store.sample(detail)
        LOGGER.info("sample condition=%s direct=%s stable=%s icmp_loss=%s dns=%s https=%s",
                    state, detail["direct"], stable,
                    [value.get("loss") for value in checks["icmp"].values()],
                    [value["status"] for value in checks["dns"].values()],
                    [value["status"] for value in checks["https"].values()])
        if manual:
            if state != "outage":
                self.outage.update(now, state, stable)
            self.event("manual_diagnostic", detail)
            return
        if state != self.last_condition:
            self.event("condition_changed", {**detail, "previous": self.last_condition})
            self.last_condition = state
        if not self.recovery(now, state, stable and direct, detail):
            decision = self.outage.update(now, state, stable)
            if decision == "confirm":
                self.event("confirmation_scheduled", detail)
            elif decision == "confirmed" and not stopping():
                self.decide(detail, stopping)

    def recovery(self, now: float, state: str, eligible: bool, detail: dict) -> bool:
        previous = self.store.last_reboot()
        if previous is None or previous[2] == "recovered":
            return False
        attempt, started, status = previous
        # Strong recovery evidence even when one resolver or ICMP endpoint is flaky.
        web_ok = all(result["status"] == "ok" for result in detail["checks"]["https"].values())
        dns_ok = any(result["status"] == "ok" for result in detail["checks"]["dns"].values())
        recovered = eligible and state in ("healthy", "degraded") and web_ok and dns_ok
        consecutive = (self.last_recovery_sample is not None and
                       now - self.last_recovery_sample <= INTERVAL + 15)
        self.recovery_samples = (self.recovery_samples if consecutive else 0) + 1 if recovered else 0
        self.last_recovery_sample = now if recovered else None
        self.outage.update(now, "", False)
        if self.recovery_samples >= 3:
            self.store.reboot_result(attempt, "recovered", detail)
            LOGGER.info("verified internet recovery after attempt %s", attempt)
            self.outage = Outage()
        elif status == "pending" and not 0 <= time.time() - started < RECOVERY_TIMEOUT:
            self.store.reboot_result(attempt, "unresolved", detail)
            LOGGER.warning("attempt %s unresolved; further reboots inhibited", attempt)
        return True

    def decide(self, detail: dict, stopping):
        if not detail["direct"]:
            self.event("reboot_blocked", detail)
            return
        # Recheck immediately before recording any possible action.
        changed = self.network.changes()
        fresh = self.network.snapshot()
        still_direct, _ = self.network.direct(fresh)
        if self.network.changes() or changed or fresh != detail["network"] or not still_direct:
            self.stable_after = clock() + STABILIZE
            self.outage = Outage()
            self.event("reboot_blocked", {**detail, "reason": "route changed before decision",
                                         "network_recheck": fresh})
            return
        if self.config.dry_run:
            self.event("would_reboot", {**detail, "reason": "DRY_RUN"})
            return
        if not self.config.auto_reboot or self.rebooter is None:
            reason = "automatic reboot disabled" if not self.config.auto_reboot else (
                "no verified firmware adapter")
            self.event("reboot_blocked", {**detail, "reason": reason})
            return
        attempt = self.store.reserve_reboot(detail, REBOOT_COOLDOWN)
        if attempt is None:
            self.event("reboot_blocked", {**detail, "reason": "persistent reboot guard"})
            return
        if stopping() or self.network.changes():
            self.store.reboot_result(attempt, "unresolved", {
                **detail, "reason": "dispatch cancelled after reservation",
            })
            return
        try:
            self.rebooter.reboot()
        except Exception:
            # A failed response can occur after the router already got the request.
            self.event("reboot_dispatch_uncertain", {"attempt_id": attempt})
        else:
            self.event("reboot_request_returned", {"attempt_id": attempt})
