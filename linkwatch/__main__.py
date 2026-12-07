import argparse
import json
import logging
import signal
import sqlite3
import sys
import time
from pathlib import Path

from .config import load
from .monitor import INTERVAL, Monitor, clock
from .probes import Probes
from .storage import Store, read_records


def serve(config_path: Path, state: Path):
    from .linux import LinuxNetwork, service_lock

    config = load(config_path)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    stopping = False
    manual = False
    # Signal handlers only change flags. The main loop serializes all checks.
    def stop(_signal, _frame):
        nonlocal stopping
        stopping = True

    def diagnose(_signal, _frame):
        nonlocal manual
        manual = True

    def diagnose_done():
        nonlocal manual
        manual = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGUSR1, diagnose)
    with service_lock(state / "service.lock"):
        store = Store(state / "history.sqlite3")
        try:
            network = LinuxNetwork(config)
            try:
                monitor = Monitor(config, network, Probes(config), store)
                run_loop(monitor, lambda: stopping, lambda: manual, diagnose_done)
            finally:
                network.close()
        finally:
            store.close()

def run_loop(monitor: Monitor, stopping, manual, clear_manual):
    next_regular = clock()
    while not stopping():
        now = clock()
        confirmation = monitor.outage.confirmation
        if now >= next_regular:
            monitor.sample(stopping=stopping)
            next_regular += INTERVAL
            if next_regular <= clock():
                next_regular = clock() + INTERVAL
        elif confirmation is not None and now >= confirmation:
            monitor.sample(stopping=stopping)
        elif manual():
            clear_manual()
            monitor.sample(manual=True)
        else:
            due = min(next_regular, confirmation if confirmation is not None else next_regular)
            time.sleep(max(0, min(due - now, 0.25)))


def main() -> int:
    parser = argparse.ArgumentParser(prog="linkwatch")
    parser.add_argument("--config", type=Path, default=Path("/etc/linkwatch/config.json"))
    parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/linkwatch"))
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("serve")
    subcommands.add_parser("latest")
    history = subcommands.add_parser("history")
    history.add_argument("--limit", type=int, default=20)
    subcommands.add_parser("check-config")
    args = parser.parse_args()
    if args.command == "history" and not 1 <= args.limit <= 10000:
        parser.error("--limit must be between 1 and 10000")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        if args.command == "serve":
            if sys.platform != "linux":
                raise RuntimeError("the monitoring backend requires Linux")
            serve(args.config, args.state_dir)
        elif args.command == "check-config":
            load(args.config)
            print("Configuration valid")
        else:
            records = read_records(args.state_dir / "history.sqlite3", args.command == "latest",
                                   getattr(args, "limit", 1))
            print(json.dumps(records, indent=2))
    except (OSError, sqlite3.Error, RuntimeError, TypeError, ValueError) as error:
        logging.error("%s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
