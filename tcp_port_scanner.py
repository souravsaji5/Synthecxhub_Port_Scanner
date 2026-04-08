#!/usr/bin/env python3
"""
TCP Port Scanner
Author: Sourav
Description: Multi-threaded TCP port scanner with logging support.
"""

import socket
import threading
import argparse
import logging
import datetime
import sys
from queue import Queue
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─── Logging Setup ────────────────────────────────────────────────────────────
log_filename = f"scan_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.log"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(log_filename),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger(__name__)

# ─── Port Scanner Core ────────────────────────────────────────────────────────

def scan_port(host: str, port: int, timeout: float = 1.0) -> dict:
    """
    Attempt a TCP connection to host:port.
    Returns a dict with port, status, and optional banner.
    """
    result = {"port": port, "status": "closed", "banner": None}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            conn = sock.connect_ex((host, port))
            if conn == 0:
                result["status"] = "open"
                # Try to grab banner
                try:
                    sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
                    result["banner"] = banner[:80] if banner else None
                except Exception:
                    result["banner"] = None
            else:
                result["status"] = "closed"
    except socket.timeout:
        result["status"] = "timeout"
    except socket.gaierror:
        result["status"] = "error"
        logger.error(f"Hostname could not be resolved: {host}")
    except OSError as e:
        result["status"] = "error"
        logger.error(f"OS error on port {port}: {e}")
    return result


def resolve_host(host: str) -> str:
    """Resolve hostname to IP. Raises SystemExit on failure."""
    try:
        ip = socket.gethostbyname(host)
        logger.info(f"Resolved {host} → {ip}")
        return ip
    except socket.gaierror:
        logger.error(f"Cannot resolve host: {host}")
        sys.exit(1)


def scan_range(host: str, port_start: int, port_end: int,
               timeout: float = 1.0, max_workers: int = 100) -> list:
    """
    Scan a range of ports on host using a thread pool.
    Returns list of result dicts, sorted by port number.
    """
    ports = list(range(port_start, port_end + 1))
    total = len(ports)
    results = []
    open_ports = []
    closed = 0
    timeouts = 0
    errors = 0
    done = 0
    lock = threading.Lock()

    print(f"\n{'─'*60}")
    print(f"  Target  : {host}")
    print(f"  Ports   : {port_start}–{port_end}  ({total} total)")
    print(f"  Threads : {max_workers}")
    print(f"  Timeout : {timeout}s per port")
    print(f"{'─'*60}\n")

    logger.info(f"Starting scan: {host} ports {port_start}-{port_end}")

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {executor.submit(scan_port, host, p, timeout): p for p in ports}
        for future in as_completed(future_map):
            res = future.result()
            port = res["port"]
            status = res["status"]

            with lock:
                done += 1
                results.append(res)
                if status == "open":
                    open_ports.append(port)
                    banner_str = f" ← {res['banner']}" if res["banner"] else ""
                    print(f"  \033[92m[OPEN]\033[0m   Port {port:>5}{banner_str}")
                    logger.info(f"OPEN    port {port}")
                elif status == "timeout":
                    timeouts += 1
                    logger.debug(f"TIMEOUT port {port}")
                elif status == "error":
                    errors += 1
                    logger.warning(f"ERROR   port {port}")
                else:
                    closed += 1
                    logger.debug(f"CLOSED  port {port}")

                # Progress bar
                pct = done / total
                bar = int(pct * 40)
                print(
                    f"\r  Progress: [{'█'*bar}{'░'*(40-bar)}] "
                    f"{pct*100:5.1f}%  ({done}/{total})",
                    end="", flush=True
                )

    print("\n")
    return sorted(results, key=lambda x: x["port"])


def print_summary(results: list, host: str, elapsed: float):
    """Print a clean summary table."""
    open_ports   = [r for r in results if r["status"] == "open"]
    closed_ports = [r for r in results if r["status"] == "closed"]
    timeouts     = [r for r in results if r["status"] == "timeout"]
    errors       = [r for r in results if r["status"] == "error"]

    print(f"{'═'*60}")
    print(f"  SCAN COMPLETE  —  {host}")
    print(f"{'═'*60}")
    print(f"  Open    : {len(open_ports)}")
    print(f"  Closed  : {len(closed_ports)}")
    print(f"  Timeout : {len(timeouts)}")
    print(f"  Errors  : {len(errors)}")
    print(f"  Time    : {elapsed:.2f}s")
    print(f"{'─'*60}")

    if open_ports:
        print(f"\n  Open Ports:")
        for r in open_ports:
            service = ""
            try:
                service = socket.getservbyport(r["port"])
            except OSError:
                service = "unknown"
            banner = f"  {r['banner'][:50]}" if r["banner"] else ""
            print(f"    {r['port']:>5}/tcp   {service:<15}{banner}")
    else:
        print("\n  No open ports found.")

    print(f"\n  Log saved → {log_filename}")
    print(f"{'═'*60}\n")

    logger.info(
        f"Scan finished: {len(open_ports)} open, {len(closed_ports)} closed, "
        f"{len(timeouts)} timeouts, {len(errors)} errors in {elapsed:.2f}s"
    )


# ─── CLI Entry Point ──────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="TCP Port Scanner — multi-threaded, with logging",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  python tcp_port_scanner.py scanme.nmap.org
  python tcp_port_scanner.py 192.168.1.1 -p 22
  python tcp_port_scanner.py example.com -p 1-1000
  python tcp_port_scanner.py example.com -p 80,443,8080 -t 2 -w 50
        """
    )
    parser.add_argument("host", nargs="?", default="scanme.nmap.org",
                        help="Target hostname or IP address (default: scanme.nmap.org)")
    parser.add_argument(
        "-p", "--ports", default="1-1024",
        help="Port(s) to scan. Options:\n"
             "  Single port    : -p 80\n"
             "  Range          : -p 1-1000\n"
             "  Comma list     : -p 22,80,443\n"
             "  Default        : 1-1024"
    )
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                        help="Timeout per port in seconds (default: 1.0)")
    parser.add_argument("-w", "--workers", type=int, default=100,
                        help="Max concurrent threads (default: 100)")
    return parser.parse_args()


def parse_ports(port_str: str) -> tuple[int, int, list]:
    """Parse port argument into (start, end, explicit_list)."""
    if "," in port_str:
        ports = [int(p.strip()) for p in port_str.split(",")]
        return min(ports), max(ports), ports
    elif "-" in port_str:
        start, end = port_str.split("-")
        return int(start), int(end), []
    else:
        p = int(port_str)
        return p, p, [p]


def interactive_input() -> argparse.Namespace:
    """Prompt user interactively for scan parameters."""
    print("\n" + "═"*60)
    print("        TCP PORT SCANNER — Interactive Mode")
    print("═"*60)

    host = input("\n  Enter target host (IP or hostname): ").strip()
    while not host:
        host = input("  Host cannot be empty. Enter target host: ").strip()

    print("\n  Port options:")
    print("    [1] Single port        e.g. 80")
    print("    [2] Range of ports     e.g. 1-1024")
    print("    [3] Specific ports     e.g. 22,80,443")
    print("    [4] Default (1-1024)")
    choice = input("\n  Choose port option [1-4] (default 4): ").strip() or "4"

    if choice == "1":
        ports = input("  Enter port number: ").strip()
    elif choice == "2":
        ports = input("  Enter port range (e.g. 1-1024): ").strip()
    elif choice == "3":
        ports = input("  Enter ports separated by commas (e.g. 22,80,443): ").strip()
    else:
        ports = "1-1024"

    timeout_str = input("\n  Timeout per port in seconds (default 1.0): ").strip()
    timeout = float(timeout_str) if timeout_str else 1.0

    workers_str = input("  Max concurrent threads (default 100): ").strip()
    workers = int(workers_str) if workers_str else 100

    print()
    return argparse.Namespace(host=host, ports=ports, timeout=timeout, workers=workers)


def main():
    # Use interactive mode if no CLI arguments are passed
    if len(sys.argv) == 1:
        args = interactive_input()
    else:
        args = parse_args()

    start_port, end_port, explicit_ports = parse_ports(args.ports)

    host = args.host.strip()
    ip = resolve_host(host)

    start_time = datetime.datetime.now()

    if explicit_ports and len(explicit_ports) < (end_port - start_port + 1):
        # Specific port list — scan only those
        results = []
        print(f"\n  Scanning {len(explicit_ports)} specific port(s) on {ip}...\n")
        logger.info(f"Scanning specific ports: {explicit_ports}")
        for p in explicit_ports:
            r = scan_port(ip, p, args.timeout)
            results.append(r)
            status_color = "\033[92m" if r["status"] == "open" else "\033[91m"
            print(f"  {status_color}[{r['status'].upper():^7}]\033[0m  Port {p}")
            logger.info(f"{r['status'].upper()} port {p}")
    else:
        results = scan_range(ip, start_port, end_port,
                             timeout=args.timeout, max_workers=args.workers)

    elapsed = (datetime.datetime.now() - start_time).total_seconds()
    print_summary(results, ip, elapsed)


if __name__ == "__main__":
    main()
