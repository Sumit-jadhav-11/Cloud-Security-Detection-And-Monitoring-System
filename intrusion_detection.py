import argparse
import random
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Deque, Dict, Iterable, List, Optional, Tuple

import pandas as pd


@dataclass
class Alert:
    timestamp: datetime
    ip: str
    category: str  # e.g. "FailedLogin", "DoS-Rate", "DoS-SYN", "DoS-ICMP"
    count: int
    window_seconds: int
    threshold: int
    details: str
    recommendation: str


def print_banner() -> None:
    print("\n[SECURITY] CLOUD SECURITY MONITORING SYSTEM")
    print("=" * 40)


def load_logs(csv_path: Optional[str]) -> pd.DataFrame:
    """
    Load logs from CSV if provided; else return a small demo dataset.

    Expected columns (case-insensitive, flexible):
      - timestamp (ISO or parseable by pandas.to_datetime)
      - ip (source IP)
      - status (e.g., Success/Failed)
      - protocol (TCP/UDP/ICMP) [optional]
      - flag (e.g., SYN) [optional for TCP]
      - username [optional, used for brute force / credential stuffing]
      - dest_port [optional, used for port scan detection]
      - bytes_out [optional, used for data exfiltration heuristic]

    If columns are missing, reasonable defaults are filled.
    """
    if csv_path:
        path = Path(csv_path)
        if not path.exists():
            raise FileNotFoundError(f"Input CSV not found: {path}")
        df = pd.read_csv(path)
    else:
        # Fallback: simple demo similar to your original example
        df = pd.DataFrame(
            {
                "timestamp": [
                    datetime.now().isoformat(),
                    datetime.now().isoformat(),
                    datetime.now().isoformat(),
                    datetime.now().isoformat(),
                    datetime.now().isoformat(),
                ],
                "ip": ["192.168.1.1", "192.168.1.2", "192.168.1.1", "192.168.1.3", "192.168.1.1"],
                "status": ["Success", "Failed", "Failed", "Success", "Failed"],
                "protocol": ["TCP", "TCP", "TCP", "TCP", "TCP"],
                "flag": ["", "SYN", "", "", ""],
                "username": ["alice", "admin", "admin", "bob", "admin"],
                "dest_port": [443, 22, 22, 443, 22],
                "bytes_out": [512, 400, 400, 850, 420],
            }
        )
    # Normalize columns
    lower_cols = {c: c.lower() for c in df.columns}
    df = df.rename(columns=lower_cols)
    if "timestamp" not in df.columns:
        df["timestamp"] = datetime.now().isoformat()
    if "ip" not in df.columns:
        if "source_ip" in df.columns:
            df = df.rename(columns={"source_ip": "ip"})
        else:
            df["ip"] = "0.0.0.0"
    if "status" not in df.columns:
        df["status"] = "Unknown"
    if "protocol" not in df.columns:
        df["protocol"] = "TCP"
    if "flag" not in df.columns:
        df["flag"] = ""
    if "username" not in df.columns:
        df["username"] = "unknown"
    if "dest_port" not in df.columns:
        df["dest_port"] = 443
    if "bytes_out" not in df.columns:
        df["bytes_out"] = 0

    # Parse timestamps
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df["dest_port"] = pd.to_numeric(df["dest_port"], errors="coerce").fillna(0).astype(int)
    df["bytes_out"] = pd.to_numeric(df["bytes_out"], errors="coerce").fillna(0).astype(int)
    # Drop rows with unparseable timestamps
    df = df.dropna(subset=["timestamp"])
    return df.sort_values("timestamp").reset_index(drop=True)


def simulate_dos_logs(
    duration_seconds: int = 60,
    benign_rps: int = 5,
    attacker_rps: int = 200,
    attacker_ips: Optional[List[str]] = None,
) -> pd.DataFrame:
    """
    Generate synthetic traffic with:
      - DoS burst
      - brute force / credential stuffing attempts
      - port scan activity
      - simple data exfiltration burst
    """
    start = datetime.now()
    attacker_ips = attacker_ips or ["10.0.0.66"]
    records: List[Dict[str, str]] = []

    for sec in range(duration_seconds):
        t = start + timedelta(seconds=sec)
        # Benign users
        for _ in range(benign_rps):
            ip = f"192.168.1.{random.randint(2, 200)}"
            records.append(
                {
                    "timestamp": t.isoformat(),
                    "ip": ip,
                    "status": "Success" if random.random() > 0.1 else "Failed",
                    "protocol": random.choice(["TCP", "UDP", "ICMP"]),
                    "flag": "SYN" if random.random() < 0.05 else "",
                    "username": random.choice(["alice", "bob", "charlie"]),
                    "dest_port": random.choice([22, 53, 80, 443]),
                    "bytes_out": random.randint(200, 5000),
                }
            )
        # Attacker burst in the middle third
        if duration_seconds // 3 <= sec <= 2 * duration_seconds // 3:
            for _ in range(attacker_rps):
                ip = random.choice(attacker_ips)
                proto = random.choice(["TCP", "UDP", "ICMP"])
                flag = "SYN" if proto == "TCP" else ""
                records.append(
                    {
                        "timestamp": t.isoformat(),
                        "ip": ip,
                        "status": "Success",
                        "protocol": proto,
                        "flag": flag,
                        "username": random.choice(["alice", "bob", "charlie"]),
                        "dest_port": random.choice([80, 443]),
                        "bytes_out": random.randint(300, 1200),
                    }
                )
        # Brute force + credential stuffing actor
        if duration_seconds // 4 <= sec <= duration_seconds // 2:
            brute_ip = "10.0.0.77"
            for _ in range(40):
                records.append(
                    {
                        "timestamp": t.isoformat(),
                        "ip": brute_ip,
                        "status": "Failed",
                        "protocol": "TCP",
                        "flag": "",
                        "username": random.choice(
                            ["admin", "root", "test", "guest", "finance", "hr", "devops", "intern"]
                        ),
                        "dest_port": 22,
                        "bytes_out": random.randint(100, 600),
                    }
                )
        # Port scan actor
        if duration_seconds // 5 <= sec <= (duration_seconds // 5) + 10:
            scan_ip = "10.0.0.88"
            for port in random.sample(range(20, 400), 35):
                records.append(
                    {
                        "timestamp": t.isoformat(),
                        "ip": scan_ip,
                        "status": "Failed",
                        "protocol": "TCP",
                        "flag": "SYN",
                        "username": "scanner",
                        "dest_port": port,
                        "bytes_out": random.randint(60, 200),
                    }
                )
        # Data exfiltration actor
        if duration_seconds // 2 <= sec <= (duration_seconds // 2) + 8:
            exfil_ip = "10.0.0.99"
            for _ in range(25):
                records.append(
                    {
                        "timestamp": t.isoformat(),
                        "ip": exfil_ip,
                        "status": "Success",
                        "protocol": "TCP",
                        "flag": "",
                        "username": "service-account",
                        "dest_port": 443,
                        "bytes_out": random.randint(200_000, 500_000),
                    }
                )
    df = pd.DataFrame(records)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df.sort_values("timestamp").reset_index(drop=True)


def aggregate_failed_logins(df: pd.DataFrame, min_failures: int = 3) -> List[Alert]:
    failed = df[df["status"].str.lower() == "failed"]
    counts = failed.groupby("ip").size()
    alerts: List[Alert] = []
    for ip, count in counts.items():
        if count >= min_failures:
            last_time: datetime = failed[failed["ip"] == ip]["timestamp"].max()
            alerts.append(
                Alert(
                    timestamp=last_time,
                    ip=ip,
                    category="FailedLogin",
                    count=int(count),
                    window_seconds=0,
                    threshold=min_failures,
                    details=f"{count} failed login attempts observed",
                    recommendation="Investigate credentials, enable MFA, and consider temporary IP block.",
                )
            )
    return alerts


def sliding_window_rate_alerts(
    df: pd.DataFrame,
    window_seconds: int,
    rate_threshold: int,
    syn_threshold: int,
    icmp_threshold: int,
) -> List[Alert]:
    """
    Produce alerts when per-IP event count within the last `window_seconds`
    exceeds thresholds for:
      - any protocol (rate_threshold)
      - TCP SYN specifically (syn_threshold)
      - ICMP specifically (icmp_threshold)
    """
    by_ip: Dict[str, Deque[Tuple[datetime, str, str]]] = defaultdict(deque)
    alerts: List[Alert] = []
    window = timedelta(seconds=window_seconds)

    for _, row in df.iterrows():
        ts: datetime = row["timestamp"]
        ip: str = row["ip"]
        proto: str = str(row.get("protocol", "TCP")).upper()
        flag: str = str(row.get("flag", "")).upper()

        dq = by_ip[ip]
        dq.append((ts, proto, flag))
        # Evict old
        while dq and (ts - dq[0][0]) > window:
            dq.popleft()

        # Counts
        total_count = len(dq)
        syn_count = sum(1 for _, p, f in dq if p == "TCP" and f == "SYN")
        icmp_count = sum(1 for _, p, _ in dq if p == "ICMP")

        def add_alert(category: str, count: int, threshold: int, details: str, recommendation: str) -> None:
            alerts.append(
                Alert(
                    timestamp=ts,
                    ip=ip,
                    category=category,
                    count=count,
                    window_seconds=window_seconds,
                    threshold=threshold,
                    details=details,
                    recommendation=recommendation,
                )
            )

        if total_count >= rate_threshold:
            add_alert(
                "DoS-Rate",
                total_count,
                rate_threshold,
                f"{total_count} events in {window_seconds}s window",
                "Rate-limit this IP on the edge/load balancer; enable WAF rules.",
            )
        if syn_count >= syn_threshold:
            add_alert(
                "DoS-SYN",
                syn_count,
                syn_threshold,
                f"{syn_count} TCP SYNs in {window_seconds}s window",
                "Enable SYN cookies/Proxy; throttle half-open connections; add firewall rule for IP.",
            )
        if icmp_count >= icmp_threshold:
            add_alert(
                "DoS-ICMP",
                icmp_count,
                icmp_threshold,
                f"{icmp_count} ICMP packets in {window_seconds}s window",
                "Rate-limit ICMP; restrict to internal monitoring sources if possible.",
            )
    return alerts


def detect_bruteforce_and_credential_stuffing(
    df: pd.DataFrame,
    window_seconds: int,
    failed_threshold: int,
    username_threshold: int,
) -> List[Alert]:
    """
    Detect:
      - Brute force: many failed logins from one IP in window.
      - Credential stuffing: many distinct usernames targeted by one IP in window.
    """
    failed_windows: Dict[str, Deque[Tuple[datetime, str]]] = defaultdict(deque)
    alerts: List[Alert] = []
    window = timedelta(seconds=window_seconds)

    for _, row in df.iterrows():
        ts: datetime = row["timestamp"]
        ip: str = row["ip"]
        status = str(row.get("status", "")).lower()
        username = str(row.get("username", "unknown"))

        if status != "failed":
            continue

        dq = failed_windows[ip]
        dq.append((ts, username))
        while dq and (ts - dq[0][0]) > window:
            dq.popleft()

        failed_count = len(dq)
        usernames = {u for _, u in dq}

        if failed_count >= failed_threshold:
            alerts.append(
                Alert(
                    timestamp=ts,
                    ip=ip,
                    category="BruteForce",
                    count=failed_count,
                    window_seconds=window_seconds,
                    threshold=failed_threshold,
                    details=f"{failed_count} failed logins in {window_seconds}s window",
                    recommendation="Temporarily block IP and enforce account lockout/MFA.",
                )
            )
        if len(usernames) >= username_threshold:
            alerts.append(
                Alert(
                    timestamp=ts,
                    ip=ip,
                    category="CredentialStuffing",
                    count=len(usernames),
                    window_seconds=window_seconds,
                    threshold=username_threshold,
                    details=f"{len(usernames)} distinct usernames targeted in {window_seconds}s",
                    recommendation="Enable bot protection, CAPTCHA, and adaptive authentication.",
                )
            )
    return alerts


def detect_port_scan(df: pd.DataFrame, window_seconds: int, unique_port_threshold: int) -> List[Alert]:
    """
    Detect likely scan when one IP touches many unique destination ports in a short window.
    """
    by_ip: Dict[str, Deque[Tuple[datetime, int]]] = defaultdict(deque)
    alerts: List[Alert] = []
    window = timedelta(seconds=window_seconds)

    for _, row in df.iterrows():
        ts: datetime = row["timestamp"]
        ip: str = row["ip"]
        port = int(row.get("dest_port", 0))

        dq = by_ip[ip]
        dq.append((ts, port))
        while dq and (ts - dq[0][0]) > window:
            dq.popleft()

        unique_ports = {p for _, p in dq if p > 0}
        if len(unique_ports) >= unique_port_threshold:
            alerts.append(
                Alert(
                    timestamp=ts,
                    ip=ip,
                    category="PortScan",
                    count=len(unique_ports),
                    window_seconds=window_seconds,
                    threshold=unique_port_threshold,
                    details=f"{len(unique_ports)} unique destination ports probed in {window_seconds}s",
                    recommendation="Block/scoped deny IP and enable IDS signature for reconnaissance.",
                )
            )
    return alerts


def detect_data_exfiltration(df: pd.DataFrame, window_seconds: int, bytes_threshold: int) -> List[Alert]:
    """
    Basic heuristic: unusual outbound byte volume per IP in short window.
    """
    by_ip: Dict[str, Deque[Tuple[datetime, int]]] = defaultdict(deque)
    alerts: List[Alert] = []
    window = timedelta(seconds=window_seconds)

    for _, row in df.iterrows():
        ts: datetime = row["timestamp"]
        ip: str = row["ip"]
        b = int(row.get("bytes_out", 0))
        dq = by_ip[ip]
        dq.append((ts, b))
        while dq and (ts - dq[0][0]) > window:
            dq.popleft()

        total_bytes = sum(x for _, x in dq)
        if total_bytes >= bytes_threshold:
            alerts.append(
                Alert(
                    timestamp=ts,
                    ip=ip,
                    category="DataExfiltration",
                    count=total_bytes,
                    window_seconds=window_seconds,
                    threshold=bytes_threshold,
                    details=f"{total_bytes} outbound bytes in {window_seconds}s",
                    recommendation="Quarantine endpoint/workload and inspect outbound destinations immediately.",
                )
            )
    return alerts


def write_alerts_csv(alerts: List[Alert], output_path: str) -> None:
    if not alerts:
        return
    rows = [
        {
            "timestamp": a.timestamp.isoformat(),
            "ip": a.ip,
            "category": a.category,
            "count": a.count,
            "window_seconds": a.window_seconds,
            "threshold": a.threshold,
            "details": a.details,
            "recommendation": a.recommendation,
        }
        for a in alerts
    ]
    out_df = pd.DataFrame(rows)
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    out_df.to_csv(output_path, index=False)


def display_alerts(alerts: List[Alert]) -> None:
    if not alerts:
        print("[OK] No suspicious activity detected")
        return

    print("[ALERT] ALERTS DETECTED\n")
    # Group by IP to make console output skimmable
    by_ip: Dict[str, List[Alert]] = defaultdict(list)
    for a in alerts:
        by_ip[a.ip].append(a)

    for ip, items in by_ip.items():
        total = len(items)
        # Choose the latest timestamp for display
        latest_ts = max(i.timestamp for i in items)
        print(f"[WARN] IP Address: {ip}")
        print(f"   Alerts: {total} (latest at {latest_ts.isoformat()})")
        for i in items:
            w = f" within {i.window_seconds}s" if i.window_seconds else ""
            print(f"   - {i.category}: {i.details}{w} [threshold={i.threshold}]")
            print(f"     -> {i.recommendation}")
        print()


def recommend_blocklist(alerts: List[Alert], min_alerts_per_ip: int = 2) -> List[str]:
    """
    Simple heuristic: suggest IPs that triggered at least `min_alerts_per_ip` alerts.
    """
    counter: Dict[str, int] = defaultdict(int)
    for a in alerts:
        counter[a.ip] += 1
    suspects = [ip for ip, n in counter.items() if n >= min_alerts_per_ip]
    return sorted(suspects)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Cloud Security Monitoring with DoS detection")
    parser.add_argument("--input", type=str, default="", help="Path to input logs CSV")
    parser.add_argument("--output", type=str, default="output/alerts.csv", help="Where to write alerts CSV")
    parser.add_argument("--window-seconds", type=int, default=10, help="Sliding window size for DoS detection")
    parser.add_argument("--rate-threshold", type=int, default=120, help="Events per IP per window to flag DoS")
    parser.add_argument("--syn-threshold", type=int, default=80, help="TCP SYNs per IP per window to flag SYN flood")
    parser.add_argument("--icmp-threshold", type=int, default=60, help="ICMP packets per IP per window to flag ICMP flood")
    parser.add_argument("--min-failed-logins", type=int, default=3, help="Min failed logins per IP to alert")
    parser.add_argument("--bruteforce-threshold", type=int, default=25, help="Failed logins per IP per window")
    parser.add_argument(
        "--credential-user-threshold",
        type=int,
        default=6,
        help="Distinct usernames targeted by one IP per window",
    )
    parser.add_argument("--portscan-threshold", type=int, default=30, help="Unique destination ports per IP per window")
    parser.add_argument(
        "--exfil-bytes-threshold",
        type=int,
        default=2_000_000,
        help="Outbound bytes per IP per window to flag possible exfiltration",
    )
    parser.add_argument("--simulate", action="store_true", help="Ignore --input and generate synthetic DoS traffic")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    print_banner()

    if args.simulate:
        df = simulate_dos_logs()
    else:
        csv = args.input if args.input else None
        df = load_logs(csv)

    failed_login_alerts = aggregate_failed_logins(df, min_failures=args.min_failed_logins)
    dos_alerts = sliding_window_rate_alerts(
        df,
        window_seconds=args.window_seconds,
        rate_threshold=args.rate_threshold,
        syn_threshold=args.syn_threshold,
        icmp_threshold=args.icmp_threshold,
    )
    brute_alerts = detect_bruteforce_and_credential_stuffing(
        df,
        window_seconds=args.window_seconds,
        failed_threshold=args.bruteforce_threshold,
        username_threshold=args.credential_user_threshold,
    )
    port_scan_alerts = detect_port_scan(
        df,
        window_seconds=args.window_seconds,
        unique_port_threshold=args.portscan_threshold,
    )
    exfil_alerts = detect_data_exfiltration(
        df,
        window_seconds=args.window_seconds,
        bytes_threshold=args.exfil_bytes_threshold,
    )
    alerts = failed_login_alerts + dos_alerts + brute_alerts + port_scan_alerts + exfil_alerts

    display_alerts(alerts)
    write_alerts_csv(alerts, args.output)

    suspects = recommend_blocklist(alerts)
    if suspects:
        print("=" * 40)
        print("Suggested temporary blocklist (high-signal IPs):")
        for ip in suspects:
            print(f" - {ip}")

    print("=" * 40)
    print("[DONE] Monitoring Completed")


if __name__ == "__main__":
    main()