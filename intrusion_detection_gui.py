import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from collections import Counter
from datetime import datetime, timedelta
from typing import List

import pandas as pd

from intrusion_detection import (
    Alert,
    aggregate_failed_logins,
    detect_bruteforce_and_credential_stuffing,
    detect_data_exfiltration,
    detect_port_scan,
    load_logs,
    recommend_blocklist,
    simulate_dos_logs,
    sliding_window_rate_alerts,
    write_alerts_csv,
)


class SecurityMonitorGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Cloud Security Monitor - GUI Demo")
        self.root.geometry("980x640")

        self.current_alerts: List[Alert] = []
        self.current_df: pd.DataFrame | None = None

        self._build_controls()
        self._build_dashboard()
        self._build_tables()
        self._build_logs()

    def _build_controls(self) -> None:
        frame = ttk.LabelFrame(self.root, text="Controls")
        frame.pack(fill="x", padx=10, pady=10)

        self.window_var = tk.IntVar(value=10)
        self.rate_var = tk.IntVar(value=120)
        self.syn_var = tk.IntVar(value=80)
        self.icmp_var = tk.IntVar(value=60)
        self.fail_var = tk.IntVar(value=3)
        self.bruteforce_var = tk.IntVar(value=25)
        self.cred_user_var = tk.IntVar(value=6)
        self.portscan_var = tk.IntVar(value=30)
        self.exfil_var = tk.IntVar(value=2_000_000)
        self.output_var = tk.StringVar(value="output/alerts_gui.csv")
        self.test_ip_var = tk.StringVar(value="10.10.10.10")
        self.status_var = tk.StringVar(value="Ready")

        ttk.Label(frame, text="Window (s)").grid(row=0, column=0, padx=6, pady=6, sticky="w")
        ttk.Entry(frame, width=8, textvariable=self.window_var).grid(row=0, column=1, padx=6, pady=6)

        ttk.Label(frame, text="Rate").grid(row=0, column=2, padx=6, pady=6, sticky="w")
        ttk.Entry(frame, width=8, textvariable=self.rate_var).grid(row=0, column=3, padx=6, pady=6)

        ttk.Label(frame, text="SYN").grid(row=0, column=4, padx=6, pady=6, sticky="w")
        ttk.Entry(frame, width=8, textvariable=self.syn_var).grid(row=0, column=5, padx=6, pady=6)

        ttk.Label(frame, text="ICMP").grid(row=0, column=6, padx=6, pady=6, sticky="w")
        ttk.Entry(frame, width=8, textvariable=self.icmp_var).grid(row=0, column=7, padx=6, pady=6)

        ttk.Label(frame, text="Min Failed Login").grid(row=0, column=8, padx=6, pady=6, sticky="w")
        ttk.Entry(frame, width=8, textvariable=self.fail_var).grid(row=0, column=9, padx=6, pady=6)

        ttk.Button(frame, text="Run Attack Simulation (Uses Test IP)", command=self.run_simulation).grid(
            row=1, column=0, columnspan=2, padx=6, pady=8, sticky="we"
        )
        ttk.Button(frame, text="Load CSV & Analyze", command=self.load_and_analyze).grid(
            row=1, column=2, columnspan=2, padx=6, pady=8, sticky="we"
        )
        ttk.Button(frame, text="Simulate Entered Test IP", command=self.simulate_test_ip).grid(
            row=1, column=4, columnspan=2, padx=6, pady=8, sticky="we"
        )
        ttk.Button(frame, text="Export Alerts CSV", command=self.export_alerts).grid(
            row=1, column=6, columnspan=2, padx=6, pady=8, sticky="we"
        )
        ttk.Entry(frame, textvariable=self.output_var).grid(row=1, column=8, columnspan=2, padx=6, pady=8, sticky="we")

        ttk.Label(frame, text="Brute").grid(row=2, column=0, padx=6, pady=6, sticky="w")
        ttk.Entry(frame, width=8, textvariable=self.bruteforce_var).grid(row=2, column=1, padx=6, pady=6)
        ttk.Label(frame, text="Cred Users").grid(row=2, column=2, padx=6, pady=6, sticky="w")
        ttk.Entry(frame, width=8, textvariable=self.cred_user_var).grid(row=2, column=3, padx=6, pady=6)
        ttk.Label(frame, text="PortScan").grid(row=2, column=4, padx=6, pady=6, sticky="w")
        ttk.Entry(frame, width=8, textvariable=self.portscan_var).grid(row=2, column=5, padx=6, pady=6)
        ttk.Label(frame, text="Exfil Bytes").grid(row=2, column=6, padx=6, pady=6, sticky="w")
        ttk.Entry(frame, width=12, textvariable=self.exfil_var).grid(row=2, column=7, padx=6, pady=6)
        ttk.Label(frame, text="Test IP").grid(row=2, column=8, padx=6, pady=6, sticky="w")
        ttk.Entry(frame, textvariable=self.test_ip_var).grid(row=2, column=9, padx=6, pady=6, sticky="we")

        ttk.Label(frame, textvariable=self.status_var).grid(row=3, column=0, columnspan=10, padx=6, pady=(0, 8), sticky="w")

        for c in range(10):
            frame.columnconfigure(c, weight=1)

    def _build_dashboard(self) -> None:
        dash = ttk.LabelFrame(self.root, text="Dashboard Summary")
        dash.pack(fill="x", padx=10, pady=(0, 10))

        self.total_alerts_var = tk.StringVar(value="Total Alerts: 0")
        self.blocked_ips_var = tk.StringVar(value="Blocked/Suspect IPs: 0")
        self.top_ip_var = tk.StringVar(value="Top Attacker IP: -")
        self.top_category_var = tk.StringVar(value="Top Attack Type: -")

        ttk.Label(dash, textvariable=self.total_alerts_var).grid(row=0, column=0, padx=8, pady=8, sticky="w")
        ttk.Label(dash, textvariable=self.blocked_ips_var).grid(row=0, column=1, padx=8, pady=8, sticky="w")
        ttk.Label(dash, textvariable=self.top_ip_var).grid(row=0, column=2, padx=8, pady=8, sticky="w")
        ttk.Label(dash, textvariable=self.top_category_var).grid(row=0, column=3, padx=8, pady=8, sticky="w")

        for c in range(4):
            dash.columnconfigure(c, weight=1)

    def _build_tables(self) -> None:
        content = ttk.Frame(self.root)
        content.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        left = ttk.LabelFrame(content, text="Detected / Suggested Blocked IPs")
        left.pack(side="left", fill="both", expand=False, padx=(0, 8))

        self.block_tree = ttk.Treeview(left, columns=("ip", "alerts"), show="headings", height=12)
        self.block_tree.heading("ip", text="IP Address")
        self.block_tree.heading("alerts", text="Alert Count")
        self.block_tree.column("ip", width=180)
        self.block_tree.column("alerts", width=90, anchor="center")
        self.block_tree.pack(fill="both", expand=True, padx=8, pady=8)

        right = ttk.LabelFrame(content, text="Alert Events")
        right.pack(side="left", fill="both", expand=True)

        cols = ("timestamp", "ip", "category", "count", "threshold")
        self.alert_tree = ttk.Treeview(right, columns=cols, show="headings", height=12)
        for col in cols:
            self.alert_tree.heading(col, text=col.upper())
        self.alert_tree.column("timestamp", width=180)
        self.alert_tree.column("ip", width=130)
        self.alert_tree.column("category", width=120)
        self.alert_tree.column("count", width=80, anchor="center")
        self.alert_tree.column("threshold", width=90, anchor="center")
        self.alert_tree.pack(fill="both", expand=True, padx=8, pady=8)

    def _build_logs(self) -> None:
        log_frame = ttk.LabelFrame(self.root, text="Narrative Output (For Demo)")
        log_frame.pack(fill="both", expand=False, padx=10, pady=(0, 10))

        self.log_text = tk.Text(log_frame, height=10, wrap="word")
        self.log_text.pack(fill="both", expand=True, padx=8, pady=8)
        self._log("GUI ready. Click 'Run Attack Simulation' for a live demo scenario.")

    def _log(self, line: str) -> None:
        self.log_text.insert("end", f"{line}\n")
        self.log_text.see("end")

    def _get_thresholds(self) -> tuple[int, int, int, int, int, int, int, int, int]:
        return (
            self.window_var.get(),
            self.rate_var.get(),
            self.syn_var.get(),
            self.icmp_var.get(),
            self.fail_var.get(),
            self.bruteforce_var.get(),
            self.cred_user_var.get(),
            self.portscan_var.get(),
            self.exfil_var.get(),
        )

    def _analyze(self, df: pd.DataFrame) -> None:
        window, rate, syn, icmp, failed, brute, cred_users, portscan, exfil_bytes = self._get_thresholds()
        failed_alerts = aggregate_failed_logins(df, min_failures=failed)
        dos_alerts = sliding_window_rate_alerts(
            df,
            window_seconds=window,
            rate_threshold=rate,
            syn_threshold=syn,
            icmp_threshold=icmp,
        )
        brute_cred_alerts = detect_bruteforce_and_credential_stuffing(
            df, window_seconds=window, failed_threshold=brute, username_threshold=cred_users
        )
        portscan_alerts = detect_port_scan(df, window_seconds=window, unique_port_threshold=portscan)
        exfil_alerts = detect_data_exfiltration(df, window_seconds=window, bytes_threshold=exfil_bytes)

        self.current_alerts = failed_alerts + dos_alerts + brute_cred_alerts + portscan_alerts + exfil_alerts
        self.current_df = df
        self._refresh_views()

    def _refresh_views(self) -> None:
        for row in self.block_tree.get_children():
            self.block_tree.delete(row)
        for row in self.alert_tree.get_children():
            self.alert_tree.delete(row)

        if not self.current_alerts:
            self.status_var.set("No suspicious activity detected.")
            self.total_alerts_var.set("Total Alerts: 0")
            self.blocked_ips_var.set("Blocked/Suspect IPs: 0")
            self.top_ip_var.set("Top Attacker IP: -")
            self.top_category_var.set("Top Attack Type: -")
            self._log("[OK] No suspicious activity detected in current dataset.")
            return

        by_ip_count = {}
        by_category = Counter()
        for a in self.current_alerts:
            by_ip_count[a.ip] = by_ip_count.get(a.ip, 0) + 1
            by_category[a.category] += 1
            self.alert_tree.insert(
                "",
                "end",
                values=(
                    a.timestamp.isoformat(timespec="seconds"),
                    a.ip,
                    a.category,
                    a.count,
                    a.threshold,
                ),
            )

        suspects = recommend_blocklist(self.current_alerts, min_alerts_per_ip=2)
        for ip, cnt in sorted(by_ip_count.items(), key=lambda x: x[1], reverse=True):
            if ip in suspects:
                self.block_tree.insert("", "end", values=(ip, cnt))

        top_ip = max(by_ip_count.items(), key=lambda x: x[1])[0] if by_ip_count else "-"
        top_category = by_category.most_common(1)[0][0] if by_category else "-"
        self.total_alerts_var.set(f"Total Alerts: {len(self.current_alerts)}")
        self.blocked_ips_var.set(f"Blocked/Suspect IPs: {len(suspects)}")
        self.top_ip_var.set(f"Top Attacker IP: {top_ip}")
        self.top_category_var.set(f"Top Attack Type: {top_category}")
        self.status_var.set(f"Detected {len(self.current_alerts)} alerts across {len(by_ip_count)} IPs.")
        self._log(f"[ALERT] Total alerts: {len(self.current_alerts)}")
        self._log(f"[DASHBOARD] Top attacker IP: {top_ip}; top attack type: {top_category}")
        for ip in suspects:
            self._log(f"[BLOCK] Suggested temporary block: {ip}")

    def run_simulation(self) -> None:
        ip = self.test_ip_var.get().strip()
        self._log("Running synthetic traffic with attack burst...")
        try:
            if ip:
                df = simulate_dos_logs(attacker_ips=[ip])
                self._log(f"[SCENARIO] Using entered test IP as DoS attacker: {ip}")
            else:
                df = simulate_dos_logs()
            self._analyze(df)
        except Exception as exc:
            messagebox.showerror("Error", f"Simulation failed:\n{exc}")

    def simulate_test_ip(self) -> None:
        ip = self.test_ip_var.get().strip()
        if not ip:
            messagebox.showinfo("Info", "Please enter an IP first.")
            return
        self._log(f"Running simulation with test attacker IP: {ip}")
        try:
            df = simulate_dos_logs(attacker_ips=[ip])
            # Add a small explicit brute-force burst for the exact entered IP
            now = datetime.now()
            extra = []
            for i in range(60):
                t = now + timedelta(milliseconds=i * 120)
                extra.append(
                    {
                        "timestamp": t.isoformat(),
                        "ip": ip,
                        "status": "Failed",
                        "protocol": "TCP",
                        "flag": "",
                        "username": f"user{i % 12}",
                        "dest_port": 22 + (i % 6),
                        "bytes_out": 300,
                    }
                )
            df2 = pd.DataFrame(extra)
            df2["timestamp"] = pd.to_datetime(df2["timestamp"])
            merged = pd.concat([df, df2], ignore_index=True).sort_values("timestamp").reset_index(drop=True)
            self._analyze(merged)
            self._log(f"[SCENARIO] Entered IP {ip} is now visible in alerts/blocked list if thresholds are met.")
        except Exception as exc:
            messagebox.showerror("Error", f"Test IP simulation failed:\n{exc}")

    def load_and_analyze(self) -> None:
        path = filedialog.askopenfilename(
            title="Select Log CSV",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        self._log(f"Loading CSV: {path}")
        try:
            df = load_logs(path)
            self._analyze(df)
        except Exception as exc:
            messagebox.showerror("Error", f"CSV analysis failed:\n{exc}")

    def export_alerts(self) -> None:
        if not self.current_alerts:
            messagebox.showinfo("Info", "No alerts to export.")
            return
        try:
            write_alerts_csv(self.current_alerts, self.output_var.get())
            self._log(f"Exported alerts to: {self.output_var.get()}")
            messagebox.showinfo("Export Complete", f"Alerts exported to:\n{self.output_var.get()}")
        except Exception as exc:
            messagebox.showerror("Error", f"Export failed:\n{exc}")


def main() -> None:
    root = tk.Tk()
    app = SecurityMonitorGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
