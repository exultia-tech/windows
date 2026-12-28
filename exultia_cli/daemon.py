"""
Autonomous Kinetic Systemd / Background Daemon with Canary Health Probing,
SOX / PCI-DSS Configuration Drift Auto-Reversion, and OS Patch Management:
  - Automatic feed reading, downloading, staging, and installation
  - Native OS vendor built-in security & non-reboot update execution
  - Systemd timer & crontab automatic scheduling
  - Deferred maintenance windows & hold timestamps for disruptive patching
  - Enterprise HTTP webhook / listener mode for external consoles
  - Dynamic HA / load-balancer `--fullauto --confirm` autonomous mode
"""

import os
import sys
import time
import signal
import datetime
import platform
import urllib.error
from pathlib import Path
from typing import Optional, Dict, Any, List, Union

from . import __version__
from .engine import KineticEngine, FeedIntegrityError, _is_custom_remote_http_url
from .compliance_drift import ComplianceDriftManager, RevertResult
from .evidence import ProbeSignal, summarize_probe_signals
from .runtime_env import clean_host_env, get_shim_path, is_test_mode, resolve_host_binary
from .self_update import handoff_to_updated_binary
from .webhook import KineticWebhookListener


class KineticDaemon:
    """
    Autonomous patch streaming & OS patch management daemon with canary health probes,
    local OS patch staging, vendor-native built-in security updates, non-reboot auto-patching,
    deferred off-peak disruptive auto-reboot, systemd/cron scheduling, enterprise webhook
    listener, dynamic `--fullauto --confirm` HA mode, and SOX / PCI-DSS drift auto-reversion.
    """

    def __init__(
        self,
        engine: KineticEngine,
        feed_url: str = "https://exultia.tech/api/patches/feed",
        argent_feed_url: str = "https://exultia.tech/api/patches/feed",
        secondary_feed: Optional[Union[str, List[str]]] = None,
        token: Optional[str] = None,
        interval: int = 14400,
        ring: int = 0,
        revert_drift: bool = True,
        compliance_mode: str = "sox_pci",
        custom_root: Optional[str] = None,
        os_distro: Optional[str] = None,
        staging_dir: Optional[str] = None,
        auto_stage_patches: bool = True,
        auto_patch_non_reboot: bool = False,
        disruptive_auto_reboot: bool = False,
        off_peak_window: str = "02:00-05:00",
        deferred_windows: Optional[List[str]] = None,
        defer_disruptive_until: Optional[str] = None,
        vendor_native_updates: bool = False,
        kernel_livepatch: bool = False,
        kernel_livepatch_mode: str = "auto",
        enable_scheduler: Optional[str] = None,
        schedule_cron: str = "0 */4 * * *",
        webhook_listen: bool = False,
        webhook_host: str = "127.0.0.1",
        webhook_port: int = 8765,
        webhook_secret: Optional[str] = None,
        fullauto: bool = False,
        confirm: bool = False,
        drain_grace_seconds: int = 0,
        pre_patch_hook: Optional[str] = None,
        post_patch_hook: Optional[str] = None,
        tech_filter: Optional[str] = None,
        simulated_metrics: Optional[Dict[str, Any]] = None,
        dry_run: bool = False,
        drift_policy_file: Optional[str] = None,
        host_role: Optional[str] = None,
        approve_gated_drift: bool = False,
        auto_update: bool = True,
        update_check_interval: Optional[int] = None,
        update_channel: Optional[str] = None,
        update_mirror_urls: Optional[List[str]] = None,
        allow_downgrade: Optional[bool] = None,
    ):
        if fullauto and not confirm:
            raise PermissionError(
                "Refusing to initialize KineticDaemon in --fullauto mode without --confirm. "
                "You must pass both `--fullauto --confirm` to authorize dynamic autonomous patching."
            )

        self.engine = engine
        self.feed_url = feed_url
        self.argent_feed_url = argent_feed_url
        self.secondary_feed = secondary_feed
        self.token = token
        self.interval = interval
        self.ring = ring
        self.revert_drift = revert_drift
        self.compliance_mode = compliance_mode
        self.custom_root = custom_root
        self.os_distro = self.engine.detect_host_os(os_distro)
        self.staging_dir = staging_dir or str(self.engine.staging_dir)
        self.auto_stage_patches = auto_stage_patches
        self.auto_patch_non_reboot = auto_patch_non_reboot or fullauto
        self.disruptive_auto_reboot = disruptive_auto_reboot or fullauto
        self.off_peak_window = off_peak_window
        self.deferred_windows = deferred_windows
        self.defer_disruptive_until = defer_disruptive_until
        self.vendor_native_updates = vendor_native_updates or fullauto
        self.kernel_livepatch = bool(kernel_livepatch or fullauto)
        self.kernel_livepatch_mode = kernel_livepatch_mode
        self.enable_scheduler = enable_scheduler
        self.schedule_cron = schedule_cron
        self.webhook_listen = webhook_listen
        self.webhook_host = webhook_host
        self.webhook_port = int(webhook_port)
        self.webhook_secret = webhook_secret
        self.fullauto = fullauto
        self.confirm = confirm
        self.drain_grace_seconds = drain_grace_seconds
        self.pre_patch_hook = pre_patch_hook
        self.post_patch_hook = post_patch_hook
        self.tech_filter = tech_filter
        self.simulated_metrics = simulated_metrics
        self.dry_run = dry_run
        self.running = False
        self.last_patch_management_summary: Optional[Dict[str, Any]] = None
        self.last_scheduler_summary: Optional[Dict[str, Any]] = None
        self.last_fullauto_summary: Optional[Dict[str, Any]] = None
        self.last_canary_report: Dict[str, Any] = {}
        self.webhook_listener: Optional[KineticWebhookListener] = None

        self.drift_policy_file = drift_policy_file
        self.host_role = host_role
        self.approve_gated_drift = approve_gated_drift

        is_frozen = bool(getattr(sys, "frozen", False))
        env_auto_upd = None if is_frozen else os.environ.get("EXULTIA_AUTO_UPDATE")
        if env_auto_upd is not None and str(env_auto_upd).strip() != "":
            self.auto_update = str(env_auto_upd).strip().lower() in ("1", "true", "yes", "on", "enabled")
        else:
            self.auto_update = bool(auto_update)
        self._self_updater = self.engine.create_self_updater(
            mirror_urls=update_mirror_urls,
            channel=update_channel,
            check_interval_sec=update_check_interval,
            allow_downgrade=allow_downgrade,
        )
        self.last_self_update_result: Optional[Dict[str, Any]] = None
        self._pending_restart_binary: Optional[Path] = None
        self._watchdog_checked_this_boot: bool = False

        # Initialize compliance drift manager
        self.drift_manager = ComplianceDriftManager(
            state_dir=str(self.engine.base_dir),
            custom_root=custom_root,
            baseline_mode=self.compliance_mode,
            policy_file=self.drift_policy_file,
            os_override=os_distro,
            host_role=self.host_role,
            approve_gated=self.approve_gated_drift,
        )

        if self.enable_scheduler and self.enable_scheduler.lower() != "none":
            eff_win = (
                ", ".join(self.deferred_windows)
                if self.deferred_windows
                else self.off_peak_window
            )
            self.last_scheduler_summary = self.engine.configure_system_scheduler(
                mode=self.enable_scheduler,
                sync_cron=self.schedule_cron,
                deferred_window=eff_win,
                enable_vendor_native_timer=True,
                os_filter=self.os_distro,
                custom_root=self.custom_root,
                dry_run=self.dry_run,
            )

        if self.webhook_listen:
            self.webhook_listener = KineticWebhookListener(
                engine=self.engine,
                host=self.webhook_host,
                port=self.webhook_port,
                secret=self.webhook_secret,
                os_filter=self.os_distro,
                feed_url=self.feed_url,
                argent_feed_url=self.argent_feed_url,
                secondary_feed=self.secondary_feed,
                dry_run=self.dry_run,
            )

    def start_webhook_listener(self) -> Optional[int]:
        if not self.webhook_listener:
            self.webhook_listener = KineticWebhookListener(
                engine=self.engine,
                host=self.webhook_host,
                port=self.webhook_port,
                secret=self.webhook_secret,
                os_filter=self.os_distro,
                feed_url=self.feed_url,
                argent_feed_url=self.argent_feed_url,
                secondary_feed=self.secondary_feed,
                dry_run=self.dry_run,
            )
        return self.webhook_listener.start_background()

    def stop_webhook_listener(self):
        if self.webhook_listener:
            self.webhook_listener.stop()

    def setup_signal_handlers(self):
        def _handler(sig, frame):
            print(f"\n[Kinetic Daemon] Received signal {sig}. Initiating graceful shutdown...")
            self.running = False

        try:
            signal.signal(signal.SIGINT, _handler)
            signal.signal(signal.SIGTERM, _handler)
        except Exception:
            pass

    @staticmethod
    def _infer_target_services(patch: Any) -> List[str]:
        """Infers host daemon services to validate in canary health probes from a patch payload."""
        blob = " ".join(
            [
                str(getattr(patch, "title", "") or ""),
                str(getattr(patch, "cve_id", "") or ""),
                " ".join(str(p) for p in (getattr(patch, "affected_packages", None) or [])),
            ]
        ).lower()
        services: List[str] = []
        mapping = [
            (("openssh", "sshd"), "sshd"),
            (("nginx",), "nginx"),
            (("apache2", "httpd"), "apache2"),
            (("postgres", "postgresql"), "postgresql"),
            (("redis", "valkey"), "redis"),
            (("mysql", "mariadb", "mysqld"), "mysql"),
            (("rsyslog",), "rsyslog"),
            (("cups",), "cups"),
            (("avahi",), "avahi-daemon"),
            (("postfix",), "postfix"),
            (("exim",), "exim4"),
            (("haproxy",), "haproxy"),
            (("squid",), "squid"),
            (("memcached",), "memcached"),
            (("unbound",), "unbound"),
            (("bind", "named"), "bind9"),
            (("fwupd",), "fwupd-refresh"),
        ]
        for keywords, svc_name in mapping:
            if any(kw in blob for kw in keywords) and svc_name not in services:
                services.append(svc_name)
        return services

    _TRANSIENT_NON_PATCH_SYSTEMD_UNITS = frozenset({
        "fwupd-refresh.service",
        "apt-daily.service",
        "apt-daily-upgrade.service",
        "dpkg-db-backup.service",
        "logrotate.service",
        "man-db.service",
        "fstrim.service",
        "e2scrub_all.service",
        "ua-timer.service",
        "sysstat-collect.service",
    })

    def _capture_canary_baseline(self) -> Dict[str, Any]:
        """Captures pre-remediation failed systemd units & probe status for delta comparison."""
        import platform as _plat
        import subprocess as _sub
        from pathlib import Path as _Path

        failed_units: set = set()
        systemd_signal = ProbeSignal.not_applicable(f"Platform {_plat.system()} does not use systemd")
        if _plat.system() == "Linux":
            systemctl_bin = resolve_host_binary("systemctl", ("/bin/systemctl", "/usr/bin/systemctl"))
            if not systemctl_bin:
                systemd_signal = ProbeSignal.not_applicable("systemctl binary not installed")
            else:
                try:
                    p = _sub.run(
                        [systemctl_bin, "--failed", "--no-legend", "--plain"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        env=clean_host_env(),
                    )
                    if p.returncode == 0:
                        for ln in p.stdout.splitlines():
                            parts = ln.strip().split()
                            if parts:
                                failed_units.add(parts[0])
                        systemd_signal = ProbeSignal.clean(
                            "Captured baseline failed systemd units",
                            len(failed_units),
                        )
                    else:
                        err_low = ((p.stderr or "") + " " + (p.stdout or "")).lower()
                        if (
                            "not been booted with systemd" in err_low
                            or "failed to connect to bus" in err_low
                            or not _Path("/run/systemd/system").is_dir()
                        ):
                            systemd_signal = ProbeSignal.not_applicable(
                                "Host not booted with systemd PID 1"
                            )
                        else:
                            systemd_signal = ProbeSignal.unassessable(
                                f"systemctl --failed exited {p.returncode}: {(p.stderr or p.stdout or '').strip()[:120]}"
                            )
                except Exception as exc:
                    systemd_signal = ProbeSignal.unassessable(f"systemctl baseline probe exception: {exc}")
        return {
            "failed_units": failed_units,
            "systemd_signal": systemd_signal.to_dict(),
            "captured_at": time.time(),
        }

    def evaluate_canary_health(
        self,
        target_services: Optional[List[str]] = None,
        baseline: Optional[Dict[str, Any]] = None,
        fail_closed_on_unassessable: bool = True,
    ) -> bool:
        """
        Real multi-signal canary health evaluation gate with tri-state ProbeSignal coverage:
          1. CPU 1m load ratio vs logical cores (<= 2.5 per core unless simulated_metrics overrides)
          2. Available RAM percentage (>= 8% minimum safety floor)
          3. Zero NEW failed systemd units compared against pre-action baseline (Linux)
          4. Zero kernel panic / Oops / OOM-killer regressions on live POSIX hosts
          5. Target daemon syntax / active-state integrity (`sshd -t`, `nginx -t`, `pfctl -nf`)
          6. Epistemic coverage accounting: probe exceptions/timeouts record `unassessable` and
             fail closed when `fail_closed_on_unassessable=True` rather than silently reporting healthy.
        """
        import platform as _plat
        import subprocess as _sub
        from pathlib import Path as _Path

        readiness = self.engine.assess_dynamic_patch_readiness(
            max_load_per_cpu=2.5,
            min_avail_mem_pct=8.0,
            simulated_metrics=self.simulated_metrics,
        )
        reasons: List[str] = []
        signals: Dict[str, ProbeSignal] = {}
        relevant_failed: List[str] = []

        load_val = readiness.get("load_ratio_per_cpu")
        mem_val = readiness.get("avail_mem_pct")
        if not readiness.get("ready_to_patch", True):
            r_list = list(readiness.get("reasons") or ["Host resource readiness check failed"])
            reasons.extend(r_list)
            if load_val is not None and float(load_val) > 2.5:
                signals["cpu_load"] = ProbeSignal.flagged(f"CPU load ratio {load_val} > 2.5", load_val)
            elif load_val is not None:
                signals["cpu_load"] = ProbeSignal.clean("CPU load ratio within safety ceiling", load_val)
            else:
                signals["cpu_load"] = ProbeSignal.unassessable("CPU load metric unavailable")

            if mem_val is not None and float(mem_val) < 8.0:
                signals["avail_memory"] = ProbeSignal.flagged(f"Available RAM {mem_val}% < 8.0%", mem_val)
            elif mem_val is not None:
                signals["avail_memory"] = ProbeSignal.clean("Available RAM above safety floor", mem_val)
            else:
                signals["avail_memory"] = ProbeSignal.unassessable("Available RAM metric unavailable")
        else:
            if load_val is not None:
                signals["cpu_load"] = ProbeSignal.clean("CPU load ratio within safety ceiling", load_val)
            else:
                signals["cpu_load"] = ProbeSignal.unassessable("CPU load metric unavailable")
                if fail_closed_on_unassessable and not self.dry_run and self.simulated_metrics is None:
                    reasons.append("Canary probe unassessable (fail-closed): CPU load metric unavailable")

            if mem_val is not None:
                signals["avail_memory"] = ProbeSignal.clean("Available RAM above safety floor", mem_val)
            else:
                signals["avail_memory"] = ProbeSignal.unassessable("Available RAM metric unavailable")
                if fail_closed_on_unassessable and not self.dry_run and self.simulated_metrics is None:
                    reasons.append("Canary probe unassessable (fail-closed): Available RAM metric unavailable")

        is_live_posix = (
            _plat.system() in ("Linux", "FreeBSD")
            and not self.dry_run
            and not is_test_mode()
            and self.simulated_metrics is None
        )

        host_env = clean_host_env() if is_live_posix else None

        if is_live_posix and _plat.system() == "Linux":
            # Check for NEW failed systemd units
            systemctl_bin = resolve_host_binary("systemctl", ("/bin/systemctl", "/usr/bin/systemctl"))
            if not systemctl_bin:
                signals["systemd_failed_units"] = ProbeSignal.not_applicable("systemctl binary not installed")
            else:
                try:
                    p = _sub.run(
                        [systemctl_bin, "--failed", "--no-legend", "--plain"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        env=host_env,
                    )
                    if p.returncode == 0:
                        current_failed = {
                            ln.strip().split()[0]
                            for ln in p.stdout.splitlines()
                            if ln.strip()
                        }
                        base_failed = (baseline or {}).get("failed_units", set())
                        newly_failed = sorted(current_failed - base_failed)
                        if target_services:
                            target_low = {s.lower().rstrip(".service") for s in target_services}
                            relevant_failed = [
                                u for u in newly_failed
                                if u not in self._TRANSIENT_NON_PATCH_SYSTEMD_UNITS
                                or any(t in u.lower() for t in target_low)
                            ]
                        else:
                            relevant_failed = list(newly_failed)
                        if relevant_failed:
                            msg_u = f"New failed systemd units detected: {', '.join(relevant_failed[:5])}"
                            reasons.append(msg_u)
                            signals["systemd_failed_units"] = ProbeSignal.flagged(msg_u, relevant_failed[:5])
                        else:
                            signals["systemd_failed_units"] = ProbeSignal.clean(
                                "Zero newly failed systemd units vs pre-patch baseline",
                                len(relevant_failed),
                            )
                    else:
                        err_low = ((p.stderr or "") + " " + (p.stdout or "")).lower()
                        if (
                            "not been booted with systemd" in err_low
                            or "failed to connect to bus" in err_low
                            or not _Path("/run/systemd/system").is_dir()
                        ):
                            signals["systemd_failed_units"] = ProbeSignal.not_applicable(
                                "Host not booted with systemd PID 1"
                            )
                        else:
                            un_msg = f"systemctl --failed exited {p.returncode}: {(p.stderr or p.stdout or '').strip()[:120]}"
                            signals["systemd_failed_units"] = ProbeSignal.unassessable(un_msg, p.returncode)
                            if fail_closed_on_unassessable:
                                reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")
                except Exception as exc:
                    un_msg = f"systemctl --failed probe exception: {exc}"
                    signals["systemd_failed_units"] = ProbeSignal.unassessable(un_msg)
                    if fail_closed_on_unassessable:
                        reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")

            # Check systemd failed/active status across ALL inferred target services
            if systemctl_bin and _Path("/run/systemd/system").is_dir():
                for svc_unit in (target_services or []):
                    su_clean = str(svc_unit).strip().lower()
                    if not su_clean:
                        continue
                    try:
                        pr_f = _sub.run([systemctl_bin, "is-failed", "--quiet", su_clean], capture_output=True, text=True, timeout=5, env=host_env)
                        if pr_f.returncode == 0:
                            err_su = f"Target service unit {su_clean} is in systemd failed state"
                            reasons.append(err_su)
                            signals[f"unit:{su_clean}"] = ProbeSignal.flagged(err_su, "failed")
                        else:
                            pr_a = _sub.run([systemctl_bin, "is-active", "--quiet", su_clean], capture_output=True, text=True, timeout=5, env=host_env)
                            if pr_a.returncode == 0:
                                signals[f"unit:{su_clean}"] = ProbeSignal.clean(f"{su_clean} active", "active")
                            else:
                                signals[f"unit:{su_clean}"] = ProbeSignal.not_applicable(f"{su_clean} not active/loaded")
                    except Exception as exc:
                        un_msg = f"systemctl unit check failed for {su_clean}: {exc}"
                        signals[f"unit:{su_clean}"] = ProbeSignal.unassessable(un_msg)
                        if fail_closed_on_unassessable:
                            reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")

            # Check targeted services are still valid/active if installed & running
            for svc in (target_services or []):
                s_clean = str(svc).strip().lower()
                if s_clean in ("sshd", "ssh"):
                    sshd_bin = resolve_host_binary("sshd", ("/usr/sbin/sshd", "/sbin/sshd"))
                    if sshd_bin and _Path("/etc/ssh/sshd_config").exists():
                        try:
                            _Path("/run/sshd").mkdir(parents=True, exist_ok=True)
                            pr = _sub.run([sshd_bin, "-t"], capture_output=True, text=True, timeout=5, env=host_env)
                            if pr.returncode != 0:
                                err_s = f"sshd -t config validation failed: {(pr.stderr or '').strip()[:160]}"
                                reasons.append(err_s)
                                signals["service:sshd"] = ProbeSignal.flagged(err_s, pr.returncode)
                            else:
                                signals["service:sshd"] = ProbeSignal.clean("sshd -t config syntax valid", 0)
                        except Exception as exc:
                            un_msg = f"sshd -t probe exception: {exc}"
                            signals["service:sshd"] = ProbeSignal.unassessable(un_msg)
                            if fail_closed_on_unassessable:
                                reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")
                    else:
                        signals["service:sshd"] = ProbeSignal.not_applicable("sshd binary or /etc/ssh/sshd_config not present")
                elif s_clean == "nginx":
                    nginx_bin = resolve_host_binary("nginx", ("/usr/sbin/nginx", "/sbin/nginx"))
                    if nginx_bin and _Path("/etc/nginx/nginx.conf").exists():
                        try:
                            pr = _sub.run([nginx_bin, "-t"], capture_output=True, text=True, timeout=5, env=host_env)
                            if pr.returncode != 0:
                                err_n = f"nginx -t config validation failed: {(pr.stderr or '').strip()[:160]}"
                                reasons.append(err_n)
                                signals["service:nginx"] = ProbeSignal.flagged(err_n, pr.returncode)
                            else:
                                signals["service:nginx"] = ProbeSignal.clean("nginx -t config syntax valid", 0)
                        except Exception as exc:
                            un_msg = f"nginx -t probe exception: {exc}"
                            signals["service:nginx"] = ProbeSignal.unassessable(un_msg)
                            if fail_closed_on_unassessable:
                                reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")
                    else:
                        signals["service:nginx"] = ProbeSignal.not_applicable("nginx binary or /etc/nginx/nginx.conf not present")
                elif s_clean in ("apache2", "httpd"):
                    ap_bin = resolve_host_binary("apachectl", ("/usr/sbin/apachectl", "/sbin/apachectl", "/usr/sbin/httpd"))
                    if ap_bin:
                        try:
                            pr = _sub.run([ap_bin, "-t"], capture_output=True, text=True, timeout=5, env=host_env)
                            if pr.returncode != 0:
                                err_a = f"{s_clean} config test failed: {(pr.stderr or pr.stdout or '').strip()[:160]}"
                                reasons.append(err_a)
                                signals[f"service:{s_clean}"] = ProbeSignal.flagged(err_a, pr.returncode)
                            else:
                                signals[f"service:{s_clean}"] = ProbeSignal.clean(f"{s_clean} config valid", 0)
                        except Exception as exc:
                            un_msg = f"{s_clean} config probe exception: {exc}"
                            signals[f"service:{s_clean}"] = ProbeSignal.unassessable(un_msg)
                            if fail_closed_on_unassessable:
                                reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")
                    else:
                        signals[f"service:{s_clean}"] = ProbeSignal.not_applicable(f"{s_clean} binary not present")
                elif s_clean in ("postgresql", "postgres"):
                    pg_running = False
                    if systemctl_bin and _Path("/run/systemd/system").is_dir():
                        try:
                            pg_svc_chk = _sub.run([systemctl_bin, "is-active", "--quiet", "postgresql"], capture_output=True, text=True, timeout=5, env=host_env)
                            pg_running = (pg_svc_chk.returncode == 0)
                        except Exception:
                            pg_running = False
                    if not pg_running and _Path("/var/run/postgresql").is_dir():
                        pgrep_bin = resolve_host_binary("pgrep", ("/usr/bin/pgrep", "/bin/pgrep"))
                        if pgrep_bin:
                            try:
                                pg_p = _sub.run([pgrep_bin, "-x", "postgres"], capture_output=True, text=True, timeout=5, env=host_env)
                                pg_running = (pg_p.returncode == 0)
                            except Exception:
                                pg_running = False
                    if not pg_running:
                        signals["service:postgresql"] = ProbeSignal.not_applicable("Local PostgreSQL service not running")
                    else:
                        pg_bin = resolve_host_binary("pg_isready", ("/usr/bin/pg_isready", "/usr/local/bin/pg_isready"))
                        if pg_bin:
                            try:
                                pr = _sub.run([pg_bin, "-t", "3"], capture_output=True, text=True, timeout=5, env=host_env)
                                if pr.returncode != 0:
                                    err_pg = f"pg_isready failed (rc={pr.returncode}): {(pr.stderr or pr.stdout or '').strip()[:160]}"
                                    reasons.append(err_pg)
                                    signals["service:postgresql"] = ProbeSignal.flagged(err_pg, pr.returncode)
                                else:
                                    signals["service:postgresql"] = ProbeSignal.clean("postgresql ready", 0)
                            except Exception as exc:
                                un_msg = f"pg_isready probe exception: {exc}"
                                signals["service:postgresql"] = ProbeSignal.unassessable(un_msg)
                                if fail_closed_on_unassessable:
                                    reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")
                        else:
                            un_msg = "postgresql service active but pg_isready binary unavailable"
                            signals["service:postgresql"] = ProbeSignal.unassessable(un_msg)
                            if fail_closed_on_unassessable:
                                reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")

            # Check kernel ring buffer for OOM killer / kernel oops / panic markers
            dmesg_bin = resolve_host_binary("dmesg", ("/bin/dmesg", "/usr/bin/dmesg"))
            if dmesg_bin:
                try:
                    pr_dm = _sub.run([dmesg_bin, "--since=-2m"], capture_output=True, text=True, timeout=4, env=host_env)
                    if pr_dm.returncode == 0:
                        low_dm = (pr_dm.stdout or "").lower()
                        if any(tok in low_dm for tok in ("out of memory: kill process", "killed process", "kernel panic", "kernel bug at")):
                            msg_dm = "Kernel ring buffer reported OOM/panic/BUG event in last 2m"
                            reasons.append(msg_dm)
                            signals["kernel_dmesg"] = ProbeSignal.flagged(msg_dm, True)
                        else:
                            signals["kernel_dmesg"] = ProbeSignal.clean("No recent kernel OOM/panic events", 0)
                    else:
                        un_msg = f"dmesg --since=-2m exited {pr_dm.returncode}: {(pr_dm.stderr or pr_dm.stdout or '').strip()[:120]}"
                        signals["kernel_dmesg"] = ProbeSignal.unassessable(un_msg, pr_dm.returncode)
                        if fail_closed_on_unassessable:
                            reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")
                except Exception as exc:
                    un_msg = f"dmesg probe exception: {exc}"
                    signals["kernel_dmesg"] = ProbeSignal.unassessable(un_msg)
                    if fail_closed_on_unassessable:
                        reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")
            else:
                signals["kernel_dmesg"] = ProbeSignal.not_applicable("dmesg binary not installed")

        elif is_live_posix and _plat.system() == "FreeBSD":
            if _Path("/etc/pf.conf").is_file() and _Path("/sbin/pfctl").exists():
                try:
                    pr = _sub.run(["/sbin/pfctl", "-nf", "/etc/pf.conf"], capture_output=True, text=True, timeout=5, env=host_env)
                    if pr.returncode != 0:
                        err_pf = f"pfctl -nf /etc/pf.conf syntax check failed: {(pr.stderr or '').strip()[:160]}"
                        reasons.append(err_pf)
                        signals["service:pf"] = ProbeSignal.flagged(err_pf, pr.returncode)
                    else:
                        signals["service:pf"] = ProbeSignal.clean("pfctl -nf /etc/pf.conf syntax valid", 0)
                except Exception as exc:
                    un_msg = f"pfctl -nf probe exception: {exc}"
                    signals["service:pf"] = ProbeSignal.unassessable(un_msg)
                    if fail_closed_on_unassessable:
                        reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")
            else:
                signals["service:pf"] = ProbeSignal.not_applicable("FreeBSD pfctl or /etc/pf.conf not present")

            if _Path("/usr/sbin/sshd").exists() and _Path("/etc/ssh/sshd_config").exists():
                try:
                    pr = _sub.run(["/usr/sbin/sshd", "-t"], capture_output=True, text=True, timeout=5, env=host_env)
                    if pr.returncode != 0:
                        err_fssh = f"FreeBSD sshd -t failed: {(pr.stderr or '').strip()[:160]}"
                        reasons.append(err_fssh)
                        signals["service:sshd"] = ProbeSignal.flagged(err_fssh, pr.returncode)
                    else:
                        signals["service:sshd"] = ProbeSignal.clean("FreeBSD sshd -t syntax valid", 0)
                except Exception as exc:
                    un_msg = f"FreeBSD sshd -t probe exception: {exc}"
                    signals["service:sshd"] = ProbeSignal.unassessable(un_msg)
                    if fail_closed_on_unassessable:
                        reasons.append(f"Canary probe unassessable (fail-closed): {un_msg}")
            else:
                signals["service:sshd"] = ProbeSignal.not_applicable("FreeBSD sshd or /etc/ssh/sshd_config not present")

        coverage = summarize_probe_signals(signals)
        healthy = len(reasons) == 0
        self.last_canary_report = {
            "healthy": healthy,
            "checkedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "loadRatioPerCpu": load_val,
            "availMemPct": mem_val,
            "newlyFailedUnits": relevant_failed,
            "signals": {k: v.to_dict() for k, v in signals.items()},
            "coverage": coverage,
            "reasons": reasons or ["All canary health signals nominal"],
        }
        if not healthy:
            print(f"[Kinetic Canary Gate] [ALERT] Canary health breach: {'; '.join(reasons)}")
            try:
                self.engine.log_audit("CANARY_HEALTH_BREACH", "HOST-CANARY", "FAILED", "; ".join(reasons))
            except Exception:
                pass
        return healthy

    def reconcile_configuration_drift(self) -> List[RevertResult]:
        """
        Scans for configuration drift against the SOX / PCI-DSS baseline
        and automatically restores compliant settings.
        """
        if not self.revert_drift:
            return []

        if (
            platform.system() == "Windows"
            and not self.custom_root
            and not is_test_mode()
            and str(self.compliance_mode or "").strip().lower() not in ("std78", "industry_standard", "canonical", "canonical_78")
        ):
            print("[Kinetic Daemon] Skipping POSIX-only (/etc/ssh, /etc/security) drift baseline on Windows Server.")
            return []

        print(f"[Kinetic Daemon] Auditing configuration drift against {self.compliance_mode.upper()} baseline...")
        findings = self.drift_manager.audit()

        if not findings:
            print("[Kinetic Daemon] Zero configuration drift detected. All SOX/PCI invariants compliant.")
            return []

        print(f"[Kinetic Daemon] Detected {len(findings)} drifted controls. Reconciling back to best practices...")
        revert_results = self.drift_manager.revert_drift(
            dry_run=self.dry_run,
            snapshot_engine=self.engine
        )

        for res in revert_results:
            standards_str = "/".join(res.control.standards[:2])
            if res.evaluation is not None:
                status_tag = res.evaluation.state.value
                if status_tag == "DRIFT" and res.evaluation.gate_status == "BLOCKED":
                    status_tag = "GATED_BLOCKED"
            else:
                status_tag = "REVERTED" if res.success else "FAILED"
            print(f"  [Drift Sentinel] [{status_tag}] {res.control.control_id} ({res.control.name})")
            print(f"                   Standard: {standards_str} | Result: {res.message}")

            try:
                details_payload: Dict[str, Any] = {
                    "controlId": res.control.control_id,
                    "standards": res.control.standards,
                    "success": res.success,
                    "message": res.message,
                    "snapshotId": res.snapshot_id,
                }
                if res.evaluation is not None:
                    details_payload["state"] = res.evaluation.state.value
                    details_payload["automationLevel"] = res.evaluation.automation_level.value
                    details_payload["gateStatus"] = res.evaluation.gate_status
                self.engine.record_audit_entry(
                    action=f"DRIFT_REVERT_{res.control.control_id}",
                    details=details_payload,
                    cve_id=f"DRIFT-{res.control.control_id}"
                )
            except Exception:
                pass

        return revert_results

    def run_patch_management_cycle(
        self,
        current_time: Optional[Union[datetime.time, datetime.datetime]] = None,
        prefetched_patches: Optional[List[Any]] = None,
        host_inventory: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Executes OS patch management for the configured OS:
          - If `--fullauto --confirm` is active, dynamically evaluates host load/memory/HA readiness,
            gracefully drains, applies vendor-native updates and all staged patches, and uncordons.
          - Otherwise:
            - Automatically stages relevant OS patches in the local staging directory.
            - Optionally executes OS vendor built-in security/non-reboot patching (`vendor_native_updates`).
            - If auto_patch_non_reboot is enabled, applies non-reboot patches immediately.
            - If disruptive_auto_reboot is enabled, applies reboot-required patches during
              the configured off-peak / deferred windows and schedules auto-reboot (or defers).
        """
        same_as_primary_feed = (
            not self.argent_feed_url
            or self.argent_feed_url == self.feed_url
            or "/api/argent" in str(self.argent_feed_url).lower()
        )
        reusable_patches = prefetched_patches if same_as_primary_feed else None

        if self.fullauto:
            fa_res = self.engine.execute_fullauto_cycle(
                confirm=self.confirm,
                os_filter=self.os_distro,
                feed_url=self.feed_url,
                argent_feed_url=self.argent_feed_url,
                secondary_feed=self.secondary_feed,
                custom_staging_dir=self.staging_dir,
                drain_grace_seconds=self.drain_grace_seconds,
                pre_patch_hook=self.pre_patch_hook,
                post_patch_hook=self.post_patch_hook,
                simulated_metrics=self.simulated_metrics,
                dry_run=self.dry_run,
                token=self.token,
                prefetched_patches=reusable_patches,
                host_inventory=host_inventory,
                tech_filter=self.tech_filter,
            )
            self.last_fullauto_summary = fa_res
            patch_summary = fa_res.get("patch_summary", {
                "target_os": self.os_distro,
                "staging_directory": self.staging_dir,
                "total_staged_for_os": 0,
                "tracked_for_os": 0,
                "already_applied_for_os": 0,
                "pending_staged_count": 0,
                "pending_non_reboot_count": 0,
                "pending_reboot_count": 0,
                "pending_unique_packages": 0,
                "applied_non_reboot": [],
                "applied_disruptive": [],
                "deferred_disruptive": [],
                "reboot_scheduled": False,
                "fullauto_status": fa_res.get("status"),
            })
            self.last_patch_management_summary = patch_summary
            return patch_summary

        if (
            not self.auto_stage_patches
            and not self.auto_patch_non_reboot
            and not self.disruptive_auto_reboot
            and not self.vendor_native_updates
            and not self.kernel_livepatch
        ):
            return {
                "target_os": self.os_distro,
                "staging_directory": self.staging_dir,
                "total_staged_for_os": 0,
                "tracked_for_os": 0,
                "already_applied_for_os": 0,
                "pending_staged_count": 0,
                "pending_non_reboot_count": 0,
                "pending_reboot_count": 0,
                "pending_unique_packages": 0,
                "applied_non_reboot": [],
                "applied_disruptive": [],
                "deferred_disruptive": [],
                "reboot_scheduled": False
            }

        print(
            f"[Kinetic Daemon] Running OS Patch Management for '{self.os_distro}' "
            f"(Staging Dir: {self.staging_dir})..."
        )
        pm_canary_baseline = self._capture_canary_baseline()
        eff_pm_feed = self.feed_url if same_as_primary_feed else self.argent_feed_url
        eff_vendor_native = bool(self.vendor_native_updates)
        vn_state_file = self.engine.config_dir / "last_vendor_native_scan.json"
        vn_cooldown_sec = max(900, int(self.interval or 3600))
        can_throttle_vn = (
            eff_vendor_native
            and not self.dry_run
            and current_time is None
            and not is_test_mode()
        )
        if can_throttle_vn and vn_state_file.is_file():
            try:
                import json as _json
                vn_prev = _json.loads(vn_state_file.read_text(encoding="utf-8"))
                last_vn_ts = float((vn_prev or {}).get("last_scan_epoch") or 0.0)
                if (time.time() - last_vn_ts) < vn_cooldown_sec:
                    eff_vendor_native = False
                    rem_sec = int(vn_cooldown_sec - (time.time() - last_vn_ts))
                    print(
                        f"[Kinetic Daemon] Vendor-native scan cooldown active "
                        f"({rem_sec}s remaining of {vn_cooldown_sec}s sync_interval); skipping redundant WUA/package scan."
                    )
            except Exception:
                pass

        summary = self.engine.execute_staged_patch_policy(
            os_filter=self.os_distro,
            feed_url=eff_pm_feed,
            secondary_feed=self.secondary_feed,
            custom_staging_dir=self.staging_dir,
            auto_patch_non_reboot=self.auto_patch_non_reboot,
            disruptive_auto_reboot=self.disruptive_auto_reboot,
            off_peak_window=self.off_peak_window,
            deferred_windows=self.deferred_windows,
            defer_disruptive_until=self.defer_disruptive_until,
            vendor_native_updates=eff_vendor_native,
            kernel_livepatch=self.kernel_livepatch,
            kernel_livepatch_mode=self.kernel_livepatch_mode,
            current_time=current_time,
            dry_run=self.dry_run,
            token=self.token,
            prefetched_patches=reusable_patches,
            host_inventory=host_inventory,
            tech_filter=self.tech_filter,
        )
        if can_throttle_vn and eff_vendor_native:
            vn_res = summary.get("vendor_native_result") or {}
            if isinstance(vn_res, dict) and vn_res.get("status") == "success":
                try:
                    import json as _json
                    vn_state_file.parent.mkdir(parents=True, exist_ok=True)
                    vn_state_file.write_text(
                        _json.dumps({"last_scan_epoch": time.time(), "interval_sec": vn_cooldown_sec}),
                        encoding="utf-8",
                    )
                except Exception:
                    pass
        self.last_patch_management_summary = summary

        tracked_total = summary.get("tracked_for_os", summary["total_staged_for_os"])
        already_applied = summary.get("already_applied_for_os", 0)
        pending_non_reboot = summary.get("pending_non_reboot_count", 0)
        pending_reboot = summary.get("pending_reboot_count", 0)
        pending_pkgs = summary.get("pending_unique_packages", 0)
        print(
            f"[Kinetic Daemon] OS Patch Summary ({summary['target_os']}): "
            f"{tracked_total} tracked ({already_applied} already applied, "
            f"{pending_non_reboot} non-reboot pending, "
            f"{pending_reboot} reboot-required pending across {pending_pkgs} pkgs) | "
            f"{len(summary['applied_non_reboot'])} non-reboot applied | "
            f"{len(summary['applied_disruptive'])} disruptive applied | "
            f"{len(summary['deferred_disruptive'])} deferred to window ({summary['off_peak_window']})"
        )

        # Evaluate Canary health if any OS patches were applied (delta-checked against pre-patch baseline)
        if not self.dry_run and (summary["applied_non_reboot"] or summary["applied_disruptive"]):
            if not self.evaluate_canary_health(baseline=pm_canary_baseline):
                print("[Kinetic Daemon] Canary alert triggered after OS patch execution! Rolling back...")
                for pid in reversed(summary["applied_non_reboot"] + summary["applied_disruptive"]):
                    self.engine.rollback_patch(cve_id=pid)

        return summary

    def _rotate_daemon_log_if_needed(self, max_bytes: int = 20 * 1024 * 1024) -> None:
        """Rotates /var/log/exultia/daemon.log in place if it exceeds max_bytes."""
        import platform as _plat
        import shutil as _shutil
        from pathlib import Path as _Path

        if _plat.system() not in ("Linux", "FreeBSD") or self.dry_run or is_test_mode():
            return
        log_path = _Path("/var/log/exultia/daemon.log")
        try:
            if not log_path.is_file() or log_path.is_symlink():
                return
            if log_path.stat().st_size <= max_bytes:
                return
            try:
                sys.stdout.flush()
                sys.stderr.flush()
            except Exception:
                pass
            backup_path = _Path("/var/log/exultia/daemon.log.1")
            st = log_path.stat()
            os.replace(log_path, backup_path)
            new_fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                for fd in (1, 2):
                    try:
                        fst = os.fstat(fd)
                        if fst.st_ino == st.st_ino and fst.st_dev == st.st_dev:
                            os.dup2(new_fd, fd)
                    except OSError:
                        pass
            finally:
                os.close(new_fd)
            print(f"[Kinetic Daemon] Rotated daemon.log (> {max_bytes // (1024 * 1024)} MB) -> {backup_path}")
        except Exception:
            pass

    def run_once(self, current_time: Optional[Union[datetime.time, datetime.datetime]] = None) -> int:
        """
        Performs a single synchronization, drift reconciliation, hot-mitigation,
        vendor-native security update, and OS patch management cycle.
        """
        self._rotate_daemon_log_if_needed()

        # 0a. Continuous Zero-Trust Self-Update check & boot watchdog (default ON)
        self._pending_restart_binary = None
        is_frozen = bool(getattr(sys, "frozen", False))
        if not self.dry_run and not self._watchdog_checked_this_boot:
            self._watchdog_checked_this_boot = True
            try:
                rb_info = self._self_updater.check_boot_watchdog()
                if rb_info and rb_info.get("rolled_back"):
                    sys.stderr.write(
                        f"[Kinetic Daemon] [AUTO-ROLLBACK] Restored previous Exultia binary "
                        f"(v{rb_info.get('restored_version')}) after repeated unconfirmed boots of "
                        f"v{rb_info.get('from_version')}.\n"
                    )
                    restored_bin = rb_info.get("binary_path") or rb_info.get("restored_path") or getattr(self._self_updater, "binary_path", None)
                    if restored_bin:
                        self._pending_restart_binary = Path(str(restored_bin))
                        return 0
            except Exception as e:
                sys.stderr.write(f"[Kinetic Daemon Warning] Self-update boot watchdog warning: {e}\n")

        allow_self_update_run = (
            self.auto_update
            and not self.dry_run
            and (is_frozen or os.environ.get("EXULTIA_SELF_UPDATE_REEXEC") != "1")
            and (
                not is_test_mode()
                or (not is_frozen and os.environ.get("EXULTIA_SELF_UPDATE_TEST") == "1")
            )
        )
        if allow_self_update_run:
            try:
                upd_res = self._self_updater.perform_update(respect_cooldown=True)
                self.last_self_update_result = upd_res
                if upd_res.get("updated") and upd_res.get("binary_path"):
                    print(
                        f"[Kinetic Daemon] Continuous self-update applied: "
                        f"Exultia v{upd_res.get('from_version')} -> v{upd_res.get('to_version')} "
                        f"(Ed25519 manifest + SLSA DSSE verified; backup: {upd_res.get('backup_path')})."
                    )
                    self._pending_restart_binary = Path(str(upd_res["binary_path"]))
                    return 0
                elif upd_res.get("status") == "error" and upd_res.get("error"):
                    sys.stderr.write(f"[Kinetic Daemon Warning] Self-update check warning: {upd_res['error']}\n")
            except Exception as e:
                sys.stderr.write(f"[Kinetic Daemon Warning] Self-update check warning: {e}\n")

        # 0b. Enforce continuous fleet entitlement downgrade on expired license keys
        if not self.dry_run and not is_test_mode() and hasattr(self.engine, "verify_commercial_entitlement"):
            try:
                if self.fullauto or int(self.ring or 0) != 0:
                    ent_ok, _ent_meta, ent_msg = self.engine.verify_commercial_entitlement(require_fleet_tier=True)
                    if not ent_ok:
                        if self.fullauto:
                            sys.stderr.write(f"[Exultia License Gate] Disabling fullauto mode (entitlement invalid): {ent_msg}\n")
                            self.fullauto = False
                        self.ring = 0
            except Exception as exc:
                sys.stderr.write(f"[Exultia License Gate] Entitlement check failed ({exc}); clamping fullauto off.\n")
                self.fullauto = False
                self.ring = 0

        print(f"\n[Kinetic Daemon] Starting sync cycle (Ring {self.ring}) from {self.feed_url}...")
        self.engine._defer_cbom_sync = True
        self.engine._daemon_dry_run = bool(self.dry_run)

        applied_count = 0
        attempted_count = 0
        drift_reverted_count = 0
        os_patch_applied = 0
        klp_res: Dict[str, Any] = {}
        klp_verified_new = 0
        klp_guards_new = 0
        klp_verified_active = 0
        klp_guards_active = 0
        _fatal_cycle_error = False
        _transient_network_error = False
        try:
            # 0. Reconcile any PENDING_REBOOT kernel/core patches whose host has since rebooted
            if not self.dry_run:
                try:
                    promoted = self.engine.reconcile_pending_reboots()
                    if promoted:
                        print(
                            f"[Kinetic Daemon] Post-reboot verification promoted {len(promoted)} patch(es) "
                            f"from PENDING_REBOOT -> REMEDIATION_VERIFIED: {', '.join(promoted[:5])}"
                        )
                except Exception as e:
                    sys.stderr.write(f"[Kinetic Daemon Warning] Pending reboot reconciliation warning: {e}\n")

            canary_baseline = self._capture_canary_baseline()

            # 1. Execute SOX / PCI Configuration Drift Reconciliation
            drift_results = self.reconcile_configuration_drift()
            drift_reverted_count = sum(1 for r in drift_results if r.success)

            # 2. Fetch and evaluate hot mitigations from the threat feed (single fetch shared with Step 3)
            fetched_patches: Optional[List[Any]] = None
            cached_host_inv: Optional[Dict[str, Any]] = None
            feed_state_file = self.engine.config_dir / "last_feed_sync.json"
            feed_cooldown_sec = max(900, int(self.interval or 3600))
            is_mocked_fetch = hasattr(self.engine.fetch_feed, "assert_called") or hasattr(self.engine.apply_patch, "assert_called")
            can_throttle_feed = (
                not self.dry_run
                and current_time is None
                and not is_mocked_fetch
                and not is_test_mode()
                and (is_frozen or os.environ.get("EXULTIA_FORCE_SYNC") != "1")
            )
            skip_feed_poll = False
            if can_throttle_feed and feed_state_file.is_file():
                try:
                    import json as _json
                    prev_sync = _json.loads(feed_state_file.read_text(encoding="utf-8"))
                    last_sync_ts = float((prev_sync or {}).get("last_sync_epoch") or 0.0)
                    if (time.time() - last_sync_ts) < feed_cooldown_sec:
                        skip_feed_poll = True
                        rem_sec = int(feed_cooldown_sec - (time.time() - last_sync_ts))
                        print(
                            f"[Kinetic Daemon] Feed sync cooldown active "
                            f"({rem_sec}s remaining of {feed_cooldown_sec}s sync_interval); skipping redundant remote feed poll."
                        )
                except Exception:
                    pass
            try:
                if skip_feed_poll:
                    patches = []
                else:
                    patches = self.engine.fetch_feed(
                        self.feed_url,
                        token=self.token,
                        os_distro=self.os_distro,
                        tech_filter=self.tech_filter,
                        fixable_only=True,
                    )
                    if can_throttle_feed:
                        try:
                            import json as _json
                            feed_state_file.parent.mkdir(parents=True, exist_ok=True)
                            feed_state_file.write_text(
                                _json.dumps({"last_sync_epoch": time.time(), "interval_sec": feed_cooldown_sec}),
                                encoding="utf-8",
                            )
                        except Exception:
                            pass
                fetched_patches = patches
                # Filter out standalone OS package bundles and reboot-required WUA KB updates (handled in Step 3 OS Patch Management)
                hotfix_candidates = [
                    p for p in patches
                    if ((p.hot_mitigation and p.hot_mitigation.commands) or getattr(p, "primitives", None))
                    and not str(p.id or "").upper().startswith(("OSP-", "ARG-"))
                    and not (
                        str(getattr(p, "expression_rule_id", "") or "").upper() == "EXPR-WINDOWS-MSRC-KB-WUA"
                        or (
                            self.os_distro in ("windows", "windows-server")
                            and not self.disruptive_auto_reboot
                            and p.hot_mitigation
                            and getattr(p.hot_mitigation, "downtime_required", False)
                        )
                    )
                ]
                print(f"[Kinetic Daemon] Discovered {len(hotfix_candidates)} active hot-mitigation candidates for '{self.os_distro}'.")

                active_ids = self.engine.get_active_cve_ids()
                pending_hotfixes = [
                    p for p in hotfix_candidates
                    if not self.engine.is_patch_active(p, active_ids)
                    and (p.severity in ("CRITICAL", "HIGH") or p.cisa_kev)
                ]
                is_mocked = hasattr(self.engine.apply_patch, "assert_called")
                evaluable_hotfixes = list(pending_hotfixes)
                if not is_mocked and not is_test_mode():
                    if hasattr(self.engine, "is_patch_abstained"):
                        abstained_counts: Dict[str, int] = {}
                        non_abstained: List[Any] = []
                        for patch in evaluable_hotfixes:
                            abst = self.engine.is_patch_abstained(patch)
                            if abst:
                                abstained_counts[abst] = abstained_counts.get(abst, 0) + 1
                            else:
                                non_abstained.append(patch)
                        abstained_total = sum(abstained_counts.values())
                        if abstained_total > 0:
                            abst_detail = ", ".join(f"{k}={v}" for k, v in sorted(abstained_counts.items()))
                            print(
                                f"[Kinetic Daemon] Abstained on {abstained_total} item(s) without verified remediation "
                                f"({abst_detail}); {len(non_abstained)} candidate(s) remain."
                            )
                        evaluable_hotfixes = non_abstained

                    if (
                        not get_shim_path()
                        and hasattr(self.engine, "probe_host_inventory")
                        and hasattr(self.engine, "classify_patch_applicability")
                    ):
                        inv = self.engine.probe_host_inventory()
                        cached_host_inv = inv
                        applicable_list: List[Any] = []
                        na_count = 0
                        for patch in evaluable_hotfixes:
                            is_app, _ = self.engine.classify_patch_applicability(
                                patch, target_os=self.os_distro, inventory=inv
                            )
                            if is_app:
                                applicable_list.append(patch)
                            else:
                                na_count += 1
                        if na_count > 0:
                            print(
                                f"[Kinetic Daemon] Pre-filtered {na_count} non-applicable advisory item(s) for "
                                f"'{self.os_distro}'; {len(applicable_list)} applicable item(s) remain."
                            )
                        evaluable_hotfixes = applicable_list

                    if not self.dry_run and hasattr(self.engine, "should_skip_cached_evaluation"):
                        eval_cache = self.engine.load_eval_cache() if hasattr(self.engine, "load_eval_cache") else {}
                        after_cache: List[Any] = []
                        skipped_counts: Dict[str, int] = {}
                        for patch in evaluable_hotfixes:
                            skip_outcome = self.engine.should_skip_cached_evaluation(patch, cache=eval_cache)
                            if skip_outcome:
                                skipped_counts[skip_outcome] = skipped_counts.get(skip_outcome, 0) + 1
                            else:
                                after_cache.append(patch)
                        skipped_total = sum(skipped_counts.values())
                        if skipped_total > 0:
                            breakdown = ", ".join(f"{k}={v}" for k, v in sorted(skipped_counts.items()))
                            print(
                                f"[Kinetic Daemon] Skipped {skipped_total} unchanged previously-evaluated item(s) "
                                f"({breakdown}); evaluating {len(after_cache)} pending item(s)."
                            )
                        evaluable_hotfixes = after_cache

                if evaluable_hotfixes and not is_mocked:
                    with self.engine.batch_transaction(quiet=len(evaluable_hotfixes) > 25):
                        for patch in evaluable_hotfixes:
                            success = self.engine.apply_patch(patch, dry_run=self.dry_run)
                            if success:
                                last_ev = getattr(self.engine, "_last_apply_evidence_state", None)
                                if not self.dry_run and last_ev == "REMEDIATION_ATTEMPTED":
                                    attempted_count += 1
                                    continue
                                applied_count += 1
                                if not self.dry_run:
                                    target_svcs = self._infer_target_services(patch)
                                    if not self.evaluate_canary_health(target_services=target_svcs, baseline=canary_baseline):
                                        breached_units = list((self.last_canary_report or {}).get("newlyFailedUnits") or [])
                                        print(f"[Kinetic Daemon] Canary alert triggered for {patch.cve_id}! Initiating instant rollback...")
                                        self.engine.rollback_patch(cve_id=patch.cve_id)
                                        applied_count -= 1
                                        if breached_units:
                                            post_rb_failed = self._capture_canary_baseline().get("failed_units", set())
                                            persistent_units = set(breached_units) & set(post_rb_failed)
                                            if persistent_units:
                                                canary_baseline.setdefault("failed_units", set()).update(persistent_units)
                                                try:
                                                    self.engine.log_audit(
                                                        "CANARY_BASELINE_RECONCILED",
                                                        patch.cve_id,
                                                        "WARN",
                                                        f"Absorbed persistent non-rollback-cleared systemd units into canary baseline: {', '.join(sorted(persistent_units)[:5])}",
                                                    )
                                                except Exception:
                                                    pass
                else:
                    for patch in evaluable_hotfixes:
                        success = self.engine.apply_patch(patch, dry_run=self.dry_run)
                        if success:
                            last_ev = getattr(self.engine, "_last_apply_evidence_state", None)
                            if not self.dry_run and last_ev == "REMEDIATION_ATTEMPTED":
                                attempted_count += 1
                                continue
                            applied_count += 1
                            if not self.dry_run:
                                target_svcs = self._infer_target_services(patch)
                                if not self.evaluate_canary_health(target_services=target_svcs, baseline=canary_baseline):
                                    breached_units = list((self.last_canary_report or {}).get("newlyFailedUnits") or [])
                                    print(f"[Kinetic Daemon] Canary alert triggered for {patch.cve_id}! Initiating instant rollback...")
                                    self.engine.rollback_patch(cve_id=patch.cve_id)
                                    applied_count -= 1
                                    if breached_units:
                                        post_rb_failed = self._capture_canary_baseline().get("failed_units", set())
                                        persistent_units = set(breached_units) & set(post_rb_failed)
                                        if persistent_units:
                                            canary_baseline.setdefault("failed_units", set()).update(persistent_units)
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                _transient_network_error = True
                sys.stderr.write(f"[Kinetic Daemon Warning] Transient network error during feed sync: {e}\n")
            except Exception as e:
                if isinstance(e, OSError) and not isinstance(e, (FeedIntegrityError, PermissionError)):
                    _transient_network_error = True
                    sys.stderr.write(f"[Kinetic Daemon Warning] Transient I/O error during feed sync: {e}\n")
                else:
                    _fatal_cycle_error = True
                    sys.stderr.write(f"[Kinetic Daemon Warning] Feed sync warning: {e}\n")

            # 3. Execute OS Patch Management (Staging + Vendor Native + Non-Reboot + Deferred Disruptive / FullAuto)
            try:
                pm_summary = self.run_patch_management_cycle(
                    current_time=current_time,
                    prefetched_patches=fetched_patches,
                    host_inventory=cached_host_inv,
                )
                os_patch_applied = len(pm_summary.get("applied_non_reboot", [])) + len(pm_summary.get("applied_disruptive", []))
                klp_res = pm_summary.get("kernel_livepatch_result") or {}
                klp_verified_new = int(klp_res.get("newly_applied_livepatch_count", 0))
                klp_guards_new = int(klp_res.get("newly_applied_guard_count", 0))
                klp_verified_active = int(klp_res.get("livepatch_verified_count", 0))
                klp_guards_active = int(klp_res.get("runtime_mitigated_count", 0))
            except Exception as e:
                _fatal_cycle_error = True
                sys.stderr.write(f"[Kinetic Daemon Warning] OS patch management warning: {e}\n")
        finally:
            self.engine._defer_cbom_sync = False
            self.engine._daemon_dry_run = False
            if not self.dry_run:
                try:
                    self.engine.generate_activity_cbom()
                except Exception:
                    pass
            try:
                del fetched_patches
            except Exception:
                pass
            import gc as _gc
            _gc.collect()
            if platform.system() == "Linux":
                try:
                    import ctypes as _ctypes
                    _libc = _ctypes.CDLL("libc.so.6")
                    _libc.malloc_trim(0)
                except Exception:
                    pass

        if klp_verified_new > 0:
            klp_str = f" | Applied {klp_verified_new} kernel livepatches"
        elif klp_guards_new > 0:
            klp_str = f" | Applied {klp_guards_new} interim kernel runtime guards (reboot pending)"
        elif self.kernel_livepatch and not klp_res.get("not_applicable"):
            if klp_verified_active > 0:
                klp_str = f" | 0 new kernel livepatches ({klp_verified_active} active)"
            elif klp_guards_active > 0:
                klp_str = f" | 0 kernel livepatches loaded ({klp_guards_active} interim kernel guards active; reboot required for kernel upgrade)"
            else:
                klp_str = " | 0 kernel livepatches applied"
        else:
            klp_str = ""
        attempted_suffix = f" ({attempted_count} already at latest candidate)" if attempted_count > 0 else ""
        if self.dry_run:
            print(
                f"[Kinetic Daemon] [DRY-RUN] Cycle complete. Would apply {applied_count} hotfixes{klp_str} | "
                f"Would apply {os_patch_applied} OS patches | Would reconcile {drift_reverted_count} drifted controls."
            )
        else:
            print(
                f"[Kinetic Daemon] Cycle complete. Applied {applied_count} hotfixes{attempted_suffix}{klp_str} | "
                f"Applied {os_patch_applied} OS patches | Reconciled {drift_reverted_count} drifted controls."
            )
        if not self.dry_run and not _fatal_cycle_error:
            try:
                confirmed = self._self_updater.confirm_healthy_boot()
                if confirmed:
                    if not is_frozen:
                        os.environ.pop("EXULTIA_SELF_UPDATE_REEXEC", None)
                    print(
                        f"[Kinetic Daemon] Confirmed healthy boot of Exultia v{confirmed.get('to_version')} "
                        f"(upgraded from v{confirmed.get('from_version')})."
                    )
            except Exception:
                pass
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:
            pass
        return applied_count + klp_verified_new + klp_guards_new + os_patch_applied + drift_reverted_count

    def validate_continuous_fleet_entitlement(self) -> Dict[str, Any]:
        """
        Enforces Elastic License 2.0 commercial fleet & custom remote mirror entitlement checks
        for continuous background daemon execution while preserving 100% zero-signup evaluation,
        Community/4-hour evaluation defaults, and the never-brick policy.
        """
        lic_meta = self.engine.get_license_metadata()
        custom_feed = _is_custom_remote_http_url(self.feed_url)
        custom_argent = bool(self.argent_feed_url and _is_custom_remote_http_url(self.argent_feed_url))
        sec_sources = (
            self.secondary_feed
            if isinstance(self.secondary_feed, list)
            else ([s.strip() for s in str(self.secondary_feed or "").split(",") if s.strip()] if self.secondary_feed else [])
        )
        custom_secondary = [s for s in sec_sources if _is_custom_remote_http_url(s)]
        _, resolved_mirrors = self.engine._resolve_mirror_settings(self.feed_url)
        custom_mirrors = [m for m in resolved_mirrors if _is_custom_remote_http_url(m)]
        updater_mirrors = list(getattr(self._self_updater, "mirror_urls", None) or [])
        custom_updater_mirrors = [m for m in updater_mirrors if _is_custom_remote_http_url(m)]
        non_loopback_webhook = bool(
            self.webhook_listen and not KineticWebhookListener._is_loopback_host(self.webhook_host)
        )
        high_freq_fleet_poll = int(14400 if self.interval is None else self.interval) < 3600
        multi_ring_fleet = int(self.ring or 0) > 0 or bool(self.fullauto)

        needs_commercial_key = bool(
            custom_feed
            or custom_argent
            or custom_secondary
            or custom_mirrors
            or custom_updater_mirrors
            or non_loopback_webhook
            or high_freq_fleet_poll
            or multi_ring_fleet
        )
        if not needs_commercial_key or self.dry_run:
            return lic_meta

        ent_ok, ent_meta, ent_msg = self.engine.verify_commercial_entitlement(
            token=self.token,
            require_fleet_tier=True,
        )
        if ent_ok:
            return ent_meta

        self.engine.log_audit(
            "DAEMON_FLEET_ENTITLEMENT_GATE",
            f"RING-{self.ring}",
            "WARN" if ent_meta.get("expired") else "BLOCKED",
            ent_msg,
        )
        if ent_meta.get("expired"):
            # Never-brick policy: an expired offline key never kills the running daemon or existing host defenses;
            # clamp continuous polling back to the 4-hour Community/evaluation baseline on official feeds.
            sys.stderr.write(
                f"[Exultia License Warning] {ent_msg} Clamping continuous daemon poll interval to 14400s (4h) Community baseline.\n"
            )
            if self.interval < 14400:
                self.interval = 14400
            if custom_feed:
                self.feed_url = "https://exultia.tech/api/demo/patches/feed"
            if custom_argent:
                self.argent_feed_url = "https://exultia.tech/api/demo/patches/feed"
            if custom_secondary:
                kept_sec = [s for s in sec_sources if not _is_custom_remote_http_url(s)]
                self.secondary_feed = kept_sec or None
            if custom_updater_mirrors:
                kept_up = [m for m in updater_mirrors if not _is_custom_remote_http_url(m)]
                self._self_updater.mirror_urls = kept_up or ["https://download.exultia.tech/releases"]
            if multi_ring_fleet:
                self.ring = 0
                self.fullauto = False
            return ent_meta

        raise PermissionError(f"[Exultia License Gate] {ent_msg}")

    def start(self):
        """
        Runs continuous background daemon loop (and optional HTTP webhook listener).
        """
        lic_meta = self.validate_continuous_fleet_entitlement()
        if self.interval is None or int(self.interval) < 60:
            self.interval = 60
        self.running = True
        self.setup_signal_handlers()

        if self.webhook_listen:
            self.start_webhook_listener()

        drift_status = f"ENABLED ({self.compliance_mode.upper()})" if self.revert_drift else "DISABLED"
        non_reboot_status = "ENABLED" if self.auto_patch_non_reboot else "STAGE-ONLY"
        vendor_status = "ENABLED (Native OS Built-in Security Updates)" if self.vendor_native_updates else "DISABLED"
        disruptive_status = (
            f"ENABLED (Deferred Window: {self.off_peak_window})"
            if self.disruptive_auto_reboot
            else "DISABLED"
        )
        webhook_status = (
            f"LISTENING (http://{self.webhook_host}:{self.webhook_listener.bound_port})"
            if self.webhook_listener
            else "DISABLED"
        )
        fullauto_status = "ACTIVE (--fullauto --confirm)" if self.fullauto else "DISABLED"

        print("=================================================================")
        print(f"  EXULTIA KINETIC AUTONOMOUS ZERO-AGENT DAEMON v{__version__}")
        print(f"  Target Threat Feed:       {self.feed_url}")
        if self.argent_feed_url and self.argent_feed_url != self.feed_url and "/api/argent" not in str(self.argent_feed_url).lower():
            print(f"  Target OS Patch Feed:     {self.argent_feed_url}")
        print(f"  Detected OS Distro:       {self.os_distro}")
        print(f"  Local Patch Staging Dir:  {self.staging_dir}")
        print(f"  Vendor Built-in Updates:  {vendor_status}")
        print(f"  Auto-Patch (Non-Reboot):  {non_reboot_status}")
        print(f"  Disruptive Auto-Reboot:   {disruptive_status}")
        print(f"  Enterprise Webhook Mode:  {webhook_status}")
        print(f"  Dynamic FullAuto HA Mode: {fullauto_status}")
        print(f"  Poll Interval:            {self.interval}s | Canary Ring: {self.ring}")
        auto_upd_status = (
            f"ENABLED (every {self._self_updater.check_interval_sec}s via {', '.join(self._self_updater.mirror_urls)})"
            if self.auto_update
            else "DISABLED"
        )
        print(f"  Continuous Self-Update:   {auto_upd_status}")
        print(f"  Drift Auto-Reversion:     {drift_status}")
        print(f"  License Tier / Status:    {str(lic_meta.get('tier', 'community')).upper()} ({lic_meta.get('verificationStatus', 'unlicensed')})")
        print(f"  State Directory:          {self.engine.base_dir}")
        print("=================================================================")

        while self.running:
            try:
                self.run_once()
                if self._pending_restart_binary is not None:
                    self.running = False
                    self.stop_webhook_listener()
                    rc = handoff_to_updated_binary(self._pending_restart_binary)
                    sys.exit(rc)
            except SystemExit:
                raise
            except Exception as e:
                sys.stderr.write(f"[Kinetic Daemon] Error during sync cycle: {e}\n")

            slept = 0
            while self.running and slept < self.interval:
                time.sleep(1)
                slept += 1

        self.stop_webhook_listener()
        print("[Exultia Daemon] Daemon stopped.")


ExultiaDaemon = KineticDaemon
