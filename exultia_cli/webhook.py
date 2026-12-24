from collections import OrderedDict
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .engine import KineticEngine
from .runtime_env import is_test_mode


class KineticWebhookListener:
    """
    Enterprise Webhook & HTTP Control Listener for the Exultia Kinetic Daemon.
    Allows external enterprise patch management consoles (ServiceNow, Ansible
    Automation Platform / AWX, Red Hat Satellite, BigFix, Rundeck, SCCM) to:
      - Trigger on-demand feed + vendor-native patching (`POST /webhook/trigger`)
      - Schedule or update deferred disruptive windows (`POST /webhook/defer`)
      - Trigger sub-second deterministic rollbacks (`POST /webhook/rollback`)
      - Query real-time patch & HA readiness status (`GET /health`, `GET /api/v1/status`)
    """

    MAX_BODY_BYTES = 65536  # 64 KB cap against memory-exhaustion DoS (DAEMON-CRIT-02)

    def __init__(
        self,
        engine: KineticEngine,
        host: str = "127.0.0.1",
        port: int = 8765,
        secret: Optional[str] = None,
        os_filter: Optional[str] = None,
        feed_url: str = "https://exultia.tech/api/patches/feed",
        argent_feed_url: str = "https://exultia.tech/api/patches/feed",
        secondary_feed: Optional[Any] = None,
        dry_run: bool = False,
        ssl_certfile: Optional[str] = None,
        ssl_keyfile: Optional[str] = None,
        allow_insecure_remote: bool = False,
    ):
        self.engine = engine
        self.host = host
        self.port = int(port)
        self.ssl_certfile = ssl_certfile or os.environ.get("EXULTIA_WEBHOOK_TLS_CERT")
        self.ssl_keyfile = ssl_keyfile or os.environ.get("EXULTIA_WEBHOOK_TLS_KEY")
        has_tls = bool(self.ssl_certfile and self.ssl_keyfile)
        if not self._is_loopback_host(host):
            env_allow_http = (
                not getattr(sys, "frozen", False)
                and os.environ.get("EXULTIA_WEBHOOK_ALLOW_REMOTE_HTTP") == "1"
            )
            if not has_tls and not (allow_insecure_remote or env_allow_http):
                raise PermissionError(
                    f"Refusing plaintext HTTP webhook listener on non-loopback address '{host}' without TLS "
                    "(configure ssl_certfile/ssl_keyfile or bind 127.0.0.1)"
                )
            if not is_test_mode():
                ent_ok, _ent_meta, ent_msg = self.engine.verify_commercial_entitlement(require_fleet_tier=True)
                if not ent_ok:
                    raise PermissionError(
                        f"[Exultia License Gate] Remote non-loopback webhook orchestration on '{host}' requires commercial fleet entitlement: {ent_msg}"
                    )
        self.explicit_unauthenticated_test = (
            secret is None and is_test_mode()
        )
        resolved_secret = (
            secret
            or os.environ.get("EXULTIA_WEBHOOK_SECRET")
            or (getattr(engine, "sideloaded_preferences", None) or {}).get("webhook_secret")
        )
        if not resolved_secret and not self.explicit_unauthenticated_test:
            # Auto-provision a persistent CSPRNG secret so the listener never runs unauthenticated in production
            secret_file = self.engine.config_dir / "webhook.secret"
            try:
                if secret_file.exists():
                    resolved_secret = secret_file.read_text(encoding="utf-8").strip()
                if not resolved_secret:
                    resolved_secret = secrets.token_hex(24)
                    self.engine.config_dir.mkdir(parents=True, exist_ok=True)
                    try:
                        fd = os.open(str(secret_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                        try:
                            os.write(fd, (resolved_secret + "\n").encode("utf-8"))
                        finally:
                            os.close(fd)
                        os.chmod(secret_file, 0o600)
                    except Exception:
                        secret_file.write_text(resolved_secret + "\n", encoding="utf-8")
            except Exception:
                resolved_secret = secrets.token_hex(24)

        self.secret = resolved_secret
        self.os_filter = os_filter
        self.feed_url = feed_url
        self.argent_feed_url = argent_feed_url
        self.secondary_feed = secondary_feed
        self.dry_run = dry_run
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._ssl_context: Optional[ssl.SSLContext] = None
        self._engine_lock = threading.Lock()
        self._auth_lock = threading.Lock()
        self._seen_nonces: "OrderedDict[str, float]" = OrderedDict()
        self.trigger_history: List[Dict[str, Any]] = []

    @staticmethod
    def _is_loopback_host(host: str) -> bool:
        clean = str(host or "").strip().lower().strip("[]")
        if clean in ("127.0.0.1", "::1", "localhost"):
            return True
        try:
            return ipaddress.ip_address(clean).is_loopback
        except ValueError:
            return False

    def _verify_auth(self, headers: Any, raw_body: bytes) -> bool:
        if not self.secret:
            # Only permit empty secret when KINETIC_TEST_MODE=1 explicitly initialized secret=None
            return bool(self.explicit_unauthenticated_test)

        is_non_loopback = not self._is_loopback_host(self.host)

        if not is_non_loopback:
            auth_header = str(headers.get("Authorization", "") or "")
            expected_bearer = f"Bearer {self.secret}"
            if auth_header and hmac.compare_digest(
                auth_header.encode("utf-8"), expected_bearer.encode("utf-8")
            ):
                return True

            token_header = str(headers.get("X-Webhook-Token", "") or "")
            if token_header and hmac.compare_digest(
                token_header.encode("utf-8"), self.secret.encode("utf-8")
            ):
                return True

        sig_header = str(headers.get("X-Exultia-Signature", "") or "")
        if sig_header.startswith("sha256="):
            provided = sig_header.split("=", 1)[1].strip()
            ts_header = str(headers.get("X-Exultia-Timestamp", "") or "").strip()
            nonce_header = str(headers.get("X-Exultia-Nonce", "") or "").strip()

            # Enforce timestamp + single-use nonce anti-replay on non-loopback listeners or whenever supplied
            if is_non_loopback and (not ts_header or not nonce_header):
                return False
            if ts_header:
                try:
                    req_ts = float(ts_header)
                except ValueError:
                    return False
                now_ts = time.time()
                if abs(now_ts - req_ts) > 300.0:
                    return False
                if nonce_header:
                    replay_key = f"{ts_header}:{nonce_header}:{provided}"
                else:
                    body_sha = hashlib.sha256(raw_body).hexdigest()
                    replay_key = f"{ts_header}:{body_sha}"
                with self._auth_lock:
                    cutoff = now_ts - 300.0
                    stale_keys = [k for k, t_exp in self._seen_nonces.items() if t_exp < cutoff]
                    for sk in stale_keys:
                        self._seen_nonces.pop(sk, None)
                    if replay_key in self._seen_nonces:
                        return False
                signed_payload = (
                    f"{ts_header}.{nonce_header}.".encode("utf-8") + raw_body
                    if nonce_header
                    else f"{ts_header}.".encode("utf-8") + raw_body
                )
                expected = hmac.new(
                    self.secret.encode("utf-8"),
                    signed_payload,
                    hashlib.sha256,
                ).hexdigest()
                if hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8")):
                    with self._auth_lock:
                        self._seen_nonces[replay_key] = now_ts
                        while len(self._seen_nonces) > 4096:
                            self._seen_nonces.popitem(last=False)
                    return True
                return False

            expected = hmac.new(
                self.secret.encode("utf-8"),
                raw_body,
                hashlib.sha256,
            ).hexdigest()
            if hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8")):
                return True

        return False

    def handle_trigger_payload(self, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        mode = str(payload.get("mode", "non-reboot")).strip().lower()
        target_os = payload.get("os") or self.os_filter
        include_vendor = bool(payload.get("include_vendor_native", True))
        force_disruptive = bool(payload.get("force_disruptive_now", mode in ("disruptive", "all", "fullauto")))
        source_console = str(payload.get("source", "enterprise-webhook"))
        dry_run = True if self.dry_run else bool(payload.get("dry_run", False))
        kernel_livepatch = bool(payload.get("kernel_livepatch", payload.get("livepatch", False)))

        # Security Gate (DAEMON-CRIT-02): Never accept arbitrary shell hooks or external feed URLs from HTTP POST body
        if payload.get("pre_patch_hook") or payload.get("post_patch_hook") or payload.get("secondary_feed") or payload.get("secondary_feeds"):
            self.engine.log_audit(
                "WEBHOOK_SECURITY_POLICY",
                "PAYLOAD_HOOK_OVERRIDE_BLOCKED",
                "BLOCKED",
                f"Ignored untrusted pre_patch_hook/post_patch_hook/secondary_feed in webhook request from '{source_console}'",
            )

        with self._engine_lock:
            host_policy = self.engine.get_patch_policy()
            trusted_secondary_feed = self.secondary_feed or host_policy.secondary_feeds
            trusted_pre_hook = host_policy.pre_patch_hook
            trusted_post_hook = host_policy.post_patch_hook

            if mode == "fullauto":
                confirmed = bool(payload.get("confirm", False))
                if not confirmed:
                    return 400, {
                        "ok": False,
                        "error": "fullauto mode via webhook requires explicit 'confirm': true in request payload",
                    }
                ent_ok, _ent_meta, ent_msg = self.engine.verify_commercial_entitlement(require_fleet_tier=True)
                if not ent_ok:
                    return 403, {
                        "ok": False,
                        "error": f"[Exultia License Gate] fullauto mode via webhook requires commercial fleet entitlement: {ent_msg}",
                    }
                res = self.engine.execute_fullauto_cycle(
                    confirm=True,
                    os_filter=target_os,
                    feed_url=self.feed_url,
                    argent_feed_url=self.argent_feed_url,
                    secondary_feed=trusted_secondary_feed,
                    pre_patch_hook=trusted_pre_hook,
                    post_patch_hook=trusted_post_hook,
                    simulated_metrics=payload.get("simulated_metrics") if is_test_mode() else None,
                    dry_run=dry_run,
                )
            elif mode == "vendor-native":
                res = self.engine.execute_vendor_native_updates(
                    os_filter=target_os,
                    include_disruptive=force_disruptive,
                    enable_builtin_autoupdate=True,
                    dry_run=dry_run,
                )
            else:
                res = self.engine.execute_staged_patch_policy(
                    os_filter=target_os,
                    feed_url=self.argent_feed_url,
                    secondary_feed=trusted_secondary_feed,
                    auto_patch_non_reboot=True,
                    disruptive_auto_reboot=(mode in ("disruptive", "all")) or force_disruptive,
                    off_peak_window=str(payload.get("off_peak_window", "02:00-05:00")),
                    deferred_windows=payload.get("deferred_windows"),
                    defer_disruptive_until=payload.get("defer_disruptive_until"),
                    vendor_native_updates=include_vendor,
                    kernel_livepatch=kernel_livepatch,
                    force_disruptive_now=force_disruptive,
                    dry_run=dry_run,
                )

            event = {
                "event_id": f"WH-{int(time.time() * 1000)}",
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "source": source_console,
                "mode": mode,
                "result": res,
            }
            self.trigger_history.append(event)
            self.trigger_history = self.trigger_history[-500:]
            self.engine.log_audit(
                "WEBHOOK_TRIGGER",
                event["event_id"],
                "SUCCESS",
                f"External webhook trigger from '{source_console}' (mode={mode})",
            )
            return 200, {"ok": True, "webhook_event": event}

    def handle_defer_payload(self, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        if self.dry_run:
            pol_doc = (
                self.engine.get_patch_policy().to_dict()
                if self.engine.policy_file.exists()
                else None
            )
            return 200, {
                "ok": True,
                "dry_run": True,
                "message": "Dry-run mode: deferred patch window mutation skipped.",
                "patch_policy": pol_doc,
            }
        with self._engine_lock:
            policy = self.engine.get_patch_policy()
            if "off_peak_window" in payload and payload["off_peak_window"]:
                policy.off_peak_window = str(payload["off_peak_window"])
            if "deferred_windows" in payload and isinstance(payload["deferred_windows"], list):
                policy.deferred_windows = [str(x) for x in payload["deferred_windows"]]
                if policy.deferred_windows:
                    policy.off_peak_window = ", ".join(policy.deferred_windows)
            if "defer_disruptive_until" in payload:
                policy.defer_disruptive_until = payload["defer_disruptive_until"]

            self.engine.save_patch_policy(policy)
            self.engine.log_audit(
                "WEBHOOK_DEFER",
                "POLICY-DEFER",
                "SUCCESS",
                f"Updated deferred windows={policy.deferred_windows}, defer_until={policy.defer_disruptive_until}",
            )
            return 200, {
                "ok": True,
                "patch_policy": policy.to_dict(),
            }

    def _build_handler(self):
        listener = self

        class WebhookHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any):
                return

            def _send_json(self, status_code: int, data: Dict[str, Any]):
                body = json.dumps(data, indent=2).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parsed = urlparse(self.path)
                if parsed.path == "/health":
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "service": "exultia-webhook-listener",
                        },
                    )
                elif parsed.path in ("/api/v1/status", "/webhook/status"):
                    if not listener._verify_auth(self.headers, b""):
                        listener.engine.log_audit("WEBHOOK_AUTH", parsed.path, "DENIED", "Unauthorized status read attempt", sync_cbom=False)
                        self._send_json(401, {"ok": False, "error": "Unauthorized webhook request"})
                        return
                    st = listener.engine.status()
                    readiness = listener.engine.assess_dynamic_patch_readiness()
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "service": "exultia-webhook-listener",
                            "bound_address": f"{listener.host}:{listener.bound_port}",
                            "triggers_processed": len(listener.trigger_history),
                            "dynamic_readiness": readiness,
                            "status": st,
                        },
                    )
                elif parsed.path in ("/webhook/cbom", "/api/v1/cbom"):
                    if not listener._verify_auth(self.headers, b""):
                        listener.engine.log_audit("WEBHOOK_AUTH", parsed.path, "DENIED", "Unauthorized CBOM export attempt", sync_cbom=False)
                        self._send_json(401, {"ok": False, "error": "Unauthorized webhook request"})
                        return
                    cbom = listener.engine.generate_activity_cbom()
                    self._send_json(200, cbom)
                else:
                    self._send_json(404, {"ok": False, "error": f"Unknown endpoint {parsed.path}"})

            def do_POST(self):
                parsed = urlparse(self.path)
                try:
                    length = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "Invalid Content-Length header"})
                    return

                if length < 0 or length > listener.MAX_BODY_BYTES:
                    self._send_json(
                        413,
                        {
                            "ok": False,
                            "error": f"Payload exceeds maximum allowed size ({listener.MAX_BODY_BYTES} bytes)",
                        },
                    )
                    return

                raw_body = self.rfile.read(length) if length > 0 else b""

                if not listener._verify_auth(self.headers, raw_body):
                    listener.engine.log_audit("WEBHOOK_AUTH", parsed.path, "DENIED", "Invalid webhook token/signature", sync_cbom=False)
                    self._send_json(401, {"ok": False, "error": "Unauthorized webhook request"})
                    return

                try:
                    payload = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                except Exception as e:
                    self._send_json(400, {"ok": False, "error": f"Invalid JSON payload: {e}"})
                    return

                if not isinstance(payload, dict):
                    self._send_json(400, {"ok": False, "error": "Webhook payload must be a JSON object"})
                    return

                if parsed.path in ("/webhook/trigger", "/api/v1/patch/trigger"):
                    code, resp = listener.handle_trigger_payload(payload)
                    self._send_json(code, resp)
                elif parsed.path in ("/webhook/defer", "/api/v1/patch/defer"):
                    code, resp = listener.handle_defer_payload(payload)
                    self._send_json(code, resp)
                elif parsed.path in ("/webhook/rollback", "/api/v1/patch/rollback"):
                    cve_id = payload.get("cve_id")
                    latest = bool(payload.get("latest", not bool(cve_id)))
                    if listener.dry_run:
                        self._send_json(200, {"ok": True, "dry_run": True, "cve_id": cve_id, "latest": latest})
                    else:
                        with listener._engine_lock:
                            ok = listener.engine.rollback_patch(cve_id=cve_id, latest=latest)
                        self._send_json(200 if ok else 404, {"ok": ok, "cve_id": cve_id, "latest": latest})
                else:
                    self._send_json(404, {"ok": False, "error": f"Unknown webhook endpoint {parsed.path}"})

        return WebhookHandler

    @property
    def bound_port(self) -> int:
        if self._server:
            return int(self._server.server_address[1])
        return self.port

    def start_background(self) -> int:
        if self._server is not None:
            return self.bound_port

        handler_cls = self._build_handler()
        listener_ref = self
        if self.ssl_certfile and self.ssl_keyfile:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=self.ssl_certfile, keyfile=self.ssl_keyfile)
            self._ssl_context = ctx
        else:
            self._ssl_context = None

        class _HardenedWebhookServer(ThreadingHTTPServer):
            allow_reuse_address = True

            def finish_request(self, request: Any, client_address: Any):
                request.settimeout(15.0)
                if listener_ref._ssl_context is not None:
                    try:
                        ssl_sock = listener_ref._ssl_context.wrap_socket(request, server_side=True)
                    except (ssl.SSLError, OSError, TimeoutError):
                        try:
                            request.close()
                        except Exception:
                            pass
                        return
                    try:
                        self.RequestHandlerClass(ssl_sock, client_address, self)
                    finally:
                        try:
                            ssl_sock.close()
                        except Exception:
                            pass
                else:
                    self.RequestHandlerClass(request, client_address, self)

        self._server = _HardenedWebhookServer((self.host, self.port), handler_cls)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="ExultiaWebhookListener",
            daemon=True,
        )
        self._thread.start()

        if not self.dry_run:
            policy = self.engine.get_patch_policy()
            policy.webhook_enabled = True
            policy.webhook_host = self.host
            policy.webhook_port = self.bound_port
            self.engine.save_patch_policy(policy)

        scheme = "https" if self._ssl_context is not None else "http"
        print(f"[Exultia Webhook] Enterprise listener active on {scheme}://{self.host}:{self.bound_port}")
        return self.bound_port

    def serve_forever(self):
        self.start_background()
        try:
            while self._thread and self._thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None
            self._thread = None
