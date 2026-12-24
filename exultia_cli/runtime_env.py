"""
Sanitized host execution environment helpers for Exultia standalone binaries.
Prevents bundled musl / PyInstaller / staticx shared-library paths (LD_LIBRARY_PATH,
LD_PRELOAD, etc.) from leaking into glibc or FreeBSD host binaries such as `sshd -t`
or `systemctl`.
"""

import inspect
import ipaddress
import os
import platform
import shutil
import ssl
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


_ORIG_URLOPEN = urllib.request.urlopen

_RUNTIME_NETWORK_CONFIG: Dict[str, Optional[str]] = {
    "proxy": None,
    "http_proxy": None,
    "https_proxy": None,
    "no_proxy": None,
    "ca_bundle": None,
}


_LINUX_CA_BUNDLE_CANDIDATES = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
)

_LINUX_CA_DIR_CANDIDATES = (
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
)


def _is_readable_nonempty_file(path_str: str) -> bool:
    if not path_str:
        return False
    try:
        return os.path.isfile(path_str) and os.access(path_str, os.R_OK) and os.path.getsize(path_str) > 0
    except OSError:
        return False


def _validate_proxy_url(raw: str) -> str:
    cleaned = str(raw).strip()
    if not cleaned:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid proxy URL (contains whitespace or control characters): {raw!r}")
    if cleaned.lower() in ("none", "direct", "off"):
        return ""
    candidate = cleaned if "://" in cleaned else f"http://{cleaned}"
    parsed = urllib.parse.urlparse(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported proxy scheme '{parsed.scheme}'; only http:// and https:// proxies are supported.")
    if not parsed.hostname:
        raise ValueError(f"Invalid proxy URL (missing hostname): {raw!r}")
    return candidate


def mask_proxy_url(proxy_url: Optional[str]) -> Optional[str]:
    if not proxy_url:
        return proxy_url
    try:
        parts = urllib.parse.urlsplit(proxy_url)
        if parts.username is not None or parts.password is not None:
            hostport = parts.hostname or ""
            if ":" in hostport and not hostport.startswith("["):
                hostport = f"[{hostport}]"
            if parts.port is not None:
                hostport = f"{hostport}:{parts.port}"
            masked_netloc = f"***@{hostport}"
            return urllib.parse.urlunsplit((parts.scheme, masked_netloc, parts.path, parts.query, parts.fragment))
    except Exception:
        pass
    return proxy_url


def resolve_custom_ca_bundle() -> Optional[str]:
    """Resolve explicit custom/corporate CA cert file or directory path."""
    rt_ca = (_RUNTIME_NETWORK_CONFIG.get("ca_bundle") or "").strip()
    if rt_ca:
        return os.path.expanduser(rt_ca)
    for var in ("EXULTIA_CA_BUNDLE", "EXULTIA_CA_CERT", "EXULTIA_SERVER_CA_CERT", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        val = (os.environ.get(var) or "").strip()
        if val:
            return os.path.expanduser(val)
    return None


def _resolve_effective_proxies() -> Tuple[Optional[str], Optional[str], Optional[str]]:
    def _first(*vals: Optional[str]) -> Optional[str]:
        for v in vals:
            if v is not None and str(v).strip():
                return str(v).strip()
        return None

    rt_proxy = _RUNTIME_NETWORK_CONFIG.get("proxy")
    rt_http = _RUNTIME_NETWORK_CONFIG.get("http_proxy")
    rt_https = _RUNTIME_NETWORK_CONFIG.get("https_proxy")
    rt_no = _RUNTIME_NETWORK_CONFIG.get("no_proxy")

    env_ex_proxy = _first(os.environ.get("EXULTIA_PROXY"))
    env_ex_http = _first(os.environ.get("EXULTIA_HTTP_PROXY"))
    env_ex_https = _first(os.environ.get("EXULTIA_HTTPS_PROXY"))
    env_ex_no = _first(os.environ.get("EXULTIA_NO_PROXY"))

    std_http = _first(os.environ.get("HTTP_PROXY"), os.environ.get("http_proxy"), os.environ.get("ALL_PROXY"), os.environ.get("all_proxy"))
    std_https = _first(os.environ.get("HTTPS_PROXY"), os.environ.get("https_proxy"), os.environ.get("ALL_PROXY"), os.environ.get("all_proxy"))
    std_no = _first(os.environ.get("NO_PROXY"), os.environ.get("no_proxy"))

    eff_http = _first(rt_http, rt_proxy, env_ex_http, env_ex_proxy, std_http)
    eff_https = _first(rt_https, rt_proxy, env_ex_https, env_ex_proxy, std_https)
    eff_no = _first(rt_no, env_ex_no, std_no)

    if eff_http:
        try:
            eff_http = _validate_proxy_url(eff_http) or None
        except ValueError:
            eff_http = None
    if eff_https:
        try:
            eff_https = _validate_proxy_url(eff_https) or None
        except ValueError:
            eff_https = None
    return eff_http, eff_https, eff_no


def configure_network_runtime(
    proxy: Optional[str] = None,
    http_proxy: Optional[str] = None,
    https_proxy: Optional[str] = None,
    no_proxy: Optional[str] = None,
    ca_bundle: Optional[str] = None,
    strict: bool = True,
) -> Dict[str, Optional[str]]:
    """Configure runtime HTTP/HTTPS proxy, no_proxy, and corporate root CA path."""
    if proxy is not None:
        norm = _validate_proxy_url(proxy)
        _RUNTIME_NETWORK_CONFIG["proxy"] = norm or None
        if not norm:
            os.environ.pop("EXULTIA_PROXY", None)
    if http_proxy is not None:
        norm = _validate_proxy_url(http_proxy)
        _RUNTIME_NETWORK_CONFIG["http_proxy"] = norm or None
        if not norm:
            os.environ.pop("EXULTIA_HTTP_PROXY", None)
    if https_proxy is not None:
        norm = _validate_proxy_url(https_proxy)
        _RUNTIME_NETWORK_CONFIG["https_proxy"] = norm or None
        if not norm:
            os.environ.pop("EXULTIA_HTTPS_PROXY", None)
    if no_proxy is not None:
        cleaned_no = str(no_proxy).strip()
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned_no):
            raise ValueError("Invalid no_proxy value (contains control characters).")
        if cleaned_no.lower() in ("", "none", "off", "default"):
            _RUNTIME_NETWORK_CONFIG["no_proxy"] = None
            for k in ("EXULTIA_NO_PROXY", "NO_PROXY", "no_proxy"):
                os.environ.pop(k, None)
        else:
            _RUNTIME_NETWORK_CONFIG["no_proxy"] = cleaned_no
    if ca_bundle is not None:
        cleaned_ca = str(ca_bundle).strip()
        if cleaned_ca.lower() in ("", "none", "default", "system", "reset"):
            _RUNTIME_NETWORK_CONFIG["ca_bundle"] = None
            os.environ.pop("EXULTIA_CA_BUNDLE", None)
        else:
            expanded_ca = os.path.expanduser(cleaned_ca)
            if strict:
                if not os.path.exists(expanded_ca) or not os.access(expanded_ca, os.R_OK):
                    raise FileNotFoundError(f"Custom corporate CA path not found or unreadable: {expanded_ca}")
                if os.path.isfile(expanded_ca) and os.path.getsize(expanded_ca) == 0:
                    raise FileNotFoundError(f"Custom corporate CA path is empty: {expanded_ca}")
            _RUNTIME_NETWORK_CONFIG["ca_bundle"] = expanded_ca
            os.environ["EXULTIA_CA_BUNDLE"] = expanded_ca
            if os.path.isfile(expanded_ca) and detect_system_ca_bundle() is None:
                os.environ["SSL_CERT_FILE"] = expanded_ca
                os.environ["CURL_CA_BUNDLE"] = expanded_ca

    eff_http = _RUNTIME_NETWORK_CONFIG["http_proxy"] or _RUNTIME_NETWORK_CONFIG["proxy"]
    eff_https = _RUNTIME_NETWORK_CONFIG["https_proxy"] or _RUNTIME_NETWORK_CONFIG["proxy"]
    eff_no = _RUNTIME_NETWORK_CONFIG["no_proxy"]
    if eff_http:
        os.environ["HTTP_PROXY"] = eff_http
        os.environ["http_proxy"] = eff_http
    elif proxy == "" or http_proxy == "" or str(proxy or "").strip().lower() in ("none", "direct", "off"):
        os.environ.pop("HTTP_PROXY", None)
        os.environ.pop("http_proxy", None)
    if eff_https:
        os.environ["HTTPS_PROXY"] = eff_https
        os.environ["https_proxy"] = eff_https
    elif proxy == "" or https_proxy == "" or str(proxy or "").strip().lower() in ("none", "direct", "off"):
        os.environ.pop("HTTPS_PROXY", None)
        os.environ.pop("https_proxy", None)
    if eff_no:
        os.environ["NO_PROXY"] = eff_no
        os.environ["no_proxy"] = eff_no

    return get_network_runtime_status()


def get_network_runtime_status() -> Dict[str, Optional[str]]:
    """Return masked runtime proxy, no_proxy, custom CA, system CA, and bundled CA status."""
    eff_http, eff_https, eff_no = _resolve_effective_proxies()
    rt_proxy = _RUNTIME_NETWORK_CONFIG.get("proxy") or (os.environ.get("EXULTIA_PROXY") or "").strip() or None
    return {
        "proxy": mask_proxy_url(rt_proxy),
        "http_proxy": mask_proxy_url(eff_http),
        "https_proxy": mask_proxy_url(eff_https),
        "no_proxy": eff_no,
        "ca_bundle": resolve_custom_ca_bundle(),
        "system_ca_bundle": detect_system_ca_bundle(),
        "bundled_ca_bundle": detect_bundled_ca_bundle(),
    }


def detect_bundled_ca_bundle() -> Optional[str]:
    """Return the bundled Mozilla root CA PEM path (via certifi / PyInstaller _MEIPASS) if available."""
    try:
        import certifi  # type: ignore

        cpath = certifi.where()
        if _is_readable_nonempty_file(cpath):
            return cpath
    except Exception:
        pass
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        for rel in (
            os.path.join("certifi", "cacert.pem"),
            "cacert.pem",
        ):
            cand = os.path.join(meipass, rel)
            if _is_readable_nonempty_file(cand):
                return cand
    return None


def detect_system_ca_bundle() -> Optional[str]:
    """Return the first readable non-empty POSIX/Linux TLS CA bundle path."""
    if platform.system() == "Windows":
        return None
    env_ca = (os.environ.get("SSL_CERT_FILE") or "").strip()
    if _is_readable_nonempty_file(env_ca):
        return env_ca
    for candidate in _LINUX_CA_BUNDLE_CANDIDATES:
        if _is_readable_nonempty_file(candidate):
            return candidate
    return None


def configure_tls_ca_bundle() -> Optional[str]:
    """Ensure SSL_CERT_FILE / SSL_CERT_DIR point to valid CA roots (with bundled certifi fallback)."""
    if platform.system() == "Windows":
        return detect_bundled_ca_bundle()
    cafile = detect_system_ca_bundle() or detect_bundled_ca_bundle()
    if cafile:
        os.environ["SSL_CERT_FILE"] = cafile
    env_dir = (os.environ.get("SSL_CERT_DIR") or "").strip()
    if not env_dir or not os.path.isdir(env_dir):
        for ca_dir in _LINUX_CA_DIR_CANDIDATES:
            if os.path.isdir(ca_dir):
                os.environ["SSL_CERT_DIR"] = ca_dir
                break
    return cafile


def _load_custom_ca_into_context(ctx: ssl.SSLContext, ca_path: str) -> None:
    """Load a custom corporate root CA file (PEM/DER) or directory of certs into SSLContext."""
    if os.path.isdir(ca_path):
        loaded = 0
        try:
            ctx.load_verify_locations(capath=ca_path)
        except ssl.SSLError:
            pass
        for entry in sorted(os.listdir(ca_path)):
            if not entry.lower().endswith((".pem", ".crt", ".cer", ".der")):
                continue
            full = os.path.join(ca_path, entry)
            if not _is_readable_nonempty_file(full):
                continue
            try:
                ctx.load_verify_locations(cafile=full)
                loaded += 1
            except ssl.SSLError:
                try:
                    with open(full, "rb") as f:
                        ctx.load_verify_locations(cadata=f.read())
                    loaded += 1
                except (OSError, ssl.SSLError):
                    continue
        if loaded == 0:
            raise ValueError(f"Custom corporate CA directory contained no loadable certificates: {ca_path}")
        return

    if os.path.isfile(ca_path):
        try:
            ctx.load_verify_locations(cafile=ca_path)
            return
        except ssl.SSLError as pem_err:
            try:
                with open(ca_path, "rb") as f:
                    raw_bytes = f.read()
                ctx.load_verify_locations(cadata=raw_bytes)
                return
            except (OSError, ssl.SSLError) as der_err:
                raise ValueError(
                    f"Failed to load corporate root CA certificate from {ca_path}: {der_err}"
                ) from pem_err

    raise FileNotFoundError(f"Custom corporate CA path not found: {ca_path}")


def build_tls_context() -> ssl.SSLContext:
    """Create a strict verified SSLContext using system CA roots, bundled Mozilla CA fallback, and any custom corporate CA."""
    custom_ca = resolve_custom_ca_bundle()
    bundled_ca = detect_bundled_ca_bundle()
    sys_ca = detect_system_ca_bundle() if platform.system() != "Windows" else None
    configure_tls_ca_bundle()

    if sys_ca:
        ctx = ssl.create_default_context(cafile=sys_ca)
    else:
        ctx = ssl.create_default_context()

    # Additive bundled Mozilla CA bundle (certifi): ensures fresh/un-updated Windows Server VMs
    # and minimal Linux containers trust modern roots (e.g., Google Trust Services / Cloudflare)
    # without ever dropping enterprise/domain-joined OS root CAs already loaded above.
    if bundled_ca and os.path.abspath(bundled_ca) != os.path.abspath(sys_ca or ""):
        try:
            ctx.load_verify_locations(cafile=bundled_ca)
        except Exception:
            pass

    if hasattr(ssl, "VERIFY_X509_STRICT") and hasattr(ctx, "verify_flags"):
        ctx.verify_flags |= ssl.VERIFY_X509_STRICT

    if custom_ca:
        if os.path.abspath(custom_ca) != os.path.abspath(sys_ca or ""):
            _load_custom_ca_into_context(ctx, custom_ca)
        # Only relax VERIFY_X509_STRICT when explicitly requested via Exultia's own CA env vars,
        # never merely because ambient REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE is present.
        if (
            (os.environ.get("EXULTIA_CA_BUNDLE") or os.environ.get("EXULTIA_CA_CERT") or _RUNTIME_NETWORK_CONFIG.get("ca_bundle"))
            and hasattr(ssl, "VERIFY_X509_STRICT")
            and is_legacy_ca_ext_allowed()
        ):
            ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


def _host_matches_no_proxy(hostname: Optional[str], no_proxy_csv: Optional[str]) -> bool:
    if not hostname or not no_proxy_csv:
        return False
    host = hostname.strip().lower().strip("[]")
    if not host:
        return False
    host_ip: Optional[Any] = None
    try:
        host_ip = ipaddress.ip_address(host)
    except ValueError:
        host_ip = None

    for raw_entry in no_proxy_csv.split(","):
        entry = raw_entry.strip().lower()
        if not entry:
            continue
        if entry == "*":
            return True
        if entry.startswith("[") and "]" in entry:
            entry = entry[1:entry.index("]")]
        elif ":" in entry and "/" not in entry:
            entry = entry.split(":", 1)[0]
        if host_ip is not None:
            try:
                if "/" in entry:
                    if host_ip in ipaddress.ip_network(entry, strict=False):
                        return True
                elif host_ip == ipaddress.ip_address(entry):
                    return True
            except ValueError:
                pass
        dom = entry.lstrip(".")
        if not dom:
            continue
        if host == dom or host.endswith(f".{dom}"):
            return True
    return False


def _supports_context_kwarg(fn: Any) -> bool:
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(p.name == "context" or p.kind == inspect.Parameter.VAR_KEYWORD for p in params)


_SENSITIVE_REDIRECT_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "x-operator-key",
    "x-exultia-api-id",
    "x-webhook-token",
    "cookie",
})


class _CredentialStrippingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip bearer/operator credentials when redirected across origins or downgraded off HTTPS."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        try:
            old_p = urllib.parse.urlparse(req.full_url)
            new_p = urllib.parse.urlparse(new_req.full_url)
            old_scheme = (old_p.scheme or "").lower()
            new_scheme = (new_p.scheme or "").lower()
            cross_origin = (
                old_scheme != new_scheme
                or (old_p.netloc or "").lower() != (new_p.netloc or "").lower()
            )
            downgrade = old_scheme == "https" and new_scheme != "https"
            if downgrade:
                raise urllib.error.HTTPError(newurl, 403, f"Refusing HTTPS-to-{new_scheme or 'unknown'} redirect downgrade", headers, fp)
            if cross_origin:
                for hdr_dict in (new_req.headers, getattr(new_req, "unredirected_hdrs", {})):
                    for k in list(hdr_dict.keys()):
                        if str(k).lower() in _SENSITIVE_REDIRECT_HEADERS:
                            hdr_dict.pop(k, None)
        except urllib.error.HTTPError:
            raise
        except Exception:
            for hdr_dict in (new_req.headers, getattr(new_req, "unredirected_hdrs", {})):
                for k in list(hdr_dict.keys()):
                    if str(k).lower() in _SENSITIVE_REDIRECT_HEADERS:
                        hdr_dict.pop(k, None)
        return new_req


def open_url(req: Any, timeout: float = 30) -> Any:
    """Open URL with verified host/corporate CA context and proxy support while preserving urllib mocks."""
    configure_tls_ca_bundle()
    fn = urllib.request.urlopen
    if fn is not _ORIG_URLOPEN:
        target = getattr(fn, "side_effect", None) if hasattr(fn, "assert_called") else fn
        if callable(target) and _supports_context_kwarg(target):
            return fn(req, timeout=timeout, context=build_tls_context())
        return fn(req, timeout=timeout)

    ctx = build_tls_context()
    eff_http, eff_https, eff_no = _resolve_effective_proxies()
    proxy_map: Dict[str, str] = {}
    if eff_http:
        proxy_map["http"] = eff_http
    if eff_https:
        proxy_map["https"] = eff_https

    target_url = req.full_url if hasattr(req, "full_url") else str(req)
    parsed_target = urllib.parse.urlparse(target_url)
    target_scheme = (parsed_target.scheme or "").lower()
    if target_scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {target_scheme!r} (only http/https allowed)")
    hostname = parsed_target.hostname
    handlers: List[Any] = [
        _CredentialStrippingRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    ]
    if proxy_map:
        if _host_matches_no_proxy(hostname, eff_no):
            handlers.append(urllib.request.ProxyHandler({}))
        else:
            handlers.append(urllib.request.ProxyHandler(proxy_map))

    opener = urllib.request.build_opener(*handlers)
    return opener.open(req, timeout=timeout)


_SENSITIVE_LOADER_VARS = (
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "LD_AUDIT",
    "DYLD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
)

_POSIX_ADMIN_DIRS = (
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
)


def is_test_mode() -> bool:
    """
    Returns True ONLY when KINETIC_TEST_MODE=1 is set in an unfrozen source checkout.
    Compiled standalone binaries (`sys.frozen`) unconditionally disable all test bypasses.
    """
    if getattr(sys, "frozen", False):
        return False
    return os.environ.get("KINETIC_TEST_MODE") == "1"


def get_shim_path() -> str:
    """Return EXULTIA_SHIM_PATH only outside frozen standalone binaries."""
    if getattr(sys, "frozen", False):
        return ""
    return (os.environ.get("EXULTIA_SHIM_PATH") or "").strip()


def is_legacy_ca_ext_allowed() -> bool:
    """Return True only when legacy CA extension relaxation is opted in outside frozen binaries."""
    if getattr(sys, "frozen", False):
        return False
    return os.environ.get("EXULTIA_ALLOW_LEGACY_CA_EXTENSIONS") == "1"


def get_self_update_binary_override() -> str:
    """Return EXULTIA_SELF_UPDATE_BINARY only outside frozen standalone binaries."""
    if getattr(sys, "frozen", False):
        return ""
    return (os.environ.get("EXULTIA_SELF_UPDATE_BINARY") or "").strip()


def clean_host_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Return a clean copy of os.environ safe for invoking host OS utilities."""
    env = os.environ.copy()
    if platform.system() != "Windows":
        for var in _SENSITIVE_LOADER_VARS:
            env.pop(var, None)

        shim_path = get_shim_path() if is_test_mode() else ""
        existing_parts = [p for p in (env.get("PATH") or "").split(":") if p]
        merged: List[str] = []
        if shim_path:
            merged.append(shim_path)
        for p in _POSIX_ADMIN_DIRS:
            if p not in merged:
                merged.append(p)
        for p in existing_parts:
            if p not in merged:
                merged.append(p)
        env["PATH"] = ":".join(merged)

    if extra:
        env.update(extra)
    return env


def resolve_host_binary(name: str, fallback_paths: Tuple[str, ...] = ()) -> Optional[str]:
    """Locate a host OS binary using the sanitized administrative PATH and fallbacks."""
    env = clean_host_env()
    found = shutil.which(name, path=env.get("PATH"))
    if found:
        return found
    eff_fallbacks = list(fallback_paths)
    if name.lower() in ("powershell", "powershell.exe"):
        ps_fb = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        if ps_fb not in eff_fallbacks:
            eff_fallbacks.append(ps_fb)
    for fp in eff_fallbacks:
        p = Path(fp)
        if p.exists() and os.access(p, os.X_OK):
            return str(p)
    return None
