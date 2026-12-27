#!/usr/bin/env python3
"""
Isolated v1.1.0 cross-language E2E verification harness:
  - Runs the REAL Rust yunqisentinel-hub binary with --public-url https://sentinel.yunqimc.cn
  - Places TWO local HTTP reverse proxies in front of it:
      1) Minimal Public Root Proxy (/): exposes ONLY the 4 minimal read-only GET routes
         required for out-of-the-box official signed risk intelligence at https://sentinel.yunqimc.cn:
           GET /api/v1/health
           GET /api/v1/intel/feed
           GET /api/v1/audit/sth
           GET /api/v1/audit/consistency
         Rejects every other route/method with 403, and audits EVERY request header/path/body!
      2) Legacy Prefixed Proxy (/sentinel): tests backward compatibility with legacy
         https://yunqimc.cn/sentinel clients (both pull-only intel AND opt-in FederationClient
         Ed25519 signing, enrollment, reports, votes, and appeals behind a /sentinel path prefix).
  - Verifies offline restart resilience when both Hub and proxies are shut down.
  - NEVER touches production (https://sentinel.yunqimc.cn or https://yunqimc.cn/sentinel)!
"""
import http.server
import json
import os
import re
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
JAVA_BIN = "/usr/lib/jvm/java-21-openjdk-amd64/bin/java"
JAVAC_BIN = "/usr/lib/jvm/java-21-openjdk-amd64/bin/javac"
RUST_HUB_BIN = os.path.join(ROOT, "sentinel-hub-rs/target/release/yunqisentinel-hub")

MINIMAL_PUBLIC_PATHS = {
    "/api/v1/health",
    "/api/v1/intel/feed",
    "/api/v1/audit/sth",
    "/api/v1/audit/consistency",
}


class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def make_proxy_handler(upstream_port, strip_prefix, minimal_only, audit_log):
    class ReverseProxyHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _forward(self):
            raw_path = self.path
            path_only = raw_path.split("?", 1)[0]
            content_len = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(content_len) if content_len > 0 else b""

            if audit_log is not None:
                audit_log.append({
                    "method": self.command,
                    "path": raw_path,
                    "path_only": path_only,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body_bytes": len(body),
                })

            if strip_prefix:
                if not path_only.startswith(strip_prefix + "/"):
                    self.send_response(404)
                    self.end_headers()
                    return
                upstream_path = raw_path[len(strip_prefix):]
            else:
                upstream_path = raw_path

            if minimal_only:
                if self.command != "GET" or path_only not in MINIMAL_PUBLIC_PATHS:
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b'{"error":"Route not exposed on minimal public proxy"}')
                    return

            upstream_url = f"http://127.0.0.1:{upstream_port}{upstream_path}"
            fwd_headers = {}
            for k, v in self.headers.items():
                kl = k.lower()
                if kl not in ("host", "connection", "content-length", "transfer-encoding"):
                    fwd_headers[k] = v

            req = urllib.request.Request(
                upstream_url,
                data=(body if self.command not in ("GET", "HEAD") else None),
                headers=fwd_headers,
                method=self.command,
            )
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    resp_body = resp.read()
                    self.send_response(resp.status)
                    for hk, hv in resp.headers.items():
                        if hk.lower() not in ("transfer-encoding", "connection", "content-length"):
                            self.send_header(hk, hv)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.end_headers()
                    if resp_body:
                        self.wfile.write(resp_body)
            except urllib.error.HTTPError as e:
                resp_body = e.read()
                self.send_response(e.code)
                for hk, hv in e.headers.items():
                    if hk.lower() not in ("transfer-encoding", "connection", "content-length"):
                        self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                if resp_body:
                    self.wfile.write(resp_body)

        def do_GET(self):
            self._forward()

        def do_POST(self):
            self._forward()

    return ReverseProxyHandler


def wait_ready(url, timeout_s=15.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                body = json.loads(r.read().decode("utf-8"))
                if r.status == 200 and body.get("status") == "OK":
                    return body
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"Upstream {url} did not become ready in {timeout_s}s")


def parse_bootstrap_creds(data_dir):
    txt = open(os.path.join(data_dir, "bootstrap-credentials.txt"), encoding="utf-8").read()
    owner = re.search(r"ys_owner_[A-Za-z0-9_-]+", txt).group(0)
    reviewer = re.search(r"ys_rev_[A-Za-z0-9_-]+", txt).group(0)
    return owner, reviewer


def find_jar(pattern_dir, prefix):
    matches = [
        os.path.join(pattern_dir, fn)
        for fn in os.listdir(pattern_dir)
        if fn.startswith(prefix) and fn.endswith(".jar") and not fn.endswith("-sources.jar")
    ]
    if not matches:
        raise FileNotFoundError(f"No JAR starting with {prefix} in {pattern_dir}")
    matches.sort(key=os.path.getmtime, reverse=True)
    return matches[0]


def main():
    if not os.path.isfile(RUST_HUB_BIN):
        raise SystemExit(f"Release Rust Hub binary not found at {RUST_HUB_BIN}. Build with cargo build --release first.")

    hub_data = tempfile.mkdtemp(prefix="ys-v110-hub-")
    compile_dir = tempfile.mkdtemp(prefix="ys-v110-javac-")
    work_dir = tempfile.mkdtemp(prefix="ys-v110-work-")
    minimal_audit = []
    hub_proc = None
    minimal_proxy = None
    full_proxy = None
    hub_port = 18971

    try:
        cp = ":".join([
            find_jar(os.path.join(ROOT, "sentinel-hub/build/libs"), "YunqiSentinel-Hub-"),
            find_jar(os.path.join(ROOT, "sentinel-client/build/libs"), "sentinel-client-"),
            find_jar(os.path.join(ROOT, "sentinel-api/build/libs"), "sentinel-api-"),
            find_jar(os.path.join(ROOT, "sentinel-crypto/build/libs"), "sentinel-crypto-"),
        ])
        e2e_src = os.path.join(ROOT, "sentinel-hub-rs/e2e/OfficialIntelAndPrefixE2E.java")
        subprocess.run([JAVAC_BIN, "-cp", cp, "-d", compile_dir, e2e_src], check=True)

        # 1. Start isolated Rust Hub with canonical root --public-url https://sentinel.yunqimc.cn
        hub_proc = subprocess.Popen(
            [
                RUST_HUB_BIN,
                "--data-dir", hub_data,
                "--host", "127.0.0.1",
                "--port", str(hub_port),
                "--public-url", "https://sentinel.yunqimc.cn",
                "--no-ip-refresh",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        health = wait_ready(f"http://127.0.0.1:{hub_port}/api/v1/health")
        print(f"[OK] Isolated Rust Hub ready (version={health['version']}, hubKeyId={health['hubKeyId']})")

        # Verify Rust Hub serves BOTH canonical root (/api/v1/*) AND legacy compat (/sentinel/api/v1/*)
        h_pref = wait_ready(f"http://127.0.0.1:{hub_port}/sentinel/api/v1/health")
        assert h_pref["hubKeyId"] == health["hubKeyId"]
        print("[OK] Rust Hub verified under BOTH canonical root (/api/v1/*) AND legacy path (/sentinel/api/v1/*)")

        # 2. Start minimal public root proxy (/) + legacy prefixed proxy (/sentinel)
        minimal_proxy = ReusableTCPServer(("127.0.0.1", 0), make_proxy_handler(hub_port, "", True, minimal_audit))
        full_proxy = ReusableTCPServer(("127.0.0.1", 0), make_proxy_handler(hub_port, "/sentinel", False, None))
        threading.Thread(target=minimal_proxy.serve_forever, daemon=True).start()
        threading.Thread(target=full_proxy.serve_forever, daemon=True).start()

        minimal_url = f"http://127.0.0.1:{minimal_proxy.server_address[1]}"
        full_url = f"http://127.0.0.1:{full_proxy.server_address[1]}/sentinel"
        owner, reviewer = parse_bootstrap_creds(hub_data)

        # 3. Run Java online E2E against both proxies
        run_cp = f"{compile_dir}:{cp}"
        subprocess.run(
            [JAVA_BIN, "-cp", run_cp, "OfficialIntelAndPrefixE2E", "online",
             minimal_url, full_url, owner, reviewer, work_dir],
            check=True,
        )

        # 4. Mechanically audit EVERY request that hit the minimal public proxy!
        assert len(minimal_audit) >= 4, f"Expected >=4 requests to minimal proxy, saw {len(minimal_audit)}"
        seen_paths = set()
        for entry in minimal_audit:
            assert entry["method"] == "GET", f"Non-GET request leaked to minimal proxy: {entry}"
            assert entry["path_only"] in MINIMAL_PUBLIC_PATHS, f"Unexpected route hit: {entry}"
            assert entry["body_bytes"] == 0, f"Non-zero request body on minimal proxy: {entry}"
            for forbidden_hdr in ("x-ys-keyid", "x-ys-signature", "x-ys-nonce", "authorization", "cookie"):
                assert forbidden_hdr not in entry["headers"], f"Forbidden header '{forbidden_hdr}' sent on official intel GET: {entry}"
            assert "069a79f4-44e9-4726-a5be-fca90e38aaf5" not in entry["path"], f"Player UUID leaked in URL: {entry}"
            seen_paths.add(entry["path_only"])
        assert seen_paths == MINIMAL_PUBLIC_PATHS, f"Expected exact minimal 4 routes, saw {sorted(seen_paths)}"
        print(f"[OK] Minimal Public Proxy mechanical audit PASSED ({len(minimal_audit)} requests, exact 4 GET routes, 0 secrets, 0 identity headers, 0 player UUIDs)")

        # 5. Shut down proxies & Hub -> verify offline restart resilience!
        minimal_proxy.shutdown()
        minimal_proxy.server_close()
        minimal_proxy = None
        full_proxy.shutdown()
        full_proxy.server_close()
        full_proxy = None
        hub_proc.terminate()
        hub_proc.wait(timeout=10)
        hub_proc = None

        offline_dir = os.path.join(work_dir, "offline-snapshot-node")
        subprocess.run(
            [JAVA_BIN, "-cp", run_cp, "OfficialIntelAndPrefixE2E", "offline",
             minimal_url, offline_dir, "069a79f4-44e9-4726-a5be-fca90e38aaf5"],
            check=True,
        )
        print("\nALL ISOLATED v1.1.0 CROSS-LANGUAGE + PATH-PREFIX + PRIVACY + OFFLINE E2E CHECKS PASSED!")
    finally:
        if minimal_proxy:
            minimal_proxy.shutdown()
            minimal_proxy.server_close()
        if full_proxy:
            full_proxy.shutdown()
            full_proxy.server_close()
        if hub_proc:
            hub_proc.terminate()
            try:
                hub_proc.wait(timeout=10)
            except Exception:
                hub_proc.kill()
        shutil.rmtree(hub_data, ignore_errors=True)
        shutil.rmtree(compile_dir, ignore_errors=True)
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
