#!/usr/bin/env python3
"""
Reproducible end-to-end verification and before/after memory benchmark comparing:
  1. Original Java Hub (default Docker opts: -Xms64m -Xmx256m)
  2. Original Java Hub (minimal SerialGC: -Xms16m -Xmx64m -XX:+UseSerialGC)
  3. Rewritten Rust Hub (yunqisentinel-hub release binary)

Also verifies:
  - Real unmodified Java FederationClient <-> Rust Hub (12-step cryptographic E2E)
  - Bidirectional data-dir interoperability (Java Hub -> Rust Hub -> Java Hub on same hub-data/)
  - Embedded React WebUI assets + API contract + SSE stream
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
JAVA_BIN = "/usr/lib/jvm/java-21-openjdk-amd64/bin/java"
JAVAC_BIN = "/usr/lib/jvm/java-21-openjdk-amd64/bin/javac"
JAVA_HUB_JAR = os.path.join(ROOT, "sentinel-hub/build/libs/YunqiSentinel-Hub-1.0.0.jar")
RUST_HUB_BIN = os.path.join(ROOT, "sentinel-hub-rs/target/release/yunqisentinel-hub")


def http_get_json(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def http_get_text(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.status, r.read().decode("utf-8", errors="replace"), dict(r.headers)


def wait_ready(port, timeout_s=15.0):
    t0 = time.monotonic()
    deadline = t0 + timeout_s
    while time.monotonic() < deadline:
        try:
            st, body = http_get_json(f"http://127.0.0.1:{port}/api/v1/health")
            if st == 200 and body.get("status") == "OK":
                return (time.monotonic() - t0) * 1000.0, body
        except Exception:
            time.sleep(0.02)
    raise RuntimeError(f"Hub on port {port} did not become ready within {timeout_s}s")


def parse_bootstrap_creds(data_dir):
    txt = open(os.path.join(data_dir, "bootstrap-credentials.txt"), encoding="utf-8").read()
    owner = re.search(r"ys_owner_[A-Za-z0-9_-]+", txt).group(0)
    reviewer = re.search(r"ys_rev_[A-Za-z0-9_-]+", txt).group(0)
    enroll = re.search(r"ys_join_[A-Za-z0-9_-]+", txt).group(0)
    return owner, reviewer, enroll


def read_proc_mem(pid):
    out = {}
    with open(f"/proc/{pid}/status", encoding="utf-8") as f:
        for line in f:
            for k in ("VmRSS:", "VmHWM:", "VmSize:", "Threads:"):
                if line.startswith(k):
                    out[k[:-1]] = line.split(":", 1)[1].strip()
    with open(f"/proc/{pid}/smaps_rollup", encoding="utf-8") as f:
        for line in f:
            for k in ("Pss:", "Rss:", "Private_Dirty:", "Anonymous:"):
                if line.startswith(k):
                    out["smaps_" + k[:-1]] = line.split(":", 1)[1].strip()
    return out


def parse_kb(val):
    return int(val.split()[0])


def run_java_client_e2e_against_rust():
    print("\n=== 1. Real Java FederationClient <-> Rust Hub E2E & WebUI Verification ===")
    d = tempfile.mkdtemp(prefix="ys-e2e-rust-")
    compile_dir = tempfile.mkdtemp(prefix="ys-e2e-javac-")
    client_work = tempfile.mkdtemp(prefix="ys-e2e-client-")
    port = 18931
    proc = None
    try:
        # Compile JavaClientRustHubE2E against real repo JARs / compiled classes
        cp = ":".join([
            JAVA_HUB_JAR,
            os.path.join(ROOT, "sentinel-client/build/classes/java/main"),
            os.path.join(ROOT, "sentinel-client/build/libs/sentinel-client-1.0.0.jar"),
            os.path.join(ROOT, "sentinel-api/build/libs/sentinel-api-1.0.0.jar"),
            os.path.join(ROOT, "sentinel-crypto/build/libs/sentinel-crypto-1.0.0.jar"),
        ])
        e2e_java = os.path.join(ROOT, "sentinel-hub-rs/e2e/JavaClientRustHubE2E.java")
        subprocess.run([JAVAC_BIN, "-cp", cp, "-d", compile_dir, e2e_java], check=True)

        proc = subprocess.Popen(
            [RUST_HUB_BIN, "--data-dir", d, "--host", "127.0.0.1", "--port", str(port), "--no-ip-refresh"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        startup_ms, health = wait_ready(port)
        print(f"Rust Hub started in {startup_ms:.1f} ms (hubKeyId={health['hubKeyId']})")

        # Verify embedded WebUI HTML + JS/CSS asset loading
        st, html, hdrs = http_get_text(f"http://127.0.0.1:{port}/")
        assert st == 200 and "<!doctype html" in html.lower(), "WebUI index.html failed"
        assets = re.findall(r'(?:src|href)="\./(assets/[^"]+)"', html)
        assert len(assets) >= 2, f"Expected >=2 WebUI assets, found {assets}"
        for asset in assets:
            ast, abody, _ = http_get_text(f"http://127.0.0.1:{port}/{asset}")
            assert ast == 200 and len(abody) > 100, f"Asset {asset} failed"
        print(f"[OK] WebUI embedded index.html + {len(assets)} Vite bundle assets served cleanly from Rust binary")

        owner, reviewer, enroll = parse_bootstrap_creds(d)
        run_cp = f"{compile_dir}:{cp}"
        subprocess.run(
            [JAVA_BIN, "-cp", run_cp, "JavaClientRustHubE2E",
             f"http://127.0.0.1:{port}", owner, reviewer, enroll, client_work],
            check=True,
        )
    finally:
        if proc:
            proc.terminate()
            proc.wait(timeout=10)
        shutil.rmtree(d, ignore_errors=True)
        shutil.rmtree(compile_dir, ignore_errors=True)
        shutil.rmtree(client_work, ignore_errors=True)


def run_bidirectional_datadir_interop():
    print("\n=== 2. Bidirectional Data-Directory Interoperability (Java -> Rust -> Java) ===")
    d = tempfile.mkdtemp(prefix="ys-datadir-interop-")
    port_j1, port_r, port_j2 = 18941, 18942, 18943
    try:
        # Phase A: Java Hub initializes hub-data/ (encrypted Ed25519 keyfile + SQLite DB + genesis STH)
        pj1 = subprocess.Popen(
            [JAVA_BIN, "-Xms32m", "-Xmx96m", "-jar", JAVA_HUB_JAR,
             "--data-dir", d, "--host", "127.0.0.1", "--port", str(port_j1), "--no-ip-refresh"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        _, h_j1 = wait_ready(port_j1)
        owner, reviewer, _ = parse_bootstrap_creds(d)
        # Invite a server via Java Hub
        req = urllib.request.Request(
            f"http://127.0.0.1:{port_j1}/api/v1/servers/invite",
            data=json.dumps({"serverName": "FromJava", "operatorClusterId": "c-mig", "role": "MEMBER_SERVER"}).encode(),
            headers={"Authorization": f"Bearer {owner}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 201
        pj1.terminate()
        pj1.wait(timeout=10)
        print(f"[OK] Phase A (Java init): hubKeyId={h_j1['hubKeyId']}, treeSize={h_j1['treeSize']}, root={h_j1['rootHashHex'][:16]}...")

        # Phase B: Rust Hub opens the EXACT SAME hub-data/ (decrypts Java PBKDF2+AES-GCM keyfile & verifies Java Merkle audit DB!)
        pr = subprocess.Popen(
            [RUST_HUB_BIN, "--data-dir", d, "--host", "127.0.0.1", "--port", str(port_r), "--no-ip-refresh"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        _, h_r = wait_ready(port_r)
        assert h_r["hubKeyId"] == h_j1["hubKeyId"], f"hubKeyId mismatch: {h_r} vs {h_j1}"
        assert h_r["hubPublicKeyBase64"] == h_j1["hubPublicKeyBase64"], "hubPublicKeyBase64 mismatch"
        assert h_r["treeSize"] == h_j1["treeSize"], "treeSize mismatch"
        assert h_r["rootHashHex"] == h_j1["rootHashHex"], "rootHashHex mismatch"

        # Verify Java-created Owner Bearer token authenticates on Rust Hub
        vreq = urllib.request.Request(
            f"http://127.0.0.1:{port_r}/api/v1/auth/verify",
            data=b"{}",
            headers={"Authorization": f"Bearer {owner}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(vreq, timeout=5) as r:
            vbody = json.loads(r.read().decode())
            assert r.status == 200 and vbody["role"] == "OWNER"

        # Append a new audit entry via Rust Hub (publish a punishment as Owner)
        preq = urllib.request.Request(
            f"http://127.0.0.1:{port_r}/api/v1/punishments",
            data=json.dumps({
                "eventId": "pun_rust_appended",
                "target": {"namespace": "MOJANG_ONLINE", "uuid": "11111111-2222-3333-4444-555555555555", "username": "MigTest", "localServerId": ""},
                "action": "STAFF_ALERT",
                "reason": "Appended by Rust Hub"
            }).encode(),
            headers={"Authorization": f"Bearer {owner}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(preq, timeout=5) as r:
            assert r.status == 201
        _, h_r2 = http_get_json(f"http://127.0.0.1:{port_r}/api/v1/health")
        assert h_r2["treeSize"] == h_j1["treeSize"] + 1
        pr.terminate()
        pr.wait(timeout=10)
        print(f"[OK] Phase B (Rust opened Java hub-data/): exact key & root match, appended entry -> treeSize={h_r2['treeSize']}")

        # Phase C: Java Hub re-opens the Rust-extended hub-data/ and verifies the Rust-signed audit entry!
        pj2 = subprocess.Popen(
            [JAVA_BIN, "-Xms32m", "-Xmx96m", "-jar", JAVA_HUB_JAR,
             "--data-dir", d, "--host", "127.0.0.1", "--port", str(port_j2), "--no-ip-refresh"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        _, h_j2 = wait_ready(port_j2)
        assert h_j2["hubKeyId"] == h_r2["hubKeyId"]
        assert h_j2["treeSize"] == h_r2["treeSize"]
        assert h_j2["rootHashHex"] == h_r2["rootHashHex"]
        _, audit_j2 = http_get_json(f"http://127.0.0.1:{port_j2}/api/v1/audit/entries?limit=50")
        assert audit_j2["chainValid"] is True and len(audit_j2["entries"]) == h_r2["treeSize"]
        pj2.terminate()
        pj2.wait(timeout=10)
        print(f"[OK] Phase C (Java re-opened Rust-extended hub-data/): full Merkle chain valid, treeSize={h_j2['treeSize']}, root={h_j2['rootHashHex'][:16]}...")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def run_memory_benchmark():
    print("\n=== 3. Before / After Real Memory & Startup Benchmark ===")
    java_size = os.path.getsize(JAVA_HUB_JAR) / (1024 * 1024)
    rust_size = os.path.getsize(RUST_HUB_BIN) / (1024 * 1024)
    print(f"Artifact sizes: Java Shadow JAR = {java_size:.2f} MiB | Rust Native Binary = {rust_size:.2f} MiB")

    def measure(label, cmd, port):
        d = tempfile.mkdtemp(prefix="ys-mem-bench-")
        proc = None
        try:
            full_cmd = cmd + ["--data-dir", d, "--host", "127.0.0.1", "--port", str(port), "--no-ip-refresh"]
            t0 = time.monotonic()
            proc = subprocess.Popen(full_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            startup_ms, _ = wait_ready(port)
            # Hit typical WebUI + API endpoints
            for path in ["/", "/api/v1/health", "/api/v1/ip/lookup?ip=1.1.1.1",
                         "/api/v1/ip/lookup?ip=2606:4700:4700::1111",
                         "/api/v1/audit/entries?limit=50", "/api/v1/servers", "/api/v1/reports"]:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
                    r.read()
            time.sleep(5)
            idle_mem = read_proc_mem(proc.pid)

            # Burst load: 200 sequential API lookups
            t_load = time.monotonic()
            for i in range(200):
                p = "/api/v1/ip/lookup?ip=1.1.1.1" if i % 2 == 0 else "/api/v1/health"
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{p}", timeout=5) as r:
                    r.read()
            load_ms = (time.monotonic() - t_load) * 1000.0
            time.sleep(2)
            post_load_mem = read_proc_mem(proc.pid)

            print(f"\n--- {label} ---")
            print(f"  Startup to /api/v1/health : {startup_ms:.1f} ms")
            print(f"  200-req burst latency     : {load_ms:.1f} ms ({load_ms/200:.2f} ms/req)")
            print(f"  Idle VmRSS / VmHWM        : {idle_mem['VmRSS']} / {idle_mem['VmHWM']}")
            print(f"  Idle PSS / Private_Dirty  : {idle_mem['smaps_Pss']} / {idle_mem['smaps_Private_Dirty']}")
            print(f"  Idle Threads              : {idle_mem['Threads']}")
            print(f"  Post-load VmRSS / PSS     : {post_load_mem['VmRSS']} / {post_load_mem['smaps_Pss']}")
            return {
                "label": label,
                "startup_ms": startup_ms,
                "load_ms": load_ms,
                "idle_rss_kb": parse_kb(idle_mem["VmRSS"]),
                "idle_pss_kb": parse_kb(idle_mem["smaps_Pss"]),
                "idle_dirty_kb": parse_kb(idle_mem["smaps_Private_Dirty"]),
                "hwm_kb": parse_kb(idle_mem["VmHWM"]),
                "threads": int(idle_mem["Threads"]),
                "post_rss_kb": parse_kb(post_load_mem["VmRSS"]),
            }
        finally:
            if proc:
                proc.terminate()
                proc.wait(timeout=10)
            shutil.rmtree(d, ignore_errors=True)

    r_java_def = measure(
        "Java Hub (Default Docker: -Xms64m -Xmx256m)",
        [JAVA_BIN, "-Xms64m", "-Xmx256m", "-jar", JAVA_HUB_JAR],
        18951,
    )
    r_java_min = measure(
        "Java Hub (Min-tuned SerialGC: -Xms16m -Xmx64m -XX:+UseSerialGC)",
        [JAVA_BIN, "-Xms16m", "-Xmx64m", "-XX:+UseSerialGC", "-jar", JAVA_HUB_JAR],
        18952,
    )
    r_rust = measure(
        "Rust Hub (yunqisentinel-hub release)",
        [RUST_HUB_BIN],
        18953,
    )

    print("\n=== Summary Comparison ===")
    ratio_def = r_java_def["idle_rss_kb"] / max(1, r_rust["idle_rss_kb"])
    ratio_min = r_java_min["idle_rss_kb"] / max(1, r_rust["idle_rss_kb"])
    ratio_pss = r_java_def["idle_pss_kb"] / max(1, r_rust["idle_pss_kb"])
    print(f"Idle VmRSS reduction vs Java default   : {ratio_def:.1f}x ({r_java_def['idle_rss_kb']/1024:.1f} MiB -> {r_rust['idle_rss_kb']/1024:.1f} MiB)")
    print(f"Idle VmRSS reduction vs Java SerialGC  : {ratio_min:.1f}x ({r_java_min['idle_rss_kb']/1024:.1f} MiB -> {r_rust['idle_rss_kb']/1024:.1f} MiB)")
    print(f"Idle PSS reduction vs Java default     : {ratio_pss:.1f}x ({r_java_def['idle_pss_kb']/1024:.1f} MiB -> {r_rust['idle_pss_kb']/1024:.1f} MiB)")
    print(f"Startup speedup vs Java default        : {r_java_def['startup_ms']/max(0.1, r_rust['startup_ms']):.1f}x ({r_java_def['startup_ms']:.0f} ms -> {r_rust['startup_ms']:.1f} ms)")


if __name__ == "__main__":
    run_java_client_e2e_against_rust()
    run_bidirectional_datadir_interop()
    run_memory_benchmark()
