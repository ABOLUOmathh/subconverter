#!/usr/bin/env python3
"""Offline E2E regression test suite for subconverter."""

import argparse
import base64
import concurrent.futures
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import yaml
except ImportError:
    yaml = None


CLASH_FIXTURE_YAML = """proxies:
  - name: "HK SS Node"
    type: ss
    server: 198.51.100.1
    port: 8388
    cipher: aes-256-gcm
    password: "123456"
    udp: true
    udp-over-tcp: true
    udp-over-tcp-version: 2
    plugin: obfs
    plugin-opts:
      mode: tls
      host: example.com
  - name: "SSR Legacy Node"
    type: ssr
    server: 198.51.100.2
    port: 8389
    cipher: aes-256-cfb
    password: "ssr-password"
    protocol: origin
    obfs: plain
  - name: "US VMess IPv6"
    type: vmess
    server: 2001:db8::10
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    alterId: 0
    cipher: auto
    tls: true
    servername: vmess.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: vmess.example.com
  - name: "JP Trojan IPv6"
    type: trojan
    server: "[2001:db8::20]"
    port: 443
    password: "p@ss#word=1"
    sni: trojan.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: gun
    udp: true
  - name: "SG Snell Numeric"
    type: snell
    server: 198.51.100.3
    port: 6160
    psk: "998877"
    version: 3
  - name: "WARP WireGuard"
    type: wireguard
    server: 162.159.192.1
    port: 2408
    ip: 172.16.0.2
    ipv6: 2606:4700:110::2
    public-key: bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
    private-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    reserved: [139, 184, 125]
    allowed-ips:
      - 0.0.0.0/0
      - "::/0"
    mtu: 1280
  - name: "DE Hysteria1"
    type: hysteria
    server: 198.51.100.4
    port: 443
    auth-str: hy1auth
    up: 50 Mbps
    down: 100 Mbps
    alpn:
      - h3
    sni: hy1.example.com
  - name: "TW Hysteria2"
    type: hysteria2
    server: 198.51.100.5
    port: 443
    ports: 443,10000-10010
    password: "hy2#pass"
    up: "100 Mbps"
    down: "200 Mbps"
    obfs: salamander
    obfs-password: "obfs#pw"
    sni: hy2.example.com
    alpn:
      - h3
  - name: "UK AnyTLS"
    type: anytls
    server: 198.51.100.6
    port: 443
    password: "any@tls#pw"
    sni: anytls.example.com
    client-fingerprint: chrome
    alpn:
      - h2
      - http/1.1
    udp: true
  - name: "US VLESS Reality"
    type: vless
    server: 198.51.100.7
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    tls: true
    flow: xtls-rprx-vision
    servername: reality.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI
      short-id: ab12cd34
  - name: "FR VLESS XHTTP"
    type: vless
    server: 198.51.100.8
    port: 443
    uuid: 33333333-3333-3333-3333-333333333333
    tls: true
    network: xhttp
    xhttp-opts:
      path: /xhttp
      headers:
        Host: xhttp.example.com
  - name: "KR OneSocks"
    type: os
    server: 198.51.100.9
    port: 9000
    cipher: aes-128-ctr
    password: "os@password"
    udp-over-tcp: true
    udp-over-tcp-version: 2
    e: true
    h: os-header
  - name: "NL HeySocks"
    type: xhttp
    server: 198.51.100.10
    port: 9001
    cipher: aes-128-ctr
    password: "hskey:04deadbeef"
    udp-over-tcp: true
    fake-net:
      tcp: "deadbeef"
      udp: "cafebabe"
    path: /ignored-in-singbox
  - name: "SG TUIC v5"
    type: tuic
    server: 198.51.100.11
    port: 443
    uuid: 44444444-4444-4444-4444-444444444444
    password: "tuic:pw"
    sni: tuic.example.com
    alpn:
      - h3
    congestion-controller: bbr
    udp-relay-mode: quic
    request-timeout: 8000
"""

PART2_CLASH_YAML = """proxies:
  - name: "Part2 Mieru"
    type: mieru
    server: 198.51.100.30
    port: 2010
    port-range: 2010-2020
    transport: TCP
    username: mieruuser
    password: "123456"
    multiplexing: MULTIPLEXING_LOW
    handshake-mode: HANDSHAKE_STANDARD
    traffic-pattern: WEB_BROWSING
    udp: true
  - name: "Part2 SSH"
    type: ssh
    server: 198.51.100.31
    port: 2222
    username: sshuser
    password: "ssh#pass"
    client-version: SSH-2.0-OpenSSH_9.6
    server-fingerprint: SHA256:testfp
  - name: "Part2 Naive"
    type: naive
    server: 198.51.100.32
    port: 443
    username: naiveuser
    password: "naive#pass"
    sni: naive.example.com
    quic: true
    quic-congestion-control: bbr
    insecure-concurrency: 2
    udp-over-tcp: true
    udp-over-tcp-version: 2
    udp: true
    extra-headers:
      X-Test: naive
  - name: "Part2 AnyTLS"
    type: anytls
    server: 198.51.100.33
    port: 443
    password: "anytls#pass"
    sni: any2.example.com
    alpn: [h2, http/1.1]
    idle-session-check-interval: 30
    idle-session-timeout: 60
    min-idle-session: 2
    udp: true
  - name: "Part2 VLESS XHTTP"
    type: vless
    server: 198.51.100.34
    port: 443
    uuid: 55555555-5555-5555-5555-555555555555
    network: xhttp
    tls: true
    servername: xhttp.example.com
    alpn: [h2]
    xhttp-opts:
      path: /xhttp
      mode: packet-up
      headers:
        Host: xhttp.example.com
  - name: "Part2 VLESS WS"
    type: vless
    server: 198.51.100.35
    port: 443
    uuid: 66666666-6666-6666-6666-666666666666
    network: ws
    tls: true
    servername: ws.example.com
    alpn: [http/1.1]
    ws-opts:
      path: /ws
      headers:
        Host: ws.example.com
  - name: "Part2 Snell5"
    type: snell
    server: 198.51.100.36
    port: 6160
    psk: snellpsk
    version: 5
    obfs-opts:
      mode: http
      host: snell.example.com
  - name: "Part2 Hy2"
    type: hysteria2
    server: 198.51.100.37
    port: 443
    ports: 10000-10020
    hop-interval: 25
    password: hy2password
    obfs: salamander
    obfs-password: salapass
    down: 200 Mbps
    sni: hy2b.example.com
    alpn: [h3]
    udp: true
  - name: "Part2 TUIC"
    type: tuic
    server: 198.51.100.38
    port: 443
    uuid: 77777777-7777-7777-7777-777777777777
    password: tuicpassword
    sni: tuic2.example.com
    alpn: [h3]
    congestion-controller: bbr
    udp-relay-mode: native
"""

URI_FIXTURE_LINES = [
    "ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:sspass").decode().rstrip("=") + "@[2001:db8::1]:8388#HK%20SS%20v6",
    "trojan://p%40ss%23word@[2001:db8::2]:443?sni=tj.example.com&alpn=h2,http/1.1#JP%20Trojan%20v6",
    "vless://22222222-2222-2222-2222-222222222222@[2001:db8::3]:443?security=reality&encryption=none&type=grpc&serviceName=g&sni=vl.example.com&pbk=MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI&sid=1234&fp=chrome#US%20VLESS%20v6",
    "hy2://hy2%40pw@[2001:db8::4]:443?mport=10000-10020&obfs=salamander&obfs-password=o%23p&sni=hy2.example.com#TW%20Hy2%20v6",
    "tuic://44444444-4444-4444-4444-444444444444:tuic%3Apw@[2001:db8::5]:443?congestion_control=bbr&alpn=h3&sni=tuic.example.com#SG%20TUIC%20v6",
    "anytls://any%23pw@[2001:db8::6]:443?sni=any.example.com&fp=chrome&alpn=h2,http/1.1&udp=1#UK%20AnyTLS%20v6",
    "os://os%40pw@[2001:db8::7]:9000?cipher=aes-128-ctr&uot=1&uot-version=2&e=1&h=hdr#KR%20OS%20v6",
    "heysocks://hskey%3A04deadbeef@[2001:db8::8]:9001?cipher=aes-128-ctr&uot=1&fake-tcp=deadbeef&fake-udp=cafebabe#NL%20HS%20v6",
]


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FixtureState:
    def __init__(self):
        self.lock = threading.Lock()
        self.hits = {}
        self.rt_payload = ""
        self.rt_slots = {}

    def record(self, path):
        with self.lock:
            self.hits[path] = self.hits.get(path, 0) + 1


def make_handler(state):
    class FixtureHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            state.record(path)

            if path == "/sub-clash":
                body = CLASH_FIXTURE_YAML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/yaml; charset=utf-8")
                self.send_header("Subscription-Userinfo", "upload=1024; download=2048; total=10737418240; expire=1999999999")
                self.end_headers()
                self.wfile.write(body)
            elif path == "/sub-uris":
                body = ("\n".join(URI_FIXTURE_LINES) + "\n").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
            elif path == "/rt-uris":
                qs = urllib.parse.parse_qs(parsed.query)
                slot = qs.get("slot", [""])[0]
                raw = state.rt_slots.get(slot, state.rt_payload) if slot else state.rt_payload
                body = raw.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
            elif path == "/sub-part2":
                body = PART2_CLASH_YAML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/yaml; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
            elif path == "/sub-slow":
                time.sleep(0.3)
                body = CLASH_FIXTURE_YAML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/yaml; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
            elif path == "/rules-prepend.yaml":
                body = b"rules:\n  - DOMAIN-SUFFIX,prepend.example.com,DIRECT\n  - IP-CIDR,198.51.100.0/24,DIRECT,no-resolve\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/yaml; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
            elif path == "/rules-append.txt":
                body = b"# comment\nDOMAIN,append.example.com,DIRECT\nIP-CIDR6,2001:db8::/32,DIRECT,no-resolve\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
            elif path == "/rules-invalid.yaml":
                body = b"payload:\n  - DOMAIN,bad.example.com\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/yaml; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
            elif path == "/ruleset-cn.list":
                body = b"DOMAIN-SUFFIX,cn\nIP-CIDR,114.114.114.0/24,no-resolve\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, fmt, *args):
            return

    return FixtureHandler


def http_get(url):
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode("utf-8")


def assert_true(cond, msg):
    if not cond:
        raise AssertionError(msg)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, help="Path to subconverter binary")
    parser.add_argument("--base-dir", required=True, help="Path to subconverter base/ directory")
    parser.add_argument("--container-image", default="", help="Optional container image to run dynamic musl binary")
    parser.add_argument("--sing-box", default="", help="Optional path to sing-box binary for config check")
    parser.add_argument("--dump-dir", default="", help="Optional directory to save generated configs for inspection")
    args = parser.parse_args()

    assert_true(yaml is not None, "PyYAML is required to run regression tests")
    binary_path = os.path.abspath(args.binary)
    base_dir_path = os.path.abspath(args.base_dir)
    sing_box_path = os.path.abspath(args.sing_box) if args.sing_box else ""
    dump_dir_path = os.path.abspath(args.dump_dir) if args.dump_dir else ""

    state = FixtureState()
    mock_port = pick_free_port()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", mock_port), make_handler(state))
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()

    tmpdir = tempfile.mkdtemp(prefix="sc-regtest-")
    log_path = os.path.join(tmpdir, "subconverter.log")
    sc_port = pick_free_port()
    proc = None
    container_name = f"sc-regtest-{os.getpid()}" if args.container_image else ""

    def stop_subconverter():
        if container_name:
            subprocess.run(["podman", "stop", "-t", "2", container_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    try:
        workdir = os.path.join(tmpdir, "work")
        shutil.copytree(base_dir_path, workdir, ignore=shutil.ignore_patterns("subconverter", "subconverter.exe"))
        # Write lightweight offline pref.ini referencing local rulesets only
        pref_ini = os.path.join(workdir, "pref.ini")
        with open(pref_ini, "w", encoding="utf-8") as f:
            f.write(
                f"[common]\n"
                f"api_mode=false\n"
                f"api_access_token=testtoken\n"
                f"base_path=base\n"
                f"clash_rule_base=base/all_base.tpl\n"
                f"surge_rule_base=base/all_base.tpl\n"
                f"surfboard_rule_base=base/all_base.tpl\n"
                f"mellow_rule_base=base/all_base.tpl\n"
                f"quan_rule_base=base/all_base.tpl\n"
                f"quanx_rule_base=base/all_base.tpl\n"
                f"loon_rule_base=base/all_base.tpl\n"
                f"sssub_rule_base=base/all_base.tpl\n"
                f"singbox_rule_base=base/all_base.tpl\n"
                f"proxy_config=NONE\n"
                f"proxy_ruleset=NONE\n"
                f"proxy_subscription=NONE\n"
                f"[node_pref]\n"
                f"clash_use_new_field_name=true\n"
                f"singbox_add_clash_modes=true\n"
                f"[rulesets]\n"
                f"enabled=true\n"
                f"overwrite_original_rules=true\n"
                f"ruleset=🎯 全球直连,http://127.0.0.1:{mock_port}/ruleset-cn.list\n"
                f"ruleset=🐟 漏网之鱼,[]FINAL\n"
                f"[proxy_groups]\n"
                f"custom_proxy_group=!!import:snippets/groups.txt\n"
                f"[proxy_provider]\n"
                f"interval=3600\n"
                f"proxy_direct=true\n"
                f"[template]\n"
                f"template_path=templates\n"
                f"singbox.allow_lan=true\n"
                f"singbox.mixed_port=2080\n"
                f"[aliases]\n"
                f"/mieru=/sub?target=mieru\n"
                f"/ssh=/sub?target=ssh\n"
                f"/naive=/sub?target=naive\n"
                f"[server]\n"
                f"listen=127.0.0.1\n"
                f"port={sc_port}\n"
                f"[advanced]\n"
                f"log_level=verbose\n"
                f"enable_cache=true\n"
                f"cache_subscription=60\n"
                f"cache_config=300\n"
                f"cache_ruleset=300\n"
                f"cache_max_entries=4\n"
                f"cache_max_age=86400\n"
            )
        outside_dir = os.path.join(workdir, "base_outside")
        os.makedirs(outside_dir, exist_ok=True)
        with open(os.path.join(outside_dir, "evil.yml"), "w", encoding="utf-8") as f:
            f.write("sentinel_evil_key: true\n")
        with open(os.path.join(workdir, "base", "prefix_bypass.ini"), "w", encoding="utf-8") as f:
            f.write(
                "[custom]\n"
                "clash_rule_base=base_outside/evil.yml\n"
                "enable_rule_generator=true\n"
                "overwrite_original_rules=true\n"
                f"ruleset=🎯 全球直连,http://127.0.0.1:{mock_port}/ruleset-cn.list\n"
                "ruleset=🐟 漏网之鱼,[]FINAL\n"
                "custom_proxy_group=!!import:snippets/groups.txt\n"
            )
        ext_singbox_ini = os.path.join(workdir, "base", "singbox_standalone.ini")
        with open(ext_singbox_ini, "w", encoding="utf-8") as f:
            f.write(
                "[custom]\n"
                "singbox_rule_base=base/singbox.json\n"
                "enable_rule_generator=true\n"
                "overwrite_original_rules=true\n"
                f"ruleset=🎯 全球直连,http://127.0.0.1:{mock_port}/ruleset-cn.list\n"
                "ruleset=🐟 漏网之鱼,[]FINAL\n"
                "custom_proxy_group=!!import:snippets/groups.txt\n"
            )

        log_file = open(log_path, "w", encoding="utf-8")
        if args.container_image:
            bin_copy = os.path.join(workdir, "subconverter")
            shutil.copy2(binary_path, bin_copy)
            os.chmod(bin_copy, 0o755)
            cmd = [
                "podman", "run", "--rm",
                "--name", container_name,
                "--security-opt", "label=disable",
                "--network=host",
                "-v", f"{workdir}:/runtime",
                "-w", "/runtime",
                args.container_image,
                "/runtime/subconverter", "-f", "/runtime/pref.ini",
            ]
        else:
            cmd = [binary_path, "-f", pref_ini]
        proc = subprocess.Popen(
            cmd,
            cwd=workdir,
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )

        # Wait for healthz
        base_url = f"http://127.0.0.1:{sc_port}"
        ready = False
        for _ in range(50):
            try:
                status, _, body = http_get(f"{base_url}/healthz")
                if status == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.1)
        assert_true(ready, "subconverter failed to start /healthz")

        # 1. /healthz and /version
        status, _, body = http_get(f"{base_url}/healthz")
        assert_true(status == 200, f"/healthz status={status}")
        hz = json.loads(body)
        assert_true(hz.get("status") == "ok" and "version" in hz, f"bad healthz: {hz}")

        status, _, body = http_get(f"{base_url}/version")
        assert_true(status == 200 and "subconverter" in body, f"/version unexpected: {body}")

        # 2. Clash target with all protocol edge cases + log redaction secret
        clash_src = urllib.parse.quote(f"http://127.0.0.1:{mock_port}/sub-clash?secret=TOP_SECRET_999&token=PRIVTOK_888", safe="")
        status, _, clash_body = http_get(f"{base_url}/sub?target=clash&new_name=true&url={clash_src}")
        assert_true(status == 200, f"clash status={status}: {clash_body}")
        clash_cfg = yaml.safe_load(clash_body)
        by_name = {p["name"]: p for p in clash_cfg["proxies"]}
        assert_true(by_name["US VMess IPv6"]["server"] == "2001:db8::10", "VMess IPv6 bracket strip")
        assert_true(by_name["JP Trojan IPv6"]["server"] == "2001:db8::20", "Trojan IPv6 bracket strip")
        assert_true(isinstance(by_name["SG Snell Numeric"]["psk"], str) and by_name["SG Snell Numeric"]["psk"] == "998877", "Snell PSK must be YAML string")
        assert_true(by_name["WARP WireGuard"]["reserved"] == [139, 184, 125], "WireGuard reserved array missing")
        assert_true(by_name["WARP WireGuard"]["allowed-ips"] == ["0.0.0.0/0", "::/0"], "WireGuard allowed-ips missing")
        assert_true(by_name["TW Hysteria2"]["up"] == 100 and by_name["TW Hysteria2"]["down"] == 200, "Hysteria2 speed mismatch")
        assert_true(by_name["UK AnyTLS"]["alpn"] == ["h2", "http/1.1"] and by_name["UK AnyTLS"]["client-fingerprint"] == "chrome", "AnyTLS metadata missing")
        assert_true("udp-over-tcp-version" not in by_name["NL HeySocks"], "HeySocks zero uot version leaked")
        assert_true(by_name["NL HeySocks"]["fake-net"] == {"tcp": "deadbeef", "udp": "cafebabe"}, "HeySocks fake-net mismatch")
        assert_true("FR VLESS XHTTP" in by_name and by_name["FR VLESS XHTTP"]["network"] == "xhttp", "VLESS xhttp missing in Clash")

        # 3. sing-box target (default all_base.tpl AND standalone singbox.json)
        sb_configs = []
        for idx, extra_q in enumerate(["", "&config=" + urllib.parse.quote("base/singbox_standalone.ini", safe="")]):
            status, _, sb_body = http_get(f"{base_url}/sub?target=singbox&url={clash_src}{extra_q}")
            assert_true(status == 200, f"singbox[{idx}] status={status}: {sb_body}")
            sb_cfg = json.loads(sb_body)
            sb_configs.append((idx, sb_body, sb_cfg))

            obs = {o["tag"]: o for o in sb_cfg["outbounds"]}
            eps = {e["tag"]: e for e in sb_cfg.get("endpoints", [])}
            assert_true("SSR Legacy Node" not in obs, "SSR must be omitted from sing-box")
            assert_true("FR VLESS XHTTP" not in obs, "VLESS xhttp must be omitted from sing-box")
            global_obs = obs["GLOBAL"]["outbounds"]
            assert_true("SSR Legacy Node" not in global_obs and "FR VLESS XHTTP" not in global_obs, "Skipped nodes leaked into GLOBAL group!")
            assert_true(obs["US VMess IPv6"]["server"] == "2001:db8::10", "singbox VMess IPv6")
            assert_true(obs["JP Trojan IPv6"]["server"] == "2001:db8::20", "singbox Trojan IPv6")
            assert_true("password" in obs["UK AnyTLS"] and "users" not in obs["UK AnyTLS"], "AnyTLS singbox must use password not users")
            assert_true("request_timeout" not in obs["SG TUIC v5"], "TUIC singbox must omit request_timeout")
            assert_true("path" not in obs["NL HeySocks"] and isinstance(obs["NL HeySocks"]["fake_net"], dict), "HeySocks singbox schema mismatch")
            assert_true(obs["TW Hysteria2"]["up_mbps"] == 100 and obs["TW Hysteria2"]["down_mbps"] == 200, "Hysteria2 singbox Mbps mismatch")
            assert_true(eps["WARP WireGuard"]["peers"][0]["reserved"] == [139, 184, 125], "WireGuard singbox reserved ints mismatch")
            assert_true("rule_set" in sb_cfg["route"] and len(sb_cfg["route"]["rule_set"]) >= 4, "route.rule_set missing")

            if dump_dir_path:
                os.makedirs(dump_dir_path, exist_ok=True)
                with open(os.path.join(dump_dir_path, f"singbox_{idx}.json"), "w", encoding="utf-8") as df:
                    df.write(sb_body)
            if sing_box_path:
                chk_path = os.path.join(tmpdir, f"sb_{idx}.json")
                with open(chk_path, "w", encoding="utf-8") as cf:
                    cf.write(sb_body)
                chk = subprocess.run([sing_box_path, "check", "-c", chk_path], capture_output=True, text=True)
                assert_true(chk.returncode == 0, f"sing-box check[{idx}] failed: {chk.stderr}\n{chk.stdout}")

        # 4. Mixed & single URI round-trip (IPv6 + encoding + os:// + heysocks://)
        uri_src = urllib.parse.quote(f"http://127.0.0.1:{mock_port}/sub-uris", safe="")
        status, _, mixed_b64 = http_get(f"{base_url}/sub?target=mixed&url={uri_src}")
        assert_true(status == 200, f"mixed status={status}")
        mixed_body = base64.b64decode(mixed_b64.strip()).decode("utf-8")
        assert_true("[2001:db8::1]:8388" in mixed_body and "os://" in mixed_body and "heysocks://" in mixed_body, f"URI export missing IPv6/os/heysocks: {mixed_body}")
        assert_true("anytls://any%23pw@[2001:db8::6]:443" in mixed_body, f"AnyTLS URI encoding/IPv6 mismatch: {mixed_body}")
        status, _, mixed_list = http_get(f"{base_url}/sub?target=mixed&list=true&url={uri_src}")
        assert_true(status == 200 and mixed_list.strip() == mixed_body.strip(), "mixed list=true should equal decoded base64 mixed")

        # 4b. Re-ingest exported URIs back into Clash and sing-box check
        state.rt_payload = mixed_b64
        rt_src = urllib.parse.quote(f"http://127.0.0.1:{mock_port}/rt-uris", safe="")
        st_rt_c, _, rt_clash_body = http_get(f"{base_url}/sub?target=clash&new_name=true&url={rt_src}")
        assert_true(st_rt_c == 200, f"roundtrip clash failed: {st_rt_c} body={rt_clash_body}")
        rt_clash = yaml.safe_load(rt_clash_body)
        assert_true(len(rt_clash["proxies"]) == 8, f"expected 8 round-tripped proxies, got {len(rt_clash['proxies'])}")
        st_rt_sb, _, rt_sb_body = http_get(f"{base_url}/sub?target=singbox&url={rt_src}")
        assert_true(st_rt_sb == 200, f"roundtrip singbox failed: {st_rt_sb}")
        if sing_box_path:
            rt_sb_path = os.path.join(tmpdir, "sb_uri_roundtrip.json")
            with open(rt_sb_path, "w", encoding="utf-8") as cf:
                cf.write(rt_sb_body)
            chk_rt = subprocess.run([sing_box_path, "check", "-c", rt_sb_path], capture_output=True, text=True)
            assert_true(chk_rt.returncode == 0, f"URI roundtrip sing-box check failed: {chk_rt.stderr}\n{chk_rt.stdout}")

        # 5. OneSocks and HeySocks standalone targets + Surge/Loon/QuanX
        for tgt in ("onesocks&list=true", "heysocks&list=true", "surge&ver=4", "loon", "quanx"):
            st, _, bd = http_get(f"{base_url}/sub?target={tgt}&url={uri_src}")
            assert_true(st == 200 and len(bd.strip()) > 0, f"target={tgt} failed: {st} {bd}")

        # 6. Clash proxy-provider mode
        prov_url = urllib.parse.quote(f"tag:MainSub,http://127.0.0.1:{mock_port}/sub-clash", safe="")
        status, _, pp_body = http_get(f"{base_url}/sub?target=clash&new_name=true&proxy_provider=true&provider_interval=1800&url={prov_url}")
        assert_true(status == 200, f"proxy_provider failed: {status} {pp_body}")
        pp_cfg = yaml.safe_load(pp_body)
        assert_true("proxy-providers" in pp_cfg and "MainSub" in pp_cfg["proxy-providers"], "proxy-providers missing")
        assert_true("proxies" not in pp_cfg, "pure proxy-provider mode should omit empty proxies list")
        assert_true(pp_cfg["proxy-providers"]["MainSub"]["interval"] == 1800, "provider_interval mismatch")
        assert_true(pp_cfg["proxy-providers"]["MainSub"]["proxy"] == "DIRECT", "provider_proxy_direct missing")
        auto_group = next(g for g in pp_cfg["proxy-groups"] if g["name"] == "♻️ 自动选择")
        assert_true("MainSub" in auto_group.get("use", []) and "filter" in auto_group, "group use/filter missing")

        st_bad_iv, _, _ = http_get(f"{base_url}/sub?target=clash&proxy_provider=true&provider_interval=0&url={prov_url}")
        assert_true(st_bad_iv == 400, f"invalid provider_interval must return 400, got {st_bad_iv}")

        # 7. ruleprepend / ruleappend
        rp = urllib.parse.quote(f"http://127.0.0.1:{mock_port}/rules-prepend.yaml", safe="")
        ra = urllib.parse.quote(f"http://127.0.0.1:{mock_port}/rules-append.txt", safe="")
        status, _, er_body = http_get(f"{base_url}/sub?target=clash&new_name=true&url={clash_src}&ruleprepend={rp}&ruleappend={ra}")
        assert_true(status == 200, f"external rules failed: {status} {er_body}")
        er_cfg = yaml.safe_load(er_body)
        rules = er_cfg["rules"]
        assert_true(rules[0] == "DOMAIN-SUFFIX,prepend.example.com,DIRECT", f"prepend ordering wrong: {rules[:3]}")
        assert_true("DOMAIN,append.example.com,DIRECT" in rules, "append rule missing")
        assert_true(rules.index("DOMAIN,append.example.com,DIRECT") < len(rules) - 1 and rules[-1].startswith("MATCH,"), "MATCH must stay terminal after append")

        rb = urllib.parse.quote(f"http://127.0.0.1:{mock_port}/rules-invalid.yaml", safe="")
        st_bad_rule, _, bad_rule_msg = http_get(f"{base_url}/sub?target=clash&url={clash_src}&ruleprepend={rb}")
        assert_true(st_bad_rule == 400 and "payload" in bad_rule_msg, "invalid YAML payload external rule should fail 400")

        # 8. explain=true mode
        status, headers, ex_body = http_get(f"{base_url}/sub?target=singbox&explain=true&upload=true&filename=out.json&url={clash_src}")
        assert_true(status == 200, f"explain failed: {status} {ex_body}")
        assert_true("Content-Disposition" not in headers, "explain must omit Content-Disposition")
        ex = json.loads(ex_body)
        assert_true(ex["ok"] is True and ex["mode"]["upload_suppressed"] is True, "explain upload_suppressed mismatch")
        assert_true(ex["nodes"]["total"] == 14 and ex["nodes"]["skipped"] == 3 and ex["nodes"]["generated"] == 11, f"explain counts mismatch: {ex['nodes']}")
        assert_true(set(ex["nodes"]["skipped_protocols"]) == {"SSR", "Snell", "VLESS"}, f"skipped_protocols mismatch: {ex['nodes']['skipped_protocols']}")

        # 9. Concurrent singleflight + cache test + regex cache concurrency
        slow_src = urllib.parse.quote(f"http://127.0.0.1:{mock_port}/sub-slow", safe="")
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(http_get, f"{base_url}/sub?target=clash&url={slow_src}") for _ in range(4)]
            results = [f.result() for f in futs]
        assert_true(all(r[0] == 200 for r in results), f"concurrent fetch failure: {[r[0] for r in results]}")
        assert_true(state.hits.get("/sub-slow", 0) == 1, f"expected 1 upstream hit via singleflight, got {state.hits.get('/sub-slow')}")

        # 9b. basePath boundary check (base_outside must not match base_path=base)
        bp_cfg_param = urllib.parse.quote("base/prefix_bypass.ini", safe="")
        status, _, bp_body = http_get(f"{base_url}/sub?target=clash&url={clash_src}&config={bp_cfg_param}")
        assert_true(status == 200 and "sentinel_evil_key" not in bp_body, "basePath prefix bypass loaded external base!")

        # 9c. Bounded disk cache eviction check (cache_max_entries=4)
        for idx in range(8):
            csrc = urllib.parse.quote(f"http://127.0.0.1:{mock_port}/sub-clash?cache_probe={idx}", safe="")
            st_c, _, _ = http_get(f"{base_url}/sub?target=clash&url={csrc}")
            assert_true(st_c == 200, f"cache probe {idx} failed: {st_c}")
        cache_dir = os.path.join(workdir, "cache")
        cache_bodies = [n for n in os.listdir(cache_dir) if not n.endswith("_header")]
        assert_true(len(cache_bodies) <= 4, f"cache_max_entries=4 violated, found {len(cache_bodies)} body files")

        # 9d. Concurrent multi-request regex & logging safety check
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = [
                pool.submit(http_get, f"{base_url}/sub?target={'singbox' if i % 2 else 'clash'}&emoji=true&url={clash_src}")
                for i in range(8)
            ]
            c_results = [f.result() for f in futs]
        assert_true(all(r[0] == 200 for r in c_results), f"concurrent multi-request failure: {[r[0] for r in c_results]}")

        # 9e. Part 2 protocols (Mieru/SSH/Naive), AnyTLS session options, VLESS xhttp mode, Surge/Loon/QuanX compat
        p2_src = urllib.parse.quote(f"http://127.0.0.1:{mock_port}/sub-part2", safe="")
        st, _, p2_clash_body = http_get(f"{base_url}/sub?target=clash&new_name=true&url={p2_src}")
        assert_true(st == 200, f"part2 clash failed: {st} {p2_clash_body}")
        p2_clash = yaml.safe_load(p2_clash_body)
        p2_by_name = {p["name"]: p for p in p2_clash["proxies"]}
        assert_true("Part2 Mieru" in p2_by_name and p2_by_name["Part2 Mieru"]["port-range"] == "2010-2020", "Clash Mieru missing")
        assert_true(p2_by_name["Part2 Mieru"]["multiplexing"] == "MULTIPLEXING_LOW" and p2_by_name["Part2 Mieru"]["handshake-mode"] == "HANDSHAKE_STANDARD", "Clash Mieru opts missing")
        assert_true("Part2 SSH" in p2_by_name and p2_by_name["Part2 SSH"]["client-version"] == "SSH-2.0-OpenSSH_9.6", "Clash SSH missing")
        assert_true("Part2 Naive" not in p2_by_name, "Clash must skip Naive cleanly")
        assert_true(p2_by_name["Part2 AnyTLS"]["idle-session-check-interval"] == 30 and p2_by_name["Part2 AnyTLS"]["min-idle-session"] == 2, "Clash AnyTLS session opts missing")
        assert_true(p2_by_name["Part2 VLESS XHTTP"]["xhttp-opts"]["mode"] == "packet-up", "Clash VLESS xhttp mode missing")

        st, _, p2_sb_body = http_get(f"{base_url}/sub?target=singbox&url={p2_src}")
        assert_true(st == 200, f"part2 singbox failed: {st} {p2_sb_body}")
        p2_sb = json.loads(p2_sb_body)
        p2_obs = {o.get("tag"): o for o in p2_sb["outbounds"]}
        assert_true("Part2 Mieru" not in p2_obs and "Part2 Snell5" not in p2_obs, "sing-box must skip Mieru and Snell")
        assert_true(p2_obs["Part2 SSH"]["type"] == "ssh" and p2_obs["Part2 SSH"]["user"] == "sshuser", "sing-box SSH invalid")
        assert_true(p2_obs["Part2 Naive"]["type"] == "naive" and p2_obs["Part2 Naive"]["quic"] is True and "insecure" not in p2_obs["Part2 Naive"].get("tls", {}), "sing-box Naive invalid")
        assert_true(p2_obs["Part2 Naive"]["extra_headers"]["X-Test"] == "naive" and p2_obs["Part2 Naive"]["insecure_concurrency"] == 2, "sing-box Naive extras invalid")
        assert_true(p2_obs["Part2 AnyTLS"]["idle_session_check_interval"] == "30s" and p2_obs["Part2 AnyTLS"]["idle_session_timeout"] == "1m", "sing-box AnyTLS session intervals invalid")
        has_naive_sb = False
        if sing_box_path:
            ver_sb = subprocess.run([sing_box_path, "version"], capture_output=True, text=True)
            has_naive_sb = "with_naive_outbound" in (ver_sb.stdout + ver_sb.stderr)
            p2_sb_path = os.path.join(tmpdir, "sb_part2.json")
            if has_naive_sb:
                with open(p2_sb_path, "w", encoding="utf-8") as cf:
                    cf.write(p2_sb_body)
            else:
                st_ex_sb, _, p2_sb_no_naive = http_get(f"{base_url}/sub?target=singbox&exclude=Naive&url={p2_src}")
                assert_true(st_ex_sb == 200, f"part2 singbox exclude Naive failed: {st_ex_sb}")
                with open(p2_sb_path, "w", encoding="utf-8") as cf:
                    cf.write(p2_sb_no_naive)
            chk_p2 = subprocess.run([sing_box_path, "check", "-c", p2_sb_path], capture_output=True, text=True)
            assert_true(chk_p2.returncode == 0, f"Part2 sing-box check failed: {chk_p2.stderr}\n{chk_p2.stdout}")

        st, _, p2_ex_body = http_get(f"{base_url}/sub?target=singbox&explain=true&url={p2_src}")
        assert_true(st == 200, f"part2 explain failed: {st}")
        p2_ex = json.loads(p2_ex_body)
        assert_true(p2_ex["nodes"]["total"] == 9 and p2_ex["nodes"]["generated"] == 6 and p2_ex["nodes"]["skipped"] == 3, f"Part2 explain counts mismatch: {p2_ex['nodes']}")
        assert_true(set(p2_ex["nodes"]["skipped_protocols"]) == {"Mieru", "Snell", "VLESS"}, f"Part2 skipped mismatch: {p2_ex['nodes']['skipped_protocols']}")

        # Surge/Loon/QuanX compatibility assertions + snippet round-trips
        st, _, surge_body = http_get(f"{base_url}/sub?target=surge&ver=4&list=true&url={p2_src}")
        assert_true(st == 200 and " = hysteria2, " in surge_body and " = hysteria, " not in surge_body, f"Surge must emit hysteria2 tag: {surge_body}")
        assert_true('port-hopping="10000-10020"' in surge_body and "tuic-v5," in surge_body and "xhttp=true" in surge_body and "xhttp-mode=packet-up" in surge_body and " = ssh, " in surge_body, f"Surge protocol fields missing: {surge_body}")

        st, _, loon_body = http_get(f"{base_url}/sub?target=loon&list=true&url={p2_src}")
        assert_true(st == 200 and ' = snell,' in loon_body and ',version=5,' in loon_body and ' = mieru,' in loon_body and 'transport=xhttp' in loon_body and 'xhttp-mode=packet-up' in loon_body, f"Loon protocols missing: {loon_body}")
        assert_true('server-ports="10000-10020"' in loon_body and 'idle-session-timeout=60' in loon_body and 'tls-name=any2.example.com' in loon_body, f"Loon hy2/anytls options missing: {loon_body}")

        st, _, qx_body = http_get(f"{base_url}/sub?target=quanx&list=true&url={p2_src}")
        assert_true(st == 200 and "vless = " in qx_body and "hysteria2 = " in qx_body and "mieru = " in qx_body and "anytls = " in qx_body and "over-tls=true" in qx_body, f"QuanX protocols missing: {qx_body}")

        # Single targets (/mieru, /ssh, /naive) + mixed URI round-trip back to clash & sing-box
        for single_tgt, expected_prefix in (("mieru", "mierus://"), ("ssh", "ssh://"), ("naive", "naive+quic://")):
            st_t, _, bd_t = http_get(f"{base_url}/sub?target={single_tgt}&list=true&url={p2_src}")
            assert_true(st_t == 200 and expected_prefix in bd_t, f"target={single_tgt} failed: {st_t} {bd_t}")
            st_s, _, bd_s = http_get(f"{base_url}/{single_tgt}?list=true&url={p2_src}")
            assert_true(st_s == 200 and expected_prefix in bd_s, f"alias /{single_tgt} failed: {st_s} {bd_s}")
        st_m2, _, p2_mixed_b64 = http_get(f"{base_url}/sub?target=mixed&url={p2_src}")
        assert_true(st_m2 == 200, "part2 mixed failed")
        state.rt_slots["part2"] = p2_mixed_b64
        rt2_src = urllib.parse.quote(f"http://127.0.0.1:{mock_port}/rt-uris?slot=part2", safe="")
        st_rt2_c, _, rt2_clash_body = http_get(f"{base_url}/sub?target=clash&new_name=true&url={rt2_src}")
        assert_true(st_rt2_c == 200, f"part2 uri roundtrip clash failed: {st_rt2_c} {rt2_clash_body}")
        rt2_clash = yaml.safe_load(rt2_clash_body)
        rt2_names = {p["name"] for p in rt2_clash["proxies"]}
        assert_true("Part2 Mieru" in rt2_names and "Part2 SSH" in rt2_names and "Part2 VLESS XHTTP" in rt2_names, f"part2 URI roundtrip names missing: {rt2_names}")
        st_rt2_sb, _, rt2_sb_body = http_get(f"{base_url}/sub?target=singbox&url={rt2_src}")
        assert_true(st_rt2_sb == 200, "part2 uri roundtrip singbox failed")
        rt2_sb = json.loads(rt2_sb_body)
        rt2_obs = {o.get("tag"): o for o in rt2_sb["outbounds"]}
        assert_true("Part2 Naive" in rt2_obs and rt2_obs["Part2 Naive"].get("quic") is True and "Part2 SSH" in rt2_obs, "part2 URI roundtrip missing Naive/SSH")
        if sing_box_path:
            rt2_sb_path = os.path.join(tmpdir, "sb_part2_roundtrip.json")
            if has_naive_sb:
                with open(rt2_sb_path, "w", encoding="utf-8") as cf:
                    cf.write(rt2_sb_body)
            else:
                st_rt2_ex, _, rt2_sb_no_naive = http_get(f"{base_url}/sub?target=singbox&exclude=Naive&url={rt2_src}")
                assert_true(st_rt2_ex == 200, f"part2 roundtrip singbox exclude Naive failed: {st_rt2_ex}")
                with open(rt2_sb_path, "w", encoding="utf-8") as cf:
                    cf.write(rt2_sb_no_naive)
            chk_rt2 = subprocess.run([sing_box_path, "check", "-c", rt2_sb_path], capture_output=True, text=True)
            assert_true(chk_rt2.returncode == 0, f"Part2 URI roundtrip sing-box check failed: {chk_rt2.stderr}\n{chk_rt2.stdout}")

        # Snippet round-trips (Surge/Loon/QX -> Clash)
        for label, payload in (("surge", surge_body), ("loon", loon_body), ("quanx", qx_body)):
            state.rt_slots[label] = payload
            sn_src = urllib.parse.quote(f"http://127.0.0.1:{mock_port}/rt-uris?slot={label}", safe="")
            st_sn, _, sn_clash = http_get(f"{base_url}/sub?target=clash&new_name=true&url={sn_src}")
            sn_parsed = yaml.safe_load(sn_clash)
            assert_true(st_sn == 200 and len(sn_parsed.get("proxies", [])) >= 3, f"{label} snippet roundtrip failed: {st_sn} {sn_clash}")

        # 10. Log redaction verification
        stop_subconverter()
        log_file.close()
        with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
            log_text = lf.read()
        assert_true("TOP_SECRET_999" not in log_text, "secret param leaked into logs!")
        assert_true("PRIVTOK_888" not in log_text, "token param leaked into logs!")

        print("ALL REGRESSION TESTS PASSED!")
        return 0
    finally:
        if container_name:
            subprocess.run(["podman", "rm", "-f", container_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        srv.shutdown()
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
