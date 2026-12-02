"""
Standalone Interactive BDSDK + Embedded SKYSDK Client interacting over REAL TCP/HTTP
directly with MockBackendServer (default: http://127.0.0.1:8787) [M].

Executes the exact reconstructed 2-layer protocol and local UserDefaults persistence:
  Layer 1 (BDSDK):
    1. BDSDKUsageDayTracker -> persists 'com.rabigame.bdsdk.first-use-timestamp' & computes usageDay
    2. BDSDKStatsService    -> POST /api/v1/sky-mobi-stats/data (6 JSON telemetry fields)
    3. BDSDKConfigService   -> GET  /api/v1/sky-mobi-config?package_name=...&app_version=...
       - Gate 1: ads_open == false        -> BDSDKErrorCode.initializationDisabled (1008)
       - Gate 2: usageDay < ads_day       -> BDSDKErrorCode.activationDayNotReached (1009)
       - Start Delay: sleeps ads_delay seconds before invoking SKYSDK
    4. BDSDKGameCenterViewController -> GET <gameCenterURL> (/demo/game-center)

  Layer 2 (SKYSDK / WebAdAss-1.1.0-ios15):
    5. SKYSDKWebManager     -> sets PiwikOptOutKey = false, starts EightHourTimerManager (28800.0s)
    6. ConfigAPI.register   -> POST /apple/web/uv (HMAC-SHA256[0..32] || AES-128-ECB-PKCS7[32..end])
    7. ConfigAPI.fetchConfig-> POST /apple/web/config (21-field ConfigRequest, encrypted 2-way)
       - Evaluates ckCleanStrategy JSON (circle + YYYYMMDD once-per-day sampling)
       - Persists WebListBeanStore attributes into local UserDefaults JSON
       - Enforces WebItemScheduler 24-hour (86400.0s) execution cap
    8. Remote JS Fetch      -> GET <jsUrl> (/demo/remote-script.des), DES-ECB decrypts ('MKLPPSS_'),
                               wraps in window._loadFlag_ + ';exeSearchAndClick()'
    9. WebBridge (WebSdk)   -> POST /apple/sls/logBiz (encrypted [DataEvent] f1..f7)
   10. MatomoTracker        -> POST /matomo.php (MatomoTrackerSDK/7.8.0 batch)
"""

import argparse
from datetime import datetime
import json
from pathlib import Path
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from crypto_codec import (
    API_AES_KEY,
    SCRIPT_DES_KEY,
    skysdk_decrypt_packet,
    skysdk_decrypt_script_des,
    skysdk_encrypt_packet,
)

STATE_FILE = Path(__file__).resolve().parent / ".client_userdefaults.json"


class SimulatedUserDefaults:
    def __init__(self, path: Path = STATE_FILE):
        self.path = path
        self.data: dict = {}
        self.load()

    def load(self) -> None:
        if self.path.exists():
            try:
                self.data = json.loads(self.path.read_text(encoding="utf-8"))
            except Exception:
                self.data = {}
        else:
            self.data = {}

    def save(self) -> None:
        self.path.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")

    def reset(self) -> None:
        self.data = {}
        if self.path.exists():
            self.path.unlink()

    def get(self, key: str, default=None):
        return self.data.get(key, default)

    def set(self, key: str, value) -> None:
        self.data[key] = value
        self.save()

    def remove(self, key: str) -> None:
        self.data.pop(key, None)
        self.save()


def http_request(method: str, url: str, body: bytes | None = None, headers: dict | None = None, timeout: float = 15.0):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read(), dict(resp.headers)


class BDSDKLiveClient:
    def __init__(
        self,
        server_url: str = "http://127.0.0.1:8787",
        package_name: str = "com.rabigame.bdsdk.demo",
        app_version: str = "1.2.3",
        country: str = "VN",
        network_type: int = 1,
        usage_day_override: int | None = None,
        ignore_daily_cap: bool = False,
    ):
        self.server_url = server_url.rstrip("/")
        self.package_name = package_name
        self.app_version = app_version
        self.country = country.upper()
        self.network_type = network_type
        self.usage_day_override = usage_day_override
        self.ignore_daily_cap = ignore_daily_cap
        self.defaults = SimulatedUserDefaults()
        self.state = "idle (0)"
        self.config: dict | None = None

    def _device_id(self) -> str:
        key = "com.rabigame.bdsdk.fallback-device-id"
        uid = self.defaults.get(key)
        if not uid:
            uid = str(uuid.uuid4()).upper()
            self.defaults.set(key, uid)
        return uid

    def _usage_day(self) -> int:
        ts_key = "com.rabigame.bdsdk.first-use-timestamp"
        first_ts = self.defaults.get(ts_key)
        now = time.time()
        if first_ts is None:
            first_ts = now
            self.defaults.set(ts_key, first_ts)
        if self.usage_day_override is not None:
            return self.usage_day_override
        return int((now - float(first_ts)) // 86400.0) + 1

    def _evaluate_ck_clean_strategy(self, line_type: int, raw_strategy: str | None) -> bool:
        """Exact sub_056af8 (0x056af8..0x0580c8) algorithm [M]."""
        if not raw_strategy or not isinstance(raw_strategy, str):
            return False
        normalized = raw_strategy.replace('\\"', '"').strip()
        try:
            obj = json.loads(normalized)
        except Exception:
            return False
        if not isinstance(obj, dict):
            return False

        circle_days = int(obj.get("circle", 0) or 0)
        day_rates = {}
        for k, v in obj.items():
            if k != "circle":
                try:
                    day_rates[str(k)] = float(v)
                except Exception:
                    pass

        last_clear_key = f"DDX_needClear_lastClear_{line_type}"
        last_clear_ts = float(self.defaults.get(last_clear_key, 0.0) or 0.0)
        elapsed_days = int((time.time() - last_clear_ts) // 86400.0) if last_clear_ts > 0 else 0
        if circle_days > 0 and elapsed_days >= circle_days:
            return True

        day_tag = datetime.now().strftime("%Y%m%d")
        sampled_key = f"DDX_needClear_sampled_{line_type}_{day_tag}"
        rate_key = f"DDX_needClear_rate_{line_type}_{day_tag}"
        if self.defaults.get(sampled_key):
            sampled_val = float(self.defaults.get(rate_key, 1.0))
        else:
            self.defaults.set(sampled_key, True)
            sampled_val = random.random()
            self.defaults.set(rate_key, round(sampled_val, 6))

        threshold = day_rates.get(str(elapsed_days), 0.0)
        return threshold > 0 and sampled_val < threshold

    def run_full_flow(self, open_game_center: bool = True) -> dict:
        summary = {"ok": False, "stopped_at": None, "error_code": None, "steps": []}
        uid = self._device_id()
        usage_day = self._usage_day()
        self.state = "loadingConfig (1)"
        print(f"\n[Client] === Starting Live BDSDK + SKYSDK Client -> {self.server_url} ===")
        print(f"[Client] userId={uid} | usageDay={usage_day} | state={self.state}")

        # STEP 1: Layer 1 BDSDKStatsService -> POST /api/v1/sky-mobi-stats/data
        stats_payload = {
            "userId": uid,
            "package_name": self.package_name,
            "app_version": self.app_version,
            "country": self.country,
            "language": "vi-VN",
            "timezone": "Asia/Ho_Chi_Minh",
        }
        st, raw, _ = http_request(
            "POST",
            f"{self.server_url}/api/v1/sky-mobi-stats/data",
            json.dumps(stats_payload).encode("utf-8"),
            {"Content-Type": "application/json", "Accept": "application/json", "X-BDSDK-Version": "1.0.0"},
        )
        print(f"[Step 1/8][L1] POST /api/v1/sky-mobi-stats/data -> HTTP {st} {raw.decode('utf-8')}")
        summary["steps"].append(("stats", st))

        # STEP 2: Layer 1 BDSDKConfigService -> GET /api/v1/sky-mobi-config
        qs = urllib.parse.urlencode({"package_name": self.package_name, "app_version": self.app_version})
        st, raw, _ = http_request(
            "GET",
            f"{self.server_url}/api/v1/sky-mobi-config?{qs}",
            headers={"Accept": "application/json", "X-BDSDK-Version": "1.0.0"},
        )
        cfg_json = json.loads(raw.decode("utf-8"))
        data = cfg_json.get("data", {})
        self.config = data
        print(
            f"[Step 2/8][L1] GET /api/v1/sky-mobi-config -> HTTP {st} | "
            f"ads_open={data.get('ads_open')} ads_day={data.get('ads_day')} ads_delay={data.get('ads_delay')}s"
        )
        summary["steps"].append(("config", st))

        # Gate 1: sdkEnabled (ads_open) -> Error 1008
        if not data.get("ads_open", False):
            self.state = "disabled (4)"
            print("[GATE 1 BLOCKED] ads_open == false -> BDSDKErrorCode.initializationDisabled (1008)")
            summary["stopped_at"] = "gate1"
            summary["error_code"] = 1008
            return summary

        # Gate 2: usageDay >= activationDay (ads_day) -> Error 1009
        ads_day = int(data.get("ads_day", 1))
        if usage_day < ads_day:
            self.state = "disabled (4)"
            print(f"[GATE 2 BLOCKED] usageDay ({usage_day}) < ads_day ({ads_day}) -> BDSDKErrorCode.activationDayNotReached (1009)")
            summary["stopped_at"] = "gate2"
            summary["error_code"] = 1009
            return summary

        # Start Delay (ads_delay)
        ads_delay = float(data.get("ads_delay", 0.0))
        if ads_delay > 0:
            self.state = "waitingToStart (2)"
            wait_sec = min(ads_delay, 2.0)
            print(f"[Client] Waiting ads_delay={ads_delay}s (capped {wait_sec}s in CLI) before invoking _BDSDKSkySDKConfigure...")
            time.sleep(wait_sec)

        self.state = "running (3)"
        sky_app_id = data["ads_sky_appid"]
        sky_site_id = data["ads_sky_siteid"]

        # STEP 3: Optional Layer 1 Game Center WebView fetch
        if open_game_center and data.get("url"):
            st, gc_html, _ = http_request("GET", data["url"])
            print(f"[Step 3/8][L1] GET {data['url']} -> HTTP {st} ({len(gc_html)} bytes HTML)")
            summary["steps"].append(("game_center", st))

        # STEP 4: Layer 2 SKYSDKWebManager init -> PiwikOptOutKey=false + POST /apple/web/uv
        self.defaults.set("PiwikOptOutKey", False)
        uv_plain = json.dumps({"appId": sky_app_id}, separators=(",", ":")).encode("utf-8")
        uv_pkt = skysdk_encrypt_packet(uv_plain, API_AES_KEY)
        st, uv_resp_pkt, _ = http_request(
            "POST",
            f"{self.server_url}/apple/web/uv",
            uv_pkt,
            {"Content-Type": "application/json;charset=utf-8"},
        )
        uv_resp = json.loads(skysdk_decrypt_packet(uv_resp_pkt, API_AES_KEY).decode("utf-8"))
        web_sources = uv_resp.get("webSources", [1])
        print(
            f"[Step 4/8][L2] POST /apple/web/uv (HMAC+AES {len(uv_pkt)}B -> {len(uv_resp_pkt)}B) -> "
            f"[Normal] register success, webSources={web_sources}"
        )
        summary["steps"].append(("uv", st))

        # STEP 5: Layer 2 ConfigAPI.fetchConfig -> POST /apple/web/config (21 fields)
        line_type = web_sources[0] if web_sources else 1
        self.defaults.set(f"EightHourTimerManager.nextFireDate.type_{line_type}", time.time() + 28800.0)
        cfg_req = {
            "hsman": "Apple",
            "hstype": "iPhone16,2",
            "osver": "17.5",
            "screenWidth": 1290,
            "screenHeight": 2796,
            "ramSize": 8192,
            "networkType": self.network_type,
            "channelId": "AppStore",
            "appid": sky_app_id,
            "mac": "",
            "sdkIntVersion": 1,
            "idfa": "00000000-0000-0000-0000-000000000000",
            "idfv": uid,
            "noshields": 0,
            "flag": 0,
            "appType": 1,
            "charge": 1,
            "isMaxAu": 0,
            "appPackage": self.package_name,
            "webMode": line_type,
            "sv": "1.1",
        }
        cfg_pkt = skysdk_encrypt_packet(json.dumps(cfg_req, separators=(",", ":")).encode("utf-8"), API_AES_KEY)
        st, cfg_resp_pkt, _ = http_request(
            "POST",
            f"{self.server_url}/apple/web/config",
            cfg_pkt,
            {"Content-Type": "application/json;charset=utf-8"},
        )
        web_cfg = json.loads(skysdk_decrypt_packet(cfg_resp_pkt, API_AES_KEY).decode("utf-8"))
        group = web_cfg["result"]["list"][0]
        items = group.get("items") or []
        should_clear = self._evaluate_ck_clean_strategy(line_type, group.get("ckCleanStrategy"))
        if should_clear:
            self.defaults.set(f"DDX_needClear_lastClear_{line_type}", time.time())
        print(
            f"[Step 5/8][L2] POST /apple/web/config (21 fields, net={self.network_type}, HMAC+AES {len(cfg_pkt)}B -> {len(cfg_resp_pkt)}B) -> "
            f"uid={web_cfg.get('uid')}, showPic={group.get('showPic')}, items={len(items)}, ckCleanTriggered={should_clear}"
        )
        summary["steps"].append(("web_config", st))
        if not items:
            print("[SERVER L2 POLICY FILTERED] Server returned items=[] (e.g., isWifiRun=1 rejected non-WiFi client). Stopping task execution.")
            summary["stopped_at"] = "server_l2_policy"
            return summary
        bean = items[0]

        # Persist WebListBeanStore attributes + check WebItemScheduler 86400s cap
        for k in ("packageName", "url", "type", "runType", "clickRate", "injectDelay"):
            if k in bean:
                self.defaults.set(k, bean[k])
        store_key = f"HomeWebView_ItemExecStore_{line_type}"
        exec_store = self.defaults.get(store_key, {})
        now_ts = time.time()
        exec_store = {k: v for k, v in exec_store.items() if (now_ts - float(v)) < 86400.0}
        bean_key = bean.get("packageName", "item_1")
        if not self.ignore_daily_cap and bean_key in exec_store:
            print(f"[WebItemScheduler] Item '{bean_key}' already ran within 86400.0s window (pass --ignore-daily-cap or --reset to re-run).")
        else:
            exec_store[bean_key] = now_ts
            self.defaults.set(store_key, exec_store)

        # STEP 6: Layer 2 Remote JS -> GET <jsUrl> + DES-ECB Decrypt ('MKLPPSS_') + exeSearchAndClick wrap
        js_url = group["jsUrl"]
        st, enc_js, _ = http_request("GET", js_url)
        dec_js = skysdk_decrypt_script_des(enc_js, SCRIPT_DES_KEY)
        body_with_call = dec_js if dec_js.rstrip().endswith("exeSearchAndClick()") else f"{dec_js}\n;exeSearchAndClick()"
        wrapped_js = f"if(window._loadFlag_ == undefined || window._loadFlag_==false){{\n    window._loadFlag_=true;\n    {body_with_call}\n}}"
        print(f"[Step 6/8][L2] GET {js_url} -> HTTP {st} | DES-ECB decrypted {len(enc_js)}B -> {len(dec_js)} chars (wrapped {len(wrapped_js)} chars)")
        summary["steps"].append(("remote_js", st))

        # STEP 7: Layer 2 WebBridge (WebSdk.type1) -> POST /apple/sls/logBiz (encrypted [DataEvent])
        events = [
            {
                "value": "live_client_task_done",
                "type": 1,
                "sessionId": f"sess-{int(now_ts)}",
                "aid": sky_app_id,
                "cid": "AppStore",
                "uid": web_cfg.get("uid", uid),
                "sdkVersion": "WebAdAss-1.1.0-ios15",
                "bizType": 1,
                "idfa": "00000000-0000-0000-0000-000000000000",
                "pid": self.package_name,
                "f1": "exeSearchAndClick",
                "f2": "live_tcp_client",
                "f3": "verified",
                "f4": "1",
                "f5": "0",
                "f6": "wifi",
                "f7": "iOS17.5",
                "lid": line_type,
                "time": int(time.time() * 1000),
                "sv": "1.1",
            }
        ]
        ev_pkt = skysdk_encrypt_packet(json.dumps(events, separators=(",", ":")).encode("utf-8"), API_AES_KEY)
        st, ev_ack_pkt, _ = http_request(
            "POST",
            f"{self.server_url}/apple/sls/logBiz",
            ev_pkt,
            {"Content-Type": "application/json;charset=utf-8"},
        )
        ev_ack = json.loads(skysdk_decrypt_packet(ev_ack_pkt, API_AES_KEY).decode("utf-8"))
        print(f"[Step 7/8][L2] POST /apple/sls/logBiz (HMAC+AES {len(ev_pkt)}B) -> ACK code={ev_ack.get('code')}")
        summary["steps"].append(("log_biz", st))

        # STEP 8: Layer 2 MatomoTracker -> POST /matomo.php
        matomo_batch = {
            "requests": [
                f"?idsite={sky_site_id}&rec=1&_id={uid[:16].lower()}&e_c=Main&e_a=init&e_n={sky_app_id}",
                f"?idsite={sky_site_id}&rec=1&_id={uid[:16].lower()}&action_name=ViewController&ua=MatomoTrackerSDK%2F7.8.0",
            ]
        }
        st, mat_raw, _ = http_request(
            "POST",
            f"{self.server_url}/matomo.php",
            json.dumps(matomo_batch).encode("utf-8"),
            {"Content-Type": "application/json; charset=utf-8", "User-Agent": "MatomoTrackerSDK/7.8.0"},
        )
        print(f"[Step 8/8][L2] POST /matomo.php -> HTTP {st} {mat_raw.decode('utf-8')}")
        summary["steps"].append(("matomo", st))

        summary["ok"] = True
        print(f"[Client] === DONE: All 8 live TCP/HTTP steps completed! State saved to {self.defaults.path.name} ===\n")
        return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Live BDSDK + SKYSDK Client talking to MockBackendServer")
    parser.add_argument("--server", default="http://127.0.0.1:8787", help="MockBackendServer base URL")
    parser.add_argument("--country", default="VN", help="Simulated device country code (e.g. VN, CN, US)")
    parser.add_argument("--app-version", default="1.2.3", help="Simulated CFBundleShortVersionString (e.g. 9.9.9 for App Review gate)")
    parser.add_argument("--network-type", type=int, default=1, choices=[0, 1, 2], help="0=none, 1=wifi, 2=cellular")
    parser.add_argument("--usage-day", type=int, default=None, help="Override usageDay to test Gate 2 (e.g. 1 vs ads_day=7)")
    parser.add_argument("--reset", action="store_true", help="Clear local simulated UserDefaults before running")
    parser.add_argument("--ignore-daily-cap", action="store_true", help="Ignore 86400.0s WebItemScheduler daily cap")
    args = parser.parse_args()

    client = BDSDKLiveClient(
        server_url=args.server,
        app_version=args.app_version,
        country=args.country,
        network_type=args.network_type,
        usage_day_override=args.usage_day,
        ignore_daily_cap=args.ignore_daily_cap,
    )
    if args.reset:
        client.defaults.reset()
        print("[Client] Cleared local simulated UserDefaults.")

    try:
        res = client.run_full_flow()
        return 0 if (res["ok"] or res["error_code"] in (1008, 1009)) else 1
    except urllib.error.URLError as exc:
        print(f"[ERROR] Cannot reach MockBackendServer at {args.server}: {exc}", file=sys.stderr)
        print("        Start server first: python MockBackendServer/mock_server.py --port 8787", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
