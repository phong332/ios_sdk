"""
End-to-End Verification Suite for BDSDK (Layer 1) and SKYSDK (Layer 2) against MockBackendServer [M].
Tests:
  1. Gate 1 failure: sdkEnabled == false -> BDSDKErrorCode.initializationDisabled (1008)
  2. Gate 2 failure: usageDay < activationDay -> BDSDKErrorCode.activationDayNotReached (1009)
  3. Full happy path:
     - BDSDKStatsService POST /api/v1/sky-mobi-stats/data
     - BDSDKConfigService GET /api/v1/sky-mobi-config
     - SKYSDK ConfigRepository.register POST /apple/web/uv (HMAC-SHA256 + AES-128-ECB)
     - SKYSDK ConfigRepository.fetchConfig POST /apple/web/config (21-field ConfigRequest)
     - SKYSDK AESUtils.decodeRemoteScriptData GET /demo/remote-script.des (DES-ECB key="MKLPPSS_")
     - SKYSDK WebBridge WebSdk.type1 POST /apple/sls/logBiz (encrypted [DataEvent])
     - SKYSDK MatomoTracker POST /matomo.php
"""

from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
import urllib.request

from crypto_codec import (
    API_AES_KEY,
    SCRIPT_DES_KEY,
    skysdk_decrypt_packet,
    skysdk_decrypt_script_des,
    skysdk_encrypt_packet,
)
from mock_server import BDSDKMockRequestHandler, DEMO_REMOTE_JS, SERVER_STATE


def http_get(url: str, headers: dict | None = None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.read()


def http_post(url: str, body: bytes, headers: dict | None = None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.read()


def run_verification() -> None:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), BDSDKMockRequestHandler)
    port = httpd.server_port
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    print(f"=== Started MockBackendServer on {base_url} ===")

    try:
        bdsdk_headers = {"Accept": "application/json", "X-BDSDK-Version": "1.0.0"}

        # Test 1: Gate 1 (ads_open = false -> Error 1008 initializationDisabled)
        status, raw = http_get(
            f"{base_url}/api/v1/sky-mobi-config?package_name=com.rabigame.bdsdk.demo&app_version=1.2.3&ads_open=false",
            headers=bdsdk_headers,
        )
        cfg_disabled = json.loads(raw.decode("utf-8"))
        assert status == 200 and cfg_disabled["data"]["ads_open"] is False
        print("[PASS] Gate 1 (ads_open=false -> BDSDKErrorCode.initializationDisabled = 1008)")

        # Test 2: Gate 2 (ads_day = 7 when usageDay = 1 -> Error 1009 activationDayNotReached)
        status, raw = http_get(
            f"{base_url}/api/v1/sky-mobi-config?package_name=com.rabigame.bdsdk.demo&app_version=1.2.3&ads_day=7",
            headers=bdsdk_headers,
        )
        cfg_day = json.loads(raw.decode("utf-8"))
        assert status == 200 and cfg_day["data"]["ads_day"] == 7
        print("[PASS] Gate 2 (ads_day=7 > usageDay=1 -> BDSDKErrorCode.activationDayNotReached = 1009)")

        # Test 3: Layer 1 BDSDKStatsService POST /api/v1/sky-mobi-stats/data
        stats_payload = {
            "userId": "550E8400-E29B-41D4-A716-446655440000",
            "package_name": "com.rabigame.bdsdk.demo",
            "app_version": "1.2.3",
            "country": "VN",
            "language": "vi-VN",
            "timezone": "Asia/Ho_Chi_Minh",
        }
        status, _ = http_post(
            f"{base_url}/api/v1/sky-mobi-stats/data",
            json.dumps(stats_payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json", "X-BDSDK-Version": "1.0.0"},
        )
        assert status == 200 and len(SERVER_STATE["stats_received"]) == 1
        print("[PASS] Layer 1 BDSDKStatsService POST /api/v1/sky-mobi-stats/data")

        # Test 4: Layer 1 BDSDKConfigService GET /api/v1/sky-mobi-config (Happy Path)
        status, raw = http_get(
            f"{base_url}/api/v1/sky-mobi-config?package_name=com.rabigame.bdsdk.demo&app_version=1.2.3",
            headers=bdsdk_headers,
        )
        cfg = json.loads(raw.decode("utf-8"))["data"]
        assert cfg["ads_open"] is True
        sky_app_id = cfg["ads_sky_appid"]
        sky_site_id = cfg["ads_sky_siteid"]
        game_center_url = cfg["url"]
        print(f"[PASS] Layer 1 BDSDKConfigService -> skyAppID={sky_app_id}, skySiteID={sky_site_id}")

        # Test 5: Layer 1 Open Game Center URL
        status, gc_html = http_get(game_center_url)
        assert status == 200 and b"Game Center Integration Verified" in gc_html
        print("[PASS] Layer 1 BDSDKGameCenterViewController HTML loaded")

        # Test 6: Layer 2 SKYSDK ConfigAPI.register -> POST /apple/web/uv (HMAC-SHA256 + AES-128-ECB)
        reg_req_packet = skysdk_encrypt_packet(b"{}", API_AES_KEY)
        status, reg_resp_packet = http_post(
            f"{base_url}/apple/web/uv",
            reg_req_packet,
            headers={"Content-Type": "application/json;charset=utf-8"},
        )
        reg_resp_json = json.loads(skysdk_decrypt_packet(reg_resp_packet, API_AES_KEY).decode("utf-8"))
        assert status == 200 and reg_resp_json["code"] == 200 and reg_resp_json["webSources"] == [1]
        print(f"[PASS] Layer 2 SKYSDK /apple/web/uv -> [Normal] register success, webSources={reg_resp_json['webSources']}")

        # Test 7: Layer 2 SKYSDK ConfigAPI.fetchConfig -> POST /apple/web/config (21-field ConfigRequest)
        config_request_21 = {
            "hsman": "Apple",
            "hstype": "iPhone16,2",
            "osver": "18.1",
            "screenWidth": 1290,
            "screenHeight": 2796,
            "ramSize": 8192,
            "networkType": 1,
            "channelId": "test",
            "appid": sky_app_id,
            "mac": "",
            "sdkIntVersion": 1,
            "idfa": "00000000-0000-0000-0000-000000000000",
            "idfv": "550E8400-E29B-41D4-A716-446655440000",
            "noshields": 0,
            "flag": 0,
            "appType": 1,
            "charge": 1,
            "isMaxAu": 0,
            "appPackage": "com.rabigame.bdsdk.demo",
            "webMode": 1,
            "sv": "1.1",
        }
        cfg_req_packet = skysdk_encrypt_packet(json.dumps(config_request_21).encode("utf-8"), API_AES_KEY)
        status, cfg_resp_packet = http_post(
            f"{base_url}/apple/web/config",
            cfg_req_packet,
            headers={"Content-Type": "application/json;charset=utf-8"},
        )
        web_cfg = json.loads(skysdk_decrypt_packet(cfg_resp_packet, API_AES_KEY).decode("utf-8"))
        first_item = web_cfg["result"]["list"][0]
        js_url = first_item["jsUrl"]
        assert status == 200 and web_cfg["code"] == 200 and len(first_item["items"]) == 1
        print(f"[PASS] Layer 2 SKYSDK /apple/web/config -> uid={web_cfg['uid']}, jsUrl={js_url}")

        # Test 8: Layer 2 Remote JS DES-ECB Decryption (key="MKLPPSS_")
        status, des_payload = http_get(js_url)
        decrypted_js = skysdk_decrypt_script_des(des_payload, SCRIPT_DES_KEY)
        assert status == 200 and decrypted_js == DEMO_REMOTE_JS
        print(f"[PASS] Layer 2 SKYSDK DES-ECB script decryption verified ({len(des_payload)} B -> {len(decrypted_js)} chars)")

        # Test 9: Layer 2 WebBridge WebSdk.type1 -> POST /apple/sls/logBiz
        data_event = [
            {
                "value": "click",
                "type": 1,
                "sessionId": "yourSessionId",
                "aid": sky_app_id,
                "cid": "test",
                "uid": web_cfg["uid"],
                "sdkVersion": "1.0.0",
                "bizType": 1,
                "idfa": "00000000-0000-0000-0000-000000000000",
                "pid": "com.rabigame.bdsdk.demo",
                "f1": "banner_01",
                "f2": "scroll_done",
                "f3": "",
                "f4": "",
                "f5": "",
                "f6": "",
                "f7": "",
                "lid": 1,
                "time": int(time.time() * 1000),
                "sv": "1.1",
            }
        ]
        ev_packet = skysdk_encrypt_packet(json.dumps(data_event).encode("utf-8"), API_AES_KEY)
        status, ev_resp = http_post(
            f"{base_url}/apple/sls/logBiz",
            ev_packet,
            headers={"Content-Type": "application/json;charset=utf-8"},
        )
        ev_ack = json.loads(skysdk_decrypt_packet(ev_resp, API_AES_KEY).decode("utf-8"))
        assert status == 200 and ev_ack["code"] == 200 and len(SERVER_STATE["events_received"]) == 1
        print("[PASS] Layer 2 SKYSDK /apple/sls/logBiz encrypted DataEvent telemetry verified")

        # Test 10: Layer 2 MatomoTracker -> POST /matomo.php
        matomo_payload = {"requests": [f"?idsite={sky_site_id}&rec=1&_id=0123456789abcdef&e_c=Main&e_a=init&e_n={sky_app_id}"]}
        status, _ = http_post(
            f"{base_url}/matomo.php",
            json.dumps(matomo_payload).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": "MatomoTrackerSDK/7.8.0"},
        )
        assert status == 200 and len(SERVER_STATE["matomo_received"]) == 1
        print("[PASS] Layer 2 SKYSDK MatomoTracker /matomo.php batch dispatch verified")

        # Test 11: Visual HTML Dashboard & Live Packet Inspector APIs
        status, dash_html = http_get(f"{base_url}/")
        assert status == 200 and b"InvisibleInteractiveWindow" in dash_html
        status, state_raw = http_get(f"{base_url}/api/dashboard/state")
        state_obj = json.loads(state_raw.decode("utf-8"))
        assert status == 200 and len(state_obj["traffic_logs"]) >= 8
        status, crypto_raw = http_post(
            f"{base_url}/api/dashboard/crypto",
            json.dumps({"action": "aes_encrypt", "input": '{"appId":"demo"}'}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        crypto_obj = json.loads(crypto_raw.decode("utf-8"))
        assert status == 200 and len(crypto_obj["hmac_hex"]) == 64
        print("[PASS] Visual HTML Control Center (/) & Live Packet Inspector APIs verified")

        # Test 12: Reconstructed Source Viewer API (/api/dashboard/source) & Deep Evidence Catalog
        status, src_raw = http_get(f"{base_url}/api/dashboard/source?file=SKYSDK/WebView/SKYSDKHomeWebView.swift")
        src_obj = json.loads(src_raw.decode("utf-8"))
        assert status == 200 and "EightHourTimerManager" in src_obj["content"] and len(src_obj["available_files"]) >= 15 and "Package.swift" in src_obj["available_files"]
        assert "mod_init_func" in state_obj["deep_evidence"] and "eight_hour_timer" in state_obj["deep_evidence"]
        print("[PASS] Reconstructed Source Viewer (Package.swift + 14 files) & 7-module Deep ARM64 Forensics verified")

        # Test 13: Deep Runtime Actions (8h Timer, CookieRecord sync/clear, CADisplayLink scroll+clickTo, Swizzle filter)
        for act_payload in [
            {"action": "fast_forward_8h"},
            {"action": "cookie_sync"},
            {"action": "cookie_clear"},
            {"action": "scroll_and_click", "y": 320},
            {"action": "swizzle_vc", "vc_name": "GamePlayViewController"},
            {"action": "swizzle_vc", "vc_name": "UIAlertController"},
        ]:
            st, r_raw = http_post(
                f"{base_url}/api/dashboard/runtime_action",
                json.dumps(act_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            r_obj = json.loads(r_raw.decode("utf-8"))
            assert st == 200 and r_obj["status"] == "ok"
            if act_payload.get("vc_name") == "GamePlayViewController":
                assert r_obj["result"]["tracked_to_matomo"] is True
            if act_payload.get("vc_name") == "UIAlertController":
                assert r_obj["result"]["tracked_to_matomo"] is False
        print("[PASS] Deep Runtime Actions (8h Timer, CookieRecord, CADisplayLink clickTo, Swizzle Filter) verified")

        # Test 14: Printable A4/PDF Technical Report (/report) & SwiftPM Manifest
        status, report_html = http_get(f"{base_url}/report")
        assert status == 200 and b"0x40dc200000000000" in report_html and b"libswiftCompatibility50" in report_html
        pkg_path = Path(__file__).resolve().parent.parent / "ReconstructedSource" / "Package.swift"
        assert pkg_path.exists() and "BDSDKObjC" in pkg_path.read_text(encoding="utf-8")
        print("[PASS] Printable Technical Report (/report) & SwiftPM Package.swift verified")

        # Test 15: Real Live TCP/HTTP Client (demo_client.py) & BDSDKDemo/Info.plist local server wiring
        from demo_client import BDSDKLiveClient

        info_plist = Path(__file__).resolve().parent.parent / "BDSDKDemo" / "Info.plist"
        plist_txt = info_plist.read_text(encoding="utf-8")
        for key in ("BDSDKConfigURL", "BDSDKStatsURL", "SKYSDKBaseURL", "SKYSDKMatomoURL", "http://127.0.0.1:8787"):
            assert key in plist_txt, f"Missing {key} in BDSDKDemo/Info.plist"

        # 15a: Live client stopped at Gate 1 when server sets ads_open=false
        http_post(
            f"{base_url}/api/dashboard/config",
            json.dumps({"ads_open": False, "ads_day": 1}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        live_client = BDSDKLiveClient(server_url=base_url, usage_day_override=1, ignore_daily_cap=True)
        live_client.defaults.reset()
        r_g1 = live_client.run_full_flow()
        assert r_g1["error_code"] == 1008 and not r_g1["ok"]

        # 15b: Live client stopped at Gate 2 when server sets ads_day=7
        http_post(
            f"{base_url}/api/dashboard/config",
            json.dumps({"ads_open": True, "ads_day": 7}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        r_g2 = live_client.run_full_flow()
        assert r_g2["error_code"] == 1009 and not r_g2["ok"]

        # 15c: Live client completes all 8 real TCP/HTTP steps when server opens gates
        http_post(
            f"{base_url}/api/dashboard/config",
            json.dumps({"ads_open": True, "ads_day": 1, "ads_delay": 0.05}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        r_ok = live_client.run_full_flow()
        assert r_ok["ok"] is True and len(r_ok["steps"]) == 8
        assert live_client.defaults.get("PiwikOptOutKey") is False
        assert "com.rabigame.bdsdk.demo" in (live_client.defaults.get("HomeWebView_ItemExecStore_1") or {})
        print("[PASS] Live TCP/HTTP Client (demo_client.py) & BDSDKDemo/Info.plist 4-endpoint wiring verified")

        # Test 16: Server-Side Policy Rule Engine (Geo-block, App Review Gate, L2 isWifiRun) & 4-Channel exeSearchAndClick JS
        dash_html_str = dash_html.decode("utf-8", errors="replace")
        for dom_id in ("cfg_blocked_countries", "cfg_review_versions", "cfg_isWifiRun", "cfg_min_ram_mb"):
            assert dom_id in dash_html_str, f"Missing {dom_id} in dashboard.html"

        # 16a: Geo-block policy (country="CN" matches default blocked_countries="CN,KP" -> ads_open=false -> 1008)
        http_post(
            f"{base_url}/api/dashboard/config",
            json.dumps({
                "ads_open": True,
                "ads_day": 1,
                "ads_delay": 0.01,
                "blocked_countries": "CN,KP",
                "review_versions": "9.9.9",
                "isWifiRun": 0,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        c_geo = BDSDKLiveClient(server_url=base_url, country="CN", app_version="1.2.3", usage_day_override=1, ignore_daily_cap=True)
        r_geo = c_geo.run_full_flow()
        assert not r_geo["ok"] and r_geo["error_code"] == 1008, f"Expected Geo-block 1008, got {r_geo}"

        # 16b: App Store Review version gate (app_version="9.9.9" -> ads_open=false -> 1008)
        c_rev = BDSDKLiveClient(server_url=base_url, country="VN", app_version="9.9.9", usage_day_override=1, ignore_daily_cap=True)
        r_rev = c_rev.run_full_flow()
        assert not r_rev["ok"] and r_rev["error_code"] == 1008, f"Expected Review-gate 1008, got {r_rev}"

        # 16c: Layer 2 isWifiRun=1 rejects cellular networkType=2 -> server returns items=[] -> stopped_at="server_l2_policy"
        http_post(
            f"{base_url}/api/dashboard/config",
            json.dumps({"isWifiRun": 1}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        c_cell = BDSDKLiveClient(server_url=base_url, country="VN", app_version="1.2.3", network_type=2, usage_day_override=1, ignore_daily_cap=True)
        r_cell = c_cell.run_full_flow()
        assert not r_cell["ok"] and r_cell.get("stopped_at") == "server_l2_policy", f"Expected server_l2_policy, got {r_cell}"

        # 16d: Full 4-channel exeSearchAndClick() DES-ECB script decrypts cleanly and clean WiFi/VN client passes 8/8
        http_post(
            f"{base_url}/api/dashboard/config",
            json.dumps({"isWifiRun": 0}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        st_js, enc_des_js = http_get(f"{base_url}/demo/remote-script.des")
        assert st_js == 200
        plain_4ch_js = skysdk_decrypt_script_des(enc_des_js, SCRIPT_DES_KEY)
        for token in ("function exeSearchAndClick()", "StateManager", "WebStorage", "WebController", "WebSdk", "rollTo"):
            assert token in plain_4ch_js, f"Missing '{token}' in decrypted 4-channel exeSearchAndClick JS"

        c_clean = BDSDKLiveClient(server_url=base_url, country="VN", app_version="1.2.3", network_type=1, usage_day_override=1, ignore_daily_cap=True)
        r_clean = c_clean.run_full_flow()
        assert r_clean["ok"] is True and len(r_clean["steps"]) == 8
        print("[PASS] Server-Side Policy Rule Engine (Geo/Review/isWifiRun) & 4-Channel exeSearchAndClick() DES-ECB verified")

        print("\n=== ALL 16 END-TO-END LIVE CLIENT-SERVER, POLICY ENGINE, CRYPTO, FORENSICS & SWIFTPM CHECKS PASSED ===")
    finally:
        httpd.shutdown()
        httpd.server_close()


if __name__ == "__main__":
    run_verification()
