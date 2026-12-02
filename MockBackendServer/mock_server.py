"""
Local Mock Backend Server & Interactive Visual Dashboard for BDSDK & Embedded SKYSDK Demo [M].
Implements:
  - Layer 1 (BDSDK JSON REST): /api/v1/sky-mobi-config, /api/v1/sky-mobi-stats/data, /demo/game-center
  - Layer 2 (SKYSDK Encrypted): /apple/web/uv, /apple/web/config, /apple/sls/logBiz, /demo/remote-script.des, /matomo.php
  - Visual Dashboard & Forensics APIs:
      * GET  /                          -> Interactive Visual Control Center (dashboard.html)
      * GET  /api/dashboard/state       -> Live config, traffic logs, and simulated iOS runtime state
      * GET  /api/dashboard/source      -> Read reconstructed Swift/ObjC files & deep ARM64 evidence [M]
      * POST /api/dashboard/config      -> Update remote config parameters in real time
      * POST /api/dashboard/simulate    -> Run 1 or 8 E2E steps with real AES-128-ECB+HMAC & DES-ECB
      * POST /api/dashboard/runtime_action -> Trigger 8h Timer expiry, Cookie sync/clear, CADisplayLink scroll/clickTo, VC Swizzle filter
      * POST /api/dashboard/crypto      -> Interactive Crypto Playground
      * POST /api/dashboard/clear       -> Reset traffic logs & simulated device storage
"""

import argparse
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import time
from urllib.parse import parse_qs, urlparse

from crypto_codec import (
    API_AES_KEY,
    SCRIPT_DES_KEY,
    skysdk_decrypt_packet,
    skysdk_decrypt_script_des,
    skysdk_encrypt_packet,
    skysdk_encrypt_script_des,
)

DEMO_ROOT = Path(__file__).resolve().parent.parent
RECONSTRUCTED_DIR = DEMO_ROOT / "ReconstructedSource"

DEMO_REMOTE_JS = """
function exeSearchAndClick() {
    window.__bdsdk_demo_injected = true;
    var h = (window.webkit && window.webkit.messageHandlers) ? window.webkit.messageHandlers : null;
    if (!h) { console.log('[SKYSDK Demo] Running outside WKWebView'); return; }

    // 1. StateManager: announce start
    if (h.StateManager) {
        h.StateManager.postMessage({ type: 'ddxLog', parameter: { msg: 'exeSearchAndClick started' } });
        h.StateManager.postMessage({ type: 'setLoadProgress', parameter: { progress: 50 } });
    }
    // 2. WebStorage: fetch persistent UUID & token (replied via window.getWebSdkValueFromiOS)
    if (h.WebStorage) {
        h.WebStorage.postMessage({ type: 'uuid', parameter: { id: 'cb_uuid' } });
        h.WebStorage.postMessage({ type: 'putStorageValue', parameter: { key: 'demo_run', value: String(Date.now()) } });
        h.WebStorage.postMessage({ type: 'addTimeout', parameter: { key: 'daily_runs', timeout: 86400 } });
    }
    // 3. WebController: enforce image blocking rule (BlockImagesRule)
    if (h.WebController) {
        h.WebController.postMessage({ type: 'switchShowImage', parameter: { show: false } });
    }
    // 4. WebSdk: query display metrics, run CADisplayLink smooth scroll, report DataEvent -> /apple/sls/logBiz
    window.__onDemoScrollDone = function() {
        if (h.WebSdk) {
            h.WebSdk.postMessage({ type: 'getScrollY', parameter: { id: 'cb_scrollY' } });
            h.WebSdk.postMessage({
                type: 'type1',
                parameter: { value: 'demo_flow_complete', f1: 'exeSearchAndClick', f2: 'rollTo:320', f3: 'all_4_channels_ok' }
            });
            h.WebSdk.postMessage({ type: 'executeCompleted', parameter: {} });
        }
        if (h.StateManager) {
            h.StateManager.postMessage({ type: 'setLoadProgress', parameter: { progress: 100 } });
            h.StateManager.postMessage({ type: 'closeState', parameter: { status: 'done' } });
        }
    };
    if (h.WebSdk) {
        h.WebSdk.postMessage({ type: 'density', parameter: { id: 'cb_density' } });
        h.WebSdk.postMessage({ type: 'rollTo', parameter: { y: 320, duration: 650, delay: 200, callback: '__onDemoScrollDone' } });
    }
}
""".strip()

DEFAULT_ACTIVE_CONFIG = {
    "ads_open": True,
    "ads_delay": 0.2,
    "ads_day": 1,
    "ads_level": 1,
    "client_usage_day": 1,
    "ads_sky_appid": "sky_demo_app_1001",
    "ads_sky_siteid": "matomo_site_2001",
    "webSources": [1],
    "showPic": 0,
    "isWifiRun": 0,
    "blocked_countries": "CN,KP",
    "review_versions": "9.9.9",
    "min_ram_mb": 2048,
    "runInterval": 5,
    "clickRate": 20,
    "injectDelay": 100,
    "remote_js": DEMO_REMOTE_JS,
}

# Exact deep ARM64 forensic catalog [M]
DEEP_ARM64_EVIDENCE = {
    "mod_init_func": {
        "title": "__DATA,__mod_init_func (0x08d1f0 -> 0x074be4) — False-Positive Forensic Proof",
        "binary_va": "0x074be4..0x074c60",
        "file": "BDSDK/SKYSDKRuntimeInvoker.m",
        "verdict": "BENIGN APPLE SHIM (libswiftCompatibility50.a)",
        "fields": ["objc_setHook_getClass", "getObjCClassByMangledName_untrusted"],
        "disasm": [
            "0x08d1f0 (__DATA,__mod_init_func): -> 0x074be4 __ZL29installGetClassHook_untrustedv (68 B)",
            "0x074c1c: BL STUB:_objc_setHook_getClass (registers 0x074c28 getObjCClassByMangledName_untrusted)",
            "0x074abc: swift50override_conformsToProtocol | 0x074d44: swift51override_conformsToSwiftProtocol",
            "0x075dd0: swift56override_swift_task_future_wait (linked by Xcode for MinimumOSVersion = 12.0)",
            "=> Kết luận [M]: KHÔNG phải stealth hook của SDK; hook thật của SDK là DDXPageNavigationMonitor @ 0x04d224."
        ],
    },
    "page_monitor": {
        "title": "DDXPageNavigationMonitor — UIViewController Method Swizzling",
        "binary_va": "0x04d224..0x04d66f (Type @0x0862d8)",
        "file": "SKYSDK/WebView/SKYSDKHomeWebView.swift",
        "verdict": "ACTIVE SDK RUNTIME HOOK (method_exchangeImplementations)",
        "fields": ["isEnabled (fmd @0x0884cc)"],
        "disasm": [
            "0x04d250: LDR X1, *0x0941d8 -> 'viewDidAppear:'",
            "0x04d258: LDR X1, *0x0943a0 -> 'ddx_viewDidAppear:'",
            "0x04d268 / 0x04d27c: BL STUB:_class_getInstanceMethod (x2)",
            "0x04d298: B STUB:_method_exchangeImplementations",
            "0x04d490..0x04d624: NSStringFromClass -> Bundle(for:).bundleIdentifier == Bundle.main.bundleIdentifier (lọc bỏ UIKit system VC)",
            "0x04d420: BL sub_0224dc -> MatomoTracker.track(view:)"
        ],
    },
    "eight_hour_timer": {
        "title": "EightHourTimerManager — Chu Kỳ 28800.0s (8 Giờ)",
        "binary_va": "0x04d670..0x04e3b4 (Type @0x086314)",
        "file": "SKYSDK/WebView/SKYSDKHomeWebView.swift",
        "verdict": "PERSISTENT 8-HOUR REFRESH DAEMON",
        "fields": ["interval = 28800.0", "timerStates (fmd @0x0884e8)"],
        "disasm": [
            "0x04d6f0: 0xd2c40008  MOVZ X8, #0x2000, LSL #32",
            "0x04d6f4: 0xf2e81b88  MOVK X8, #0x40dc, LSL #48  ; IEEE-754 float64 0x40dc200000000000 = 28800.0s (8h)",
            "0x04dfd0: 0x9e670100  FMOV D0, X8",
            "0x04da4c: UserDefaults key = 'EightHourTimerManager.nextFireDate.type_' (@0x07bed0)",
            "0x04d67c: 'EightHourDidExpireNotification' (@0x07bf30) | 0x04d6b0: 'EightHourDidExpireByLoadNativeNotification' (@0x07bf00)",
            "0x04ddb4: NotificationCenter.default.post(name:object:userInfo:['type': lineType])"
        ],
    },
    "item_scheduler": {
        "title": "WebItemScheduler (86400.0s Cap) & WebListBeanStore & exeSearchAndClick",
        "binary_va": "0x056690 + 0x05b768 + 0x064e8c..0x067988",
        "file": "SKYSDK/WebView/SKYSDKHomeWebView.swift",
        "verdict": "24H DAILY-CAPPED BACKGROUND RUNNER",
        "fields": ["items", "getUaId", "getSearchDirect", "execute", "storeKey", "timer", "currentIndex", "interval", "86400.0s"],
        "disasm": [
            "0x056948: IEEE-754 0x40f5180000000000 = 86400.0s (giới hạn 24 giờ mỗi item trong HomeWebView_ItemExecStore_<lineType>)",
            "0x064f54: OBJC_MSG:scheduledTimerWithTimeInterval:repeats:block: | 0x0655e0 / 0x0658c0: UserDefaults dictionary read/write",
            "0x05b768..0x05b920: bọc script trong window._loadFlag_ + nối ';exeSearchAndClick()' (0x3b, 0x2928, 0x7d0a), injectionTime=.atDocumentEnd (1), forMainFrameOnly=true (1)",
            "0x065b98..0x0678d0 (7,480 B): WebListBeanStore lưu từng trường WebListBean (uaTemplateId, urlStatus, adsStatus, injectPercentage, singlePartnerCount, exitRate...) vào UserDefaults"
        ],
    },
    "scroll_coordinator": {
        "title": "WebScrollCoordinator & SKYSDK.BlockTarget — Cuộn Giả Lập CADisplayLink",
        "binary_va": "0x068118..0x068db0 (Types @0x086778 / @0x0867b4)",
        "file": "SKYSDK/WebView/SKYSDKHomeWebView.swift",
        "verdict": "60FPS HUMAN-LIKE SCROLL ENGINE",
        "fields": ["webView", "isScrolling", "scrollQueue", "BlockTarget.block"],
        "disasm": [
            "0x068870..0x068918: webView.scrollView -> adjustedContentInset, contentSize, bounds (CGRectGetHeight), contentOffset",
            "0x068944: BL STUB:_CACurrentMediaTime (capture frame interpolation t0)",
            "0x068a04: Selector 'invoke:' on SKYSDK.BlockTarget (@0x07c6d0) -> CADisplayLink frame ticks",
            "0x068b64: '❌ performScroll invalid params: y=' (@0x07c6f0)"
        ],
    },
    "cookie_record": {
        "title": "ckCleanStrategy (sub_056af8), PropertyList Cookie Store & Navigation Interception",
        "binary_va": "0x056af8..0x0580c8 + 0x058c58 + 0x068db4..0x069da0",
        "file": "SKYSDK/WebView/SKYSDKHomeWebView.swift",
        "verdict": "DAILY RANDOM WIPE + PLIST COOKIE STORE + ANTI-SAFARI-ESCAPE",
        "fields": ["circle", "DDX_needClear_lastClear_", "DDX_needClear_sampled_<YYYYMMDD>", "DDX_needClear_rate_<YYYYMMDD>", "DDX_<lineType>_cookies"],
        "disasm": [
            "0x056ecc -> 0x056ed8: unescape '\\\"' (0x225c) -> '\"' (0x22) -> JSONObjectWithData (0x056fbc) đọc {'circle': days, '<day>': prob}",
            "0x057cd4..0x057f80: định dạng '%04d%02d%02d', lấy mẫu ngẫu nhiên [0.0, 1.0) 1 lần/ngày qua _swift_stdlib_random (sub_061240)",
            "0x058e78 / 0x05fbf4: PropertyListSerialization.propertyListWithData:options:format:error: (lưu cookie dạng Plist, không phải JSON)",
            "0x05dd60: '[WKWebView] Intercept host and reload in same webView: ' | 0x05de68: '[WKWebView] Force open in same webView: '"
        ],
    },
    "invisible_window": {
        "title": "InvisibleInteractiveWindow, PassthroughRootView & Viewport Scaling (alpha=0.0, level=1000.0)",
        "binary_va": "0x0729c4 + 0x06fc20 + 0x0564ec + 0x05c04c..0x05d7e8",
        "file": "SKYSDK/Core/SKYSDKWebManager.swift",
        "verdict": "UIKIT ALPHA-GUARD OMISSION + FULLSCREEN SCALE (0.25s)",
        "fields": ["baseWindowLevel=+1000.0", "alpha=0.0", "isPassthroughEnabled", "webViewOriginalTransform", "isWebViewZoomed"],
        "disasm": [
            "0x070144: baseWindowLevel = 0x408f400000000000 (+1000.0 = UIWindow.Level.statusBar)",
            "0x0729c4: 0x9e6703e0 FMOV D0, XZR -> 0x0729c8: setAlpha:(0.0) [duy nhất trong toàn bộ binary]",
            "0x06fc20..0x06fde0: InvisibleInteractiveWindow.hitTest chỉ kiểm tra isUserInteractionEnabled && !isHidden (bỏ qua check alpha <= 0.01 của UIKit)",
            "0x0564f8: 0x36000068 TBZ isPassthroughEnabled -> MOV W0, #0 -> RET (xuyên chạm khi passthrough=true)",
            "0x05c474..0x05c508: CGRectInset(8,8) -> FDIV sX/sY -> 0x05c504 FCMP D8,D0 + 0x05c508 FCSEL D8,D0,D8,LS => scale = max(sX, sY) (Aspect-Fill phủ kín 100% màn hình!)",
            "0x05c58c..0x05d4cc: deactivateConstraints -> setAnchorPoint(midX/W, midY/H) -> animate(0.25s) CGAffineTransformMakeScale(scale, scale) -> 0x05d6d8 khôi phục sau handleWebViewFullScreenTap:",
            "0x07046c..0x0704b0: UserDefaults.standard.set(false, forKey: 'PiwikOptOutKey') [ghi đè cờ opt-out của Matomo v7.8.0]"
        ],
    },
}

STEP_TO_SOURCE_MAP = {
    "stats": {"file": "BDSDK/BDSDKStatsService.swift", "va": "0x00f0a8..0x010010", "evidence_key": None},
    "config": {"file": "BDSDK/BDSDKConfigService.swift", "va": "0x008ef0..0x00d730", "evidence_key": None},
    "game_center": {"file": "BDSDK/BDSDKGameCenterViewController.swift", "va": "0x00e4fc..0x00ef2c", "evidence_key": "mod_init_func"},
    "uv": {"file": "SKYSDK/Network/SKYSDKNetworkAndCrypto.swift", "va": "0x03bee0..0x0460d0", "evidence_key": "invisible_window"},
    "web_config": {"file": "SKYSDK/Models/SKYSDKModels.swift", "va": "0x03d564..0x085f20", "evidence_key": "cookie_record"},
    "remote_js": {"file": "SKYSDK/Network/SKYSDKNetworkAndCrypto.swift", "va": "0x04b590..0x04bec8", "evidence_key": "item_scheduler"},
    "log_biz": {"file": "SKYSDK/Bridge/SKYSDKWebBridge.swift", "va": "0x04e808..0x056460", "evidence_key": "scroll_coordinator"},
    "matomo": {"file": "SKYSDK/Analytics/SKYSDKMatomoTracker.swift", "va": "0x04d224..0x07020c", "evidence_key": "page_monitor"},
}


def make_initial_runtime_state() -> dict:
    now = int(time.time())
    return {
        "user_defaults": {
            "com.rabigame.bdsdk.first-use-timestamp": now,
            "com.rabigame.bdsdk.fallback-device-id": "550E8400-E29B-41D4-A716-446655440000",
            "EightHourTimerManager.nextFireDate.type_1": datetime.fromtimestamp(now + 28800).strftime("%Y-%m-%d %H:%M:%S"),
            "HomeWebView_ItemExecStore_1": {},
            "webstorage.uuid": "ws-uuid-8f42-9a10",
            "ws.storage.ad_task_token": "(chưa ghi)",
            "DDX_cookieFeature_enabled_1": True,
            "DDX_needClear_rate_1": 0.25,
            "DDX_needClear_sampled_1": False,
            "DDX_needClear_lastClear_1": "(chưa xóa)",
        },
        "cookies": [
            {
                "name": "ddx_sid",
                "value": "s_99a1e04b7c",
                "domain": ".demo.local",
                "path": "/",
                "expiresAt": datetime.fromtimestamp(now + 86400 * 7).strftime("%Y-%m-%d %H:%M"),
                "isSecure": True,
                "isHTTPOnly": True,
            },
            {
                "name": "ad_trk_v1",
                "value": "line1_u550e8400",
                "domain": ".oad.appplay.org",
                "path": "/",
                "expiresAt": datetime.fromtimestamp(now + 28800).strftime("%Y-%m-%d %H:%M"),
                "isSecure": True,
                "isHTTPOnly": False,
            },
        ],
        "eight_hour_timer": {
            "interval_seconds": 28800.0,
            "ieee754_hex": "0x40dc200000000000",
            "remaining_seconds": 28800,
            "expire_count": 0,
            "last_notification": "None",
        },
        "scroll_state": {
            "isScrolling": False,
            "scrollY": 0,
            "lastCommand": "Idle",
            "passthroughEnabled": True,
            "activeClickRect": None,
        },
        "swizzle_events": [],
    }


SERVER_STATE = {
    "active_config": dict(DEFAULT_ACTIVE_CONFIG),
    "runtime_state": make_initial_runtime_state(),
    "stats_received": [],
    "registers_received": [],
    "configs_received": [],
    "events_received": [],
    "matomo_received": [],
    "traffic_logs": [],
    "next_log_id": 1,
}


def record_traffic_log(
    *,
    layer: str,
    component: str,
    binary_va: str,
    method: str,
    path: str,
    crypto_mode: str,
    req_raw: bytes = b"",
    req_decrypted=None,
    req_hmac_valid=None,
    res_status: int = 200,
    res_raw: bytes = b"",
    res_decrypted=None,
    note: str = "",
) -> dict:
    log_id = SERVER_STATE["next_log_id"]
    SERVER_STATE["next_log_id"] += 1

    req_hmac_hex = req_raw[:32].hex() if crypto_mode.startswith("HMAC-SHA256") and len(req_raw) >= 33 else ""
    req_cipher_hex = req_raw[32:].hex() if crypto_mode.startswith("HMAC-SHA256") and len(req_raw) >= 33 else req_raw.hex()
    res_hmac_hex = res_raw[:32].hex() if crypto_mode.startswith("HMAC-SHA256") and len(res_raw) >= 33 else ""
    res_cipher_hex = res_raw[32:].hex() if crypto_mode.startswith("HMAC-SHA256") and len(res_raw) >= 33 else res_raw.hex()

    entry = {
        "id": log_id,
        "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "layer": layer,
        "component": component,
        "binary_va": binary_va,
        "method": method,
        "path": path,
        "crypto_mode": crypto_mode,
        "req_size": len(req_raw),
        "req_raw_hex": req_raw.hex(),
        "req_hmac_hex": req_hmac_hex,
        "req_cipher_hex": req_cipher_hex,
        "req_hmac_valid": req_hmac_valid,
        "req_decrypted": req_decrypted,
        "res_status": res_status,
        "res_size": len(res_raw),
        "res_raw_hex": res_raw.hex(),
        "res_hmac_hex": res_hmac_hex,
        "res_cipher_hex": res_cipher_hex,
        "res_decrypted": res_decrypted,
        "note": note,
    }
    SERVER_STATE["traffic_logs"].append(entry)
    if len(SERVER_STATE["traffic_logs"]) > 150:
        SERVER_STATE["traffic_logs"] = SERVER_STATE["traffic_logs"][-150:]
    return entry


class BDSDKMockRequestHandler(BaseHTTPRequestHandler):
    server_version = "BDSDKMockServer/3.0"

    def log_message(self, fmt: str, *args) -> None:
        if not self.path.startswith("/api/dashboard/state"):
            print(f"[MockBE {self.command} {self.path}] " + (fmt % args), flush=True)

    def _add_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept, X-BDSDK-Version")
        self.send_header("Connection", "close")

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._add_cors_headers()
        self.end_headers()

    def _send_json(self, status: int, payload: dict) -> bytes:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._add_cors_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
        return raw

    def _send_html(self, status: int, html: str) -> bytes:
        raw = html.encode("utf-8")
        self.send_response(status)
        self._add_cors_headers()
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
        return raw

    def _send_encrypted(self, status: int, payload: dict) -> bytes:
        plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        packet = skysdk_encrypt_packet(plaintext, API_AES_KEY)
        self.send_response(status)
        self._add_cors_headers()
        self.send_header("Content-Type", "application/json;charset=utf-8")
        self.send_header("Content-Length", str(len(packet)))
        self.end_headers()
        self.wfile.write(packet)
        return packet

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length) if length > 0 else b""

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        host_header = self.headers.get("Host", f"127.0.0.1:{self.server.server_port}")
        base_url = f"http://{host_header}"
        cfg = SERVER_STATE["active_config"]

        if parsed.path in ("/", "/dashboard.html", "/index.html"):
            dashboard_path = Path(__file__).resolve().parent / "dashboard.html"
            if dashboard_path.exists():
                self._send_html(200, dashboard_path.read_text(encoding="utf-8"))
            else:
                self._send_html(200, "<h1>Dashboard file not found</h1>")
            return

        if parsed.path in ("/report", "/REPORT.html"):
            report_path = DEMO_ROOT / "REPORT.html"
            if report_path.exists():
                self._send_html(200, report_path.read_text(encoding="utf-8"))
            else:
                self._send_html(404, "<h1>REPORT.html not found</h1>")
            return

        if parsed.path == "/api/dashboard/state":
            self._send_json(
                200,
                {
                    "active_config": cfg,
                    "runtime_state": SERVER_STATE["runtime_state"],
                    "deep_evidence": DEEP_ARM64_EVIDENCE,
                    "step_source_map": STEP_TO_SOURCE_MAP,
                    "counts": {
                        "stats": len(SERVER_STATE["stats_received"]),
                        "registers": len(SERVER_STATE["registers_received"]),
                        "configs": len(SERVER_STATE["configs_received"]),
                        "events": len(SERVER_STATE["events_received"]),
                        "matomo": len(SERVER_STATE["matomo_received"]),
                        "logs": len(SERVER_STATE["traffic_logs"]),
                    },
                    "traffic_logs": list(reversed(SERVER_STATE["traffic_logs"])),
                },
            )
            return

        if parsed.path == "/api/dashboard/source":
            rel = query.get("file", ["BDSDK/BDSDK.swift"])[0]
            try:
                target = (RECONSTRUCTED_DIR / rel).resolve()
                if not str(target).startswith(str(RECONSTRUCTED_DIR.resolve())) or not target.is_file():
                    self._send_json(404, {"error": "source_file_not_found", "file": rel})
                    return
                content = target.read_text(encoding="utf-8")
                all_files = sorted(
                    p.relative_to(RECONSTRUCTED_DIR).as_posix()
                    for p in RECONSTRUCTED_DIR.rglob("*")
                    if p.is_file()
                    and p.suffix in (".swift", ".h", ".m")
                    and not p.relative_to(RECONSTRUCTED_DIR).as_posix().startswith("BDSDKObjC/")
                )
                self._send_json(
                    200,
                    {
                        "file": rel,
                        "lines": len(content.splitlines()),
                        "content": content,
                        "available_files": all_files,
                    },
                )
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if parsed.path == "/api/v1/sky-mobi-config":
            pkg = query.get("package_name", [""])[0]
            ver = query.get("app_version", [""])[0]
            sdk_ver = self.headers.get("X-BDSDK-Version", "1.0.0")
            if not pkg or not ver:
                err_payload = {"code": 1001, "message": "App package name or version is unavailable"}
                raw_res = self._send_json(400, err_payload)
                record_traffic_log(
                    layer="Layer 1: BDSDK",
                    component="BDSDKConfigService",
                    binary_va="0x0092fc -> 0x00c2a0",
                    method="GET",
                    path=self.path,
                    crypto_mode="Plain JSON (HTTPS REST)",
                    req_decrypted={"query": query, "X-BDSDK-Version": sdk_ver},
                    res_status=400,
                    res_raw=raw_res,
                    res_decrypted=err_payload,
                    note="Error 1001: Missing package_name or app_version",
                )
                return

            # Server-side Policy Rule Engine (Geo-filter + App Store Review Version Gate)
            if "ads_open" in query:
                ads_open = query["ads_open"][0].lower() not in ("false", "0", "no")
                policy_reason = "Query override (?ads_open)"
            else:
                ads_open = bool(cfg.get("ads_open", True))
                policy_reason = "Allowed by server policy"

                # Check App Store Review version gate
                review_vers = {v.strip() for v in str(cfg.get("review_versions", "")).split(",") if v.strip()}
                if ver in review_vers:
                    ads_open = False
                    policy_reason = f"Server Policy Blocked: app_version='{ver}' matches App Review gate ({sorted(review_vers)}) -> ads_open=false"

                # Check Geo-filter using ?country= or latest reported BDSDKStatsService device country
                blocked_geos = {c.strip().upper() for c in str(cfg.get("blocked_countries", "")).split(",") if c.strip()}
                client_country = query.get("country", [""])[0].upper()
                if not client_country and SERVER_STATE["stats_received"]:
                    for st_item in reversed(SERVER_STATE["stats_received"]):
                        if st_item.get("package_name") == pkg and st_item.get("country"):
                            client_country = str(st_item["country"]).upper()
                            break
                if ads_open and client_country and client_country in blocked_geos:
                    ads_open = False
                    policy_reason = f"Server Policy Blocked: country='{client_country}' in blocked_countries ({sorted(blocked_geos)}) -> ads_open=false"

            ads_delay = float(query["ads_delay"][0]) if "ads_delay" in query else float(cfg.get("ads_delay", 0.2))
            ads_day = int(query["ads_day"][0]) if "ads_day" in query else int(cfg.get("ads_day", 1))
            ads_level = int(query["ads_level"][0]) if "ads_level" in query else int(cfg.get("ads_level", 1))

            response_payload = {
                "code": 200,
                "status": 200,
                "message": "success",
                "policy_decision": policy_reason,
                "data": {
                    "ads_open": ads_open,
                    "ads_delay": ads_delay,
                    "ads_day": ads_day,
                    "ads_level": ads_level,
                    "ads_sky_appid": cfg.get("ads_sky_appid", "sky_demo_app_1001"),
                    "ads_sky_siteid": cfg.get("ads_sky_siteid", "matomo_site_2001"),
                    "url": f"{base_url}/demo/game-center?pkg={pkg}&ver={ver}&sdk={sdk_ver}",
                },
            }
            raw_res = self._send_json(200, response_payload)

            client_day = int(cfg.get("client_usage_day", 1))
            if not ads_open:
                gate_note = f"{policy_reason} -> Client Gate 1 Error 1008"
            elif client_day < ads_day:
                gate_note = f"Gate 2 Blocked (usageDay={client_day} < ads_day={ads_day}) -> activationDayNotReached (1009)"
            else:
                gate_note = f"{policy_reason} -> Schedule _BDSDKSkySDKConfigure after {ads_delay}s"

            record_traffic_log(
                layer="Layer 1: BDSDK",
                component="BDSDKConfigService.loadConfig",
                binary_va="0x0092fc -> 0x00c2a0",
                method="GET",
                path=self.path,
                crypto_mode="Plain JSON (HTTPS REST)",
                req_decrypted={"package_name": pkg, "app_version": ver, "X-BDSDK-Version": sdk_ver},
                res_status=200,
                res_raw=raw_res,
                res_decrypted=response_payload,
                note=gate_note,
            )
            return

        if parsed.path == "/demo/game-center":
            html = f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>Game Center</title>
  <style>
    body {{ font-family: -apple-system, sans-serif; background: #0f172a; color: #f8fafc; padding: 14px; margin: 0; }}
    .card {{ background: #1e293b; border-radius: 10px; padding: 12px; border: 1px solid #334155; }}
    .badge {{ display: inline-block; background: #16a34a; color: white; padding: 2px 8px; border-radius: 6px; font-size: 10px; font-weight: 600; }}
    code {{ color: #38bdf8; font-size: 11px; }}
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">BDSDKGameCenterViewController (0x00e4fc)</span>
    <h4 style="margin:8px 0 4px;">Game Center Integration Verified — H5 Portal</h4>
    <p style="font-size:11px;color:#94a3b8;margin:0 0 6px;">Loaded via <code>openGameCenter(from:callback:)</code></p>
    <code>{parsed.query}</code>
  </div>
</body>
</html>"""
            raw_res = self._send_html(200, html)
            record_traffic_log(
                layer="Layer 1: BDSDK",
                component="BDSDKGameCenterViewController",
                binary_va="0x00e4fc",
                method="GET",
                path=self.path,
                crypto_mode="HTML5 WebView Document",
                req_decrypted={"query": parsed.query},
                res_status=200,
                res_raw=raw_res,
                res_decrypted={"html_bytes": len(raw_res), "title": "Game Center Integration Verified"},
                note="Presented fullScreen UINavigationController -> callback(.opened)",
            )
            return

        if parsed.path == "/demo/remote-script.des":
            js_source = cfg.get("remote_js", DEMO_REMOTE_JS)
            encrypted_b64 = skysdk_encrypt_script_des(js_source, SCRIPT_DES_KEY, as_base64=True)
            self.send_response(200)
            self._add_cors_headers()
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(encrypted_b64)))
            self.end_headers()
            self.wfile.write(encrypted_b64)
            record_traffic_log(
                layer="Layer 2: SKYSDK",
                component="HomeWebViewController -> AESUtils.decryptScript",
                binary_va="0x059b80 -> 0x04b8ec",
                method="GET",
                path=self.path,
                crypto_mode="DES-ECB-PKCS7 (Key: 'MKLPPSS_' @ 0x082120)",
                req_decrypted={"url": f"{base_url}/demo/remote-script.des"},
                res_status=200,
                res_raw=encrypted_b64,
                res_decrypted={
                    "cipher_base64": encrypted_b64.decode("ascii"),
                    "decrypted_javascript": js_source,
                },
                note="Injected into WKUserContentController as 'exeSearchAndClick'",
            )
            return

        if parsed.path == "/demo/hidden-webview":
            html = """<!DOCTYPE html>
<html>
<head><meta charset="utf-8"/><title>SKYSDK Hidden WebView Demo</title></head>
<body>
  <script>
    window.getWebSdkValueFromiOS = function(id, val) {
      console.log('[iOS -> JS] id=' + id + ' val=' + val);
    };
    window.WebNative = {
      onCallback: function(cbId, payload) {
        console.log('[iOS -> JS Callback] ' + cbId, JSON.stringify(payload));
      }
    };
  </script>
</body>
</html>"""
            self._send_html(200, html)
            return

        if parsed.path == "/_debug/state":
            self._send_json(200, SERVER_STATE)
            return

        self._send_json(404, {"error": "not_found", "path": parsed.path})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        body = self._read_body()
        host_header = self.headers.get("Host", f"127.0.0.1:{self.server.server_port}")
        base_url = f"http://{host_header}"
        cfg = SERVER_STATE["active_config"]
        rt = SERVER_STATE["runtime_state"]

        if parsed.path == "/api/dashboard/config":
            try:
                updates = json.loads(body.decode("utf-8"))
                for k, v in updates.items():
                    if k in DEFAULT_ACTIVE_CONFIG:
                        cfg[k] = v
                self._send_json(200, {"status": "updated", "active_config": cfg})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if parsed.path == "/api/dashboard/clear":
            SERVER_STATE["stats_received"].clear()
            SERVER_STATE["registers_received"].clear()
            SERVER_STATE["configs_received"].clear()
            SERVER_STATE["events_received"].clear()
            SERVER_STATE["matomo_received"].clear()
            SERVER_STATE["traffic_logs"].clear()
            SERVER_STATE["next_log_id"] = 1
            SERVER_STATE["runtime_state"] = make_initial_runtime_state()
            self._send_json(200, {"status": "cleared"})
            return

        if parsed.path == "/api/dashboard/runtime_action":
            try:
                req = json.loads(body.decode("utf-8")) if body else {}
                action = req.get("action", "")
                res = self._handle_runtime_action(base_url, action, req)
                self._send_json(200, {"status": "ok", "action": action, "result": res, "runtime_state": SERVER_STATE["runtime_state"]})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if parsed.path == "/api/dashboard/crypto":
            try:
                req = json.loads(body.decode("utf-8"))
                action = req.get("action", "aes_encrypt")
                text = req.get("input", "")
                key_str = API_AES_KEY.decode("ascii") if isinstance(API_AES_KEY, bytes) else str(API_AES_KEY)
                des_str = (
                    SCRIPT_DES_KEY[:8].decode("ascii") if isinstance(SCRIPT_DES_KEY, bytes) else str(SCRIPT_DES_KEY)[:8]
                )
                if action == "aes_encrypt":
                    packet = skysdk_encrypt_packet(text.encode("utf-8"), API_AES_KEY)
                    self._send_json(
                        200,
                        {
                            "algorithm": "HMAC-SHA256(key16, ciphertext)[0..32] || AES-128-ECB-PKCS7(key16, plaintext)[32..end]",
                            "key_ascii": key_str,
                            "key_va": "0x07be40",
                            "total_bytes": len(packet),
                            "hmac_hex": packet[:32].hex(),
                            "ciphertext_hex": packet[32:].hex(),
                            "packet_hex": packet.hex(),
                        },
                    )
                elif action == "aes_decrypt":
                    raw_packet = bytes.fromhex(text.strip())
                    plain = skysdk_decrypt_packet(raw_packet, API_AES_KEY)
                    self._send_json(
                        200,
                        {
                            "algorithm": "HMAC-SHA256 Verification + AES-128-ECB-PKCS7 Decryption",
                            "key_ascii": key_str,
                            "hmac_verified": True,
                            "hmac_hex": raw_packet[:32].hex(),
                            "ciphertext_hex": raw_packet[32:].hex(),
                            "plaintext": plain.decode("utf-8", errors="replace"),
                        },
                    )
                elif action == "des_encrypt":
                    enc_b64 = skysdk_encrypt_script_des(text, SCRIPT_DES_KEY, as_base64=True)
                    raw_des = skysdk_encrypt_script_des(text, SCRIPT_DES_KEY, as_base64=False)
                    self._send_json(
                        200,
                        {
                            "algorithm": "DES-ECB-PKCS7 (kCCAlgorithmDES=1, kCCOptionECBMode=2)",
                            "key_ascii": des_str,
                            "key_va": "0x082120",
                            "cipher_base64": enc_b64.decode("ascii"),
                            "cipher_hex": raw_des.hex(),
                        },
                    )
                elif action == "des_decrypt":
                    dec = skysdk_decrypt_script_des(text.encode("utf-8"), SCRIPT_DES_KEY)
                    self._send_json(
                        200,
                        {
                            "algorithm": "DES-ECB-PKCS7 Decryption",
                            "key_ascii": des_str,
                            "plaintext": dec,
                        },
                    )
                else:
                    self._send_json(400, {"error": f"Unknown action: {action}"})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if parsed.path == "/api/dashboard/simulate":
            try:
                req = json.loads(body.decode("utf-8")) if body else {}
                step = req.get("step", "full_e2e")
                custom_payload = req.get("payload", None)
                results = self._run_simulation_in_memory(base_url, step, custom_payload)
                self._send_json(200, {"status": "ok", "step": step, "results": results, "runtime_state": SERVER_STATE["runtime_state"]})
            except Exception as exc:
                self._send_json(500, {"error": str(exc)})
            return

        if parsed.path == "/api/v1/sky-mobi-stats/data":
            try:
                data = json.loads(body.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
                return
            SERVER_STATE["stats_received"].append(data)
            res_obj = {"code": 200, "status": "ok"}
            raw_res = self._send_json(200, res_obj)
            record_traffic_log(
                layer="Layer 1: BDSDK",
                component="BDSDKStatsService.reportActive",
                binary_va="0x00f4e8",
                method="POST",
                path=self.path,
                crypto_mode="Plain JSON (HTTPS REST)",
                req_raw=body,
                req_decrypted=data,
                res_status=200,
                res_raw=raw_res,
                res_decrypted=res_obj,
                note=f"Device active telemetry reported (userId={data.get('userId', '')[:18]}...)",
            )
            return

        if parsed.path == "/apple/web/uv":
            try:
                decrypted = skysdk_decrypt_packet(body, API_AES_KEY)
                req_obj = json.loads(decrypted.decode("utf-8"))
            except Exception as exc:
                err_obj = {"error": f"AES/HMAC decrypt failed: {exc}"}
                raw_res = self._send_json(400, err_obj)
                record_traffic_log(
                    layer="Layer 2: SKYSDK",
                    component="ConfigRepository.register",
                    binary_va="0x03bee0 -> 0x03cd3c",
                    method="POST",
                    path=self.path,
                    crypto_mode="HMAC-SHA256 + AES-128-ECB-PKCS7 (Key: 'x7fG^9!pQ2#Lk@8z')",
                    req_raw=body,
                    req_hmac_valid=False,
                    res_status=400,
                    res_raw=raw_res,
                    res_decrypted=err_obj,
                    note=f"HMAC/AES Verification Failed: {exc}",
                )
                return

            SERVER_STATE["registers_received"].append(
                {"packet_bytes": len(body), "hmac_hex": body[:32].hex(), "decrypted": req_obj}
            )
            web_sources = cfg.get("webSources", [1])
            res_obj = {"code": 200, "webSources": web_sources}
            raw_res = self._send_encrypted(200, res_obj)
            record_traffic_log(
                layer="Layer 2: SKYSDK",
                component="ConfigRepository.register (/apple/web/uv)",
                binary_va="0x03bee0 -> 0x03cd3c",
                method="POST",
                path=self.path,
                crypto_mode="HMAC-SHA256 + AES-128-ECB-PKCS7 (Key: 'x7fG^9!pQ2#Lk@8z')",
                req_raw=body,
                req_decrypted=req_obj,
                req_hmac_valid=True,
                res_status=200,
                res_raw=raw_res,
                res_decrypted=res_obj,
                note=f"[Normal] register success -> Spawning InvisibleInteractiveWindow for webSources={web_sources}",
            )
            return

        if parsed.path == "/apple/web/config":
            try:
                decrypted = skysdk_decrypt_packet(body, API_AES_KEY)
                config_req = json.loads(decrypted.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"error": f"AES/HMAC decrypt failed: {exc}"})
                return
            SERVER_STATE["configs_received"].append(config_req)

            # Layer 2 Server-side 21-field Device Fingerprint Rule Evaluation
            is_wifi_only = int(cfg.get("isWifiRun", 0))
            min_ram_mb = int(cfg.get("min_ram_mb", 2048))
            dev_net = int(config_req.get("networkType", 1))
            dev_ram = int(config_req.get("ramSize", 4096))
            fp_rejected_reason = None
            if is_wifi_only == 1 and dev_net != 1:
                fp_rejected_reason = f"Server L2 Policy: isWifiRun=1 rejected networkType={dev_net} (requires WiFi=1) -> items=[]"
            elif dev_ram < min_ram_mb:
                fp_rejected_reason = f"Server L2 Policy: ramSize={dev_ram}MB < min_ram_mb={min_ram_mb}MB -> items=[]"

            bean_items = [] if fp_rejected_reason else [
                {
                    "packageName": config_req.get("appPackage", "com.rabigame.bdsdk.demo"),
                    "uaTemplateId": "ios_safari_17_mobile",
                    "url": f"{base_url}/demo/hidden-webview",
                    "type": 1,
                    "runType": 1,
                    "clickRate": int(cfg.get("clickRate", 20)),
                    "injectDelay": int(cfg.get("injectDelay", 100)),
                    "injectPercentage": 100,
                    "singlePartnerCount": 3,
                    "adClickDayLimit": 5,
                    "isWifiRun": is_wifi_only,
                    "extra": {
                        "exitRate": 10,
                        "fullAdClickRate": 5,
                        "blockres": "image",
                    },
                }
            ]

            web_config_response = {
                "code": 200,
                "uid": config_req.get("idfv") or "demo-uid-0001",
                "result": {
                    "list": [
                        {
                            "name": "demo_channel_1",
                            "showPic": int(cfg.get("showPic", 0)),
                            "isWifiRun": is_wifi_only,
                            "runInterval": int(cfg.get("runInterval", 5)),
                            "scrollToBottomRate": 50,
                            "delayTimeout": 30,
                            "maxHotspotTimes": 3,
                            "ckCleanStrategy": '{"circle":7,"1":0.25}',
                            "jsUrl": f"{base_url}/demo/remote-script.des",
                            "items": bean_items,
                        }
                    ]
                },
            }
            raw_res = self._send_encrypted(200, web_config_response)
            record_traffic_log(
                layer="Layer 2: SKYSDK",
                component="ConfigRepository.fetchConfig (/apple/web/config)",
                binary_va="0x03bee0 -> 0x03d564",
                method="POST",
                path=self.path,
                crypto_mode="HMAC-SHA256 + AES-128-ECB-PKCS7 (Key: 'x7fG^9!pQ2#Lk@8z')",
                req_raw=body,
                req_decrypted=config_req,
                req_hmac_valid=True,
                res_status=200,
                res_raw=raw_res,
                res_decrypted=web_config_response,
                note=fp_rejected_reason or f"21-field Device Fingerprint passed (net={dev_net}, ram={dev_ram}MB) -> Returning WebConfig (showPic={cfg.get('showPic', 0)}, items={len(bean_items)})",
            )
            return

        if parsed.path == "/apple/sls/logBiz":
            try:
                decrypted = skysdk_decrypt_packet(body, API_AES_KEY)
                events = json.loads(decrypted.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"error": f"AES/HMAC decrypt failed: {exc}"})
                return
            event_list = events if isinstance(events, list) else [events]
            SERVER_STATE["events_received"].extend(event_list)
            res_obj = {"code": 200}
            raw_res = self._send_encrypted(200, res_obj)
            record_traffic_log(
                layer="Layer 2: SKYSDK",
                component="WebBridge (WebSdk.type1) -> /apple/sls/logBiz",
                binary_va="0x04e808 -> 0x03bee0",
                method="POST",
                path=self.path,
                crypto_mode="HMAC-SHA256 + AES-128-ECB-PKCS7 (Key: 'x7fG^9!pQ2#Lk@8z')",
                req_raw=body,
                req_decrypted=events,
                req_hmac_valid=True,
                res_status=200,
                res_raw=raw_res,
                res_decrypted=res_obj,
                note=f"Received {len(event_list)} encrypted DataEvent(s) from hidden WKWebView JS Bridge",
            )
            return

        if parsed.path == "/matomo.php":
            try:
                matomo_batch = json.loads(body.decode("utf-8"))
            except Exception:
                matomo_batch = {"raw": body.decode("utf-8", errors="replace")}
            SERVER_STATE["matomo_received"].append(matomo_batch)
            res_obj = {"status": "tracked"}
            raw_res = self._send_json(200, res_obj)
            record_traffic_log(
                layer="Layer 2: SKYSDK",
                component="MatomoTracker + DDXPageNavigationMonitor",
                binary_va="0x04d224 -> 0x07020c",
                method="POST",
                path=self.path,
                crypto_mode="Plain JSON (MatomoTrackerSDK/7.8.0 Batch)",
                req_raw=body,
                req_decrypted=matomo_batch,
                res_status=200,
                res_raw=raw_res,
                res_decrypted=res_obj,
                note="Tracked swizzled UIViewController.ddx_viewDidAppear & WebView lifecycle events",
            )
            return

        self._send_json(404, {"error": "not_found", "path": parsed.path})

    def _handle_runtime_action(self, base_url: str, action: str, req: dict) -> dict:
        rt = SERVER_STATE["runtime_state"]
        now = int(time.time())

        if action == "fast_forward_8h":
            t = rt["eight_hour_timer"]
            t["expire_count"] += 1
            t["last_notification"] = f"EightHourDidExpireNotification (userInfo: {{type: 1}}) #{t['expire_count']}"
            next_ts = now + 28800
            rt["user_defaults"]["EightHourTimerManager.nextFireDate.type_1"] = datetime.fromtimestamp(next_ts).strftime("%Y-%m-%d %H:%M:%S")
            record_traffic_log(
                layer="Layer 2: SKYSDK",
                component="EightHourTimerManager (28800.0s Expired)",
                binary_va="0x04d6f0..0x04ddb4",
                method="NOTIFY",
                path="NotificationCenter -> EightHourDidExpireNotification",
                crypto_mode="In-Process Darwin Notification (0x40dc200000000000)",
                req_decrypted={"interval": 28800.0, "key": "EightHourTimerManager.nextFireDate.type_1", "userInfo": {"type": 1}},
                res_status=200,
                res_decrypted={"action": "Reloading WebConfig & rescheduling +28800s", "nextFireDate": rt["user_defaults"]["EightHourTimerManager.nextFireDate.type_1"]},
                note="Tua nhanh 8 giờ (28800.0s) -> Tự động bắn EightHourDidExpireNotification & gọi lại /apple/web/config",
            )
            self._run_simulation_in_memory(base_url, "web_config")
            return {"message": "Triggered 8-hour expiry & refreshed WebConfig", "expire_count": t["expire_count"]}

        if action == "cookie_sync":
            new_cookie = {
                "name": f"ddx_tok_{len(rt['cookies']) + 1}",
                "value": f"v_{now % 100000}",
                "domain": ".demo.local",
                "path": "/",
                "expiresAt": datetime.fromtimestamp(now + 86400).strftime("%Y-%m-%d %H:%M"),
                "isSecure": True,
                "isHTTPOnly": True,
            }
            rt["cookies"].append(new_cookie)
            rt["user_defaults"]["DDX_cookieFeature_enabled_1"] = True
            record_traffic_log(
                layer="Layer 2: SKYSDK",
                component="CookieRecord.encode -> UserDefaults ('DDX_1_cookies')",
                binary_va="0x0690bc..0x0699a0",
                method="STORAGE",
                path="WKHTTPCookieStore -> UserDefaults['DDX_1_cookies']",
                crypto_mode="Codable CookieRecord (7 fields @ 0x088878)",
                req_decrypted=new_cookie,
                res_status=200,
                res_decrypted={"stored_cookie_count": len(rt["cookies"]), "feature_enabled": True},
                note="Serialized HTTPCookie into 7-field Codable CookieRecord & persisted to UserDefaults",
            )
            return {"cookie_count": len(rt["cookies"]), "added": new_cookie}

        if action == "cookie_clear":
            cleared = len(rt["cookies"])
            rt["cookies"] = []
            ts_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            rt["user_defaults"]["DDX_needClear_lastClear_1"] = ts_str
            rt["user_defaults"]["DDX_needClear_sampled_1"] = True
            record_traffic_log(
                layer="Layer 2: SKYSDK",
                component="HomeWebViewController.cleanCookies (ckCleanStrategy)",
                binary_va="0x05e2d4 -> 0x07c3f0",
                method="STORAGE",
                path="WKHTTPCookieStore.deleteAll (DDX_needClear_sampled_1=true)",
                crypto_mode="Probabilistic Cookie Wipe (DDX_needClear_rate_1)",
                req_decrypted={"cleared_count": cleared, "rate": rt["user_defaults"]["DDX_needClear_rate_1"]},
                res_status=200,
                res_decrypted={"DDX_needClear_lastClear_1": ts_str, "DDX_needClear_sampled_1": True},
                note=f"Cleared {cleared} CookieRecord(s) from WKHTTPCookieStore & recorded DDX_needClear_lastClear_1",
            )
            return {"cleared": cleared}

        if action == "scroll_and_click":
            target_y = int(req.get("y", 320))
            rt["scroll_state"] = {
                "isScrolling": False,
                "scrollY": target_y,
                "lastCommand": f"rollTo(y={target_y}, dur=650ms) -> clickTo(x=120, y={target_y}, w=140, h=48)",
                "passthroughEnabled": True,
                "activeClickRect": {"x": 120, "y": target_y, "w": 140, "h": 48},
            }
            rt["user_defaults"]["ws.storage.ad_task_token"] = f"tok_{now % 10000}"
            record_traffic_log(
                layer="Layer 2: SKYSDK",
                component="WebScrollCoordinator (CADisplayLink) + InvisibleInteractiveWindow.clickTo",
                binary_va="0x0687d8 + 0x06fc20",
                method="UI-ACTION",
                path="BlockTarget.invoke: -> setWindowOnTopFor -> hitTest:withEvent:",
                crypto_mode="60FPS CADisplayLink + PassthroughRootView Toggle",
                req_decrypted={"rollTo_y": target_y, "duration_ms": 650, "clickTo_rect": {"x": 120, "y": target_y, "w": 140, "h": 48}},
                res_status=200,
                res_decrypted={"CACurrentMediaTime_frames": 39, "isPassthroughEnabled": "true -> false (click) -> true"},
                note="Cuộn mượt 60fps bằng CADisplayLink rồi tạm tắt xuyên cảm ứng trong vùng clickTo để nhận chạm, sau đó trả lại passthrough=true",
            )
            return rt["scroll_state"]

        if action == "swizzle_vc":
            vc_name = req.get("vc_name", "GamePlayViewController")
            is_system = vc_name.startswith("UI") or vc_name.startswith("_")
            bundle_id = "com.apple.UIKitCore" if is_system else "com.rabigame.bdsdk.demo"
            tracked = not is_system
            ev = {
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "vc_name": vc_name,
                "bundle_id": bundle_id,
                "tracked_to_matomo": tracked,
                "reason": "Ignored by sub_04d490 (System UIKit bundle != Bundle.main)" if is_system else "Matched Bundle.main -> Dispatched to MatomoTracker (sub_0224dc)",
            }
            rt["swizzle_events"].insert(0, ev)
            rt["swizzle_events"] = rt["swizzle_events"][:10]
            record_traffic_log(
                layer="Layer 2: SKYSDK",
                component="DDXPageNavigationMonitor.ddx_viewDidAppear:",
                binary_va="0x04d2dc -> 0x04d490",
                method="SWIZZLE",
                path=f"UIViewController.viewDidAppear -> {vc_name}",
                crypto_mode="ObjC method_exchangeImplementations (0x04d298)",
                req_decrypted={"NSStringFromClass": vc_name, "Bundle(for:).bundleIdentifier": bundle_id, "Bundle.main": "com.rabigame.bdsdk.demo"},
                res_status=200,
                res_decrypted={"tracked_to_matomo": tracked, "reason": ev["reason"]},
                note=ev["reason"],
            )
            if tracked:
                self._run_simulation_in_memory(
                    base_url,
                    "matomo",
                    {"requests": [f"?idsite={SERVER_STATE['active_config'].get('ads_sky_siteid', 'matomo_site_2001')}&rec=1&action_name={vc_name}&ua=MatomoTrackerSDK%2F7.8.0"]},
                )
            return ev

        raise ValueError(f"Unknown runtime action: {action}")

    def _run_simulation_in_memory(self, base_url: str, step: str, custom_payload=None) -> list:
        cfg = SERVER_STATE["active_config"]
        rt = SERVER_STATE["runtime_state"]
        steps_to_run = (
            ["stats", "config", "game_center", "uv", "web_config", "remote_js", "log_biz", "matomo"]
            if step == "full_e2e"
            else [step]
        )
        results = []

        for s in steps_to_run:
            if s == "stats":
                payload = custom_payload or {
                    "userId": "550E8400-E29B-41D4-A716-446655440000",
                    "package_name": "com.rabigame.bdsdk.demo",
                    "app_version": "1.2.3",
                    "country": "VN",
                    "language": "vi-VN",
                    "timezone": "Asia/Ho_Chi_Minh",
                }
                req_raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                res_obj = {"code": 200, "status": "ok"}
                res_raw = json.dumps(res_obj).encode("utf-8")
                SERVER_STATE["stats_received"].append(payload)
                rt["user_defaults"]["com.rabigame.bdsdk.first-use-timestamp"] = int(time.time())
                record_traffic_log(
                    layer="Layer 1: BDSDK",
                    component="BDSDKStatsService.reportActive",
                    binary_va="0x00f4e8",
                    method="POST",
                    path="/api/v1/sky-mobi-stats/data",
                    crypto_mode="Plain JSON (HTTPS REST)",
                    req_raw=req_raw,
                    req_decrypted=payload,
                    res_status=200,
                    res_raw=res_raw,
                    res_decrypted=res_obj,
                    note=f"Device active telemetry reported (userId={payload.get('userId', '')[:18]}...)",
                )
                results.append({"step": "stats", "status": 200, "summary": "BDSDKStatsService reported active user"})

            elif s == "config":
                ver = "1.2.3"
                sim_country = "VN"
                if SERVER_STATE["stats_received"]:
                    sim_country = str(SERVER_STATE["stats_received"][-1].get("country", "VN")).upper()
                ads_open = bool(cfg.get("ads_open", True))
                policy_reason = "Allowed by server policy"
                review_vers = {v.strip() for v in str(cfg.get("review_versions", "")).split(",") if v.strip()}
                if ver in review_vers:
                    ads_open = False
                    policy_reason = f"Server Policy Blocked: app_version='{ver}' matches App Review gate ({sorted(review_vers)}) -> ads_open=false"
                blocked_geos = {c.strip().upper() for c in str(cfg.get("blocked_countries", "")).split(",") if c.strip()}
                if ads_open and sim_country in blocked_geos:
                    ads_open = False
                    policy_reason = f"Server Policy Blocked: country='{sim_country}' in blocked_countries ({sorted(blocked_geos)}) -> ads_open=false"

                ads_delay = float(cfg.get("ads_delay", 0.2))
                ads_day = int(cfg.get("ads_day", 1))
                ads_level = int(cfg.get("ads_level", 1))
                client_day = int(cfg.get("client_usage_day", 1))

                res_obj = {
                    "code": 200,
                    "status": 200,
                    "message": "success",
                    "policy_decision": policy_reason,
                    "data": {
                        "ads_open": ads_open,
                        "ads_delay": ads_delay,
                        "ads_day": ads_day,
                        "ads_level": ads_level,
                        "ads_sky_appid": cfg.get("ads_sky_appid", "sky_demo_app_1001"),
                        "ads_sky_siteid": cfg.get("ads_sky_siteid", "matomo_site_2001"),
                        "url": f"{base_url}/demo/game-center?pkg=com.rabigame.bdsdk.demo&ver={ver}&sdk=1.0.0",
                    },
                }
                res_raw = json.dumps(res_obj).encode("utf-8")
                if not ads_open:
                    gate_note = f"{policy_reason} -> Gate 1 Error 1008"
                elif client_day < ads_day:
                    gate_note = f"Gate 2 Blocked (usageDay={client_day} < ads_day={ads_day}) -> activationDayNotReached (1009)"
                else:
                    gate_note = f"{policy_reason} -> Schedule _BDSDKSkySDKConfigure after {ads_delay}s"

                record_traffic_log(
                    layer="Layer 1: BDSDK",
                    component="BDSDKConfigService.loadConfig",
                    binary_va="0x0092fc -> 0x00c2a0",
                    method="GET",
                    path="/api/v1/sky-mobi-config?package_name=com.rabigame.bdsdk.demo&app_version=1.2.3",
                    crypto_mode="Plain JSON (HTTPS REST)",
                    req_decrypted={"package_name": "com.rabigame.bdsdk.demo", "app_version": "1.2.3", "X-BDSDK-Version": "1.0.0"},
                    res_status=200,
                    res_raw=res_raw,
                    res_decrypted=res_obj,
                    note=gate_note,
                )
                if not ads_open:
                    results.append({"step": "config", "status": 200, "halted": True, "error_code": 1008, "summary": gate_note})
                    break
                if client_day < ads_day:
                    results.append({"step": "config", "status": 200, "halted": True, "error_code": 1009, "summary": gate_note})
                    break
                results.append({"step": "config", "status": 200, "halted": False, "summary": gate_note})

            elif s == "game_center":
                res_obj = {"html_bytes": 742, "title": "Game Center Integration Verified — H5 Portal"}
                record_traffic_log(
                    layer="Layer 1: BDSDK",
                    component="BDSDKGameCenterViewController",
                    binary_va="0x00e4fc",
                    method="GET",
                    path="/demo/game-center?pkg=com.rabigame.bdsdk.demo&ver=1.2.3&sdk=1.0.0",
                    crypto_mode="HTML5 WebView Document",
                    req_decrypted={"pkg": "com.rabigame.bdsdk.demo", "ver": "1.2.3", "sdk": "1.0.0"},
                    res_status=200,
                    res_raw=json.dumps(res_obj).encode("utf-8"),
                    res_decrypted=res_obj,
                    note="Presented fullScreen UINavigationController -> callback(.opened)",
                )
                results.append({"step": "game_center", "status": 200, "summary": "Loaded Game Center HTML"})

            elif s == "uv":
                req_obj = custom_payload or {"appId": cfg.get("ads_sky_appid", "sky_demo_app_1001")}
                req_pkt = skysdk_encrypt_packet(json.dumps(req_obj, separators=(",", ":")).encode("utf-8"), API_AES_KEY)
                dec_check = json.loads(skysdk_decrypt_packet(req_pkt, API_AES_KEY).decode("utf-8"))
                web_sources = cfg.get("webSources", [1])
                res_obj = {"code": 200, "webSources": web_sources}
                res_pkt = skysdk_encrypt_packet(json.dumps(res_obj, separators=(",", ":")).encode("utf-8"), API_AES_KEY)
                SERVER_STATE["registers_received"].append(
                    {"packet_bytes": len(req_pkt), "hmac_hex": req_pkt[:32].hex(), "decrypted": dec_check}
                )
                record_traffic_log(
                    layer="Layer 2: SKYSDK",
                    component="ConfigRepository.register (/apple/web/uv)",
                    binary_va="0x03bee0 -> 0x03cd3c",
                    method="POST",
                    path="/apple/web/uv",
                    crypto_mode="HMAC-SHA256 + AES-128-ECB-PKCS7 (Key: 'x7fG^9!pQ2#Lk@8z')",
                    req_raw=req_pkt,
                    req_decrypted=dec_check,
                    req_hmac_valid=True,
                    res_status=200,
                    res_raw=res_pkt,
                    res_decrypted=res_obj,
                    note=f"[Normal] register success -> Spawning InvisibleInteractiveWindow for webSources={web_sources}",
                )
                results.append({"step": "uv", "status": 200, "summary": f"[Normal] register success -> webSources={web_sources}"})

            elif s == "web_config":
                cfg_req = custom_payload or {
                    "hsman": "Apple",
                    "hstype": "iPhone16,2",
                    "osver": "17.5",
                    "screenWidth": 1290,
                    "screenHeight": 2796,
                    "ramSize": 8192,
                    "networkType": 1,
                    "channelId": "AppStore",
                    "appid": cfg.get("ads_sky_appid", "sky_demo_app_1001"),
                    "mac": "02:00:00:00:00:00",
                    "sdkIntVersion": 110,
                    "idfa": "00000000-0000-0000-0000-000000000000",
                    "idfv": "550E8400-E29B-41D4-A716-446655440000",
                    "noshields": 1,
                    "flag": 0,
                    "appType": 1,
                    "charge": 85,
                    "isMaxAu": 1,
                    "appPackage": "com.rabigame.bdsdk.demo",
                    "webMode": 1,
                    "sv": "1.1",
                }
                req_pkt = skysdk_encrypt_packet(json.dumps(cfg_req, separators=(",", ":")).encode("utf-8"), API_AES_KEY)
                dec_req = json.loads(skysdk_decrypt_packet(req_pkt, API_AES_KEY).decode("utf-8"))
                SERVER_STATE["configs_received"].append(dec_req)
                is_wifi_only = int(cfg.get("isWifiRun", 0))
                min_ram_mb = int(cfg.get("min_ram_mb", 2048))
                dev_net = int(dec_req.get("networkType", 1))
                dev_ram = int(dec_req.get("ramSize", 8192))
                fp_rejected_reason = None
                if is_wifi_only == 1 and dev_net != 1:
                    fp_rejected_reason = f"Server L2 Policy: isWifiRun=1 rejected networkType={dev_net} -> items=[]"
                elif dev_ram < min_ram_mb:
                    fp_rejected_reason = f"Server L2 Policy: ramSize={dev_ram}MB < min_ram_mb={min_ram_mb}MB -> items=[]"

                rt["user_defaults"]["HomeWebView_ItemExecStore_1"] = {
                    "com.rabigame.bdsdk.demo": int(time.time()),
                    "currentIndex": 0 if fp_rejected_reason else 1,
                    "interval": int(cfg.get("runInterval", 5)),
                }
                sim_items = [] if fp_rejected_reason else [
                    {
                        "packageName": dec_req.get("appPackage", "com.rabigame.bdsdk.demo"),
                        "uaTemplateId": "ios_safari_17_mobile",
                        "url": f"{base_url}/demo/hidden-webview",
                        "type": 1,
                        "runType": 1,
                        "clickRate": int(cfg.get("clickRate", 20)),
                        "injectDelay": int(cfg.get("injectDelay", 100)),
                        "injectPercentage": 100,
                        "singlePartnerCount": 3,
                        "adClickDayLimit": 5,
                        "isWifiRun": is_wifi_only,
                        "extra": {
                            "exitRate": 10,
                            "fullAdClickRate": 5,
                            "blockres": "image",
                        },
                    }
                ]
                web_config_response = {
                    "code": 200,
                    "uid": dec_req.get("idfv") or "demo-uid-0001",
                    "result": {
                        "list": [
                            {
                                "name": "demo_channel_1",
                                "showPic": int(cfg.get("showPic", 0)),
                                "isWifiRun": is_wifi_only,
                                "runInterval": int(cfg.get("runInterval", 5)),
                                "ckCleanStrategy": '{"circle":7,"1":0.25}',
                                "jsUrl": f"{base_url}/demo/remote-script.des",
                                "items": sim_items,
                            }
                        ]
                    },
                }
                res_pkt = skysdk_encrypt_packet(
                    json.dumps(web_config_response, separators=(",", ":")).encode("utf-8"), API_AES_KEY
                )
                record_traffic_log(
                    layer="Layer 2: SKYSDK",
                    component="ConfigRepository.fetchConfig (/apple/web/config)",
                    binary_va="0x03bee0 -> 0x03d564",
                    method="POST",
                    path="/apple/web/config",
                    crypto_mode="HMAC-SHA256 + AES-128-ECB-PKCS7 (Key: 'x7fG^9!pQ2#Lk@8z')",
                    req_raw=req_pkt,
                    req_decrypted=dec_req,
                    req_hmac_valid=True,
                    res_status=200,
                    res_raw=res_pkt,
                    res_decrypted=web_config_response,
                    note=fp_rejected_reason or f"21-field Device Fingerprint passed (net={dev_net}, ram={dev_ram}MB) -> Returning WebConfig (showPic={cfg.get('showPic', 0)}, items={len(sim_items)})",
                )
                if fp_rejected_reason:
                    results.append({"step": "web_config", "status": 200, "halted": True, "summary": fp_rejected_reason})
                    break
                results.append({"step": "web_config", "status": 200, "summary": "Decrypted WebConfigResponse"})

            elif s == "remote_js":
                js_source = cfg.get("remote_js", DEMO_REMOTE_JS)
                encrypted_b64 = skysdk_encrypt_script_des(js_source, SCRIPT_DES_KEY, as_base64=True)
                dec_js = skysdk_decrypt_script_des(encrypted_b64, SCRIPT_DES_KEY)
                record_traffic_log(
                    layer="Layer 2: SKYSDK",
                    component="HomeWebViewController -> AESUtils.decryptScript",
                    binary_va="0x059b80 -> 0x04b8ec",
                    method="GET",
                    path="/demo/remote-script.des",
                    crypto_mode="DES-ECB-PKCS7 (Key: 'MKLPPSS_' @ 0x082120)",
                    req_decrypted={"url": f"{base_url}/demo/remote-script.des"},
                    res_status=200,
                    res_raw=encrypted_b64,
                    res_decrypted={
                        "cipher_base64": encrypted_b64.decode("ascii"),
                        "decrypted_javascript": dec_js,
                    },
                    note="Injected into WKUserContentController as 'exeSearchAndClick'",
                )
                results.append(
                    {
                        "step": "remote_js",
                        "status": 200,
                        "summary": f"DES-ECB decrypted remote JS ({len(encrypted_b64)} B -> {len(dec_js)} chars)",
                    }
                )

            elif s == "log_biz":
                events = custom_payload or [
                    {
                        "value": "ad_task_completed",
                        "type": 1,
                        "sessionId": "sess-demo-001",
                        "aid": cfg.get("ads_sky_appid", "sky_demo_app_1001"),
                        "cid": "AppStore",
                        "uid": "550E8400-E29B-41D4-A716-446655440000",
                        "sdkVersion": "WebAdAss-1.1.0-ios15",
                        "bizType": 1,
                        "idfa": "00000000-0000-0000-0000-000000000000",
                        "pid": "com.rabigame.bdsdk.demo",
                        "f1": "exeSearchAndClick",
                        "f2": "rollTo:y=320",
                        "f3": "clickTo:x=120,y=320",
                        "f4": "1",
                        "f5": "0",
                        "f6": "wifi",
                        "f7": "iOS17.5",
                        "lid": 1,
                        "time": int(time.time() * 1000),
                        "sv": "1.1",
                    }
                ]
                req_pkt = skysdk_encrypt_packet(json.dumps(events, separators=(",", ":")).encode("utf-8"), API_AES_KEY)
                dec_events = json.loads(skysdk_decrypt_packet(req_pkt, API_AES_KEY).decode("utf-8"))
                SERVER_STATE["events_received"].extend(dec_events if isinstance(dec_events, list) else [dec_events])
                res_obj = {"code": 200}
                res_pkt = skysdk_encrypt_packet(json.dumps(res_obj, separators=(",", ":")).encode("utf-8"), API_AES_KEY)
                record_traffic_log(
                    layer="Layer 2: SKYSDK",
                    component="WebBridge (WebSdk.type1) -> /apple/sls/logBiz",
                    binary_va="0x04e808 -> 0x03bee0",
                    method="POST",
                    path="/apple/sls/logBiz",
                    crypto_mode="HMAC-SHA256 + AES-128-ECB-PKCS7 (Key: 'x7fG^9!pQ2#Lk@8z')",
                    req_raw=req_pkt,
                    req_decrypted=dec_events,
                    req_hmac_valid=True,
                    res_status=200,
                    res_raw=res_pkt,
                    res_decrypted=res_obj,
                    note="Received encrypted DataEvent (f1..f7) from hidden WKWebView JS Bridge",
                )
                results.append({"step": "log_biz", "status": 200, "summary": "Uploaded encrypted DataEvent to /apple/sls/logBiz"})

            elif s == "matomo":
                batch = custom_payload or {
                    "requests": [
                        f"?idsite={cfg.get('ads_sky_siteid', 'matomo_site_2001')}&rec=1&action_name=ViewController&url=http%3A%2F%2Fcom.rabigame.bdsdk.demo%2FViewController&ua=MatomoTrackerSDK%2F7.8.0",
                        f"?idsite={cfg.get('ads_sky_siteid', 'matomo_site_2001')}&rec=1&e_c=SKYSDK&e_a=loadWebState&e_n=line_1",
                    ]
                }
                req_raw = json.dumps(batch).encode("utf-8")
                res_obj = {"status": "tracked"}
                res_raw = json.dumps(res_obj).encode("utf-8")
                SERVER_STATE["matomo_received"].append(batch)
                record_traffic_log(
                    layer="Layer 2: SKYSDK",
                    component="MatomoTracker + DDXPageNavigationMonitor",
                    binary_va="0x04d224 -> 0x07020c",
                    method="POST",
                    path="/matomo.php",
                    crypto_mode="Plain JSON (MatomoTrackerSDK/7.8.0 Batch)",
                    req_raw=req_raw,
                    req_decrypted=batch,
                    res_status=200,
                    res_raw=res_raw,
                    res_decrypted=res_obj,
                    note="Tracked swizzled UIViewController.ddx_viewDidAppear & WebView lifecycle events",
                )
                results.append({"step": "matomo", "status": 200, "summary": "Dispatched Matomo analytics batch (/matomo.php)"})

        return results


def detect_lan_ipv4() -> str | None:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except Exception:
        return None


def run_server(host: str = "127.0.0.1", port: int = 8787) -> None:
    httpd = ThreadingHTTPServer((host, port), BDSDKMockRequestHandler)
    lan_ip = detect_lan_ipv4()
    display_host = "127.0.0.1" if host == "0.0.0.0" else host
    print("======================================================================", flush=True)
    print(f" [BDSDK & SKYSDK Visual Demo Server v3.0] Listening on http://{host}:{port}", flush=True)
    print("======================================================================", flush=True)
    print(f"  * VISUAL HTML DASHBOARD : http://{display_host}:{port}/", flush=True)
    print(f"  * PRINTABLE A4 REPORT   : http://{display_host}:{port}/report", flush=True)
    if host == "0.0.0.0" and lan_ip:
        print(f"  * iPHONE REAL-DEVICE URL: http://{lan_ip}:{port}  (enter on iPhone app)", flush=True)
    elif lan_ip:
        print(f"  * Tip for real iPhone   : restart with --host 0.0.0.0 --port {port} (LAN IP: {lan_ip})", flush=True)
    print("======================================================================", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="BDSDK & SKYSDK Local Mock Backend Server & Visual Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787)")
    args = parser.parse_args()
    run_server(args.host, args.port)
