# HANDOFF — BDSDK & Embedded SKYSDK Complete Deliverable Package

## 1. Status Summary
- **All 4 workstreams complete & verified (`16/16 PASS` `[M]`)**:
  1. **Deep ARM64 & Metadata Reverse Engineering**: Complete breakdown of Layer 1 (`BDSDK`) and Layer 2 (`SKYSDK` / `WebAdAss-1.1.0-ios15`), including `__mod_init_func` false-positive elimination (`libswiftCompatibility50/51/56`), `DDXPageNavigationMonitor` swizzling + `Bundle.main` filter, `EightHourTimerManager` (`0x40dc200000000000` = `28800.0s`), `WebItemScheduler` (`86400.0s` cap) & `WebListBeanStore`, `WebScrollCoordinator` (`CADisplayLink` + `BlockTarget`), `CookieRecord` (7 fields + `PropertyListSerialization` + `ckCleanStrategy` JSON), and `InvisibleInteractiveWindow` (`baseWindowLevel = +1000.0`, `alpha = 0.0`, `hitTest` omission, viewport scaling).
  2. **Reconstructed Swift Package (`ReconstructedSource/`)**: 14 reconstructed Swift/ObjC source files packaged under `ReconstructedSource/Package.swift` (targets: `BDSDKObjC`, `SKYSDK`, `BDSDK`, iOS 12.0+).
  3. **Visual Demo Server, Server-Side Policy Rule Engine & Interactive Control Center (`MockBackendServer/`)**: Zero-dependency Python server implementing exact `HMAC-SHA256[0..32] || AES-128-ECB-PKCS7[32..end]` (`key = "x7fG^9!pQ2#Lk@8z"`) & `DES-ECB` (`key = "MKLPPSS_"`) protocols, Layer 1 Geo/App-Review policy engine (`blocked_countries`, `review_versions`), Layer 2 21-field fingerprint policy engine (`isWifiRun`, `min_ram_mb`), complete 4-channel benign `exeSearchAndClick()` demo JS, animated iPhone X-Ray simulator, live `UserDefaults`/`CookieRecord`/8h-Timer inspector, and integrated 15-file source viewer.
  4. **Printable Technical Report (`REPORT.html`)**: Standalone print-ready A4/PDF report served at `http://127.0.0.1:8787/report` and openable directly offline.

## 2. Exact Run & Verification Commands
```powershell
# 1. Run automated 16-check E2E live client-server, policy rule engine, crypto, forensics, report & SwiftPM suite
python MockBackendServer/verify_flow.py

# 2. Live 2-Terminal Demo (Real TCP/HTTP Interaction + Live Browser Inspector):
# Terminal 1 — Start Visual Demo Server + Printable Report Server:
python -u MockBackendServer/mock_server.py --host 127.0.0.1 --port 8787
# Open browser -> http://127.0.0.1:8787/  (auto-refreshes every 1.5s when external clients talk to server)

# Terminal 2 — Run Live Standalone SDK Client Scenarios against the Server:
python MockBackendServer/demo_client.py --server http://127.0.0.1:8787 --reset                                # 8/8 Full Flow (VN, WiFi, v1.2.3)
python MockBackendServer/demo_client.py --server http://127.0.0.1:8787 --country CN --ignore-daily-cap        # L1 Geo-block -> Gate 1 Error 1008
python MockBackendServer/demo_client.py --server http://127.0.0.1:8787 --app-version 9.9.9 --ignore-daily-cap # L1 App Review Gate -> Error 1008
python MockBackendServer/demo_client.py --server http://127.0.0.1:8787 --network-type 2 --ignore-daily-cap    # When isWifiRun=1 -> L2 items=[]
```
- Visual Dashboard: `http://127.0.0.1:8787/`
- Printable A4/PDF Report: `http://127.0.0.1:8787/report`
- iOS App (`BDSDKDemo/Info.plist` + `BDSDKDemo.xcodeproj/project.pbxproj`) and `ReconstructedSource/` are pre-wired to `http://127.0.0.1:8787` via `BDSDKConfigURL`, `BDSDKStatsURL`, `SKYSDKBaseURL`, and `SKYSDKMatomoURL`.

## 3. Running Live Demo on a Physical iPhone Device (macOS + Xcode)
1. **Start MockBackendServer listening on all LAN interfaces (on Mac/PC on the same WiFi / iPhone Hotspot):**
   ```bash
   python3 -u MockBackendServer/mock_server.py --host 0.0.0.0 --port 8787
   ```
   The terminal prints `iPHONE REAL-DEVICE URL: http://<LAN_IP>:8787` automatically. Open `http://127.0.0.1:8787/` in your Mac browser to display the live Dashboard.
2. **Open `BDSDKDemo.xcodeproj` in Xcode (for full 4-endpoint Layer 1 + Layer 2 live interaction without any proxy):**
   - Select Target `BDSDKDemo` -> `Signing & Capabilities`: change Team (`LAKFH9AXLV`) to your Apple ID Team and set a unique Bundle Identifier (e.g., `com.phong332.bdsdk.demo`).
   - Under `General -> Frameworks, Libraries, and Embedded Content`: remove `BDSDK.xcframework`, then `File -> Add Package Dependencies -> Add Local... -> ReconstructedSource/` and add `BDSDK` to Target `BDSDKDemo`.
   - Connect your iPhone via USB (enable **Settings -> Privacy & Security -> Developer Mode** on iOS 16+), select your iPhone in Xcode, and press **Run (`⌘R`)**.
   - On first launch on iOS 14+, tap **Allow** on the Local Network permission prompt (`NSLocalNetworkUsageDescription`).
3. **Live Presentation Controls right on the iPhone Screen:**
   - Enter `http://<LAN_IP>:8787` in the **Mock Server URL** box and tap **Apply & Re-Init** (no Xcode rebuild needed when changing WiFi!).
   - Tap **Reset 24h Cap** anytime to clear `HomeWebView_ItemExecStore_1` & `first-use-timestamp` and replay all 8 steps live on stage.
   - *(Optional SwiftPM CLI check on macOS:)*
     ```bash
     cd ReconstructedSource
     swift package dump-package
     xcodebuild -scheme BDSDK -destination 'generic/platform=iOS Simulator' build
     ```
