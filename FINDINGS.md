# FINDINGS — BDSDK & Embedded SKYSDK Logic Breakdown

## P0 — Intake
```
target: BDSDKDemo 1.2.3 (com.rabigame.bdsdk.demo) + BDSDK.framework 1.0.0 (com.rabigame.bdsdk)
sha256: b8c6bdea7ce3a57d6a670804d0a0e8ed0f5998ba2ce81db17208047b6192bde4  (ios-arm64/BDSDK.framework/BDSDK) [M]
        a2de75c43ad5658587467b24a3a98bf0b0bf3897f4bcd227477d13969ae752c2  (BDSDK.xcframework directory tree) [M]
arch/stack: arm64 Mach-O MH_DYLIB (776,136 bytes), Swift 6.2.3 (effective 5.10), MinimumOSVersion 12.0 [M]
signed/behind: LC_CODE_SIGNATURE absent, LC_ENCRYPTION_INFO cryptid=0, Stack Protector enabled [M]
blocker: Architectural decomposition and logic extraction across public BDSDK wrapper and statically embedded SKYSDK (WebAdAss-1.1.0-ios15).
```

## Source of Truth — Measured Binary Map (`[M]`)

| Component / Item | Kind | Value / Offset / Address (`[M]`) | Target Identity | How Obtained |
|---|---|---|---|---|
| `ios-arm64/BDSDK` | SHA-256 | `b8c6bdea7ce3a57d6a670804d0a0e8ed0f5998ba2ce81db17208047b6192bde4` | `BDSDK` (776,136 B) | `open_binary` / `Get-FileHash` |
| `__TEXT,__text` | Section VA / Offset | `0x004000` .. `0x0769b4` (size `0x729b4`) | `BDSDK` | Mach-O `LC_SEGMENT_64` |
| `__TEXT,__stubs` | Section VA / Offset | `0x0769b4` .. `0x077cb0` (405 stubs, stride 12) | `BDSDK` | Mach-O `LC_SEGMENT_64` |
| `__TEXT,__objc_stubs` | Section VA / Offset | `0x078fc0` .. `0x07a820` (195 selectors) | `BDSDK` | Mach-O `LC_SEGMENT_64` |
| `__TEXT,__cstring` | Section VA / Offset | `0x07a820` .. `0x07ca31` (size `0x2211`) | `BDSDK` | Mach-O `LC_SEGMENT_64` |
| `__TEXT,__swift5_fieldmd` | Section VA / Offset | `0x086a08` .. `0x088a4c` (size `0x2044`) | `BDSDK` | Mach-O `LC_SEGMENT_64` |
| `__TEXT,__swift5_types` | Section VA / Offset | `0x088cd8` .. `0x088e38` (88 type descriptors) | `BDSDK` | Mach-O `LC_SEGMENT_64` |
| `__DATA,__mod_init_func` | Initializer Slot | `0x08d1f0` -> `0x074be4` (`installGetClassHook_untrusted`) | `BDSDK` | `inspect_native_initializers` (`ev_218cc933...`) |
| `__DATA,__data` | Section VA / Offset | `0x096be8` .. `0x099118` (size `0x2530`) | `BDSDK` | Mach-O `LC_SEGMENT_64` |
| `LC_FUNCTION_STARTS` | Linkedit Table | File offset `0x0a6048` (`680008`), `2017` functions | `BDSDK` | `inspect_macho_function_starts` (`ev_86587013...`) |
| `LC_SYMTAB` | Symbol Table | `symoff=0x0a6a88`, `nsyms=1543` (`1310` defined, `233` undef) | `BDSDK` | Mach-O `LC_SYMTAB` |
| `LC_DYLD_INFO_ONLY` | Export Trie | `export_off=0x0a3a30`, `export_size=0x2618` (`364` exports) | `BDSDK` | Mach-O `LC_DYLD_INFO_ONLY` |
| `BDSDKConfigURL` default | Endpoint | `https://api.rabigame.fun/api/v1/sky-mobi-config` (`0x07add0`) | `BDSDKConfigService` | `abi.json` & `__cstring` |
| `BDSDKStatsURL` default | Endpoint | `https://api.rabigame.fun/api/v1/sky-mobi-stats/data` (`0x07b750`) | `BDSDKStatsService` | `abi.json` & `__cstring` |
| `SKYSDK` Base URL | Endpoint | `https://oad.appplay.org` (`0x07bdc0`) | `SKYSDK.ConfigAPI` | `__cstring` & `sub_03bee0` |
| `SKYSDK` Register Path | Endpoint Path | `/apple/web/uv` (`0x03c03c` Swift small string) | `SKYSDK.ConfigAPI` | `sub_03bee0` disassembly |
| `SKYSDK` WebConfig Path | Endpoint Path | `apple/web/config` (`0x07be20`) | `SKYSDK.ConfigAPI` | `__cstring` & `sub_03bee0` |
| `SKYSDK` Event Log Path | Endpoint Path | `apple/sls/logBiz` (`0x07bde0`) | `SKYSDK.ConfigAPI` | `__cstring` & `sub_03bee0` |
| `SKYSDK` Matomo URL | Endpoint | `https://matomo.bearsplay.com/matomo.php` (`0x07c7a0`) | `SKYSDK.SKYSDKWebManager` | `__cstring` & `sub_07020c` |
| `SKYSDK` API AES/HMAC Key | Secret Key (16 B) | `x7fG^9!pQ2#Lk@8z` (`0x07be40`) | `SKYSDK.AESUtils` | `__cstring` & `sub_03fd00`/`sub_044f5c` |
| `SKYSDK` JS DES Key | Secret Key (8/9 B) | `MKLPPSS_W` (first 8 bytes `MKLPPSS_`, `0x082120`) | `SKYSDK.AESUtils` | `__TEXT,__const` & `sub_04b590` |

---

## Layer 1 — Outer Public Wrapper (`BDSDK`)

Compiled from `/Users/hanchao/Desktop/Workspace/h5-ads/ios/bdsdk/Sources/BDSDK/` (`[M]` from `arm64-apple-ios.abi.json`):

1. **`SKYSDKRuntimeInvoker` (`0x004000` .. `0x0045e0`)**:
   - `_BDSDKSkySDKConfigure` (`0x004000`) -> `+[SKYSDKRuntimeInvoker invokeWebManagerConfigureWithAppId:siteId:launchOptions:]` (`0x004028`).
   - `_BDSDKSkySDKHandleAttribution` (`0x004018`) -> `+[SKYSDKRuntimeInvoker invokeWebManagerHandleAttributionWithURL:]` (`0x004290`).
   - `+[SKYSDKRuntimeInvoker invokeWebManagerOpenUrl]` (`0x004440`).
   - Calls `_SKYSDKWebManagerForceLoad` (`0x07327c`), then dynamically resolves `["SKYSDKWebManager", "SKYSDK.SKYSDKWebManager", "SKYSDKKit.SKYSDKWebManager"]` via `NSClassFromString`, resolves singleton selector `["shared", "sharedInstance"]`, and invokes `configureWithAppId:siteId:launchOptions:` (or `configure:siteId:launchOptions:`), `handleAttributionWithUrl:`, or `openUrl`.

2. **`BDSDKManager` (`0x00472c` .. `0x008904`, `BDSDK.swift`)**:
   - Singleton `BDSDKManager.shared` (`0x00477c`), `sdkVersion = "1.0.0"` (`0x0047fc`).
   - `initialize(launchOptions:completion:)` (`0x004d38` -> `sub_005008`):
     - Ensures execution on main thread.
     - Generates a new `UUID` for `initializationID`, cancels any existing `pendingStart` (`DispatchWorkItem`), transitions `state` to `.loadingConfig` (`1`).
     - Calls `usageDayTracker.recordUsage()` (`sub_010014`) to persist `"com.rabigame.bdsdk.first-use-timestamp"` if not yet set.
     - If `hasReportedActive == false`, sets `hasReportedActive = true` and triggers `statsReporter.reportActive()` (`sub_00f4e8`).
     - Calls `configLoader.loadConfig()` (`sub_0092fc`).
   - On config response (`sub_005814` -> `sub_005a20`):
     - Verifies `initializationID` matches current run.
     - If network/parse error: sets `state = .failed` (`5`) and invokes `completion(nil, error)`.
     - Checks `configuration.sdkEnabled`: if `false`, sets `state = .disabled` (`4`) and returns `BDSDKErrorCode.initializationDisabled` (`1008`).
     - Calls `usageDayTracker.usageDays()` (`sub_010158`): computes `floor((now - firstUseTimestamp) / 86400.0) + 1`. If `usageDays < configuration.activationDay`, sets `state = .disabled` (`4`) and returns `BDSDKErrorCode.activationDayNotReached` (`1009`).
     - Creates a `DispatchWorkItem` (`sub_004c64`) that sets `state = .running` (`3`) and calls `skySDKInitializer(config.skyAppID, config.skySiteID, launchOptions)` (`_BDSDKSkySDKConfigure`).
     - If `configuration.startDelay > 0`, sets `state = .waitingToStart` (`2`), stores the work item in `pendingStart`, and schedules it via `DispatchQueue.main.asyncAfter(deadline: .now() + startDelay)`. Otherwise runs it immediately.
     - Calls `completion(configuration, nil)`.
   - `openGameCenter(from:callback:)` (`0x005f78` -> `sub_0061a4`):
     - Validates `configuration.gameCenterURL` is non-nil (otherwise returns `BDSDKErrorCode.gameCenterUnavailable` = `1006`) and `viewController.presentedViewController == nil` (otherwise returns `BDSDKErrorCode.presentationFailed` = `1007`).
     - Instantiates `BDSDKGameCenterViewController` (`0x00e4fc`), wraps it in a full-screen `UINavigationController`, presents it, and fires `.opened` (`0`), `.closed` (`1`), or `.failed` (`2`).

3. **`BDSDKConfigService` & `BDSDKConfiguration` (`0x008ef0` .. `0x00d730`, `BDSDKConfigService.swift`)**:
   - Reads custom endpoint from `Bundle.main.object(forInfoDictionaryKey: "BDSDKConfigURL")` or defaults to `https://api.rabigame.fun/api/v1/sky-mobi-config` (`0x07add0`).
   - Appends query items `package_name=<Bundle.main.bundleIdentifier>` and `app_version=<CFBundleShortVersionString>`, sets headers `Accept: application/json` and `X-BDSDK-Version: 1.0.0`, and sends HTTP `GET`.
   - `BDSDKConfiguration.parse(response:)` (`sub_00c2a0` @ `0x00c2a0`):
     - Checks top-level JSON `"code"` / `"status"` (expects `0` or `200`).
     - Extracts `"data"` object and maps keys (from `__DATA,__data` `0x096c30..0x096d80`):
       - `ads_open` -> `sdkEnabled: Bool`
       - `ads_delay` -> `startDelay: TimeInterval`
       - `ads_day` -> `activationDay: Int`
       - `ads_level` -> `activationLevel: Int`
       - `ads_sky_appid` -> `skyAppID: String` (required, error `1004` if missing)
       - `ads_sky_siteid` -> `skySiteID: String` (required, error `1004` if missing)
       - `url` -> `gameCenterURL: URL?` (validates `http`/`https` scheme)

4. **`BDSDKStatsService` (`0x00f0a8` .. `0x010010`, `BDSDKStatsService.swift`)**:
   - Endpoint: `Bundle.main` `"BDSDKStatsURL"` or `https://api.rabigame.fun/api/v1/sky-mobi-stats/data` (`0x07b750`).
   - Sends HTTP `POST` with headers `Content-Type: application/json`, `Accept: application/json`, `X-BDSDK-Version: 1.0.0` and JSON body:
     - `"userId"`: `UIDevice.current.identifierForVendor?.uuidString` (or generated UUID cached in `UserDefaults` key `"com.rabigame.bdsdk.fallback-device-id"`).
     - `"package_name"`: `Bundle.main.bundleIdentifier`
     - `"app_version"`: `CFBundleShortVersionString`
     - `"country"`: `Locale.current.regionCode ?? "ZZ"`
     - `"language"`: preferred language / `Locale.current.languageCode ?? ""`
     - `"timezone"`: `TimeZone.current.identifier`

5. **`BDSDKUsageDayTracker` (`0x010010` .. `0x010320`, `BDSDKUsageDayTracker.swift`)**:
   - Stores initial launch epoch seconds (`Date().timeIntervalSince1970`) in `UserDefaults` under `"com.rabigame.bdsdk.first-use-timestamp"` (`0x07b7d0`).

---

## Layer 2 — Inner Statically-Linked SDK (`SKYSDK` / `WebAdAss-1.1.0-ios15`)

1. **`SKYSDKWebManager` (`0x06ffac` .. `0x0745bc`)**:
   - Singleton entry point (`SKYSDKWebManager.shared` @ `0x06ffac`).
   - `configure(appId:siteId:launchOptions:)` (`0x070bfc`):
     - Enables `UIDevice.current.isBatteryMonitoringEnabled = true`.
     - Starts `NetworkInfoProvider` (`NWPathMonitor` on queue `"net.monitor.q"` @ `0x04ce1c`) to detect `.none`, `.wifi`, `.cellular` and auto-retry registration when network recovers.
     - Activates `DDXPageNavigationMonitor` (`0x04d224`), which swizzles `UIViewController.viewDidAppear(_:)` with `ddx_viewDidAppear(_:)` (`0x04d2dc`) to automatically track host app view controller appearances in Matomo (`MatomoTracker.track(view:url:dimensions:)`).
     - Initializes `MatomoTracker` (`0x07020c`) pointing to `https://matomo.bearsplay.com/matomo.php` (`0x07c7a0`) with `siteId` and User-Agent `MatomoTrackerSDK/7.8.0`.
     - Parses `launchOptions` / Universal Links via `handleAttribution(url:)` (`0x073bf4`), extracting query parameters `["campaign_name", "utm_campaign", "pk_campaign"]` (`0x099068`) and `["campaign_keyword", "utm_term", "pk_kwd"]` (`0x0990c0`) into `CampaignAttribution`.
     - Calls `ConfigRepository.register(appId:)` (`0x070a3c` -> `0x03cd3c`).
     - For each `lineType` integer in `RegisterResponse.webSources`, creates an offscreen/transparent `InvisibleInteractiveWindow` (`0x0726e8`, `windowLevel = baseWindowLevel - counter`, `alpha` / `backgroundColor = .clear`) and an `AppCoordinator` (`0x010320`) whose root view controller is `HomeWebViewController`.

2. **`ConfigAPI`, `ConfigRepository`, `NetworkClient` & `AESUtils` (`0x037600` .. `0x04c95c`)**:
   - Base URL: `https://oad.appplay.org` (`0x07bdc0`).
   - Three API routes (`sub_03bee0` @ `0x03bee0`):
     - `.register`: `POST https://oad.appplay.org/apple/web/uv` -> returns `RegisterResponse { code: Int, webSources: [Int]? }`; logs `"[Normal] register success"` (`0x03d310`).
     - `.fetchConfig`: `POST https://oad.appplay.org/apple/web/config` -> sends `ConfigRequest` (21 device fingerprint fields: `hsman="Apple"`, `hstype` from `sysctl hw.machine`, `osver`, `screenWidth`, `screenHeight`, `ramSize`, `networkType`, `channelId`, `appid`, `mac`, `sdkIntVersion`, `idfa` after checking `NSUserTrackingUsageDescription` & `ATTrackingManager`, `idfv`, `noshields`, `flag`, `appType`, `charge`, `isMaxAu`, `appPackage`, `webMode`, `sv="1.1"`). Returns `WebConfigResponse { result: WebConfigResult { list: [WebConfigItem] }, uid: String, code: Int }`.
     - `.uploadEventData`: `POST https://oad.appplay.org/apple/sls/logBiz` -> uploads `DataEvent` telemetry (`value`, `type`, `sessionId`, `aid`, `cid`, `uid`, `sdkVersion`, `bizType`, `idfa`, `pid`, `f1`..`f7`, `lid`, `time`, `sv`).
   - **Packet Cryptography (`SKYSDK.AESUtils` @ `0x03fd00` & `0x044f5c` `[M]`)**:
     - Key: `"x7fG^9!pQ2#Lk@8z"` (16 bytes, `0x07be40`).
     - Request encryption (`sub_03fd00` @ `0x044224..0x044460`): Encrypts UTF-8 JSON with `AES-128-ECB` + `PKCS7Padding` (`_CCCrypt`, `op=0`, `alg=0`, `options=3`), computes 32-byte `HMAC-SHA256` (`_CCHmac`, `alg=2`) over the ciphertext using the same 16-byte key, and prepends the 32-byte MAC before the ciphertext (`packet = HMAC_SHA256(key16, ciphertext) [0..<32] || ciphertext [32..<end]` via `Data.append(ciphertext)` onto the HMAC buffer at `0x044440..0x044460`).
     - Response decryption (`sub_044f5c` @ `0x04503c..0x0460d0`): Validates `packet.count >= 33` (`cmp x9, #0x20; b.le` @ `0x04503c`), slices `mac = packet[0..<32]` (`0x045158`) and `ciphertext = packet[32..<end]` (`0x045238`), verifies `HMAC-SHA256(key16, ciphertext) == mac` (`sub_044804`), and decrypts `ciphertext` with `AES-128-ECB` + `PKCS7Padding` (`_CCCrypt`, `op=1`, `alg=0`, `options=3` @ `0x045e30`).
   - **Remote JS Script Decryption (`sub_04b590` & `sub_04b8ec` `[M]`)**:
     - When `HomeWebViewController` downloads remote JS (`acJsUrl`, `searchJsNew`, `jsUrl`), `sub_04b8ec` checks if the first 50 characters contain `"function"`, `"window."`, or `"<script"`. If not, it decrypts the payload (raw or Base64-decoded) using **DES-ECB** (`_CCCrypt`, `op=1`, `alg=1 (kCCAlgorithmDES)`, `options=2 (kCCOptionECBMode)`, `keyLen=8`) with the 8-byte key prefix `"MKLPPSS_"` from `"MKLPPSS_W"` (`0x082120`).

3. **`HomeWebViewController`, `InvisibleInteractiveWindow` & `PassthroughRootView` (`0x0564ec` .. `0x06393c`, `0x06fc20` .. `0x06ff88`)**:
   - `InvisibleInteractiveWindow` overrides `hitTest(_:with:)` (`0x06fc20`) and `PassthroughRootView` overrides `pointInside(_:with:)` (`0x0564ec`) so touches pass straight through to the host game/app UI unless `isPassthroughEnabled` is toggled.
   - Configures `WKWebView` (`0x061818`) with inline media playback, automatic window opening, `ImageBlockingManager` (`WKContentRuleList` `"BlockImagesRule"` blocking `resource-type: ["image"]` when `showPic == 0` / image blocking enabled), `WebURLInspector` (capturing visited URLs), and `WebBridge`.
   - `EightHourTimerManager` (`0x04d670` .. `0x04e3b4`) persists per-`lineType` next fire timestamps under `"EightHourTimerManager.nextFireDate.type_<lineType>"` and posts `EightHourDidExpireNotification` / `EightHourDidExpireByLoadNativeNotification` every 8 hours (`28800` seconds) to refresh `WebConfig` and re-execute tasks.
   - `WebItemScheduler` (`0x064e8c` .. `0x065b50`) & `WebListBeanStore` (`0x065b98` .. `0x067988`) schedule ad/search/hotspot items (`WebListBean`) and inject the `"exeSearchAndClick"` user script (`0x05b230`) wrapped in:
     ```javascript
     if(window._loadFlag_ == undefined || window._loadFlag_==false){
         window._loadFlag_=true;
         ...
     }
     ```
   - `CookieRecord` (`0x068db4` .. `0x069da0`) & cookie sync (`0x058c58`, `0x05e2d4`, `0x05f9d4`) persist/restore/clear `WKHTTPCookieStore` cookies in `UserDefaults` (`"DDX_<lineType>_cookies"`, `"DDX_cookieFeature_enabled_<lineType>"`, `"DDX_needClear_lastClear_<lineType>"`).

4. **`WebBridge` & `HomeWebViewBridgeHandler` (`0x04e808` .. `0x056460`, `0x063ab0` .. `0x064510`)**:
   - Registers 4 `WKScriptMessageHandler` channels (`0x098750..0x098780`):
     1. **`WebSdk`** (`sub_04e808` @ `0x04e808`):
        - `type1` / `dataEvent`: sends encrypted `DataEvent` (`f1`..`f7`) to `https://oad.appplay.org/apple/sls/logBiz`.
        - `density`: returns `UIScreen.main.scale` via `window.getWebSdkValueFromiOS('<id>', '<scale>')`.
        - `executeCompleted`: notifies completion of current scheduled `WebListBean`.
        - `netGet` / `netPost` (`sub_054adc`, `sub_0550c0`): proxies HTTP GET/POST from JS (with optional AES encryption) and returns results to JS callback.
        - `print`: logs JS debug messages (`show` / `log`).
        - `rollTo`: queues smooth `CADisplayLink`-driven scrolling via `WebScrollCoordinator` (`0x068118`).
        - `rawScreenWidth` / `rawScreenHeight`: returns screen dimensions.
        - `clickTo`: zooms/positions the `WKWebView` rect (`x, y, w, h`), brings the `InvisibleInteractiveWindow` to the top (`setWindowOnTopFor`), and enables touch interaction.
        - `getScrollY`: returns `webView.scrollView.contentOffset.y`.
        - `downloadComplete`: reports package download completion (`pkgName`, `downladUrl`, `downloadInfo`).
     2. **`WebStorage`** (`sub_051454` @ `0x051454`):
        - `uuid`: gets/creates persistent UUID in `UserDefaults` (`"webstorage.uuid"`).
        - `put` / `putValue` / `putStorageValue`: stores key-value in `UserDefaults` (`"ws.storage.<key>"`) or memory `storageCache`.
        - `get` / `getValue` / `getStorageValue`: retrieves stored value and replies via `window.getWebSdkValueFromiOS(...)` or `window.WebNative.onCallback(...)`.
        - `addTimeout` / `countTimeout` / `totalCount` / `count`: manages expiring counters with `.timeout` and `.timeout.start` keys in `UserDefaults`.
        - `density`: returns screen scale.
     3. **`WebController`** (`sub_052750` @ `0x052750`):
        - `goBack`: calls `webView.goBack()`.
        - `getCurrentUrl`: returns `webView.url?.absoluteString`.
        - `close`: resets webView to `about:blank`, removes user scripts, and tracks `closeWebState` in Matomo.
        - `switchShowImage`: toggles `ImageBlockingManager` content rule list on `WKUserContentController`.
        - `webPause` / `webResume` / `webPauseTimers` / `webResumeTimers`: pauses/resumes `WebItemScheduler` timers.
        - `handleUrl`: saves URL or triggers external URL handling.
        - `timeout`: executes arbitrary `javaScript` string in `webView` after `delay` seconds (`DispatchQueue.main.asyncAfter`).
     4. **`StateManager`** (`sub_053558` @ `0x053558`):
        - `setLoadProgress`, `setLoadType`, `closeState`, `ddxLog`, `notifyState`.


---

## Reconstructed Source Tree (`ReconstructedSource/`) & Mock Backend (`MockBackendServer/`)

### 1. Reconstructed Source Files (`[M]`)

| Layer / Module | File Path | Binary Address Range (`[M]`) | SHA-256 (`[M]`) |
|---|---|---|---|
| Layer 1 (`BDSDK`) | `ReconstructedSource/BDSDK/SKYSDKRuntimeInvoker.h` | `0x004000` .. `0x0045e0` | `61b13da805500ba525427684bfe4be2d36921a54e3e942364f3fc983b44ac002` |
| Layer 1 (`BDSDK`) | `ReconstructedSource/BDSDK/SKYSDKRuntimeInvoker.m` | `0x004000` .. `0x0045e0` | `18af4379e5fedc6bac415e6b514433778ec25ffd8409da3bee5172682dc755be` |
| Layer 1 (`BDSDK`) | `ReconstructedSource/BDSDK/BDSDK.swift` | `0x00472c` .. `0x008904` | `e6eb41093e72323730a71350f80f36cdae313ab83f5019b6ce83f7151927f320` |
| Layer 1 (`BDSDK`) | `ReconstructedSource/BDSDK/BDSDKConfigService.swift` | `0x008ef0` .. `0x00d730` | `0831552c6d3da389fbedc6c444dc41661190747e8d0219dea4e8cdeb62a2f7fb` |
| Layer 1 (`BDSDK`) | `ReconstructedSource/BDSDK/BDSDKError.swift` | `0x00d730` .. `0x00e49c` | `76e710eb2db38fd1a0bd02efffda37314de6167aff29aedd76cc7df09e91db47` |
| Layer 1 (`BDSDK`) | `ReconstructedSource/BDSDK/BDSDKGameCenterViewController.swift` | `0x00e4fc` .. `0x00ef2c` | `773643161b948f40e84371cbab109847f640933badaea6bb6ec153fb742d0b67` |
| Layer 1 (`BDSDK`) | `ReconstructedSource/BDSDK/BDSDKStatsService.swift` | `0x00f0a8` .. `0x010010` | `0a8c880a6229e77a7b659e311557c6c614d5499d375cb585b7985f0afd02e2be` |
| Layer 1 (`BDSDK`) | `ReconstructedSource/BDSDK/BDSDKUsageDayTracker.swift` | `0x010010` .. `0x010320` | `41bdbe4ddeb551648a826a9738a32baf959fe9e526a0057706685e41530d3513` |
| Layer 2 (`SKYSDK`) | `ReconstructedSource/SKYSDK/Models/SKYSDKModels.swift` | `0x013f60` .. `0x037600`, `0x086a08` .. `0x088a4c` | `e03d666198165c51b75668cc506a6b112399c5854b97ef8d2d9b38a21735b6d6` |
| Layer 2 (`SKYSDK`) | `ReconstructedSource/SKYSDK/Network/SKYSDKNetworkAndCrypto.swift` | `0x037600` .. `0x04c95c` | `0846deb383547ea589590228903e3cd292d179e91ea0b863c004691b9b65852d` |
| Layer 2 (`SKYSDK`) | `ReconstructedSource/SKYSDK/Bridge/SKYSDKWebBridge.swift` | `0x04e808` .. `0x056460`, `0x063ab0` .. `0x064510` | `707fbd735d49418083d5ca603bb0623c4a2d1f5df9487f7d1158202241565cc2` |
| Layer 2 (`SKYSDK`) | `ReconstructedSource/SKYSDK/WebView/SKYSDKHomeWebView.swift` | `0x04d670` .. `0x04e3b4`, `0x0564ec` .. `0x069da0`, `0x06fc20` .. `0x06ff88` | `c7ad98acf099e6ae973bc08c9fd1011f33cd7df857e8fa48a55d2cccbb295506` |
| Layer 2 (`SKYSDK`) | `ReconstructedSource/SKYSDK/Core/SKYSDKWebManager.swift` | `0x010320` .. `0x013f60`, `0x04ce1c` .. `0x04d670`, `0x06ffac` .. `0x0745bc` | `e7cf18ec89ad36a717c1afb81bfe572f8deaca1e6b838de612253d92d6d252dd` |
| Layer 2 (`SKYSDK`) | `ReconstructedSource/SKYSDK/Analytics/SKYSDKMatomoTracker.swift` | `0x016eb8` .. `0x02a000`, `0x07020c` | `cd145ddd25f4dcab7a88a4f891671cd3af4f98a9c885f9174c97c03d50c5768a` |

### 2. Mock Backend Server & End-to-End Verification Suite (`MockBackendServer/`)

| File Path | Purpose |
|---|---|
| `MockBackendServer/crypto_codec.py` | Pure-Python standard-library implementation of `AES-128-ECB + PKCS7 + HMAC-SHA256` (`key = "x7fG^9!pQ2#Lk@8z"`) and `DES-ECB + PKCS7` (`key = "MKLPPSS_"`). |
| `MockBackendServer/mock_server.py` | Local HTTP server implementing all Layer 1 (`BDSDK`) & Layer 2 (`SKYSDK`) endpoints, Server-Side Policy Rule Engine (`blocked_countries`, `review_versions`, `isWifiRun`, `min_ram_mb`), 4-channel `exeSearchAndClick()` demo JS, LAN IPv4 auto-detection banner, and live dashboard APIs. |
| `MockBackendServer/demo_client.py` | Standalone live TCP/HTTP client exercising the full 8-step protocol with `--country`, `--app-version`, `--network-type`, `--reset`, and local `UserDefaults` persistence. |
| `MockBackendServer/dashboard.html` | Interactive HTML Visual Control Center, Server Policy Rule controls, 8-step architecture pipeline, iOS InvisibleWindow X-Ray simulator, live packet hex inspector (`HMAC-SHA256[0..32] \|\| AES-128-ECB[32..end]`), and Crypto Playground. |
| `MockBackendServer/verify_flow.py` | Automated **16-check** end-to-end live client/server, policy rule engine, crypto, forensics, report, SwiftPM & dashboard verification harness. |

### 3. Build / Run Commands & Verification Status

1. **Run the automated 16-check end-to-end verification suite**:
   ```powershell
   python MockBackendServer/verify_flow.py
   ```
   Observed output (`[M]`): `=== ALL 16 END-TO-END LIVE CLIENT-SERVER, POLICY ENGINE, CRYPTO, FORENSICS & SWIFTPM CHECKS PASSED ===` (Exit code `0`).

2. **Start the standalone Mock Backend Server for live iOS Simulator / physical iPhone LAN demo**:
   ```powershell
   python -u MockBackendServer/mock_server.py --host 0.0.0.0 --port 8787
   ```
   `BDSDKDemo/Info.plist` is pre-wired with `BDSDKConfigURL`, `BDSDKStatsURL`, `SKYSDKBaseURL`, `SKYSDKMatomoURL`, `NSLocalNetworkUsageDescription`, `NSUserTrackingUsageDescription`, `UILaunchScreen`, and `NSAppTransportSecurity`, and `BDSDKDemo/ViewController.swift` provides a live **Mock Server URL** input + **Apply & Re-Init** + **Reset 24h Cap** bar on the iPhone screen.

### 4. Four-Bucket Audit Summary
- **What you told me**: Decompose all logic of `BDSDK` and reconstruct both the complete SDK source code, technical report, and a working Backend Server for an authentic live demo (including real iPhone device testing).
- **What was measured (`[M]`)**: All 1310 defined Mach-O symbols, 88 Swift type descriptors (`__swift5_types`), field descriptors (`__swift5_fieldmd`), Objective-C class/method tables, hardcoded endpoints (`api.rabigame.fun`, `oad.appplay.org`, `matomo.bearsplay.com`), exact cryptographic keys (`"x7fG^9!pQ2#Lk@8z"`, `"MKLPPSS_"`), packet layout (`HMAC-SHA256[0..32] || AES-128-ECB-PKCS7[32..end]`), exact ARM64 opcodes (`28800.0s`, `86400.0s`, `alpha=0.0`, `level=+1000.0`, `FCMP/FCSEL` Aspect-Fill `max(scaleX, scaleY)`), and **16/16** live mock server & client verification checks.
- **What was assumed**: Server-side business logic values inside `mock_server.py` (such as specific demo `uid`, `WebConfigItem` URLs, Policy Rules, and benign 4-channel `exeSearchAndClick()` JS payload) are representative fixtures matching the exact measured binary schemas.
- **What was not verified at runtime**: Compilation and execution on a physical iOS device / Xcode Simulator (`xcodebuild`), because the current host environment is Windows (`win32`).


---

## Deep ARM64 Module Disassembly & Runtime Forensics (`[M]`)

### 1. `__DATA,__mod_init_func` (`0x08d1f0 -> 0x074be4`): False-Positive Elimination (`[M]`)
- **Measured Evidence**:
  - `0x074be4` (`__ZL29installGetClassHook_untrustedv`, 68 B): calls `STUB:_objc_setHook_getClass` (`0x074c1c`) registering `0x074c28` (`__ZL35getObjCClassByMangledName_untrustedPKcPP10objc_class`, 56 B).
  - Surrounding functions in `0x074abc..0x0768f0`: `swift50override_conformsToProtocol` (`0x074abc`), `_swiftoverride_class_getSuperclass` (`0x074c60`), `swift51override_conformsToSwiftProtocol` (`0x074d44`), `swift56override_swift_task_future_wait` (`0x075dd0`), `swift_task_escalateBackdeploy56` (`0x0762b0`).
- **Forensic Verdict**: This initializer is **Apple's standard `libswiftCompatibility50/51/56` runtime back-deployment shim** statically linked by Xcode for `MinimumOSVersion = 12.0` (`[M]`). It is **not** a custom stealth hook authored by the SDK. The actual runtime hook planted by the SDK is `DDXPageNavigationMonitor` below.

### 2. `DDXPageNavigationMonitor` (`0x04d224 .. 0x04d66f`, Type `@0x0862d8`, Field: `['isEnabled']` `[M]`)
- **Method Swizzling (`0x04d224..0x04d2ac`, 136 B)**:
  - Loads selectors `*0x0941d8 -> "viewDidAppear:"` (`0x04d250`) and `*0x0943a0 -> "ddx_viewDidAppear:"` (`0x04d258`).
  - Resolves both methods on `UIViewController` via `_class_getInstanceMethod` (`0x04d268`, `0x04d27c`) and tail-calls `_method_exchangeImplementations` (`0x04d298`).
- **Swizzled Interceptor (`0x04d2dc..0x04d490`, 436 B) & Bundle Filter (`0x04d490..0x04d624`, 404 B)**:
  - Calls original implementation (`OBJC_MSG:ddx_viewDidAppear:` @ `0x04d338`).
  - Calls `sub_04d490` to inspect `NSStringFromClass(type(of: self))` (`0x04d4b4`) and compare `Bundle(for: type(of: self)).bundleIdentifier` (`0x04d59c`, `0x04d5ac`) against `Bundle.main.bundleIdentifier` (`0x04d5e0`), **filtering out system UIKit controllers so only host app screens are tracked**.
  - Checks `isMovingToParentViewController` (`0x04d348`) and `isBeingPresented` (`0x04d358`), then forwards the screen event to Matomo (`sub_0224dc` @ `0x04d420`).

### 3. `EightHourTimerManager` (`0x04d670 .. 0x04e3b4`, Type `@0x086314`, Fields: `['interval', 'timerStates']` `[M]`)
- **Exact Interval Proof (`0x04d6f0..0x04d6f4` & `0x04dfc8..0x04dfd0`)**:
  - ARM64 instructions `0xd2c40008` (`MOVZ X8, #0x2000, LSL #32`) + `0xf2e81b88` (`MOVK X8, #0x40dc, LSL #48`) + `0x9e670100` (`FMOV D0, X8`) materialize IEEE-754 float64 `0x40dc200000000000` = **`28800.0` seconds (8.0 hours)**.
- **Persistence & Notifications**:
  - `UserDefaults` key: `"EightHourTimerManager.nextFireDate.type_<lineType>"` (`0x07bed0`).
  - Notifications posted via `NotificationCenter.default.post(name:object:userInfo:)` (`0x04ddb4`) with `userInfo: ["type": lineType]` (`0x04dd10`):
    - `"EightHourDidExpireNotification"` (`0x07bf30`)
    - `"EightHourDidExpireByLoadNativeNotification"` (`0x07bf00`)

### 4. `WebItemScheduler` (`0x064e8c .. 0x065b50`, Type `@0x086670`) & `WebListBeanStore` (`0x065b98 .. 0x067988`, Type `@0x08671c`) `[M]`
- **Exact Swift Fields (`__swift5_fieldmd`)**:
  - `WebItemScheduler` (`@0x08875c`): `['items', 'getUaId', 'getSearchDirect', 'execute', 'storeKey', 'timer', 'currentIndex', 'interval']`.
  - `WebListBeanStore` (`@0x0887cc`): `['defaults']`.
- **Execution Mechanism**:
  - Drives scheduled ad/search items with `Timer.scheduledTimer(withTimeInterval:repeats:block:)` (`0x064f54`), tracks execution timestamps/counts per item inside `UserDefaults.standard.dictionary(forKey: storeKey)` (`0x0655e0`, `0x0658c0`), and stops/invalidates via `OBJC_MSG:invalidate` (`0x064fec`, `0x065010`).

### 5. `WebScrollCoordinator` (`0x068118 .. 0x068db0`, Type `@0x086778`) & `SKYSDK.BlockTarget` (`@0x0867b4`) `[M]`
- **Exact Swift Fields**:
  - `WebScrollCoordinator` (`@0x0887e8`): `['webView', 'isScrolling', 'scrollQueue']`.
  - `BlockTarget` (`@0x08881c`): `['block']` (ObjC selector `"invoke:"` @ `0x068a04`).
- **Frame-by-Frame Scroll Physics (`0x0687d8..0x068c8c`, 1204 B)**:
  - Queries `webView.scrollView` (`0x068870`), `adjustedContentInset` (`0x0688b8`), `contentSize` (`0x0688c8`), `bounds` + `CGRectGetHeight` (`0x0688d4`, `0x0688d8`), and `contentOffset` (`0x068918`).
  - Captures start time via `_CACurrentMediaTime` (`0x068944`), wraps the per-frame closure inside `SKYSDK.BlockTarget` (`0x07c6d0`), and drives smooth human-like scrolling via `CADisplayLink` before dequeuing the next item in `scrollQueue`.
  - Diagnostic strings: `"❌ performScroll invalid params: y="` (`0x07c6f0`), `"❌ scroll callback delay invalid: "` (`0x07c720`).

### 6. `CookieRecord` (`0x068db4 .. 0x069da0`, Type `@0x086814`) & `WKWebView` Cookie/Navigation Control (`[M]`)
- **Exact Swift Fields (`@0x088878`)**: `['name', 'value', 'domain', 'path', 'expiresAt', 'isSecure', 'isHTTPOnly']` (`Codable`).
  - `0x0690bc` (496 B): serializes `HTTPCookie` -> `CookieRecord`.
  - `0x0692ac` (884 B): reconstructs `HTTPCookie` from `CookieRecord` properties.
- **Probabilistic Cookie Cleaning & Persistence Keys (`__TEXT,__cstring`)**:
  - `"DDX_cookieFeature_enabled_"` (`0x07c2b0`), `"DDX_cookieFeature_enabled"` (`0x07c2d0`)
  - `"DDX_needClear_lastClear_"` (`0x07c3f0`)
  - `"DDX_needClear_sampled_"` (`0x07c410`)
  - `"DDX_needClear_rate_"` (`0x07c430`)
- **Forced In-WebView Navigation Interception (`0x05db2c..0x05de68`)**:
  - `"[WKWebView] decidePolicyForNavigationAction: "` (`0x07c2f0`)
  - `"[WKWebView] Intercept host and reload in same webView: "` (`0x07c320`)
  - `"[WKWebView] Force open in same webView: "` (`0x07c360`) — prevents popups / `target="_blank"` from escaping the hidden `WKWebView` into Mobile Safari.

### 7. `InvisibleInteractiveWindow` (`0x06fc20 .. 0x06ff88`, Type `@0x08689c`) & `PassthroughRootView` (`@0x086410`) `[M]`
- **Exact Hit-Testing Mechanism (`0x06fc20..0x06fde0`, 448 B)**:
  - Overrides `hitTest(_:with:)`: checks `isUserInteractionEnabled` (`0x06fc60`), `isHidden` (`0x06fc6c`), and `super.point(inside:with:)` (`0x06fc7c` -> `0x06fc90`).
  - Iterates `subviews` (`0x06fc9c`), converts touch coordinates via `convertPoint:fromCoordinateSpace:` (`0x06fd34`), and delegates to `subview.hitTest:withEvent:` (`0x06fd40`).
  - Because `PassthroughRootView` (`field: ['isPassthroughEnabled']` @ `0x088584`) returns `false` from `point(inside:with:)` when `isPassthroughEnabled == true`, user touches pass seamlessly through the invisible overlay to the host game unless `WebSdk.clickTo` temporarily brings the window on top and disables passthrough.


---

## Opcode-Level Branch & Auxiliary Subsystem Audit (`[M]`)

### 1. Transparent Window Hit-Testing & Viewport Scaling (`0x0729c4`, `0x06fc20`, `0x0564ec`, `0x05c04c`)
- **Window Initialization (`0x070144`, `0x0729b4..0x072ac0`)**:
  - `SKYSDKWebManager.baseWindowLevel` = **`+1000.0`** (`0x070144`: IEEE-754 `0x408f400000000000` = `UIWindow.Level.statusBar`).
  - `InvisibleInteractiveWindow.alpha` = **`0.0`** (`0x0729c4: 0x9e6703e0` = `FMOV D0, XZR` -> `0x0729c8: setAlpha:` — the **only** `setAlpha:` call in the entire binary).
  - `window.backgroundColor = .clear` (`0x072a94..0x072aac`), `window.isHidden = false` (`0x072abc..0x072ac0`).
- **UIKit `alpha <= 0.01` Guard Omission (`0x06fc20..0x06fde0`)**:
  - Standard UIKit `UIView.hitTest(_:with:)` ignores views with `alpha <= 0.01`. `InvisibleInteractiveWindow.hitTest(_:with:)` checks only `isUserInteractionEnabled` (`0x06fc60`), `!isHidden` (`0x06fc6c`), and `super.point(inside:with:)` (`0x06fc90`), then directly iterates `subviews` (`0x06fc9c`) calling `convertPoint:fromCoordinateSpace:` (`0x06fd34`) and `subview.hitTest:withEvent:` (`0x06fd40`).
- **6-Instruction Passthrough Gate (`0x0564ec..0x056500`)**:
  - `PassthroughRootView.point(inside:with:)`: loads `isPassthroughEnabled` (`0x0564f4`), executes `0x0564f8: 0x36000068` (`TBZ W8, #0, 0x056504`), returning `0` (`false`) immediately when passthrough is active, or falling through to `super.point(inside:with:)` when disabled.
- **Viewport Scaling & Gesture Reset (`0x05c04c..0x05cad8`, `0x05d480..0x05d7e8`, `0x05a688..0x05b1e0`, `0x072d4c..0x07317c`)**:
  - Saves `webViewOriginalTransform`, `webViewOriginalAnchorPoint`, `webViewOriginalPosition` (fields of `HomeWebViewController` `@0x0864a8`), computes `insetBounds = CGRectInset(bounds, 8.0, 8.0)` (`0x05c474`/`0x05c478`/`0x05c48c`), divides `scaleX = inset.width / target.width` (`0x05c4c0: 1e601908 FDIV D8, D8, D0`) and `scaleY = inset.height / target.height` (`0x05c500: 1e6019e0 FDIV D0, D15, D0`), and selects **`scale = max(scaleX, scaleY)` (Aspect-Fill, uncapped)** via `0x05c504: 1e602100 FCMP D8, D0` + `0x05c508: 1e689c08 FCSEL D8, D0, D8, LS`.
  - Deactivates `webViewConstraints` (`0x05c58c`), sets `layer.anchorPoint = (target.midX / bounds.width, target.midY / bounds.height)` (`0x05c758`, `0x05c7b0`, `0x05c7e0`), re-centers (`0x05c81c`), and runs `UIView.animate(withDuration: 0.25, delay: 0, options: 4 [.curveEaseInOut])` (`0x05c8f0..0x05c908`) applying uniform `CGAffineTransformMakeScale(scale, scale)` (`0x05d4ac: 4ea01c01`, `0x05d4b0`, `0x05d4cc`).
  - `setWindowOnTopFor` (`0x072d4c`) increments `topLevelCounter` by `+1.0` (`0x072dc4: FMOV D1, #1.0`) and updates `windowLevel = baseWindowLevel + topLevelCounter` (`0x072dd4`).
  - `handleWebViewFullScreenTap:` (`*0x0941f0`) and `handleWebViewFullScreenGesture:` (`*0x0941f8`) detect the incoming touch (`0x05b0f4`, `state == .began`) and call `0x05d6d8` + `0x072ebc` to restore original transform/anchorPoint/position, re-activate `webViewConstraints` (`0x073124`), restore `isPassthroughEnabled = true`, and lower `windowLevel` back to `1000.0`.

### 2. Cookie Strategy (`ckCleanStrategy`) & Plist Persistence (`0x056af8..0x0580c8`, `0x058c58`, `0x05f9d4`)
- **Strategy Parser (`sub_056af8`, 5,584 B)**:
  - Unescapes `\"` (`0x225c` @ `0x056ecc`) to `"` (`0x22` @ `0x056ed8`) and parses via `JSONSerialization.jsonObject` (`0x056fbc`).
  - Extracts `"circle"` (`0x057068`, cycle interval in days) and per-day probability entries (`[String: Double]`).
  - Reads `DDX_needClear_lastClear_<lineType>` (`0x07c3f0`), computes elapsed calendar days (`sub_062188`), formats current day as `"%04d%02d%02d"` (`0x057cd4..0x057cec`), and performs once-per-day uniform random sampling in `[0.0, 1.0)` (`0x057f00: FMOV D1, #1.0` + `sub_061240` `_swift_stdlib_random`) stored under `DDX_needClear_sampled_<lineType>_<YYYYMMDD>` (`0x07c410`) and `DDX_needClear_rate_<lineType>_<YYYYMMDD>` (`0x07c430`).
- **Storage Serialization (`0x058e78`, `0x05fbf4`)**:
  - Cookies under `"DDX_<lineType>_cookies"` (`_cookies` @ `0x058d7c`/`0x05fb00`) are serialized/deserialized via **`PropertyListSerialization.propertyList(from:options:format:)`**, not JSON.

### 3. `WebItemScheduler` Daily Cap & `exeSearchAndClick` Wrapper (`0x056690`, `0x05b768`, `0x064e8c..0x0678d0`)
- **24-Hour Item Cap (`0x056948`)**: IEEE-754 `0x40f5180000000000` = **`86400.0` seconds** used to prune expired entries in `UserDefaults["HomeWebView_ItemExecStore_<lineType>"]` (`sub_0652fc`, `sub_065578`, `sub_065854`).
- **Exact `exeSearchAndClick` Injection (`0x05b768..0x05b9a0`)**: Appends `";exeSearchAndClick()"` (`0x05b82c: 0x3b`, `0x05b850: 0x2928`, `0x05b8e0: 0x7d0a`) inside the `window._loadFlag_` guard and registers `WKUserScript` with `injectionTime = .atDocumentEnd (1)` and `forMainFrameOnly = true (1)` (`0x05b918..0x05b920`).
- **`WebListBeanStore` (`0x065b98..0x0678d0`, 7,480 B)**: Persists individual `WebListBean` attributes (`uaTemplateId`, `urlStatus`, `adsStatus`, `pluginVersion`, `injectPercentage`, `singlePartnerCount`, `exitRate`, etc.) into `UserDefaults`.

### 4. Vendored `MatomoTracker` v7.8.0 & Privacy Opt-Out Override (`0x01c000..0x02a000`, `0x07046c..0x0704b0`)
- **Upstream Provenance**: Compile path `@0x07b970` (`/var/folders/.../WebAdAss-1.1.0-ios15-.../source/WebAdAss/MatomoTracker/MatomoTracker.swift`), 23 Swift types (`__swift5_types [18]..[40]`), `numberOfEventsDispatchedAtOnce = 20` (`0x0203b8`), `dispatchInterval = 30.0s` (`0x020d54`), `URLSession` timeouts `15.0s` request / `30.0s` resource (`0x010368`, `0x010370`, `0x070e68`, `0x070e70`).
- **Opt-Out Override (`0x07046c..0x0704b0`)**: `SKYSDKWebManager.initializeMatomoTracker()` explicitly invokes `UserDefaults.standard.set(false, forKey: "PiwikOptOutKey")` (`0x070498: MOVZ W2, #0` -> `0x0704a0: setBool:forKey:`) + `synchronize()` (`0x0704b0`), overriding any prior opt-out preference.
