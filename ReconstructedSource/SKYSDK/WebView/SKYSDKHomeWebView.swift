import Foundation
import ObjectiveC.runtime
import UIKit
import WebKit

/// Reconstructed SKYSDK HomeWebViewController, Schedulers, Monitors & Stores [M]
/// Binary range: 0x04d224..0x04e5a8, 0x0564ec..0x068db0, 0x06d300..0x06f1dc [M]

public protocol HomeWebViewRouting: AnyObject {
    func performScroll(y: Double, duration: Double, delay: Double, callback: String)
    func focusInteractiveRegion(_ rect: CGRect)
    func closeWebContent()
    func setImageBlocking(enabled: Bool)
    func didCompleteCurrentItem()
    func pauseWebContent()
    func resumeWebContent()
    func pauseTimers()
    func resumeTimers()
}

public protocol HomeWebViewStateListener: AnyObject {
    func didUpdateWebConfig(_ response: WebConfigResponse)
    func didFailWebConfig(_ error: Error)
}

/// Type [66] @ 0x0862d8 (0x04d224..0x04d654) [M]
/// Swizzles UIViewController.viewDidAppear(_:) -> ddx_viewDidAppear(_:) to auto-track pages in Matomo [M]
public final class DDXPageNavigationMonitor {
    public static let shared = DDXPageNavigationMonitor()
    private var isEnabled: Bool = false

    public func enableIfNeeded() {
        guard !isEnabled else { return }
        isEnabled = true
        guard let orig = class_getInstanceMethod(UIViewController.self, #selector(UIViewController.viewDidAppear(_:))),
              let swiz = class_getInstanceMethod(UIViewController.self, #selector(UIViewController.ddx_viewDidAppear(_:))) else {
            return
        }
        method_exchangeImplementations(orig, swiz)
    }
}

extension UIViewController {
    /// 0x04d2dc..0x04d654 [M]
    @objc func ddx_viewDidAppear(_ animated: Bool) {
        self.ddx_viewDidAppear(animated)
        guard isMovingToParent || isBeingPresented else { return }
        let className = NSStringFromClass(type(of: self))
        guard !className.hasPrefix("UI"), !className.hasPrefix("_"), !className.contains("DDX") else { return }
        guard Bundle(for: type(of: self)) == Bundle.main else { return }
        SKYSDKWebManager.shared.tracker?.track(view: [className], url: nil, dimensions: [])
    }
}

/// Type [67] @ 0x086314 (0x04d670..0x04e3b4) [M]
public final class EightHourTimerManager {
    public static let shared = EightHourTimerManager()
    public static let didExpireNotification = Notification.Name("EightHourDidExpireNotification")
    public static let didExpireByLoadNativeNotification = Notification.Name("EightHourDidExpireByLoadNativeNotification")
    private static let keyPrefix = "EightHourTimerManager.nextFireDate.type_"

    private struct TimerState {
        var timer: Timer?
        var isScheduling: Bool
    }

    private let interval: TimeInterval = 8 * 3600.0 // 28800s [M]
    private var timerStates: [Int: TimerState] = [:]

    /// sub_04d714..0x04e290 [M]
    public func scheduleTimer(for lineType: Int) {
        timerStates[lineType]?.timer?.invalidate()
        let key = "\(Self.keyPrefix)\(lineType)"
        let defaults = UserDefaults.standard
        let now = Date()
        let nextDate: Date
        if let saved = defaults.object(forKey: key) as? Date, saved > now {
            nextDate = saved
        } else {
            nextDate = now.addingTimeInterval(interval)
            defaults.set(nextDate, forKey: key)
        }
        let delay = max(1.0, nextDate.timeIntervalSince(now))
        let timer = Timer.scheduledTimer(withTimeInterval: delay, repeats: false) { [weak self] _ in
            NotificationCenter.default.post(
                name: Self.didExpireNotification,
                object: nil,
                userInfo: ["type": lineType]
            )
            defaults.removeObject(forKey: key)
            self?.scheduleTimer(for: lineType)
        }
        RunLoop.main.add(timer, forMode: .common)
        timerStates[lineType] = TimerState(timer: timer, isScheduling: true)
    }
}

/// Type [73] @ 0x086554 (0x06334c..0x06393c) [M]
public final class ImageBlockingManager {
    /// Content rule JSON at __cstring 0x07c560 [M]
    private static let blockImagesRuleJSON = """
    [
      {
        "trigger": {
          "url-filter": ".*",
          "resource-type": ["image"]
        },
        "action": {
          "type": "block"
        }
      }
    ]
    """

    private var imageBlockRuleList: WKContentRuleList?

    public init() {}

    public func apply(to webView: WKWebView, enabled: Bool) {
        if !enabled {
            if let list = imageBlockRuleList {
                webView.configuration.userContentController.remove(list)
            }
            return
        }
        if let list = imageBlockRuleList {
            webView.configuration.userContentController.add(list)
            return
        }
        WKContentRuleListStore.default().compileContentRuleList(
            forIdentifier: "BlockImagesRule",
            encodedContentRuleList: Self.blockImagesRuleJSON
        ) { [weak self, weak webView] list, _ in
            guard let list = list else { return }
            self?.imageBlockRuleList = list
            DispatchQueue.main.async {
                webView?.configuration.userContentController.add(list)
            }
        }
    }
}

/// Type [76] @ 0x086634 (0x0647b8..0x064c38) [M]
public final class WebConfigStore {
    private let userDefaultsKey: String

    public init(lineType: Int) {
        self.userDefaultsKey = "HomeWebViewConfig_type_\(lineType)" // 0x07c3b0 + 0x064808 [M]
    }

    public func load() -> WebConfigResponse? {
        guard let data = UserDefaults.standard.data(forKey: userDefaultsKey) else { return nil }
        do {
            return try JSONDecoder().decode(WebConfigResponse.self, from: data)
        } catch {
            print("读取 WebConfig 失败: \(error)")
            return nil
        }
    }

    public func save(_ config: WebConfigResponse) {
        do {
            let data = try JSONEncoder().encode(config)
            UserDefaults.standard.set(data, forKey: userDefaultsKey)
            UserDefaults.standard.synchronize()
        } catch {
            print("保存 WebConfig 失败: \(error)")
        }
    }
}

/// Type [77] @ 0x086670 (0x064e8c..0x065b50) [M]
/// __swift5_fieldmd @ 0x08875c: ['items', 'getUaId', 'getSearchDirect', 'execute', 'storeKey', 'timer', 'currentIndex', 'interval'] [M]
public final class WebItemScheduler {
    private let items: [WebListBean]
    private let getUaId: () -> String
    private let getSearchDirect: () -> Bool
    private let execute: (WebListBean) -> Void
    private let storeKey: String
    private var timer: Timer?
    private var currentIndex: Int = 0
    private let interval: TimeInterval

    public init(
        items: [WebListBean],
        lineType: Int,
        interval: TimeInterval = 5.0,
        getUaId: @escaping () -> String = { "" },
        getSearchDirect: @escaping () -> Bool = { false },
        execute: @escaping (WebListBean) -> Void
    ) {
        self.items = items
        self.getUaId = getUaId
        self.getSearchDirect = getSearchDirect
        self.execute = execute
        self.storeKey = "HomeWebView_ItemExecStore_\(lineType)" // 0x07c3d0 [M]
        self.interval = interval
    }

    public func start() {
        stop()
        guard !items.isEmpty else { return }
        runNext()
        timer = Timer.scheduledTimer(withTimeInterval: max(1.0, interval), repeats: true) { [weak self] _ in
            self?.runNext()
        }
    }

    public func stop() {
        timer?.invalidate()
        timer = nil
    }

    /// Measured 24-hour execution cap @ 0x056948: IEEE-754 0x40f5180000000000 = 86400.0s [M]
    private static let dailyWindowSeconds: TimeInterval = 86400.0

    public func runNext() {
        var store = UserDefaults.standard.dictionary(forKey: storeKey) ?? [:]
        let now = Date().timeIntervalSince1970
        // Prune expired records older than 86400.0s (sub_0652fc @ 0x0652fc) [M]
        store = store.filter { _, val in
            guard let ts = val as? TimeInterval else { return false }
            return (now - ts) < Self.dailyWindowSeconds
        }

        while currentIndex < items.count {
            let item = items[currentIndex]
            currentIndex += 1
            let key = item.packageName ?? "item_\(currentIndex)"
            if store[key] != nil {
                continue // Already executed within the 24h window [M]
            }
            // Record execution state in UserDefaults dictionary (0x0655e0 / 0x0658c0) [M]
            store[key] = now
            UserDefaults.standard.set(store, forKey: storeKey)
            execute(item)
            return
        }
        stop()
    }
}

/// Type [78] @ 0x08671c (0x065b98..0x067968) [M]
/// __swift5_fieldmd @ 0x0887cc: ['defaults'] [M]
/// Persists individual WebListBean attributes into UserDefaults so WebStorage/JS can read active task params [M]
public final class WebListBeanStore {
    private let defaults: UserDefaults

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    private func setOrRemove(_ value: Any?, forKey key: String) {
        if let value = value {
            defaults.set(value, forKey: key)
        } else {
            defaults.removeObject(forKey: key)
        }
    }

    /// sub_065b98 (0x065b98..0x0678d0, 7480 B) [M]
    public func save(_ bean: WebListBean, pluginVersion: String? = nil) {
        setOrRemove(bean.uaTemplateId, forKey: "uaTemplateId")
        setOrRemove(bean.url, forKey: "url")
        setOrRemove(bean.packageName, forKey: "packageName")
        setOrRemove(bean.type, forKey: "type")
        setOrRemove(bean.runType, forKey: "runType")
        setOrRemove(bean.clickRate, forKey: "clickRate")
        setOrRemove(bean.injectDelay, forKey: "injectDelay")
        setOrRemove(bean.injectPercentage, forKey: "injectPercentage")
        setOrRemove(bean.singlePartnerCount, forKey: "singlePartnerCount")
        setOrRemove(bean.extra?.exitRate, forKey: "exitRate")
        setOrRemove(bean.extra?.fullAdClickRate, forKey: "fullAdClickRate")
        setOrRemove(bean.extra?.blockres, forKey: "blockres")
        setOrRemove(pluginVersion, forKey: "pluginVersion")
    }
}

/// Type [80] @ 0x0867b4 [M]
final class BlockTarget: NSObject {
    private let block: (CADisplayLink) -> Void
    init(block: @escaping (CADisplayLink) -> Void) {
        self.block = block
        super.init()
    }
    @objc func invoke(_ sender: CADisplayLink) {
        block(sender)
    }
}

/// Type [81] @ 0x0867f8 [M]
struct ScrollRequest {
    let y: Double
    let duration: Double
    let delay: Double
    let callback: String
}

/// Type [79] @ 0x086778 (0x0679d8..0x068c8c) [M]
public final class WebScrollCoordinator {
    private weak var webView: WKWebView?
    private var isScrolling: Bool = false
    private var scrollQueue: [ScrollRequest] = []

    public init(webView: WKWebView) {
        self.webView = webView
    }

    public func enqueueScroll(y: Double, duration: Double, delay: Double, callback: String) {
        scrollQueue.append(ScrollRequest(y: y, duration: duration, delay: delay, callback: callback))
        processNextIfIdle()
    }

    private func processNextIfIdle() {
        guard !isScrolling, !scrollQueue.isEmpty, let webView = webView else { return }
        isScrolling = true
        let req = scrollQueue.removeFirst()
        let startY = Double(webView.scrollView.contentOffset.y)
        let maxScrollY = max(0.0, Double(webView.scrollView.contentSize.height - webView.bounds.height))
        let targetY = min(max(0.0, startY + req.y), maxScrollY)
        let startTime = CACurrentMediaTime()
        let dur = max(0.05, req.duration / 1000.0)

        let target = BlockTarget { [weak self, weak webView] link in
            guard let self = self, let webView = webView else {
                link.invalidate()
                return
            }
            let t = min(1.0, (CACurrentMediaTime() - startTime) / dur)
            let eased = 1.0 - pow(1.0 - t, 3.0)
            let curY = startY + (targetY - startY) * eased
            webView.scrollView.setContentOffset(CGPoint(x: 0, y: curY), animated: false)
            if t >= 1.0 {
                link.invalidate()
                DispatchQueue.main.asyncAfter(deadline: .now() + max(0.0, req.delay / 1000.0)) {
                    if !req.callback.isEmpty {
                        webView.evaluateJavaScript("\(req.callback)();", completionHandler: nil)
                    }
                    self.isScrolling = false
                    self.processNextIfIdle()
                }
            }
        }
        let link = CADisplayLink(target: target, selector: #selector(BlockTarget.invoke(_:)))
        link.add(to: .main, forMode: .common)
    }
}

/// Type [84] @ 0x086860 (0x06daf8..0x06f19c) [M]
public final class WebURLInspector: NSObject, WKScriptMessageHandler {
    private weak var webView: WKWebView?
    public private(set) var allURLs: Set<String> = []
    private let messageHandlerName: String

    public init(webView: WKWebView, messageHandlerName: String = "WebURLInspector") {
        self.webView = webView
        self.messageHandlerName = messageHandlerName
        super.init()
    }

    public func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        if message.name == messageHandlerName, let urlStr = message.body as? String {
            allURLs.insert(urlStr)
        }
    }
}

/// Type [72] @ 0x086518 (0x062c18..0x0632e0) [M]
public final class HomeWebViewModel {
    public weak var stateListener: HomeWebViewStateListener?
    public let repository: ConfigRepositoryType
    public let appId: String
    public let lineType: Int

    public init(repository: ConfigRepositoryType, appId: String, lineType: Int) {
        self.repository = repository
        self.appId = appId
        self.lineType = lineType
    }

    public func loadConfig() {
        repository.fetchConfig(appId: appId, lineType: lineType) { [weak self] result in
            guard let self = self else { return }
            DispatchQueue.main.async {
                switch result {
                case .success(let resp):
                    WebConfigStore(lineType: self.lineType).save(resp)
                    SKYSDKWebManager.shared.tracker?.track(
                        eventWithCategory: "webView",
                        action: "GetDataSuccess",
                        name: "Main_\(self.lineType)",
                        number: NSNumber(value: 1),
                        url: nil
                    )
                    self.stateListener?.didUpdateWebConfig(resp)
                case .failure(let err):
                    SKYSDKWebManager.shared.tracker?.track(
                        eventWithCategory: "webView",
                        action: "GetDataFailed",
                        name: "Main_\(self.lineType)",
                        number: NSNumber(value: 0),
                        url: nil
                    )
                    self.stateListener?.didFailWebConfig(err)
                }
            }
        }
    }
}

/// Type [71] @ 0x0864a8 (0x056690..0x062c18) [M]
public final class HomeWebViewController: UIViewController, WKNavigationDelegate, UIScrollViewDelegate, UIGestureRecognizerDelegate, HomeWebViewRouting, HomeWebViewStateListener {
    /// 15 fields from __swift5_fieldmd @ 0x0885b0 [M]
    private let viewModel: HomeWebViewModel
    private var webView: WKWebView?
    private var webViewConstraints: [NSLayoutConstraint] = []
    private var webViewOriginalTransform: CGAffineTransform = .identity
    private var webViewOriginalAnchorPoint: CGPoint = CGPoint(x: 0.5, y: 0.5)
    private var webViewOriginalPosition: CGPoint = .zero
    private var isWebViewZoomed: Bool = false
    private var bridge: WebBridge?
    private var bridgeHandler: HomeWebViewBridgeHandler?
    private var interceptHosts: Set<String> = []
    private let webBridgeProvider: NetworkClient
    private var itemScheduler: WebItemScheduler?
    private var scrollCoordinator: WebScrollCoordinator?
    private let imageBlockingManager = ImageBlockingManager()
    private var isImageBlockingEnabled: Bool = false

    public init(viewModel: HomeWebViewModel, webBridgeProvider: NetworkClient) {
        self.viewModel = viewModel
        self.webBridgeProvider = webBridgeProvider
        super.init(nibName: nil, bundle: nil)
        self.viewModel.stateListener = self
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    /// 0x05a30c..0x05a384 [M]
    public override func loadView() {
        let root = PassthroughRootView(frame: UIScreen.main.bounds)
        root.isPassthroughEnabled = true
        self.view = root
    }

    /// 0x05a384..0x05adc0 [M]
    public override func viewDidLoad() {
        super.viewDidLoad()
        setupWebView()
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleEightHourTimerExpired(_:)),
            name: EightHourTimerManager.didExpireNotification,
            object: nil
        )
        EightHourTimerManager.shared.scheduleTimer(for: viewModel.lineType)
        viewModel.loadConfig()
    }

    /// sub_061818 (0x061818..0x061ac8) [M]
    private func setupWebView() {
        let config = WKWebViewConfiguration()
        config.userContentController = WKUserContentController()
        config.preferences.javaScriptCanOpenWindowsAutomatically = true
        config.allowsInlineMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = []
        config.websiteDataStore = .default()

        let wk = WKWebView(frame: .zero, configuration: config)
        wk.navigationDelegate = self
        wk.scrollView.delegate = self
        wk.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(wk)
        self.webView = wk

        let constraints = [
            wk.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            wk.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            wk.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            wk.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ]
        NSLayoutConstraint.activate(constraints)
        self.webViewConstraints = constraints

        let handler = HomeWebViewBridgeHandler(
            viewModel: viewModel,
            router: self,
            webView: wk,
            webBridgeProvider: webBridgeProvider
        )
        let webBridge = WebBridge(webView: wk, delegate: handler)
        webBridge.attach()
        self.bridgeHandler = handler
        self.bridge = webBridge
        self.scrollCoordinator = WebScrollCoordinator(webView: wk)
    }

    public func reloadConfig() {
        viewModel.loadConfig()
    }

    @objc private func handleEightHourTimerExpired(_ notification: Notification) {
        viewModel.loadConfig()
    }

    /// sub_056690 (0x056690..0x058430) [M]
    public func didUpdateWebConfig(_ response: WebConfigResponse) {
        guard let firstGroup = response.result?.list?.first,
              let beans = firstGroup.items, !beans.isEmpty else {
            return
        }
        let blockImages = (firstGroup.showPic == 0)
        setImageBlocking(enabled: blockImages)

        // Evaluate ckCleanStrategy (sub_056af8 @ 0x056af8..0x0580c8) [M]
        if isCookieFeatureEnabled(), evaluateCookieCleanStrategy(firstGroup.ckCleanStrategy) {
            clearPersistedCookies()
        } else if isCookieFeatureEnabled() {
            restorePersistedCookies {}
        }

        // Fetch and DES-decrypt remote JS if configured (sub_059b80 @ 0x059b80) [M]
        if let jsURLStr = firstGroup.jsUrl ?? firstGroup.searchJsNew ?? firstGroup.acJsUrl,
           let jsURL = URL(string: jsURLStr) {
            URLSession.shared.dataTask(with: jsURL) { [weak self] data, _, _ in
                guard let self = self, let data = data,
                      let jsSource = AESUtils.decodeRemoteScriptData(data) else { return }
                DispatchQueue.main.async {
                    self.injectExeSearchAndClickScript(jsSource)
                }
            }.resume()
        }

        let interval = TimeInterval(firstGroup.runInterval ?? 5)
        let scheduler = WebItemScheduler(items: beans, lineType: viewModel.lineType, interval: interval) { [weak self] bean in
            self?.executeBean(bean)
        }
        self.itemScheduler = scheduler
        scheduler.start()
    }

    /// sub_05bacc (0x05bacc..0x05bf40) [M]
    public func didFailWebConfig(_ error: Error) {
        print("config error: \(error.localizedDescription)")
        let html = "<html><body><h3>加载失败</h3><p>\(error.localizedDescription)</p></body></html>"
        webView?.loadHTMLString(html, baseURL: nil)
    }

    /// sub_056af8 (0x056af8..0x0580c8) — Exact ckCleanStrategy JSON parser & daily probabilistic sampler [M]
    /// Format: {"circle": <days>, "<dayIndex>": <probability 0.0..1.0>} (supports escaped \" JSON strings) [M]
    public func evaluateCookieCleanStrategy(_ rawStrategy: String?) -> Bool {
        guard let raw = rawStrategy?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return false
        }
        // Unescape \" -> " (0x056ecc: 0x225c -> 0x056ed8: 0x22) [M]
        let normalized = raw.replacingOccurrences(of: "\\\"", with: "\"")
        guard let data = normalized.data(using: .utf8),
              let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return false
        }
        let circleDays: Int
        if let n = dict["circle"] as? NSNumber {
            circleDays = n.intValue
        } else if let s = dict["circle"] as? String, let v = Int(s) {
            circleDays = v
        } else {
            circleDays = 0
        }

        // Parse per-day clean rates excluding "circle" (0x057200..0x057594) [M]
        var dayRates: [String: Double] = [:]
        for (k, v) in dict where k != "circle" {
            if let num = v as? NSNumber {
                dayRates[k] = num.doubleValue
            } else if let str = v as? String, let d = Double(str) {
                dayRates[k] = d
            }
        }

        let defaults = UserDefaults.standard
        let lastClearKey = "DDX_needClear_lastClear_\(viewModel.lineType)" // 0x07c3f0 [M]
        let lastClearTs = defaults.double(forKey: lastClearKey)
        let now = Date()
        let cal = Calendar.current
        let elapsedDays: Int
        if lastClearTs > 0 {
            let lastDate = Date(timeIntervalSince1970: lastClearTs)
            elapsedDays = cal.dateComponents([.day], from: lastDate, to: now).day ?? 0
        } else {
            elapsedDays = 0
        }
        if circleDays > 0 && elapsedDays >= circleDays {
            return true
        }

        // Daily once-per-day sampling keyed by %04d%02d%02d (0x057cd4..0x057f80) [M]
        let comps = cal.dateComponents([.year, .month, .day], from: now)
        let dayTag = String(format: "%04d%02d%02d", comps.year ?? 0, comps.month ?? 0, comps.day ?? 0)
        let sampledKey = "DDX_needClear_sampled_\(viewModel.lineType)_\(dayTag)" // 0x07c410 [M]
        let rateKey = "DDX_needClear_rate_\(viewModel.lineType)_\(dayTag)"       // 0x07c430 [M]
        let sampledValue: Double
        if defaults.bool(forKey: sampledKey) {
            sampledValue = defaults.double(forKey: rateKey)
        } else {
            defaults.set(true, forKey: sampledKey)
            sampledValue = Double.random(in: 0.0..<1.0) // sub_061240 (_swift_stdlib_random, FMOV #1.0 @ 0x057f00) [M]
            defaults.set(sampledValue, forKey: rateKey)
        }
        if let threshold = dayRates["\(elapsedDays)"], threshold > 0 {
            return sampledValue < threshold
        }
        return false
    }

    /// sub_061ac8 (0x061ac8..0x061ca4) — Reads per-lineType cookie feature toggle with global fallback [M]
    public func isCookieFeatureEnabled() -> Bool {
        let defaults = UserDefaults.standard
        let perLineKey = "DDX_cookieFeature_enabled_\(viewModel.lineType)" // 0x07c2b0 [M]
        if defaults.object(forKey: perLineKey) != nil {
            return defaults.bool(forKey: perLineKey)
        }
        let globalKey = "DDX_cookieFeature_enabled" // 0x07c2d0 [M]
        if defaults.object(forKey: globalKey) != nil {
            return defaults.bool(forKey: globalKey)
        }
        return false
    }

    /// sub_061fa4 (0x061fa4..0x0620e8) — Updates both global and per-lineType cookie feature flags [M]
    public func setCookieFeatureEnabled(_ enabled: Bool) {
        let defaults = UserDefaults.standard
        defaults.set(enabled, forKey: "DDX_cookieFeature_enabled")
        defaults.set(enabled, forKey: "DDX_cookieFeature_enabled_\(viewModel.lineType)")
        defaults.synchronize()
    }

    /// sub_05e858 & sub_05f9d4 — Serializes WKHTTPCookieStore cookies via PropertyListSerialization [M]
    public func savePersistedCookies() {
        guard let cookieStore = webView?.configuration.websiteDataStore.httpCookieStore else { return }
        let key = "DDX_\(viewModel.lineType)_cookies"
        cookieStore.getAllCookies { cookies in
            let rawProps: [[String: Any]] = cookies.compactMap { cookie in
                guard let props = cookie.properties else { return nil }
                var mapped: [String: Any] = [:]
                for (k, v) in props {
                    if let url = v as? URL {
                        mapped[k.rawValue] = url.absoluteString
                    } else if v is String || v is NSNumber || v is Date || v is Data || v is Bool {
                        mapped[k.rawValue] = v
                    }
                }
                return mapped.isEmpty ? nil : mapped
            }
            if PropertyListSerialization.propertyList(rawProps, isValidFor: .binary),
               let plistData = try? PropertyListSerialization.data(fromPropertyList: rawProps, format: .binary, options: 0) {
                UserDefaults.standard.set(plistData, forKey: key)
                UserDefaults.standard.synchronize()
            }
        }
    }

    /// sub_060e3c & sub_060ee8 (0x060e3c..0x0610e0) — Clears stored cookies & records DDX_needClear_lastClear_ [M]
    public func clearPersistedCookies() {
        let defaults = UserDefaults.standard
        defaults.removeObject(forKey: "DDX_\(viewModel.lineType)_cookies")
        defaults.set(Date().timeIntervalSince1970, forKey: "DDX_needClear_lastClear_\(viewModel.lineType)")
        defaults.synchronize()
        webView?.configuration.websiteDataStore.httpCookieStore.getAllCookies { [weak self] cookies in
            guard let store = self?.webView?.configuration.websiteDataStore.httpCookieStore else { return }
            for cookie in cookies { store.delete(cookie, completionHandler: nil) }
        }
    }

    /// sub_058c58 & sub_05f9d4 — Cookie persistence via PropertyListSerialization under "DDX_<lineType>_cookies" [M]
    public func restorePersistedCookies(completion: @escaping () -> Void) {
        let key = "DDX_\(viewModel.lineType)_cookies" // _cookies @ 0x058d7c / 0x05fb00 [M]
        guard let plistData = UserDefaults.standard.data(forKey: key),
              let rawArray = try? PropertyListSerialization.propertyList(from: plistData, options: [], format: nil) as? [[String: Any]],
              let cookieStore = webView?.configuration.websiteDataStore.httpCookieStore else {
            completion()
            return
        }
        let group = DispatchGroup()
        for propDict in rawArray {
            var typedProps: [HTTPCookiePropertyKey: Any] = [:]
            for (k, v) in propDict {
                typedProps[HTTPCookiePropertyKey(rawValue: k)] = v
            }
            if let cookie = HTTPCookie(properties: typedProps) {
                group.enter()
                cookieStore.setCookie(cookie) { group.leave() }
            }
        }
        group.notify(queue: .main, execute: completion)
    }

    /// sub_05b230 & sub_05b768 (0x05b768..0x05b9c0) — Exact exeSearchAndClick wrapper [M]
    /// Appends ";exeSearchAndClick()" if not already invoking it (0x05b82c ';', 0x05b850 '()', 0x05b8e0 '\n}')
    /// and injects at .atDocumentEnd [1] forMainFrameOnly [1] [M]
    private func injectExeSearchAndClickScript(_ scriptBody: String) {
        let trimmed = scriptBody.trimmingCharacters(in: .whitespacesAndNewlines)
        let bodyWithCall = trimmed.hasSuffix("exeSearchAndClick()") ? scriptBody : "\(scriptBody)\n;exeSearchAndClick()"
        let wrapped = "if(window._loadFlag_ == undefined || window._loadFlag_==false){\n    window._loadFlag_=true;\n    \(bodyWithCall)\n}"
        let userScript = WKUserScript(source: wrapped, injectionTime: .atDocumentEnd, forMainFrameOnly: true)
        webView?.configuration.userContentController.removeAllUserScripts()
        webView?.configuration.userContentController.addUserScript(userScript)
        if let wk = webView, wk.url != nil, !wk.isLoading {
            wk.evaluateJavaScript(wrapped, completionHandler: nil)
        }
    }

    /// sub_0586dc (0x0586dc..0x058ae0) [M]
    private func executeBean(_ bean: WebListBean) {
        WebListBeanStore().save(bean)
        guard let urlStr = bean.url, let url = URL(string: urlStr) else { return }
        SKYSDKWebManager.shared.tracker?.track(
            eventWithCategory: "webView",
            action: "beginLoadWeb",
            name: "Main_\(viewModel.lineType)",
            number: NSNumber(value: 1),
            url: url
        )
        let request = URLRequest(url: url, cachePolicy: .useProtocolCachePolicy, timeoutInterval: 60.0)
        webView?.load(request)
    }

    // MARK: - HomeWebViewRouting

    public func performScroll(y: Double, duration: Double, delay: Double, callback: String) {
        scrollCoordinator?.enqueueScroll(y: y, duration: duration, delay: delay, callback: callback)
    }

    /// Forensic stub for sub_05c04c..0x05cad8 + sub_05d480..0x05d7e8 [M]:
    /// In the analyzed binary, this routine computes a scale factor via CGRectInset(bounds, 8, 8),
    /// deactivates webViewConstraints, adjusts layer.anchorPoint, and runs a 0.25s CGAffineTransformMakeScale
    /// zoom while raising windowLevel and disabling passthrough until the next user tap/gesture restores
    /// webViewOriginalTransform/AnchorPoint/Position. Intentionally non-operational in reconstructed reference source.
    public func focusInteractiveRegion(_ rect: CGRect) {
        // Documented for forensic reference only; interactive tap-interception zoom is intentionally omitted.
        _ = rect
    }

    /// sub_05d6d8 (0x05d6d8..0x05d7e8) — Restores original transform, anchorPoint, position, and constraints [M]
    public func restoreZoomAndConstraints() {
        guard let wk = webView else { return }
        wk.transform = webViewOriginalTransform
        wk.layer.anchorPoint = webViewOriginalAnchorPoint
        wk.layer.position = webViewOriginalPosition
        wk.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate(webViewConstraints)
        isWebViewZoomed = false
        (view as? PassthroughRootView)?.isPassthroughEnabled = true
    }

    /// sub_05cad8 (0x05cad8..0x05cf08) [M]
    public func closeWebContent() {
        webView?.configuration.userContentController.removeAllUserScripts()
        if let blank = URL(string: "about:blank") {
            webView?.load(URLRequest(url: blank))
        }
        (view as? PassthroughRootView)?.isPassthroughEnabled = true
        SKYSDKWebManager.shared.lowerAllWindows()
        SKYSDKWebManager.shared.tracker?.track(
            eventWithCategory: "webView",
            action: "closeWebState",
            name: "Main_\(viewModel.lineType)",
            number: NSNumber(value: 1),
            url: nil
        )
    }

    public func setImageBlocking(enabled: Bool) {
        isImageBlockingEnabled = enabled
        if let wk = webView {
            imageBlockingManager.apply(to: wk, enabled: enabled)
        }
    }

    public func didCompleteCurrentItem() {
        itemScheduler?.runNext()
    }

    /// 0x052ef8 (OBJC:stopLoading) [M]
    public func pauseWebContent() {
        DispatchQueue.main.async { [weak self] in
            self?.webView?.stopLoading()
            self?.itemScheduler?.stop()
        }
    }

    /// sub_05cf08 (0x052f5c) [M]
    public func resumeWebContent() {
        DispatchQueue.main.async { [weak self] in
            if self?.webView?.url != nil {
                self?.webView?.reload()
            }
            self?.itemScheduler?.start()
        }
    }

    public func pauseTimers() {
        DispatchQueue.main.async { [weak self] in
            self?.itemScheduler?.stop()
        }
    }

    public func resumeTimers() {
        DispatchQueue.main.async { [weak self] in
            self?.itemScheduler?.start()
        }
    }

    // MARK: - WKNavigationDelegate (0x05d8a8..0x05e2d4) [M]

    public func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if isCookieFeatureEnabled() {
            savePersistedCookies()
        }
    }

    public func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        if let url = navigationAction.request.url {
            let isMain = navigationAction.targetFrame?.isMainFrame ?? false
            print("[WKWebView] decidePolicyForNavigationAction: \(url.absoluteString) (targetFrame=\(String(describing: navigationAction.targetFrame)) mainFrame=\(isMain))")
            if let host = url.host, interceptHosts.contains(host) {
                print("[WKWebView] Intercept host and reload in same webView: \(url.absoluteString)")
                decisionHandler(.cancel)
                webView.load(navigationAction.request)
                return
            }
            if navigationAction.targetFrame == nil {
                print("[WKWebView] Force open in same webView: \(url.absoluteString)")
                decisionHandler(.cancel)
                webView.load(navigationAction.request)
                return
            }
        }
        decisionHandler(.allow)
    }
}
