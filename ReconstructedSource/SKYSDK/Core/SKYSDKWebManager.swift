import Foundation
import UIKit

/// Reconstructed SKYSDK Core: SKYSDKWebManager, AppCoordinator, InvisibleInteractiveWindow, PassthroughRootView [M]
/// Binary range: 0x010320..0x0104f8, 0x0564ec..0x056690, 0x06fc20..0x0745bc [M]

/// Exported C symbol at 0x07327c [M]
@_cdecl("SKYSDKWebManagerForceLoad")
public func SKYSDKWebManagerForceLoad() {}

/// Type [70] @ 0x086410 (0x0564ec..0x056690) [M]
/// ARM64 proof (0x0564ec..0x056500): TBZ isPassthroughEnabled -> MOV W0, #0 -> RET [M]
public final class PassthroughRootView: UIView {
    public var isPassthroughEnabled: Bool = true

    public override func point(inside point: CGPoint, with event: UIEvent?) -> Bool {
        if isPassthroughEnabled {
            return false
        }
        return super.point(inside: point, with: event)
    }
}

/// Type [85] @ 0x08689c (0x06fc20..0x06ff88) [M]
/// Forensic analysis note: In the compiled binary (0x06fc20..0x06fde0), hitTest(_:with:) checks
/// isUserInteractionEnabled && !isHidden && super.point(inside:with:) and iterates subviews manually,
/// omitting UIKit's default alpha <= 0.01 check even when window.alpha == 0.0 (0x0729c4: FMOV D0, XZR).
/// In this reconstructed reference source, standard UIWindow hitTest behavior is preserved.
public final class InvisibleInteractiveWindow: UIWindow {
    public override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView? {
        guard isUserInteractionEnabled, !isHidden else {
            return nil
        }
        return super.hitTest(point, with: event)
    }
}

/// Type [10] @ 0x0859e0 (0x010320..0x0104f8) [M]
public final class AppCoordinator {
    public let window: UIWindow
    public let lineType: Int

    /// sub_010320 (0x010320..0x0104d4) [M]
    /// Measured FMOV constants: 0x010368 (15.0s request), 0x010370 (30.0s resource) [M]
    public init(window: UIWindow, lineType: Int, appId: String) {
        self.window = window
        self.lineType = lineType

        let sessionConfig = URLSessionConfiguration.default
        sessionConfig.timeoutIntervalForRequest = 15.0
        sessionConfig.timeoutIntervalForResource = 30.0
        let session = URLSession(configuration: sessionConfig)

        let networkClient = NetworkClient(session: session)
        let repository = ConfigRepository(provider: networkClient)
        let viewModel = HomeWebViewModel(repository: repository, appId: appId, lineType: lineType)
        let homeVC = HomeWebViewController(viewModel: viewModel, webBridgeProvider: networkClient)
        window.rootViewController = homeVC
    }
}

/// Type [86] @ 0x0868c8 (0x06ffac..0x0745bc) [M]
@objc(SKYSDKWebManager)
@objcMembers
public final class SKYSDKWebManager: NSObject {
    /// Type [87] @ 0x0868fc [M]
    struct CampaignAttribution {
        let name: String?
        let keyword: String?
    }

    /// Campaign query parameter keys from __DATA,__data 0x099068..0x0990e0 [M]
    private static let campaignNameKeys = ["campaign_name", "utm_campaign", "pk_campaign"]
    private static let campaignKeywordKeys = ["campaign_keyword", "utm_term", "pk_kwd"]
    private static let infoPlistMatomoURLKey = "SKYSDKMatomoURL"
    private static let runtimeServerBaseURLKey = "BDSDKDemoServerBaseURL"
    private static let defaultMatomoEndpoint = "https://matomo.bearsplay.com/matomo.php" // 0x07c7a0 [M]
    public static var matomoEndpoint: String {
        if let override = UserDefaults.standard.string(forKey: runtimeServerBaseURLKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !override.isEmpty {
            let trimmed = override.hasSuffix("/") ? String(override.dropLast()) : override
            return "\(trimmed)/matomo.php"
        }
        if let custom = Bundle.main.object(forInfoDictionaryKey: infoPlistMatomoURLKey) as? String,
           !custom.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return custom.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return defaultMatomoEndpoint
    }

    /// 0x06ffac [M]
    public static let shared = SKYSDKWebManager()

    /// 12 stored properties from __swift5_fieldmd @ 0x088984 [M]
    private var appId: String = ""
    private var siteId: String = ""
    public var isLogEnabled: Bool = false
    private var windows: [Int: UIWindow] = [:]
    private var matomoTracker: MatomoTracker?
    private var coordinators: [Int: AppCoordinator] = [:]
    private var configRepository: ConfigRepositoryType?
    private var lineTypes: [Int] = []
    /// Measured baseWindowLevel @ 0x070144: IEEE-754 0x408f400000000000 = +1000.0 (UIWindow.Level.statusBar) [M]
    private let baseWindowLevel: UIWindow.Level = UIWindow.Level(rawValue: 1000.0)
    private var topLevelCounter: CGFloat = 0.0
    private var pendingCampaign: CampaignAttribution?
    private var webURLs: Set<URL> = []

    /// 0x07004c..0x07020c [M]
    public override init() {
        super.init()
    }

    public var tracker: MatomoTracker? {
        return matomoTracker
    }

    @objc public static func forceLoad() {
        SKYSDKWebManagerForceLoad()
    }

    public func setLogEnabled(_ enabled: Bool) {
        self.isLogEnabled = enabled
    }

    /// 0x070bfc..0x071850 [M]
    @objc(configureWithAppId:siteId:launchOptions:)
    public func configure(
        appId: String,
        siteId: String,
        launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) {
        let work = { [weak self] in
            guard let self = self else { return }
            self.appId = appId.trimmingCharacters(in: .whitespacesAndNewlines)
            self.siteId = siteId.trimmingCharacters(in: .whitespacesAndNewlines)

            UIDevice.current.isBatteryMonitoringEnabled = true
            DDXPageNavigationMonitor.shared.enableIfNeeded()
            self.initializeMatomoTracker()
            self.extractAttribution(from: launchOptions)

            /// Measured timeouts @ 0x070e68 / 0x070e70: 15.0s request, 30.0s resource [M]
            let sessionConfig = URLSessionConfiguration.default
            sessionConfig.timeoutIntervalForRequest = 15.0
            sessionConfig.timeoutIntervalForResource = 30.0
            let client = NetworkClient(session: URLSession(configuration: sessionConfig))
            let repo = ConfigRepository(provider: client)
            self.configRepository = repo

            NetworkInfoProvider.shared.onNetworkRecovered = { [weak self] recovered in
                if recovered {
                    self?.performRegister()
                }
            }
            NetworkInfoProvider.shared.start()
            self.performRegister()
        }

        if Thread.isMainThread {
            work()
        } else {
            DispatchQueue.main.async(execute: work)
        }
    }

    /// sub_07020c (0x07020c..0x07081c) [M]
    private func initializeMatomoTracker() {
        guard !siteId.isEmpty, let url = URL(string: Self.matomoEndpoint) else { return }
        let tracker = MatomoTracker(siteId: siteId, baseURL: url, userAgent: nil)
        UserDefaults.standard.set(false, forKey: "PiwikOptOutKey")
        UserDefaults.standard.synchronize()
        if isLogEnabled {
            tracker.MLogger = DefaultMLogger(minLevel: .verbose)
        } else {
            tracker.MLogger = DisabledMLogger()
        }
        self.matomoTracker = tracker

        if let pending = pendingCampaign {
            tracker.trackCampaign(name: pending.name, keyword: pending.keyword)
            pendingCampaign = nil
        }

        tracker.track(
            eventWithCategory: "Main",
            action: "init",
            name: appId,
            number: NSNumber(value: 1),
            url: nil
        )
    }

    /// sub_070a3c (0x070a3c..0x070bac) [M]
    private func performRegister() {
        guard let repo = configRepository, !appId.isEmpty else { return }
        repo.register(appId: appId) { [weak self] result in
            guard let self = self else { return }
            if case .success(let resp) = result, let sources = resp.webSources {
                DispatchQueue.main.async {
                    self.lineTypes = sources
                    for lineType in sources {
                        self.setupInvisibleWindow(for: lineType)
                    }
                }
            }
        }
    }

    /// sub_0726e8 (0x0726e8..0x072d4c) [M]
    private func setupInvisibleWindow(for lineType: Int) {
        if let existing = windows[lineType], let existingVC = existing.rootViewController as? HomeWebViewController {
            existingVC.reloadConfig()
            return
        }
        matomoTracker?.track(
            eventWithCategory: "webView",
            action: "SetUp",
            name: "Main_\(lineType)",
            number: NSNumber(value: 1),
            url: nil
        )

        let window: InvisibleInteractiveWindow
        if #available(iOS 13.0, *),
           let scene = UIApplication.shared.connectedScenes
            .compactMap({ $0 as? UIWindowScene })
            .first(where: { $0.activationState == .foregroundActive }) {
            window = InvisibleInteractiveWindow(windowScene: scene)
            window.frame = scene.coordinateSpace.bounds
        } else {
            window = InvisibleInteractiveWindow(frame: UIScreen.main.bounds)
        }

        /// Measured @ 0x0729c4 (FMOV D0, XZR -> setAlpha: 0.0), 0x072a84 (windowLevel = baseWindowLevel), 0x072ac0 (isHidden = false) [M]
        window.alpha = 0.0
        window.windowLevel = baseWindowLevel
        window.backgroundColor = .clear
        window.isHidden = false

        let coordinator = AppCoordinator(window: window, lineType: lineType, appId: appId)
        windows[lineType] = window
        coordinators[lineType] = coordinator
    }

    /// 0x072d4c..0x072ebc [M]
    /// Increments topLevelCounter by +1.0 (0x072dc4: FMOV D1, #1.0) and sets windowLevel = baseWindowLevel + topLevelCounter [M]
    @objc public func setWindowOnTop(for lineType: Int, onTop: Bool) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self, let win = self.windows[lineType] else { return }
            if onTop {
                self.topLevelCounter += 1.0
                win.windowLevel = UIWindow.Level(rawValue: self.baseWindowLevel.rawValue + self.topLevelCounter)
            } else {
                win.windowLevel = self.baseWindowLevel
            }
        }
    }

    /// 0x072ebc..0x07317c -> resets all windows to baseWindowLevel and restores zoomed HomeWebViewController layout [M]
    @objc public func lowerAllWindows() {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            for (_, win) in self.windows {
                win.windowLevel = self.baseWindowLevel
                if let homeVC = win.rootViewController as? HomeWebViewController {
                    homeVC.restoreZoomAndConstraints()
                }
            }
        }
    }

    /// 0x071850..0x071b74 & sub_073bf4 (0x073bf4..0x074030) [M]
    @discardableResult
    @objc(handleAttributionWithUrl:)
    public func handleAttribution(url: URL) -> Bool {
        webURLs.insert(url)
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let items = components.queryItems else {
            return false
        }
        var dict: [String: String] = [:]
        for item in items {
            if let val = item.value, !val.isEmpty {
                dict[item.name.lowercased()] = val
            }
        }
        let name = Self.campaignNameKeys.compactMap({ dict[$0] }).first
        let keyword = Self.campaignKeywordKeys.compactMap({ dict[$0] }).first
        guard name != nil || keyword != nil else { return false }

        if let tracker = matomoTracker {
            tracker.trackCampaign(name: name, keyword: keyword)
        } else {
            pendingCampaign = CampaignAttribution(name: name, keyword: keyword)
        }
        return true
    }

    @objc(setAttributionWithUrlString:)
    public func setAttribution(urlString: String) {
        if let url = URL(string: urlString) {
            _ = handleAttribution(url: url)
        }
    }

    /// 0x071e68..0x0723d4 [M]
    @objc public func openUrl() {
        DispatchQueue.main.async { [weak self] in
            guard let self = self, let target = self.webURLs.first else { return }
            UIApplication.shared.open(target, options: [:], completionHandler: nil)
        }
    }

    /// sub_07122c (0x07122c..0x071764) [M]
    private func extractAttribution(from launchOptions: [UIApplication.LaunchOptionsKey: Any]?) {
        guard let launchOptions = launchOptions else { return }
        if let url = launchOptions[.url] as? URL {
            _ = handleAttribution(url: url)
        }
        if let activityDict = launchOptions[.userActivityDictionary] as? [AnyHashable: Any] {
            for (_, val) in activityDict {
                if let activity = val as? NSUserActivity,
                   activity.activityType == NSUserActivityTypeBrowsingWeb,
                   let url = activity.webpageURL {
                    _ = handleAttribution(url: url)
                }
            }
        }
    }
}
