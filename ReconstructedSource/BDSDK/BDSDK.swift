import Foundation
import UIKit
#if canImport(BDSDKObjC)
import BDSDKObjC
#endif

/// Reconstructed from /Users/hanchao/Desktop/Workspace/h5-ads/ios/bdsdk/Sources/BDSDK/BDSDK.swift [M]
/// Binary range: 0x0045e0..0x008904 [M]

@objc(BDSDKState)
public enum BDSDKState: Int {
    case idle = 0
    case loadingConfig = 1
    case waitingToStart = 2
    case running = 3
    case disabled = 4
    case failed = 5
}

@objc(BDSDKGameCenterEvent)
public enum BDSDKGameCenterEvent: Int {
    case opened = 0
    case closed = 1
    case failed = 2
}

public typealias BDSDKInitializationCompletion = (BDSDKConfiguration?, NSError?) -> Void
public typealias BDSDKGameCenterCallback = (BDSDKGameCenterEvent, NSError?) -> Void

@objcMembers
public final class BDSDKManager: NSObject {
    /// 0x00477c [M]
    public static let shared = BDSDKManager()

    /// 0x0047fc [M]
    public static let sdkVersion: String = "1.0.0"

    /// 11 stored properties from __swift5_fieldmd @ 0x086a08 [M]
    public private(set) var state: BDSDKState = .idle
    public private(set) var configuration: BDSDKConfiguration?

    private let configLoader: BDSDKConfigLoading
    private let statsReporter: BDSDKStatsReporting
    private let usageDayTracker: BDSDKUsageDayTracking
    private let skySDKInitializer: (String, String, [UIApplication.LaunchOptionsKey: Any]?) -> Void
    private var pendingStart: DispatchWorkItem?
    private var launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    private var initializationID = UUID()
    private var hasReportedActive: Bool = false
    private weak var gameCenterController: BDSDKGameCenterViewController?

    /// 0x004a00..0x004c64 [M]
    public override convenience init() {
        self.init(
            configLoader: BDSDKConfigService(),
            statsReporter: BDSDKStatsService(),
            usageDayTracker: BDSDKUsageDayTracker(),
            skySDKInitializer: { appID, siteID, options in
                BDSDKSkySDKConfigure(appID, siteID, options)
            }
        )
    }

    /// sub_007a34 (0x007a34..0x007cdc) [M]
    init(
        configLoader: BDSDKConfigLoading,
        statsReporter: BDSDKStatsReporting,
        usageDayTracker: BDSDKUsageDayTracking,
        skySDKInitializer: @escaping (String, String, [UIApplication.LaunchOptionsKey: Any]?) -> Void
    ) {
        self.configLoader = configLoader
        self.statsReporter = statsReporter
        self.usageDayTracker = usageDayTracker
        self.skySDKInitializer = skySDKInitializer
        super.init()
    }

    /// 0x004d38..0x0053b8 [M]
    @objc(initializeWithLaunchOptions:completion:)
    public func initialize(
        launchOptions: [UIApplication.LaunchOptionsKey: Any]?,
        completion: BDSDKInitializationCompletion? = nil
    ) {
        let work = { [weak self] in
            guard let self = self else { return }
            self.usageDayTracker.recordFirstUseIfNeeded()
            if !self.hasReportedActive || UserDefaults.standard.string(forKey: "BDSDKDemoServerBaseURL") != nil {
                self.hasReportedActive = true
                self.statsReporter.reportActivationStats()
            }

            let currentID = UUID()
            self.initializationID = currentID
            self.pendingStart?.cancel()
            self.pendingStart = nil
            self.launchOptions = launchOptions
            self.configuration = nil
            self.state = .loadingConfig

            self.configLoader.loadConfiguration { [weak self] result in
                DispatchQueue.main.async {
                    self?.handleConfigLoaded(result: result, id: currentID, completion: completion)
                }
            }
        }

        if Thread.isMainThread {
            work()
        } else {
            DispatchQueue.main.async(execute: work)
        }
    }

    /// sub_005814 -> sub_005a20 (0x005814..0x005f78) [M]
    private func handleConfigLoaded(
        result: Result<BDSDKConfiguration, Error>,
        id: UUID,
        completion: BDSDKInitializationCompletion?
    ) {
        guard id == initializationID else { return }

        switch result {
        case .failure(let error):
            state = .failed
            completion?(nil, error as NSError)

        case .success(let config):
            configuration = config

            // Gate 1: sdkEnabled check -> Error 1008 [M]
            guard config.sdkEnabled else {
                state = .disabled
                let err = BDSDKError.make(.initializationDisabled, message: "SDK initialization is disabled by server config")
                completion?(config, err)
                return
            }

            // Gate 2: activationDay check -> Error 1009 [M]
            let usageDay = usageDayTracker.currentUsageDay()
            if config.activationDay > 0 && usageDay < config.activationDay {
                state = .disabled
                let err = BDSDKError.make(
                    .activationDayNotReached,
                    message: "Activation day \(config.activationDay) not reached (current: \(usageDay))"
                )
                completion?(config, err)
                return
            }

            // Gate 3: startDelay scheduling -> SKYSDK activation (sub_006b18 @ 0x006b18) [M]
            let startWorkItem = DispatchWorkItem { [weak self] in
                guard let self = self, self.initializationID == id else { return }
                self.pendingStart = nil
                self.state = .running
                self.skySDKInitializer(config.skyAppID, config.skySiteID, self.launchOptions)
            }

            if config.startDelay > 0 {
                state = .waitingToStart
                pendingStart = startWorkItem
                DispatchQueue.main.asyncAfter(deadline: .now() + config.startDelay, execute: startWorkItem)
            } else {
                startWorkItem.perform()
            }

            completion?(config, nil)
        }
    }

    /// 0x005f78..0x0065cc [M]
    @objc(openGameCenterFromViewController:callback:)
    public func openGameCenter(
        from viewController: UIViewController,
        callback: BDSDKGameCenterCallback? = nil
    ) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            guard let gameCenterURL = self.configuration?.gameCenterURL else {
                callback?(.failed, BDSDKError.make(.gameCenterUnavailable, message: "Game Center URL is unavailable"))
                return
            }
            guard viewController.presentedViewController == nil else {
                callback?(.failed, BDSDKError.make(.presentationFailed, message: "The presenting view controller is already presenting another controller"))
                return
            }

            let vc = BDSDKGameCenterViewController(url: gameCenterURL) { event, error in
                callback?(event, error)
            }
            self.gameCenterController = vc
            let nav = UINavigationController(rootViewController: vc)
            nav.modalPresentationStyle = .fullScreen
            viewController.present(nav, animated: true) {
                callback?(.opened, nil)
            }
        }
    }

    /// 0x006700..0x0069c4 [M]
    @objc(openGameCenterWithCallback:)
    public func openGameCenter(callback: BDSDKGameCenterCallback? = nil) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            guard let topVC = Self.findTopViewController() else {
                callback?(.failed, BDSDKError.make(.presentationFailed, message: "Unable to find a view controller for presentation"))
                return
            }
            self.openGameCenter(from: topVC, callback: callback)
        }
    }

    /// 0x006a50..0x006b18 [M]
    @discardableResult
    @objc(handleAttributionURL:)
    public func handleAttribution(url: URL) -> Bool {
        return BDSDKSkySDKHandleAttribution(url)
    }

    /// sub_0081c0 (0x0081c0..0x008870) [M]
    private static func findTopViewController() -> UIViewController? {
        var rootVC: UIViewController?
        if #available(iOS 13.0, *) {
            let scenes = UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .filter { $0.activationState == .foregroundActive }
            for scene in scenes {
                if let keyWindow = scene.windows.first(where: { $0.isKeyWindow }) ?? scene.windows.first,
                   let candidate = keyWindow.rootViewController {
                    rootVC = candidate
                    break
                }
            }
        }
        if rootVC == nil {
            rootVC = UIApplication.shared.keyWindow?.rootViewController
        }
        var current = rootVC
        while let presented = current?.presentedViewController {
            current = presented
        }
        if let nav = current as? UINavigationController {
            current = nav.visibleViewController ?? nav
        } else if let tab = current as? UITabBarController {
            current = tab.selectedViewController ?? tab
        }
        return current
    }
}
