import Foundation
import UIKit

/// Reconstructed SKYSDK Embedded MatomoTracker Subsystem [M]
/// Original source path in binary (__cstring 0x07b970):
/// /var/folders/kr/986771716bl78sk13485z1y00000gn/T/WebAdAss-1.1.0-ios15-eujq7u8_/source/WebAdAss/MatomoTracker/MatomoTracker.swift [M]
/// Binary range: 0x010c00..0x02f800 [M]

@objc public enum LogLevel: Int {
    case verbose = 10
    case debug = 20
    case info = 30
    case warning = 40
    case error = 50
}

@objc public protocol MLogger {
    func log(_ message: @autoclosure () -> String, with level: LogLevel, file: String, function: String, line: Int)
}

@objcMembers
public final class DisabledMLogger: NSObject, MLogger {
    public func log(_ message: @autoclosure () -> String, with level: LogLevel, file: String, function: String, line: Int) {}
}

@objcMembers
public final class DefaultMLogger: NSObject, MLogger {
    private let dispatchQueue = DispatchQueue(label: "MatomoTracker.DefaultMLogger")
    private let minLevel: LogLevel

    public init(minLevel: LogLevel = .warning) {
        self.minLevel = minLevel
        super.init()
    }

    public func log(_ message: @autoclosure () -> String, with level: LogLevel, file: String, function: String, line: Int) {
        guard level.rawValue >= minLevel.rawValue else { return }
        let msg = message()
        dispatchQueue.async {
            print("[Matomo] \(msg)")
        }
    }
}

public struct CustomDimension: Codable {
    public let index: Int
    public let value: String

    public init(index: Int, value: String) {
        self.index = index
        self.value = value
    }
}

public struct CustomVariable: Codable {
    public let index: UInt
    public let name: String
    public let value: String

    public init(index: UInt, name: String, value: String) {
        self.index = index
        self.name = name
        self.value = value
    }
}

public struct OrderItem: Codable {
    public let sku: String
    public let name: String
    public let category: String
    public let price: Float
    public let quantity: Int
}

public struct Application {
    public let bundleDisplayName: String?
    public let bundleName: String?
    public let bundleIdentifier: String?
    public let bundleVersion: String?
    public let bundleShortVersion: String?

    public static func makeCurrentApplication() -> Application {
        let info = Bundle.main.infoDictionary
        return Application(
            bundleDisplayName: info?["CFBundleDisplayName"] as? String,
            bundleName: info?["CFBundleName"] as? String,
            bundleIdentifier: Bundle.main.bundleIdentifier,
            bundleVersion: info?["CFBundleVersion"] as? String,
            bundleShortVersion: info?["CFBundleShortVersionString"] as? String
        )
    }
}

@objcMembers
public final class Device: NSObject {
    public let platform: String
    public let operatingSystem: String
    public let osVersion: String
    public let screenSize: CGSize
    public let nativeScreenSize: CGSize
    public let darwinVersion: String?

    public init(
        platform: String,
        operatingSystem: String,
        osVersion: String,
        screenSize: CGSize,
        nativeScreenSize: CGSize,
        darwinVersion: String?
    ) {
        self.platform = platform
        self.operatingSystem = operatingSystem
        self.osVersion = osVersion
        self.screenSize = screenSize
        self.nativeScreenSize = nativeScreenSize
        self.darwinVersion = darwinVersion
        super.init()
    }

    public static func makeCurrentDevice() -> Device {
        return Device(
            platform: currentHardwareModel(),
            operatingSystem: "iOS",
            osVersion: UIDevice.current.systemVersion,
            screenSize: UIScreen.main.bounds.size,
            nativeScreenSize: UIScreen.main.nativeBounds.size,
            darwinVersion: nil
        )
    }

    /// Reads sysctl("hw.machine") (__cstring 0x07b842) [M]
    public static func currentHardwareModel() -> String {
        var size: size_t = 0
        sysctlbyname("hw.machine", nil, &size, nil, 0)
        var machine = [CChar](repeating: 0, count: max(1, size))
        sysctlbyname("hw.machine", &machine, &size, nil, 0)
        return String(cString: machine)
    }
}

public struct Visitor: Codable {
    public let id: String
    public let forcedId: String?
    public var userId: String?
}

public struct Session: Codable {
    public let sessionsCount: Int
    public let lastVisit: Date
    public let firstVisit: Date
}

/// Type [24] @ 0x085bf0 (38 fields in __swift5_fieldmd @ 0x086ec4) [M]
public struct Event: Codable {
    public let uuid: UUID
    public let siteId: String
    public let visitor: Visitor
    public let session: Session
    public let isCustomAction: Bool
    public let date: Date
    public let url: URL?
    public let actionName: [String]
    public let language: String
    public let isNewSession: Bool
    public let referer: URL?
    public var screenResolution: CGSize
    public let customVariables: [CustomVariable]
    public let eventCategory: String?
    public let eventAction: String?
    public let eventName: String?
    public let eventValue: Float?
    public let campaignName: String?
    public let campaignKeyword: String?
    public let searchQuery: String?
    public let searchCategory: String?
    public let searchResultsCount: Int?
    public let dimensions: [CustomDimension]
    public let customTrackingParameters: [String: String]
    public let contentName: String?
    public let contentPiece: String?
    public let contentTarget: String?
    public let contentInteraction: String?
    public let goalId: Int?
    public let revenue: Float?
    public let orderId: String?
    public let orderItems: [OrderItem]
    public let orderRevenue: Float?
    public let orderSubTotal: Float?
    public let orderTax: Float?
    public let orderShippingCost: Float?
    public let orderDiscount: Float?
    public let orderLastDate: Date?
}

public protocol Queue {
    var eventCount: Int { get }
    func enqueue(events: [Event], completion: (() -> Void)?)
    func first(limit: Int, completion: @escaping ([Event]) -> Void)
    func remove(events: [Event], completion: @escaping () -> Void)
}

@objcMembers
public final class MemoryQueue: NSObject, Queue {
    private var items: [Event] = []
    public var eventCount: Int { items.count }

    public func enqueue(events: [Event], completion: (() -> Void)?) {
        items.append(contentsOf: events)
        completion?()
    }

    public func first(limit: Int, completion: @escaping ([Event]) -> Void) {
        completion(Array(items.prefix(limit)))
    }

    public func remove(events: [Event], completion: @escaping () -> Void) {
        let ids = Set(events.map { $0.uuid })
        items.removeAll { ids.contains($0.uuid) }
        completion()
    }
}

public protocol Dispatcher {
    var baseURL: URL { get }
    var userAgent: String? { get }
    func send(events: [Event], success: @escaping () -> Void, failure: @escaping (Error) -> Void)
}

public final class URLSessionDispatcher: Dispatcher {
    public let baseURL: URL
    public let userAgent: String?
    private let timeout: TimeInterval
    private let session: URLSession

    public init(baseURL: URL, userAgent: String? = "MatomoTrackerSDK/7.8.0", timeout: TimeInterval = 5.0, session: URLSession = .shared) {
        self.baseURL = baseURL
        self.userAgent = userAgent
        self.timeout = timeout
        self.session = session
    }

    /// 0x02e108..0x02e404 [M]
    public func send(events: [Event], success: @escaping () -> Void, failure: @escaping (Error) -> Void) {
        var req = URLRequest(url: baseURL, cachePolicy: .reloadIgnoringCacheData, timeoutInterval: timeout)
        req.httpMethod = "POST"
        req.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
        if let ua = userAgent {
            req.setValue(ua, forHTTPHeaderField: "User-Agent")
        }
        let requests = events.map { ev -> String in
            var parts = ["?idsite=\(ev.siteId)", "rec=1", "_id=\(ev.visitor.id)"]
            if let cat = ev.eventCategory { parts.append("e_c=\(cat)") }
            if let act = ev.eventAction { parts.append("e_a=\(act)") }
            if let nam = ev.eventName { parts.append("e_n=\(nam)") }
            if let camp = ev.campaignName { parts.append("_rcn=\(camp)") }
            if let kwd = ev.campaignKeyword { parts.append("_rck=\(kwd)") }
            return parts.joined(separator: "&")
        }
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["requests": requests], options: [])
        session.dataTask(with: req) { _, _, error in
            if let error = error { failure(error) } else { success() }
        }.resume()
    }
}

/// Type [27] @ 0x085c78 (0x01d72c..0x028f20) [M]
@objcMembers
public final class MatomoTracker: NSObject {
    public static let sdkVersion = "7.8.0"

    private let dispatcher: Dispatcher
    private var queue: Queue
    private let siteId: String
    public var MLogger: MLogger = DefaultMLogger(minLevel: .warning)
    public var contentBase: URL?
    /// Measured @ 0x01fd04: UserDefaults key "PiwikOptOutKey" (overridden to false by SKYSDKWebManager @ 0x0704a0) [M]
    public var isOptedOut: Bool {
        get { UserDefaults.standard.bool(forKey: "PiwikOptOutKey") }
        set { UserDefaults.standard.set(newValue, forKey: "PiwikOptOutKey") }
    }
    public var userId: String?
    public var forcedVisitorId: String?
    /// Measured @ 0x0203b8 (MOV W0, #20) and 0x020d54 (MOV W0, #30) [M]
    public var numberOfEventsDispatchedAtOnce: Int = 20
    public var dispatchInterval: TimeInterval = 30.0
    private var campaignName: String?
    private var campaignKeyword: String?
    private var isDispatching: Bool = false

    public convenience init(siteId: String, baseURL: URL, userAgent: String? = nil) {
        let queue = MemoryQueue()
        let dispatcher = URLSessionDispatcher(baseURL: baseURL, userAgent: userAgent)
        self.init(siteId: siteId, queue: queue, dispatcher: dispatcher)
    }

    public init(siteId: String, queue: Queue, dispatcher: Dispatcher) {
        self.siteId = siteId
        self.queue = queue
        self.dispatcher = dispatcher
        super.init()
    }

    public func trackCampaign(name: String?, keyword: String?) {
        self.campaignName = name
        self.campaignKeyword = keyword
    }

    public func track(view: [String], url: URL? = nil, dimensions: [CustomDimension] = []) {
        enqueueEvent(actionName: view, url: url, category: nil, action: nil, name: nil, value: nil, dimensions: dimensions)
    }

    public func track(
        eventWithCategory category: String,
        action: String,
        name: String? = nil,
        number: NSNumber? = nil,
        url: URL? = nil
    ) {
        enqueueEvent(actionName: [], url: url, category: category, action: action, name: name, value: number?.floatValue, dimensions: [])
    }

    private func enqueueEvent(
        actionName: [String],
        url: URL?,
        category: String?,
        action: String?,
        name: String?,
        value: Float?,
        dimensions: [CustomDimension]
    ) {
        guard !isOptedOut else { return }
        let visitorId = UserDefaults.standard.string(forKey: "PiwikVisitorIDKey") ?? {
            let v = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(16)).lowercased()
            UserDefaults.standard.set(v, forKey: "PiwikVisitorIDKey")
            return v
        }()
        let now = Date()
        let ev = Event(
            uuid: UUID(),
            siteId: siteId,
            visitor: Visitor(id: visitorId, forcedId: forcedVisitorId, userId: userId),
            session: Session(sessionsCount: 1, lastVisit: now, firstVisit: now),
            isCustomAction: category != nil,
            date: now,
            url: url ?? contentBase,
            actionName: actionName,
            language: Locale.preferredLanguages.first ?? "en",
            isNewSession: false,
            referer: nil,
            screenResolution: UIScreen.main.bounds.size,
            customVariables: [],
            eventCategory: category,
            eventAction: action,
            eventName: name,
            eventValue: value,
            campaignName: campaignName,
            campaignKeyword: campaignKeyword,
            searchQuery: nil,
            searchCategory: nil,
            searchResultsCount: nil,
            dimensions: dimensions,
            customTrackingParameters: [:],
            contentName: nil,
            contentPiece: nil,
            contentTarget: nil,
            contentInteraction: nil,
            goalId: nil,
            revenue: nil,
            orderId: nil,
            orderItems: [],
            orderRevenue: nil,
            orderSubTotal: nil,
            orderTax: nil,
            orderShippingCost: nil,
            orderDiscount: nil,
            orderLastDate: nil
        )
        queue.enqueue(events: [ev]) { [weak self] in
            self?.dispatch()
        }
    }

    public func dispatch() {
        guard !isDispatching, queue.eventCount > 0 else { return }
        isDispatching = true
        queue.first(limit: 20) { [weak self] events in
            guard let self = self, !events.isEmpty else {
                self?.isDispatching = false
                return
            }
            self.dispatcher.send(events: events, success: {
                self.queue.remove(events: events) {
                    self.isDispatching = false
                }
            }, failure: { _ in
                self.isDispatching = false
            })
        }
    }
}
