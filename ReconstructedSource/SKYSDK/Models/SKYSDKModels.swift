import Foundation

/// Reconstructed SKYSDK data models from __swift5_types [41..56, 82..83] and __swift5_fieldmd @ 0x0875cc..0x088940 [M]
/// Binary range: 0x02f800..0x03cd2c, 0x068db4..0x069db4 [M]

/// Type [41] @ 0x085f04, fieldmd @ 0x08771c [M]
public struct RegisterResponse: Codable {
    public let code: Int
    public let webSources: [Int]?
}

/// Type [42] @ 0x085f20, fieldmd @ 0x087850 [M]
public struct WebConfigResponse: Codable {
    public let result: WebConfigResult?
    public let uid: String?
    public let code: Int
}

/// Type [44] @ 0x085f58, fieldmd @ 0x087700 [M]
public struct WebConfigResult: Codable {
    public let list: [WebConfigItem]?
}

/// Type [47] @ 0x085fac, fieldmd @ 0x0875cc [M]
public struct WebListBeanExtral: Codable {
    public let exitRate: Int?
    public let fullAdClickRate: Int?
    public let blockres: String?
}

/// Type [43] @ 0x085f3c, fieldmd @ 0x087884 (37 fields) [M]
public struct WebListBean: Codable {
    public let uaTemplateId: String?
    public let injectDelay: Int?
    public let adsIframeJs: String?
    public let checkWaitTime: Int?
    public let runType: Int?
    public let searchDirect: Int?
    public let type: Int?
    public let noRunStatus: Int?
    public let pageClickCount: Int?
    public let replaceMethod: Int?
    public let pageClickWeight: String?
    public let clickRate: Int?
    public let replaceMode: Int?
    public let extra: WebListBeanExtral?
    public let adLimit: Int?
    public let packageName: String?
    public let injectPercentage: Int?
    public let searchContent: String?
    public let isWifiRun: Int?
    public let typeRunProb: Int?
    public let singlePartnerCount: Int?
    public let networkUrl: String?
    public let blockInfo: String?
    public let infoLevel: Int?
    public let memeryRate: Int?
    public let wrRetain: Int?
    public let acUrl: String?
    public let jsPageDelayTime: Int?
    public let url: String?
    public let rollDelay: Int?
    public let urlRunProb: Int?
    public let checkTime: Int?
    public let ckCS: Int?
    public let runTimeEnv: Int?
    public let envType: Int?
    public let urlCS: Int?
    public let adClickDayLimit: Int?
}

/// Type [55] @ 0x0860a0 (WebConfigItem) [M]
public struct WebConfigItem: Codable {
    public let clickCount: Int?
    public let acJsUrl: String?
    public let gf: Int?
    public let continueHotspotOrSearch: Int?
    public let searchJsNew: String?
    public let clickHistoryRate: Int?
    public let searchActionRate: Int?
    public let hasKeywordJson: String?
    public let delayTimeout: Int?
    public let showPicControl: Int?
    public let firstTimeExecute: Int?
    public let adsLandPageJson: String?
    public let showPic: Int?
    public let clickSearchRate: Int?
    public let runRate: Int?
    public let cls: String?
    public let checkTime: Int?
    public let maxHotspotWait: Int?
    public let checkWaitTime: Int?
    public let nextPageRate: Int?
    public let maxHotspotTimes: Int?
    public let downloadSwitch: Int?
    public let minHotspotWait: Int?
    public let sleepTime: Int?
    public let waitRate: Int?
    public let name: String?
    /// Measured @ sub_056af8 (0x056af8..0x0580c8): JSON string {"circle": N, "<day>": rate} [M]
    public let ckCleanStrategy: String?
    public let clickInterval: Int?
    public let localWordRate: Int?
    public let debugLevel: Int?
    public let scrollToBottomRate: Int?
    public let isWifiRun: Int?
    public let networkUrl: String?
    public let associateInputRate: Int?
    public let noKeywordJson: String?
    public let memeryRate: Int?
    public let jsUrl: String?
    public let endHotspot: Int?
    public let items: [WebListBean]?
    public let searchRate: Int?
    public let waitStrategy: Int?
    public let runInterval: Int?
}

/// Type [45] @ 0x085f74, fieldmd @ 0x087744 (21 fields) [M]
public struct ConfigRequest: Codable {
    public let hsman: String
    public let hstype: String
    public let osver: String
    public let screenWidth: Int
    public let screenHeight: Int
    public let ramSize: Int
    public let networkType: Int
    public let channelId: String
    public let appid: String
    public let mac: String
    public let sdkIntVersion: Int
    public let idfa: String
    public let idfv: String
    public let noshields: Int
    public let flag: Int
    public let appType: Int
    public let charge: Int
    public let isMaxAu: Int
    public let appPackage: String
    public let webMode: Int
    public let sv: String
}

/// Type [46] @ 0x085f90, fieldmd @ 0x087600 (20 fields) [M]
public struct DataEvent: Codable {
    public let value: String
    public let type: Int
    public let sessionId: String
    public let aid: String
    public let cid: String
    public let uid: String
    public let sdkVersion: String
    public let bizType: Int
    public let idfa: String
    public let pid: String
    public let f1: String
    public let f2: String
    public let f3: String
    public let f4: String
    public let f5: String
    public let f6: String
    public let f7: String
    public let lid: Int
    public let time: Int64
    public let sv: String
}

/// Type [82] @ 0x086814, fieldmd @ 0x088878 (0x068db4..0x069da0) [M]
public struct CookieRecord: Codable {
    public var name: String
    public var value: String
    public var domain: String
    public var path: String
    public var expiresAt: Date?
    public var isSecure: Bool
    public var isHTTPOnly: Bool

    /// 0x0690bc..0x0692ac [M]
    public init(cookie: HTTPCookie) {
        self.name = cookie.name
        self.value = cookie.value
        self.domain = cookie.domain
        self.path = cookie.path
        self.expiresAt = cookie.expiresDate
        self.isSecure = cookie.isSecure
        self.isHTTPOnly = cookie.isHTTPOnly
    }

    /// 0x0692ac..0x069620 [M]
    public func toHTTPCookie() -> HTTPCookie? {
        var properties: [HTTPCookiePropertyKey: Any] = [
            .name: name,
            .value: value,
            .domain: domain,
            .path: path
        ]
        if let expiresAt = expiresAt {
            properties[.expires] = expiresAt
        }
        if isSecure {
            properties[.secure] = "TRUE"
        }
        if isHTTPOnly {
            properties[HTTPCookiePropertyKey("HttpOnly")] = "TRUE"
        }
        return HTTPCookie(properties: properties)
    }
}
