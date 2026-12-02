import Foundation

/// Reconstructed from /Users/hanchao/Desktop/Workspace/h5-ads/ios/bdsdk/Sources/BDSDK/BDSDKConfigService.swift [M]
/// Binary range: 0x008ef0..0x00d730 [M]
@objcMembers
public final class BDSDKConfiguration: NSObject {
    /// Fields from __swift5_fieldmd @ 0x086afc [M]
    public let sdkEnabled: Bool
    public let startDelay: TimeInterval
    public let activationDay: Int
    public let activationLevel: Int
    public let skyAppID: String
    public let skySiteID: String
    public let gameCenterURL: URL?
    public let rawValues: [String: Any]

    /// Static key lookup tables from __DATA,__data 0x096c30..0x096d80 [M]
    private static let sdkEnabledKeys = ["ads_open"]
    private static let startDelayKeys = ["ads_delay"]
    private static let activationDayKeys = ["ads_day"]
    private static let activationLevelKeys = ["ads_level"]
    private static let skyAppIDKeys = ["ads_sky_appid"]
    private static let skySiteIDKeys = ["ads_sky_siteid"]
    private static let gameCenterURLKeys = ["url"]

    /// sub_00a4dc / 0x00a614 [M]
    @objc
    public init(
        sdkEnabled: Bool,
        startDelay: TimeInterval,
        activationDay: Int,
        activationLevel: Int,
        skyAppID: String,
        skySiteID: String,
        gameCenterURL: URL?,
        rawValues: [String: Any]
    ) {
        self.sdkEnabled = sdkEnabled
        self.startDelay = startDelay
        self.activationDay = activationDay
        self.activationLevel = activationLevel
        self.skyAppID = skyAppID
        self.skySiteID = skySiteID
        self.gameCenterURL = gameCenterURL
        self.rawValues = rawValues
        super.init()
    }

    @available(*, unavailable, message: "-init is unavailable")
    public override init() {
        fatalError("init() has not been implemented")
    }

    /// +[BDSDKConfiguration parseWithResponse:error:] @ 0x00aac4 -> sub_00c2a0 (0x00c2a0..0x00d668) [M]
    @objc(parseWithResponse:error:)
    public static func parse(response: Any) throws -> BDSDKConfiguration {
        guard let root = response as? [String: Any] else {
            throw BDSDKError.make(.invalidResponse, message: "Config response is not a JSON object")
        }

        // Code/status validation at 0x00c3c0..0x00c5ac [M]
        let codeValue = extractInt(from: root, keys: ["code", "status"])
        guard let code = codeValue else {
            throw BDSDKError.make(.invalidResponse, message: "Config response does not contain a valid code")
        }
        if code != 0 && code != 200 {
            let serverMsg = (root["message"] as? String) ?? "Config service returned code \(code)"
            throw BDSDKError.make(.invalidResponse, message: serverMsg)
        }

        // Data payload validation at 0x00c5f8..0x00c828 [M]
        guard let dataDict = root["data"] as? [String: Any] else {
            throw BDSDKError.make(.invalidResponse, message: "Config response does not contain a valid data object")
        }

        let sdkEnabled = extractBool(from: dataDict, keys: sdkEnabledKeys) ?? false
        let startDelay = max(0.0, extractDouble(from: dataDict, keys: startDelayKeys) ?? 0.0)
        let activationDay = max(0, extractInt(from: dataDict, keys: activationDayKeys) ?? 0)
        let activationLevel = max(0, extractInt(from: dataDict, keys: activationLevelKeys) ?? 0)

        let skyAppID = extractString(from: dataDict, keys: skyAppIDKeys) ?? ""
        let skySiteID = extractString(from: dataDict, keys: skySiteIDKeys) ?? ""

        if sdkEnabled {
            if skyAppID.isEmpty {
                throw BDSDKError.make(.invalidResponse, message: "Config does not contain an app id")
            }
            if skySiteID.isEmpty {
                throw BDSDKError.make(.invalidResponse, message: "Config does not contain a site id")
            }
        }

        var gameCenterURL: URL? = nil
        if let rawURLString = extractString(from: dataDict, keys: gameCenterURLKeys),
           !rawURLString.isEmpty,
           let parsedURL = URL(string: rawURLString),
           isValidHTTPURL(parsedURL) {
            gameCenterURL = parsedURL
        }

        return BDSDKConfiguration(
            sdkEnabled: sdkEnabled,
            startDelay: startDelay,
            activationDay: activationDay,
            activationLevel: activationLevel,
            skyAppID: skyAppID,
            skySiteID: skySiteID,
            gameCenterURL: gameCenterURL,
            rawValues: dataDict
        )
    }

    /// sub_00a978 (0x00a978..0x00aac4) [M]
    private static func isValidHTTPURL(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased() else { return false }
        return scheme == "http" || scheme == "https"
    }

    /// sub_00b4ec (0x00b4ec..0x00b928) [M]
    private static func extractInt(from dict: [String: Any], keys: [String]) -> Int? {
        for key in keys {
            guard let raw = dict[key] else { continue }
            if let intVal = raw as? Int { return intVal }
            if let numVal = raw as? NSNumber { return numVal.intValue }
            if let strVal = raw as? String, let parsed = Int(strVal.trimmingCharacters(in: .whitespacesAndNewlines)) {
                return parsed
            }
        }
        return nil
    }

    /// sub_00b928 (0x00b928..0x00bda8) [M]
    private static func extractBool(from dict: [String: Any], keys: [String]) -> Bool? {
        for key in keys {
            guard let raw = dict[key] else { continue }
            if let boolVal = raw as? Bool { return boolVal }
            if let numVal = raw as? NSNumber { return numVal.boolValue }
            if let strVal = raw as? String {
                switch strVal.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
                case "true", "yes", "1": return true
                case "false", "no", "0": return false
                default: break
                }
            }
        }
        return nil
    }

    /// sub_00bda8 (0x00bda8..0x00c0bc) [M]
    private static func extractDouble(from dict: [String: Any], keys: [String]) -> Double? {
        for key in keys {
            guard let raw = dict[key] else { continue }
            if let dblVal = raw as? Double { return dblVal }
            if let numVal = raw as? NSNumber { return numVal.doubleValue }
            if let strVal = raw as? String, let parsed = Double(strVal.trimmingCharacters(in: .whitespacesAndNewlines)) {
                return parsed
            }
        }
        return nil
    }

    /// sub_00c0bc (0x00c0bc..0x00c2a0) [M]
    private static func extractString(from dict: [String: Any], keys: [String]) -> String? {
        for key in keys {
            guard let raw = dict[key] else { continue }
            if let strVal = raw as? String {
                return strVal.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if let numVal = raw as? NSNumber {
                return numVal.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        return nil
    }
}

protocol BDSDKConfigLoading {
    func loadConfiguration(completion: @escaping (Result<BDSDKConfiguration, Error>) -> Void)
}

final class BDSDKConfigService: BDSDKConfigLoading {
    /// Constants from arm64-apple-ios.abi.json lines 2491..2503 [M]
    private static let infoPlistURLKey = "BDSDKConfigURL"
    private static let runtimeServerBaseURLKey = "BDSDKDemoServerBaseURL"
    private static let defaultEndpointString = "https://api.rabigame.fun/api/v1/sky-mobi-config"

    /// Fields from __swift5_fieldmd @ 0x086ac8 [M]
    private let session: URLSession
    private let bundle: Bundle
    private let explicitEndpoint: URL?

    /// sub_008fc8 (0x008fc8..0x0092fc) [M]
    init(
        session: URLSession = .shared,
        bundle: Bundle = .main,
        endpoint: URL? = nil
    ) {
        self.session = session
        self.bundle = bundle
        self.explicitEndpoint = endpoint
    }

    private func resolveEndpoint() -> URL? {
        if let explicitEndpoint = explicitEndpoint {
            return explicitEndpoint
        }
        if let runtimeBase = UserDefaults.standard.string(forKey: Self.runtimeServerBaseURLKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !runtimeBase.isEmpty {
            let trimmed = runtimeBase.hasSuffix("/") ? String(runtimeBase.dropLast()) : runtimeBase
            if let url = URL(string: "\(trimmed)/api/v1/sky-mobi-config") {
                return url
            }
        }
        if let customURLString = bundle.object(forInfoDictionaryKey: Self.infoPlistURLKey) as? String,
           let customURL = URL(string: customURLString) {
            return customURL
        }
        return URL(string: Self.defaultEndpointString)
    }

    /// sub_0092fc (0x0092fc..0x009ed0) [M]
    func loadConfiguration(completion: @escaping (Result<BDSDKConfiguration, Error>) -> Void) {
        guard let endpoint = resolveEndpoint() else {
            completion(.failure(BDSDKError.make(.invalidEndpoint, message: "Invalid config endpoint")))
            return
        }
        guard let packageName = bundle.bundleIdentifier, !packageName.isEmpty,
              let appVersion = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
              !appVersion.isEmpty else {
            completion(.failure(BDSDKError.make(.invalidAppID, message: "App package name or version is unavailable")))
            return
        }

        guard var components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false) else {
            completion(.failure(BDSDKError.make(.invalidEndpoint, message: "Unable to construct config URL")))
            return
        }

        var queryItems = components.queryItems ?? []
        queryItems.append(URLQueryItem(name: "package_name", value: packageName))
        queryItems.append(URLQueryItem(name: "app_version", value: appVersion))
        components.queryItems = queryItems

        guard let requestURL = components.url else {
            completion(.failure(BDSDKError.make(.invalidEndpoint, message: "Unable to construct config URL")))
            return
        }

        var request = URLRequest(url: requestURL, cachePolicy: .useProtocolCachePolicy, timeoutInterval: 60.0)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("1.0.0", forHTTPHeaderField: "X-BDSDK-Version")

        /// Completion handler at sub_009b00 (0x009b00..0x009ed0) [M]
        session.dataTask(with: request) { data, response, error in
            if let error = error {
                completion(.failure(BDSDKError.make(.network, message: "Config request failed", underlyingError: error)))
                return
            }
            if let httpResponse = response as? HTTPURLResponse,
               !(200...299).contains(httpResponse.statusCode) {
                completion(.failure(BDSDKError.make(.network, message: "Config request returned HTTP \(httpResponse.statusCode)")))
                return
            }
            guard let data = data else {
                completion(.failure(BDSDKError.make(.invalidResponse, message: "Unable to parse config response")))
                return
            }
            do {
                let jsonObject = try JSONSerialization.jsonObject(with: data, options: [])
                let configuration = try BDSDKConfiguration.parse(response: jsonObject)
                completion(.success(configuration))
            } catch let error as NSError where error.domain == BDSDKError.domain {
                completion(.failure(error))
            } catch {
                completion(.failure(BDSDKError.make(.invalidResponse, message: "Unable to parse config response", underlyingError: error)))
            }
        }.resume()
    }
}
