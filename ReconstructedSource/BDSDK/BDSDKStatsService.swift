import Foundation
import UIKit

/// Reconstructed from /Users/hanchao/Desktop/Workspace/h5-ads/ios/bdsdk/Sources/BDSDK/BDSDKStatsService.swift [M]
/// Binary range: 0x00f0a8..0x010010 [M]
protocol BDSDKStatsReporting {
    func reportActivationStats()
}

final class BDSDKStatsService: BDSDKStatsReporting {
    /// Constants from arm64-apple-ios.abi.json lines 2582..2600 [M]
    private static let infoPlistURLKey = "BDSDKStatsURL"
    private static let runtimeServerBaseURLKey = "BDSDKDemoServerBaseURL"
    private static let defaultEndpointString = "https://api.rabigame.fun/api/v1/sky-mobi-stats/data"
    private static let fallbackDeviceIDKey = "com.rabigame.bdsdk.fallback-device-id"

    /// Fields from __swift5_fieldmd @ 0x086bbc [M]
    private let session: URLSession
    private let bundle: Bundle
    private let explicitEndpoint: URL?
    private let userDefaults: UserDefaults

    /// sub_00f180 (0x00f180..0x00f4e8) [M]
    init(
        session: URLSession = .shared,
        bundle: Bundle = .main,
        endpoint: URL? = nil,
        userDefaults: UserDefaults = .standard
    ) {
        self.session = session
        self.bundle = bundle
        self.userDefaults = userDefaults
        self.explicitEndpoint = endpoint
    }

    private func resolveEndpoint() -> URL? {
        if let explicitEndpoint = explicitEndpoint {
            return explicitEndpoint
        }
        if let runtimeBase = userDefaults.string(forKey: Self.runtimeServerBaseURLKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !runtimeBase.isEmpty {
            let trimmed = runtimeBase.hasSuffix("/") ? String(runtimeBase.dropLast()) : runtimeBase
            if let url = URL(string: "\(trimmed)/api/v1/sky-mobi-stats/data") {
                return url
            }
        }
        if let customURLString = bundle.object(forInfoDictionaryKey: Self.infoPlistURLKey) as? String,
           let customURL = URL(string: customURLString) {
            return customURL
        }
        return URL(string: Self.defaultEndpointString)
    }

    /// sub_00f4e8 (0x00f4e8..0x00fbdc) [M]
    func reportActivationStats() {
        guard let endpoint = resolveEndpoint() else { return }
        guard let packageName = bundle.bundleIdentifier, !packageName.isEmpty else { return }
        let appVersion = (bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? ""

        let userId = resolveDeviceIdentifier()
        let country = Locale.current.regionCode ?? "ZZ"
        let language = Locale.preferredLanguages.first ?? Locale.current.languageCode ?? ""
        let timezone = TimeZone.current.identifier

        // Exact 6 keys decoded from MOVZ/MOVK at 0x00f748..0x00f8d4 [M]
        let payload: [String: Any] = [
            "userId": userId,
            "package_name": packageName,
            "app_version": appVersion,
            "country": country,
            "language": language,
            "timezone": timezone
        ]

        guard let bodyData = try? JSONSerialization.data(withJSONObject: payload, options: []) else {
            return
        }

        // Exact headers decoded from 0x00fa0c..0x00fab8 [M]
        var request = URLRequest(url: endpoint, cachePolicy: .useProtocolCachePolicy, timeoutInterval: 60.0)
        request.httpMethod = "POST"
        request.httpBody = bodyData
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("1.0.0", forHTTPHeaderField: "X-BDSDK-Version")

        session.dataTask(with: request) { _, _, _ in }.resume()
    }

    /// sub_00fbdc (0x00fbdc..0x00fe80) [M]
    private func resolveDeviceIdentifier() -> String {
        if let idfv = UIDevice.current.identifierForVendor?.uuidString, !idfv.isEmpty {
            return idfv
        }
        if let saved = userDefaults.string(forKey: Self.fallbackDeviceIDKey), !saved.isEmpty {
            return saved
        }
        let generated = UUID().uuidString
        userDefaults.set(generated, forKey: Self.fallbackDeviceIDKey)
        return generated
    }
}
