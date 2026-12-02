import Foundation

/// Reconstructed from /Users/hanchao/Desktop/Workspace/h5-ads/ios/bdsdk/Sources/BDSDK/BDSDKUsageDayTracker.swift [M]
/// Binary range: 0x010010..0x010320 [M]
protocol BDSDKUsageDayTracking {
    @discardableResult
    func recordFirstUseIfNeeded() -> Date
    func currentUsageDay() -> Int
}

final class BDSDKUsageDayTracker: BDSDKUsageDayTracking {
    /// Constant at offset 219 in BDSDKUsageDayTracker.swift / __cstring 0x07b7d0 [M]
    private static let firstUseTimestampKey = "com.rabigame.bdsdk.first-use-timestamp"

    /// Fields from __swift5_fieldmd @ 0x086c0c [M]
    private let userDefaults: UserDefaults
    private let now: () -> Date

    init(
        userDefaults: UserDefaults = .standard,
        now: @escaping () -> Date = { Date() }
    ) {
        self.userDefaults = userDefaults
        self.now = now
    }

    /// sub_010014 (0x010014..0x010158) [M]
    @discardableResult
    func recordFirstUseIfNeeded() -> Date {
        if let existingObject = userDefaults.object(forKey: Self.firstUseTimestampKey),
           let timestamp = (existingObject as? NSNumber)?.doubleValue,
           timestamp > 0 {
            return Date(timeIntervalSince1970: timestamp)
        }
        let currentDate = now()
        userDefaults.set(currentDate.timeIntervalSince1970, forKey: Self.firstUseTimestampKey)
        return currentDate
    }

    /// sub_010158 (0x010158..0x01028c) [M]
    func currentUsageDay() -> Int {
        let firstDate = recordFirstUseIfNeeded()
        let storedTimestamp = userDefaults.double(forKey: Self.firstUseTimestampKey)
        let anchor = storedTimestamp > 0 ? storedTimestamp : firstDate.timeIntervalSince1970
        let elapsed = max(0, now().timeIntervalSince1970 - anchor)
        return Int(floor(elapsed / 86400.0)) + 1
    }
}
