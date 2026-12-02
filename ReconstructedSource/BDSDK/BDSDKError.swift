import Foundation

/// Reconstructed from /Users/hanchao/Desktop/Workspace/h5-ads/ios/bdsdk/Sources/BDSDK/BDSDKError.swift [M]
/// Binary range: 0x00d7e8..0x00e48c [M]
@objc(BDSDKErrorCode)
public enum BDSDKErrorCode: Int {
    case invalidAppID = 1001
    case invalidEndpoint = 1002
    case network = 1003
    case invalidResponse = 1004
    case notInitialized = 1005
    case gameCenterUnavailable = 1006
    case presentationFailed = 1007
    case initializationDisabled = 1008
    case activationDayNotReached = 1009
}

enum BDSDKError {
    /// Constant at offset 420 in BDSDKError.swift / __cstring 0x07b0c0 [M]
    static let domain = "com.rabigame.bdsdk"

    /// Helper at sub_00e15c (0x00e15c..0x00e350) [M]
    static func make(
        _ code: BDSDKErrorCode,
        message: String,
        underlyingError: Error? = nil
    ) -> NSError {
        var userInfo: [String: Any] = [
            NSLocalizedDescriptionKey: message
        ]
        if let underlyingError = underlyingError {
            userInfo[NSUnderlyingErrorKey] = underlyingError
        }
        return NSError(domain: domain, code: code.rawValue, userInfo: userInfo)
    }
}
