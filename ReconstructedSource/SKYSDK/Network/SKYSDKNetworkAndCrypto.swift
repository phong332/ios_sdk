import AppTrackingTransparency
import AdSupport
import CommonCrypto
import Foundation
import Network
import UIKit

/// Reconstructed SKYSDK Network, Crypto & ConfigRepository layer [M]
/// Binary range: 0x03bb30..0x04d224 [M]

/// Type [62] @ 0x086228 [M]
public enum HTTPMethod: String {
    case get = "GET"
    case post = "POST"
}

/// Type [60] @ 0x0861c8 [M]
public enum NetworkError: Error {
    case statusCode(Int)
    case invalidData
    case decryptionFailed
    case invalidResponse
}

/// Type [61] @ 0x0861e4 [M]
public struct NetworkRequest {
    public let url: URL
    public let method: HTTPMethod
    public let headers: [String: String]
    public let body: Data?
}

public struct NetworkResponse {
    public let statusCode: Int
    public let headers: [AnyHashable: Any]
    public let data: Data
}

/// Type [63] @ 0x086244 (0x03f410..0x04bec8) [M]
public final class AESUtils {
    /// API AES-128 & HMAC-SHA256 key at __cstring 0x07be40 [M]
    public static let apiKey = "x7fG^9!pQ2#Lk@8z"

    /// Remote JS DES-ECB key constant at __TEXT,__const 0x082120 [M]
    public static let scriptDESKey = "MKLPPSS_W"

    /// sub_03f8b4 (0x03f8b4..0x03fbc8): Normalizes key string to 16-byte zero-padded Data [M]
    private static func normalizedKey16(_ key: String) -> Data {
        var keyData = Data(count: 16)
        if let raw = key.data(using: .utf8) {
            let copyLen = min(raw.count, 16)
            keyData.replaceSubrange(0..<copyLen, with: raw.prefix(copyLen))
        }
        return keyData
    }

    /// sub_03f410 (0x03f410..0x03f4c0): HMAC-SHA256 (kCCHmacAlgSHA256 = 2) [M]
    private static func hmacSHA256(data: Data, keyData: Data) -> Data {
        var mac = Data(count: Int(CC_SHA256_DIGEST_LENGTH))
        mac.withUnsafeMutableBytes { macBytes in
            data.withUnsafeBytes { dataBytes in
                keyData.withUnsafeBytes { keyBytes in
                    CCHmac(
                        CCHmacAlgorithm(kCCHmacAlgSHA256),
                        keyBytes.baseAddress,
                        keyData.count,
                        dataBytes.baseAddress,
                        data.count,
                        macBytes.baseAddress
                    )
                }
            }
        }
        return mac
    }

    /// sub_03f4c0 (0x03f4c0..0x03f59c): AES-128-ECB + PKCS7Padding (alg=0, options=3) [M]
    private static func aes128ECB(operation: CCOperation, input: Data, keyData: Data) -> Data? {
        let bufferSize = input.count + kCCBlockSizeAES128
        var output = Data(count: bufferSize)
        var numBytesMoved: size_t = 0

        let status = output.withUnsafeMutableBytes { outBytes in
            input.withUnsafeBytes { inBytes in
                keyData.withUnsafeBytes { keyBytes in
                    CCCrypt(
                        operation,
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionPKCS7Padding | kCCOptionECBMode),
                        keyBytes.baseAddress,
                        kCCKeySizeAES128,
                        nil,
                        inBytes.baseAddress,
                        input.count,
                        outBytes.baseAddress,
                        bufferSize,
                        &numBytesMoved
                    )
                }
            }
        }
        guard status == kCCSuccess else { return nil }
        output.count = numBytesMoved
        return output
    }

    /// sub_03fd00 (0x03fd00..0x044804):
    /// Output format verified at 0x044440..0x044460: HMAC_SHA256(key16, ciphertext) [32B] || AES_128_ECB_PKCS7(key16, plaintext) [M]
    public static func encrypt(data: Data, key: String = apiKey) -> Data? {
        let key16 = normalizedKey16(key)
        guard let ciphertext = aes128ECB(operation: CCOperation(kCCEncrypt), input: data, keyData: key16) else {
            return nil
        }
        let hmac = hmacSHA256(data: ciphertext, keyData: key16)
        var packet = Data(capacity: hmac.count + ciphertext.count)
        packet.append(hmac)       // 0x044454: bytes 0..<32 [M]
        packet.append(ciphertext) // 0x044460: bytes 32..<end [M]
        return packet
    }

    /// sub_044f5c (0x044f5c..0x04b504):
    /// Verifies input.count >= 33 (0x21), splits hmac = input[0..<32], cipher = input[32..<end], verifies HMAC-SHA256, decrypts AES-128-ECB [M]
    public static func decrypt(data: Data, key: String = apiKey) -> Data? {
        guard data.count >= 33 else { return nil } // 0x044fb4: CMP r8, #0x21 [M]
        let key16 = normalizedKey16(key)
        let packetHMAC = data.subdata(in: 0..<32)
        let ciphertext = data.subdata(in: 32..<data.count)
        let computedHMAC = hmacSHA256(data: ciphertext, keyData: key16)
        guard packetHMAC == computedHMAC else { return nil } // 0x0460cc: BL sub_044804 (_memcmp) [M]
        return aes128ECB(operation: CCOperation(kCCDecrypt), input: ciphertext, keyData: key16)
    }

    /// sub_04b590 & sub_04b8ec (0x04b590..0x04bec8):
    /// Decrypts remote JS script with DES-ECB (kCCAlgorithmDES = 1, kCCOptionECBMode = 2, keyLen = 8, key = "MKLPPSS_") [M]
    public static func decodeRemoteScriptData(_ data: Data) -> String? {
        if let plainText = String(data: data, encoding: .utf8) {
            let prefix = String(plainText.prefix(50)) // 0x04b9bc: MOVZ r0, #0x32 [M]
            if prefix.contains("function") || prefix.contains("window.") || prefix.contains("<script") {
                return plainText
            }
            if let decrypted = desECBDecrypt(data: data) {
                return decrypted
            }
            let trimmed = plainText.trimmingCharacters(in: .whitespacesAndNewlines)
            if let b64Data = Data(base64Encoded: trimmed),
               let decrypted = desECBDecrypt(data: b64Data) {
                return decrypted
            }
        }
        return desECBDecrypt(data: data)
    }

    /// sub_04b590 (0x04b590..0x04b8ec) [M]
    private static func desECBDecrypt(data: Data, key: String = scriptDESKey) -> String? {
        guard let keyRaw = key.data(using: .utf8), keyRaw.count >= kCCKeySizeDES else { return nil }
        let bufferSize = data.count + kCCBlockSizeDES
        var output = Data(count: bufferSize)
        var moved: size_t = 0
        let status = output.withUnsafeMutableBytes { outBytes in
            data.withUnsafeBytes { inBytes in
                keyRaw.withUnsafeBytes { keyBytes in
                    CCCrypt(
                        CCOperation(kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmDES),
                        CCOptions(kCCOptionECBMode),
                        keyBytes.baseAddress,
                        kCCKeySizeDES,
                        nil,
                        inBytes.baseAddress,
                        data.count,
                        outBytes.baseAddress,
                        bufferSize,
                        &moved
                    )
                }
            }
        }
        guard status == kCCSuccess else { return nil }
        output.count = moved
        // sub_03f59c: strips trailing PKCS7 (1..8) / zero padding bytes [M]
        while let last = output.last, last == 0 || last <= 8 {
            if last >= 1 && last <= 8 && output.count >= Int(last) {
                let padRange = (output.count - Int(last))..<output.count
                if output[padRange].allSatisfy({ $0 == last }) {
                    output.removeSubrange(padRange)
                }
                break
            } else if last == 0 {
                output.removeLast()
            } else {
                break
            }
        }
        return String(data: output, encoding: .utf8)
    }
}

/// Type [57] @ 0x086104 (sub_03bb30 & sub_03bee0) [M]
public enum ConfigAPI {
    case register(appId: String = "")
    case fetchConfig(body: ConfigRequest)
    case uploadEventData(body: DataEvent)

    /// Info.plist & UserDefaults runtime override keys for routing Layer 2 SKYSDK to local/LAN MockBackendServer
    public static let infoPlistBaseURLKey = "SKYSDKBaseURL"
    public static let runtimeServerBaseURLKey = "BDSDKDemoServerBaseURL"

    /// Default production base URL at __cstring 0x07bdc0 [M]
    public static let defaultBaseURLString = "https://oad.appplay.org"

    /// Dynamic resolver: checks UserDefaults["BDSDKDemoServerBaseURL"] first (live iPhone IP switcher),
    /// then Info.plist["SKYSDKBaseURL"], then falls back to defaultBaseURLString.
    public static var baseURLString: String {
        get {
            if let override = UserDefaults.standard.string(forKey: runtimeServerBaseURLKey)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
               !override.isEmpty {
                return override.hasSuffix("/") ? String(override.dropLast()) : override
            }
            if let custom = Bundle.main.object(forInfoDictionaryKey: infoPlistBaseURLKey) as? String,
               !custom.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let trimmed = custom.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.hasSuffix("/") ? String(trimmed.dropLast()) : trimmed
            }
            return defaultBaseURLString
        }
        set {
            UserDefaults.standard.set(newValue, forKey: runtimeServerBaseURLKey)
        }
    }

    /// sub_03bee0 (0x03bee0..0x03c198) [M]
    public func makeNetworkRequest() -> NetworkRequest? {
        guard let baseURL = URL(string: Self.baseURLString) else { return nil }
        let path: String
        let rawJSONData: Data?

        switch self {
        case .register(let appId):
            path = "apple/web/uv" // 0x03c03c [M]
            if appId.isEmpty {
                rawJSONData = "{}".data(using: .utf8) // 0x03bde4 [M]
            } else {
                rawJSONData = try? JSONSerialization.data(withJSONObject: ["appId": appId], options: [])
            }
        case .fetchConfig(let req):
            path = "apple/web/config" // 0x07be20 [M]
            rawJSONData = try? JSONEncoder().encode(req)
        case .uploadEventData(let event):
            path = "apple/sls/logBiz" // 0x07bde0 [M]
            rawJSONData = try? JSONEncoder().encode([event])
        }

        guard let json = rawJSONData,
              let encryptedBody = AESUtils.encrypt(data: json) else {
            return nil
        }

        let fullURL = baseURL.appendingPathComponent(path)
        return NetworkRequest(
            url: fullURL,
            method: .post,
            headers: ["Content-Type": "application/json;charset=utf-8"], // 0x097eb0 [M]
            body: encryptedBody
        )
    }
}

/// Type [59] @ 0x08618c (sub_03e2e4 @ 0x03e2e4..0x03ea28) [M]
public final class NetworkClient {
    private let session: URLSession

    public init(session: URLSession) {
        self.session = session
    }

    public func send(_ request: NetworkRequest, completion: @escaping (Result<NetworkResponse, Error>) -> Void) {
        var urlRequest = URLRequest(url: request.url, cachePolicy: .useProtocolCachePolicy, timeoutInterval: 30.0)
        urlRequest.httpMethod = request.method.rawValue
        urlRequest.httpBody = request.body
        for (k, v) in request.headers {
            urlRequest.setValue(v, forHTTPHeaderField: k)
        }
        session.dataTask(with: urlRequest) { data, response, error in
            if let error = error {
                completion(.failure(error))
                return
            }
            guard let httpResp = response as? HTTPURLResponse else {
                completion(.failure(NetworkError.invalidResponse))
                return
            }
            guard (200...299).contains(httpResp.statusCode) else {
                completion(.failure(NetworkError.statusCode(httpResp.statusCode)))
                return
            }
            guard let data = data else {
                completion(.failure(NetworkError.invalidData))
                return
            }
            completion(.success(NetworkResponse(statusCode: httpResp.statusCode, headers: httpResp.allHeaderFields, data: data)))
        }.resume()
    }
}

public protocol ConfigRepositoryType {
    func register(appId: String, completion: @escaping (Result<RegisterResponse, Error>) -> Void)
    func fetchConfig(appId: String, lineType: Int, completion: @escaping (Result<WebConfigResponse, Error>) -> Void)
    func uploadEventData(_ event: DataEvent, completion: ((Result<Void, Error>) -> Void)?)
}

/// Type [58] @ 0x086150 (0x03cd3c..0x03e008) [M]
public final class ConfigRepository: ConfigRepositoryType {
    private let provider: NetworkClient

    public init(provider: NetworkClient) {
        self.provider = provider
    }

    /// sub_03cd3c -> sub_03d310 (0x03cd3c..0x03d564) [M]
    public func register(appId: String, completion: @escaping (Result<RegisterResponse, Error>) -> Void) {
        guard let req = ConfigAPI.register(appId: appId).makeNetworkRequest() else {
            completion(.failure(NetworkError.invalidData))
            return
        }
        provider.send(req) { result in
            switch result {
            case .failure(let err):
                completion(.failure(err))
            case .success(let resp):
                print("[Normal] register success") // 0x07be80 / 0x03d3d0 [M]
                guard let plainData = AESUtils.decrypt(data: resp.data) else {
                    completion(.failure(NetworkError.decryptionFailed))
                    return
                }
                do {
                    let decoded = try JSONDecoder().decode(RegisterResponse.self, from: plainData)
                    completion(.success(decoded))
                } catch {
                    completion(.failure(error))
                }
            }
        }
    }

    /// sub_03d564 -> sub_03dc48 (0x03d564..0x03df18) [M]
    public func fetchConfig(appId: String, lineType: Int, completion: @escaping (Result<WebConfigResponse, Error>) -> Void) {
        resolveIDFAIfConfigured { idfa in
            let configReq = Self.buildConfigRequest(appId: appId, lineType: lineType, idfa: idfa)
            guard let req = ConfigAPI.fetchConfig(body: configReq).makeNetworkRequest() else {
                completion(.failure(NetworkError.invalidData))
                return
            }
            self.provider.send(req) { result in
                switch result {
                case .failure(let err):
                    completion(.failure(err))
                case .success(let resp):
                    guard let plainData = AESUtils.decrypt(data: resp.data) else {
                        completion(.failure(NetworkError.decryptionFailed))
                        return
                    }
                    print("fetchConfigdata: \(plainData.description)") // 0x07be60 / 0x03ddf0 [M]
                    do {
                        let decoded = try JSONDecoder().decode(WebConfigResponse.self, from: plainData)
                        completion(.success(decoded))
                    } catch {
                        completion(.failure(error))
                    }
                }
            }
        }
    }

    public func uploadEventData(_ event: DataEvent, completion: ((Result<Void, Error>) -> Void)? = nil) {
        guard let req = ConfigAPI.uploadEventData(body: event).makeNetworkRequest() else {
            completion?(.failure(NetworkError.invalidData))
            return
        }
        provider.send(req) { result in
            switch result {
            case .failure(let err): completion?(.failure(err))
            case .success: completion?(.success(()))
            }
        }
    }

    /// sub_04c4c4 & sub_04c7a8 (0x04c4c4..0x04c95c) [M]
    private func resolveIDFAIfConfigured(completion: @escaping (String) -> Void) {
        let usageDesc = (Bundle.main.object(forInfoDictionaryKey: "NSUserTrackingUsageDescription") as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if #available(iOS 14, *), !usageDesc.isEmpty {
            let status = ATTrackingManager.trackingAuthorizationStatus
            if status == .notDetermined {
                ATTrackingManager.requestTrackingAuthorization { _ in
                    DispatchQueue.main.async {
                        completion(ASIdentifierManager.shared().advertisingIdentifier.uuidString)
                    }
                }
                return
            }
        }
        completion(ASIdentifierManager.shared().advertisingIdentifier.uuidString)
    }

    /// sub_04bec8 (0x04bec8..0x04c4c4) [M]
    private static func buildConfigRequest(appId: String, lineType: Int, idfa: String) -> ConfigRequest {
        let bounds = UIScreen.main.nativeBounds
        let ramMB = Int(ProcessInfo.processInfo.physicalMemory / (1024 * 1024))
        let idfv = UIDevice.current.identifierForVendor?.uuidString ?? ""
        let batteryState = UIDevice.current.batteryState
        let isCharging = (batteryState == .charging || batteryState == .full) ? 1 : 0
        let bundleId = Bundle.main.bundleIdentifier ?? ""

        return ConfigRequest(
            hsman: "Apple",
            hstype: Device.currentHardwareModel(),
            osver: UIDevice.current.systemVersion,
            screenWidth: Int(bounds.width),
            screenHeight: Int(bounds.height),
            ramSize: ramMB,
            networkType: NetworkInfoProvider.shared.currentType.rawValue,
            channelId: "test",
            appid: appId,
            mac: "",
            sdkIntVersion: 1,
            idfa: idfa,
            idfv: idfv,
            noshields: 0,
            flag: 0,
            appType: 1,
            charge: isCharging,
            isMaxAu: 0,
            appPackage: bundleId,
            webMode: lineType,
            sv: "1.1"
        )
    }
}

/// Type [65] @ 0x0862bc [M]
public enum NetworkType: Int {
    case none = 0
    case wifi = 1
    case cellular = 2
}

/// Type [64] @ 0x086280 (0x04cafc..0x04d05c) [M]
public final class NetworkInfoProvider {
    public static let shared = NetworkInfoProvider()

    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "net.monitor.q") // 0x04cfbc [M]
    public private(set) var currentType: NetworkType = .none
    public var onNetworkRecovered: ((Bool) -> Void)?
    private var didFireNetworkRecovered: Bool = false

    public func start() {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            if path.status == .satisfied {
                if path.usesInterfaceType(.wifi) {
                    self.currentType = .wifi
                } else if path.usesInterfaceType(.cellular) {
                    self.currentType = .cellular
                } else {
                    self.currentType = .wifi
                }
                if !self.didFireNetworkRecovered {
                    self.didFireNetworkRecovered = true
                    self.onNetworkRecovered?(true)
                }
            } else {
                self.currentType = .none
            }
        }
        monitor.start(queue: queue)
    }
}
