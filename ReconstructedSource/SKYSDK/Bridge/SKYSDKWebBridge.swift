import Foundation
import UIKit
import WebKit

/// Reconstructed SKYSDK WebBridge & HomeWebViewBridgeHandler [M]
/// Binary range: 0x04e5a8..0x056460, 0x063a90..0x064510 [M]

public protocol WebBridgeDelegate: AnyObject {
    func webBridge(_ bridge: WebBridge, didReceiveChannel channel: String, body: [String: Any])
}

/// Type [74] @ 0x086590 (0x063a38..0x063ab0) [M]
public final class StateManager {
    public var bag: [String: Any] = [:]
    public init() {}
}

/// Type [75] @ 0x0865f8 (0x063ab0..0x064510) [M]
public final class WebBridge: NSObject, WKScriptMessageHandler {
    /// 4 registered script message handler names at __DATA,__data 0x098750..0x098780 [M]
    public static let defaultChannelNames = ["WebSdk", "WebStorage", "WebController", "StateManager"]

    private weak var webView: WKWebView?
    private weak var delegate: WebBridgeDelegate?
    private let names: [String]

    public init(webView: WKWebView, delegate: WebBridgeDelegate, names: [String] = WebBridge.defaultChannelNames) {
        self.webView = webView
        self.delegate = delegate
        self.names = names
        super.init()
    }

    /// sub_0612e0 (0x0612e0..0x061818) [M]
    public func attach() {
        guard let controller = webView?.configuration.userContentController else { return }
        for name in names {
            controller.removeScriptMessageHandler(forName: name)
            controller.add(self, name: name)
        }
    }

    /// sub_063ab0 (0x063ab0..0x063d28) [M]
    public static func evaluateWebNativeCallback(on webView: WKWebView?, callbackId: String, payload: [String: Any]) {
        guard let webView = webView, !callbackId.isEmpty else { return }
        let jsonString: String
        if let data = try? JSONSerialization.data(withJSONObject: payload, options: []),
           let str = String(data: data, encoding: .utf8) {
            jsonString = str
        } else {
            jsonString = "{}"
        }
        let js = "window.WebNative && window.WebNative.onCallback && window.WebNative.onCallback('\(callbackId)', \(jsonString));"
        DispatchQueue.main.async {
            webView.evaluateJavaScript(js, completionHandler: nil)
        }
    }

    /// 0x063e34..0x064510 [M]
    public func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        var bodyDict: [String: Any] = [:]
        if let dict = message.body as? [String: Any] {
            bodyDict = dict
        } else if let str = message.body as? String,
                  let data = str.data(using: .utf8),
                  let parsed = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
            bodyDict = parsed
        }
        delegate?.webBridge(self, didReceiveChannel: message.name, body: bodyDict)
    }
}

/// Type [69] @ 0x086374 (0x04e5a8..0x056460) [M]
public final class HomeWebViewBridgeHandler: WebBridgeDelegate {
    private let viewModel: HomeWebViewModel
    private weak var router: HomeWebViewRouting?
    private weak var webView: WKWebView?
    private let webBridgeProvider: NetworkClient
    private var storageCache: [String: String] = [:]
    private let stateManager = StateManager()

    public init(
        viewModel: HomeWebViewModel,
        router: HomeWebViewRouting?,
        webView: WKWebView?,
        webBridgeProvider: NetworkClient
    ) {
        self.viewModel = viewModel
        self.router = router
        self.webView = webView
        self.webBridgeProvider = webBridgeProvider
    }

    /// Dispatches the 4 channels at sub_063e9c (0x063e9c..0x064510) [M]
    public func webBridge(_ bridge: WebBridge, didReceiveChannel channel: String, body: [String: Any]) {
        switch channel {
        case "WebSdk":
            handleWebSdk(body)
        case "WebStorage":
            handleWebStorage(body)
        case "WebController":
            handleWebController(body)
        case "StateManager":
            handleStateManager(body)
        default:
            print("Unhandled message: \(channel) \(body)")
        }
    }

    /// sub_053cac (0x053cac..0x053de0) [M]
    private func sendValueToJS(id: String, value: String) {
        guard !id.isEmpty else { return }
        let js = "window.getWebSdkValueFromiOS('\(id)','\(value)');"
        DispatchQueue.main.async { [weak self] in
            self?.webView?.evaluateJavaScript(js, completionHandler: nil)
        }
    }

    /// Channel 1: WebSdk — sub_04e808 (0x04e808..0x051454) [M]
    private func handleWebSdk(_ body: [String: Any]) {
        guard let type = body["type"] as? String else { return }
        let callbackId = (body["callbackId"] as? String) ?? (body["promiseId"] as? String) ?? ""
        let param = (body["parameter"] as? [String: Any]) ?? body

        switch type {
        case "type1":
            // DataEvent telemetry upload to /apple/sls/logBiz (0x04ec7c..0x04f768) [M]
            let firstKey = (param["firstKey"] as? [String: Any]) ?? param
            let event = DataEvent(
                value: (firstKey["value"] as? String) ?? "",
                type: 1,
                sessionId: (firstKey["sessionId"] as? String) ?? "yourSessionId",
                aid: viewModel.appId,
                cid: "test",
                uid: (firstKey["uid"] as? String) ?? (UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString),
                sdkVersion: "1.0.0",
                bizType: 1,
                idfa: (firstKey["device"] as? String) ?? "unknown_device",
                pid: (firstKey["pid"] as? String) ?? (Bundle.main.bundleIdentifier ?? "unknown_pid"),
                f1: "\(firstKey["f1"] ?? "")",
                f2: "\(firstKey["f2"] ?? "")",
                f3: "\(firstKey["f3"] ?? "")",
                f4: "\(firstKey["f4"] ?? "")",
                f5: "\(firstKey["f5"] ?? "")",
                f6: "\(firstKey["f6"] ?? "")",
                f7: "\(firstKey["f7"] ?? "")",
                lid: viewModel.lineType,
                time: Int64(Date().timeIntervalSince1970 * 1000),
                sv: "1.1"
            )
            print("dataEvent type1: f1:\(event.f1)")
            viewModel.repository.uploadEventData(event, completion: nil)

        case "density":
            let id = "\(param["key1"] ?? param["id"] ?? "")"
            let scale = "\(UIScreen.main.scale)"
            print("WebSdk density: id:\(id) value:\(scale)")
            sendValueToJS(id: id, value: scale)

        case "executeCompleted":
            print("executeCompleted")
            router?.didCompleteCurrentItem()

        case "netGet":
            handleNetRequest(method: .get, param: param)

        case "netPost":
            handleNetRequest(method: .post, param: param)

        case "print":
            print("WebSdk print: \(param)")

        case "rollTo":
            let length = Double("\(param["length"] ?? param["y"] ?? 0)") ?? 0
            let scrollTime = Double("\(param["scrolltime"] ?? param["duration"] ?? 0)") ?? 0
            let delay = Double("\(param["delay"] ?? 0)") ?? 0
            let cb = "\(param["callback"] ?? "")"
            print("WebSdk rollTo length:\(length) scrolltime:\(scrollTime) delay:\(delay)")
            router?.performScroll(y: length, duration: scrollTime, delay: delay, callback: cb)

        case "rawScreenWidth":
            let id = "\(param["key1"] ?? param["id"] ?? "")"
            sendValueToJS(id: id, value: "\(UIScreen.main.bounds.width)")

        case "rawScreenHeight":
            let id = "\(param["key1"] ?? param["id"] ?? "")"
            sendValueToJS(id: id, value: "\(UIScreen.main.bounds.height)")

        case "clickTo":
            let x = CGFloat(Double("\(param["x"] ?? 0)") ?? 0)
            let y = CGFloat(Double("\(param["y"] ?? 0)") ?? 0)
            let w = CGFloat(Double("\(param["w"] ?? 0)") ?? 0)
            let h = CGFloat(Double("\(param["h"] ?? 0)") ?? 0)
            print("WebSdk clickTo(\(x),\(y),\(w),\(h))")
            router?.focusInteractiveRegion(CGRect(x: x, y: y, width: w, height: h))

        case "getScrollY":
            let id = "\(param["key1"] ?? param["id"] ?? "")"
            let y = webView?.scrollView.contentOffset.y ?? 0
            print("WebSdk getScrollY(\(id))")
            sendValueToJS(id: id, value: "\(y)")

        case "downloadComplete":
            let pkg = "\(param["key1"] ?? "")"
            let url = "\(param["key2"] ?? "")"
            let info = "\(param["key3"] ?? "")"
            print("WebSdk downloadComplete( pkgName:\(pkg) ,downladUrl:\(url) ,downloadInfo:\(info))")

        default:
            print("WebSdk unknown type: \(type), body: \(body)")
        }

        if !callbackId.isEmpty {
            WebBridge.evaluateWebNativeCallback(on: webView, callbackId: callbackId, payload: ["status": "ok"])
        }
    }

    /// sub_054adc (netGet) & sub_0550c0 (netPost) [M]
    private func handleNetRequest(method: HTTPMethod, param: [String: Any]) {
        let guid = "\(param["guid"] ?? "")"
        let urlStr = "\(param["url"] ?? "")"
        let callback = "\(param["callback"] ?? "")"
        let shouldEncrypt = ("\(param["encrypt"] ?? "false")" == "true")
        let headers = (param["headers"] as? [String: String]) ?? [:]
        guard let url = URL(string: urlStr) else { return }

        var bodyData: Data? = nil
        if method == .post, let rawBody = param["data"] as? String {
            let utf8 = rawBody.data(using: .utf8)
            bodyData = shouldEncrypt ? (utf8.flatMap { AESUtils.encrypt(data: $0) }) : utf8
        }

        let req = NetworkRequest(url: url, method: method, headers: headers, body: bodyData)
        webBridgeProvider.send(req) { [weak self] result in
            guard let self = self, !callback.isEmpty else { return }
            switch result {
            case .failure(let error):
                let errJSON = "{\"error\":\"\(error.localizedDescription)\"}"
                let js = "\(callback)('\(guid)', '\(errJSON)');"
                DispatchQueue.main.async {
                    self.webView?.evaluateJavaScript(js, completionHandler: nil)
                }
            case .success(let resp):
                let finalData = (shouldEncrypt ? AESUtils.decrypt(data: resp.data) : resp.data) ?? resp.data
                let text = String(data: finalData, encoding: .utf8) ?? "{\"error\":\"invalid utf8\"}"
                let escaped = text.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "'", with: "\\'")
                let js = "\(callback)('\(guid)', '\(escaped)');"
                DispatchQueue.main.async {
                    self.webView?.evaluateJavaScript(js, completionHandler: nil)
                }
            }
        }
    }

    /// Channel 2: WebStorage — sub_051454 (0x051454..0x052750) [M]
    private func handleWebStorage(_ body: [String: Any]) {
        guard let type = body["type"] as? String else { return }
        let param = (body["parameter"] as? [String: Any]) ?? body
        let defaults = UserDefaults.standard

        switch type {
        case "uuid":
            let id = "\(param["key1"] ?? param["id"] ?? "")"
            let uuidKey = "webstorage.uuid" // 0x055acc [M]
            let uuid = defaults.string(forKey: uuidKey) ?? {
                let fresh = UUID().uuidString
                defaults.set(fresh, forKey: uuidKey)
                return fresh
            }()
            print("WebStorage uuid: \(uuid)")
            sendValueToJS(id: id, value: uuid)

        case "put", "putValue", "putStorageValue":
            let key = "\(param["key1"] ?? param["key"] ?? "")"
            let val = "\(param["key2"] ?? param["value"] ?? "")"
            print("WebStorage put key:\(key) value:\(val)")
            storageCache[key] = val
            defaults.set(val, forKey: "ws.storage.\(key)") // 0x0563ac [M]

        case "get", "getValue", "getStorageValue":
            let id = "\(param["key1"] ?? param["id"] ?? "")"
            let key = "\(param["key2"] ?? param["key"] ?? id)"
            let defVal = "\(param["key3"] ?? "")"
            let val = storageCache[key] ?? defaults.string(forKey: "ws.storage.\(key)") ?? defVal
            print("WebStorage get id:\(id) key:\(key) def:\(defVal) result:\(val)")
            sendValueToJS(id: id, value: val)

        case "addTimeout", "addTimout":
            // sub_055c40 (0x055c40..0x055f08): expiring counter using .timeout & .timeout.start [M]
            let key = "\(param["key1"] ?? param["key"] ?? "default")"
            let timeout = Double("\(param["key2"] ?? param["timeout"] ?? 86400)") ?? 86400
            let countKey = "ws.storage.\(key).timeout.count"
            let timeoutKey = "ws.storage.\(key).timeout"
            let startKey = "ws.storage.\(key).timeout.start"
            let now = Date().timeIntervalSince1970
            let prevStart = defaults.double(forKey: startKey)
            let nextCount: Int
            if prevStart > 0 && (now - prevStart) < timeout {
                nextCount = defaults.integer(forKey: countKey) + 1
            } else {
                nextCount = 1
                defaults.set(now, forKey: startKey)
            }
            defaults.set(nextCount, forKey: countKey)
            defaults.set(timeout, forKey: timeoutKey)
            print("WebStorage addTimeout key:\(key) count:\(nextCount) timeout:\(timeout)")

        case "countTimeout":
            // sub_055f0c (0x055f0c..0x056254): checks expiry, removes 3 keys if expired, returns count via sendValueToJS [M]
            let id = "\(param["key1"] ?? param["id"] ?? "")"
            let key = "\(param["key2"] ?? param["key"] ?? id)"
            let countKey = "ws.storage.\(key).timeout.count"
            let timeoutKey = "ws.storage.\(key).timeout"
            let startKey = "ws.storage.\(key).timeout.start"
            let now = Date().timeIntervalSince1970
            let startTs = defaults.double(forKey: startKey)
            let timeout = defaults.double(forKey: timeoutKey)
            let currentCount: Int
            if startTs > 0 && timeout > 0 && (now - startTs) >= timeout {
                defaults.removeObject(forKey: countKey)
                defaults.removeObject(forKey: timeoutKey)
                defaults.removeObject(forKey: startKey)
                currentCount = 0
            } else {
                currentCount = defaults.integer(forKey: countKey)
            }
            print("WebStorage countTimeout id:\(id) key:\(key) count:\(currentCount)")
            sendValueToJS(id: id, value: "\(currentCount)")

        case "count":
            // 0x051f78..0x051ff8: increments persistent integer counter [M]
            let key = "\(param["key1"] ?? param["key"] ?? "default")"
            let storeKey = "ws.storage.count.\(key)"
            let nextVal = defaults.integer(forKey: storeKey) + 1
            defaults.set(nextVal, forKey: storeKey)
            print("WebStorage count key:\(key) -> \(nextVal)")

        case "totalCount":
            // sub_056258 (0x056258..0x056358): reads persistent integer counter & replies to JS [M]
            let id = "\(param["key1"] ?? param["id"] ?? "")"
            let key = "\(param["key2"] ?? param["key"] ?? id)"
            let storeKey = "ws.storage.count.\(key)"
            let total = defaults.integer(forKey: storeKey)
            print("WebStorage totalCount id:\(id) key:\(key) -> \(total)")
            sendValueToJS(id: id, value: "\(total)")

        case "density":
            let id = "\(param["key1"] ?? param["id"] ?? "")"
            sendValueToJS(id: id, value: "\(UIScreen.main.scale)")

        default:
            print("WebStorage unknown type: \(type), body: \(body)")
        }
    }

    /// Channel 3: WebController — sub_052750 (0x052750..0x053558) [M]
    private func handleWebController(_ body: [String: Any]) {
        guard let type = body["type"] as? String else { return }
        let param = (body["parameter"] as? [String: Any]) ?? body
        print("WebController method: \(type)")

        switch type {
        case "goBack":
            DispatchQueue.main.async { [weak self] in
                if self?.webView?.canGoBack == true {
                    self?.webView?.goBack()
                }
            }
        case "getCurrentUrl":
            let id = "\(param["key1"] ?? param["id"] ?? "")"
            let currentURL = webView?.url?.absoluteString ?? ""
            sendValueToJS(id: id, value: currentURL)
        case "close":
            router?.closeWebContent()
        case "switchShowImage":
            let raw = param["key1"] ?? param["show"] ?? "0"
            let str = "\(raw)".lowercased()
            let enabled = (str == "1" || str == "true")
            router?.setImageBlocking(enabled: !enabled)
        case "webPause":
            // 0x052e98..0x052ef8: stopLoading + pause scheduler [M]
            router?.pauseWebContent()
        case "webResume":
            // 0x052f14..0x052f60: sub_05cf08 resume webView + scheduler [M]
            router?.resumeWebContent()
        case "webPauseTimers":
            router?.pauseTimers()
        case "webResumeTimers":
            router?.resumeTimers()
        case "handleUrl":
            // 0x052fb4..0x0530bc: persists URL to UserDefaults & forwards attribution [M]
            let urlStr = "\(param["key1"] ?? param["url"] ?? "")"
            if !urlStr.isEmpty {
                UserDefaults.standard.set(urlStr, forKey: "ws.controller.lastHandledUrl")
                SKYSDKWebManager.shared.setAttribution(urlString: urlStr)
            }
            print("WebController handleUrl: \(urlStr)")
        case "timeout":
            let delayMs = Double("\(param["key1"] ?? 0)") ?? 0
            let js = "\(param["key2"] ?? "")"
            DispatchQueue.main.asyncAfter(deadline: .now() + (delayMs / 1000.0)) { [weak self] in
                self?.webView?.evaluateJavaScript(js, completionHandler: nil)
            }
        default:
            print("WebController unknown type: \(type), body: \(body)")
        }
    }

    /// Channel 4: StateManager — sub_053558 (0x053558..0x053c18) [M]
    private func handleStateManager(_ body: [String: Any]) {
        guard let type = body["type"] as? String else {
            print("StateManager missing type, body: \(body)")
            return
        }
        let param = (body["parameter"] as? [String: Any]) ?? body
        switch type {
        case "setLoadProgress":
            let prog = param["key1"] ?? param["progress"]
            stateManager.bag["progress"] = prog
            print("StateManager setLoadProgress = \(prog ?? "")")
        case "setLoadType":
            stateManager.bag["loadType"] = param["key1"]
            print("StateManager setLoadType = \(param["key1"] ?? "")")
        case "closeState":
            router?.closeWebContent()
        case "ddxLog":
            print("[DDX] \(param["msg"] ?? param["key1"] ?? "")")
        default:
            print("StateManager notifyState = \(type) body: \(body)")
        }
    }
}
