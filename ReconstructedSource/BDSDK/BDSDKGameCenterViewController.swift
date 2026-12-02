import Foundation
import UIKit
import WebKit

/// Reconstructed from /Users/hanchao/Desktop/Workspace/h5-ads/ios/bdsdk/Sources/BDSDK/BDSDKGameCenterViewController.swift [M]
/// Binary range: 0x00e48c..0x00f0a8 [M]
final class BDSDKGameCenterViewController: UIViewController, WKNavigationDelegate {
    /// Fields from __swift5_fieldmd @ 0x086b6c [M]
    private let url: URL
    private let callback: (BDSDKGameCenterEvent, NSError?) -> Void
    private var webView: WKWebView?
    private var didFinish: Bool = false

    init(url: URL, callback: @escaping (BDSDKGameCenterEvent, NSError?) -> Void) {
        self.url = url
        self.callback = callback
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    /// sub_00e4fc (0x00e4fc..0x00ec3c) [M]
    override func viewDidLoad() {
        super.viewDidLoad()
        title = "Game Center"
        if #available(iOS 13.0, *) {
            view.backgroundColor = .systemBackground
        } else {
            view.backgroundColor = .white
        }

        navigationItem.leftBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .done,
            target: self,
            action: #selector(close)
        )

        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()
        let wkWebView = WKWebView(frame: .zero, configuration: config)
        wkWebView.navigationDelegate = self
        wkWebView.allowsBackForwardNavigationGestures = true
        wkWebView.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(wkWebView)
        self.webView = wkWebView

        NSLayoutConstraint.activate([
            wkWebView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            wkWebView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            wkWebView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            wkWebView.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])

        let request = URLRequest(url: url, cachePolicy: .useProtocolCachePolicy, timeoutInterval: 60.0)
        wkWebView.load(request)
    }

    /// 0x00ec3c..0x00ed1c [M]
    @objc private func close() {
        dismiss(animated: true) { [ callback] in
            callback(.closed, nil)
        }
    }

    /// 0x00ed1c..0x00ed30 [M]
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        didFinish = true
    }

    /// 0x00f0a0 & 0x00f0a4 -> sub_00ed30 -> sub_00efac [M]
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        handleLoadFailure(error)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        handleLoadFailure(error)
    }

    private func handleLoadFailure(_ error: Error) {
        guard !didFinish else { return }
        let sdkError = BDSDKError.make(.presentationFailed, message: "Unable to load Game Center", underlyingError: error)
        callback(.failed, sdkError)
    }
}
