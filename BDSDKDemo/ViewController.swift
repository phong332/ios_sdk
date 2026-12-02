import BDSDK
import UIKit

final class ViewController: UIViewController, UITextFieldDelegate {
    private static let serverBaseURLKey = "BDSDKDemoServerBaseURL"

    private let statusLabel = UILabel()
    private let serverTextField = UITextField()
    private let reinitButton = UIButton(type: .system)
    private let resetButton = UIButton(type: .system)
    private let logTextView = UITextView()
    private let openButton = UIButton(type: .system)

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "BDSDK Demo"
        view.backgroundColor = .white
        configureInterface()
        updateStatus("Initializing...", color: .darkGray)
        appendLog("Active server: \(currentConfiguredServerURL())")
        appendLog("BDSDK init called from AppDelegate")
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(initializationDidFinish(_:)),
            name: .bdsdkInitializationDidFinish,
            object: nil
        )
    }

    private func currentConfiguredServerURL() -> String {
        if let saved = UserDefaults.standard.string(forKey: Self.serverBaseURLKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !saved.isEmpty {
            return saved
        }
        if let plistURL = Bundle.main.object(forInfoDictionaryKey: "SKYSDKBaseURL") as? String,
           !plistURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return plistURL.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return "http://127.0.0.1:8787"
    }

    private func configureInterface() {
        let titleLabel = UILabel()
        titleLabel.text = "Game Center Integration"
        titleLabel.font = .boldSystemFont(ofSize: 24)
        titleLabel.textColor = UIColor(red: 0.08, green: 0.18, blue: 0.31, alpha: 1)

        statusLabel.font = .systemFont(ofSize: 15, weight: .semibold)
        statusLabel.numberOfLines = 0

        let serverCaption = UILabel()
        serverCaption.text = "Mock Server URL (Mac/PC LAN IP for real iPhone)"
        serverCaption.font = .systemFont(ofSize: 12, weight: .semibold)
        serverCaption.textColor = .darkGray

        serverTextField.text = currentConfiguredServerURL()
        serverTextField.placeholder = "http://192.168.x.x:8787"
        serverTextField.borderStyle = .roundedRect
        serverTextField.autocapitalizationType = .none
        serverTextField.autocorrectionType = .no
        serverTextField.keyboardType = .URL
        serverTextField.returnKeyType = .done
        serverTextField.font = UIFont(name: "Menlo", size: 13) ?? .systemFont(ofSize: 13)
        serverTextField.delegate = self

        reinitButton.setTitle("Apply & Re-Init", for: .normal)
        reinitButton.addTarget(self, action: #selector(applyAndReinitTapped), for: .touchUpInside)
        styleSecondaryButton(reinitButton, color: UIColor(red: 0.07, green: 0.50, blue: 0.36, alpha: 1))

        resetButton.setTitle("Reset 24h Cap", for: .normal)
        resetButton.addTarget(self, action: #selector(resetLocalStateTapped), for: .touchUpInside)
        styleSecondaryButton(resetButton, color: UIColor(red: 0.55, green: 0.36, blue: 0.12, alpha: 1))

        let actionRow = UIStackView(arrangedSubviews: [reinitButton, resetButton])
        actionRow.axis = .horizontal
        actionRow.spacing = 10
        actionRow.distribution = .fillEqually

        openButton.setTitle("Open Game Center", for: .normal)
        openButton.addTarget(self, action: #selector(openGameCenterTapped), for: .touchUpInside)
        stylePrimaryButton(openButton)
        openButton.isEnabled = false
        openButton.alpha = 0.45

        let logCaption = UILabel()
        logCaption.text = "Callback log"
        logCaption.font = .systemFont(ofSize: 13, weight: .semibold)
        logCaption.textColor = .darkGray

        logTextView.font = UIFont(name: "Menlo", size: 12) ?? .systemFont(ofSize: 12)
        logTextView.textColor = UIColor(red: 0.84, green: 0.89, blue: 0.96, alpha: 1)
        logTextView.backgroundColor = UIColor(red: 0.08, green: 0.15, blue: 0.24, alpha: 1)
        logTextView.layer.cornerRadius = 10
        logTextView.isEditable = false
        logTextView.textContainerInset = UIEdgeInsets(top: 12, left: 10, bottom: 12, right: 10)
        logTextView.heightAnchor.constraint(greaterThanOrEqualToConstant: 190).isActive = true

        let stack = UIStackView(arrangedSubviews: [
            titleLabel,
            statusLabel,
            serverCaption,
            serverTextField,
            actionRow,
            openButton,
            logCaption,
            logTextView,
        ])
        stack.axis = .vertical
        stack.spacing = 10
        stack.setCustomSpacing(14, after: statusLabel)
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)

        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -20),
            stack.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 18),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -16),
            serverTextField.heightAnchor.constraint(equalToConstant: 40),
            actionRow.heightAnchor.constraint(equalToConstant: 40),
            openButton.heightAnchor.constraint(equalToConstant: 46),
        ])
    }

    private func stylePrimaryButton(_ button: UIButton) {
        button.backgroundColor = UIColor(red: 0.11, green: 0.43, blue: 0.82, alpha: 1)
        button.setTitleColor(.white, for: .normal)
        button.titleLabel?.font = .systemFont(ofSize: 16, weight: .semibold)
        button.layer.cornerRadius = 10
    }

    private func styleSecondaryButton(_ button: UIButton, color: UIColor) {
        button.backgroundColor = color
        button.setTitleColor(.white, for: .normal)
        button.titleLabel?.font = .systemFont(ofSize: 13, weight: .semibold)
        button.layer.cornerRadius = 8
    }

    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        textField.resignFirstResponder()
        return true
    }

    @objc private func applyAndReinitTapped() {
        serverTextField.resignFirstResponder()
        let raw = (serverTextField.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty, URL(string: raw) != nil else {
            appendLog("Invalid URL: \(raw)")
            return
        }
        let normalized = raw.hasSuffix("/") ? String(raw.dropLast()) : raw
        serverTextField.text = normalized
        UserDefaults.standard.set(normalized, forKey: Self.serverBaseURLKey)
        UserDefaults.standard.synchronize()

        openButton.isEnabled = false
        openButton.alpha = 0.45
        updateStatus("Re-initializing against \(normalized)...", color: .darkGray)
        appendLog("Server URL saved -> \(normalized)")
        appendLog("Calling BDSDKManager.shared.initialize...")

        BDSDKManager.shared.initialize(launchOptions: nil) { configuration, error in
            NotificationCenter.default.post(
                name: .bdsdkInitializationDidFinish,
                object: nil,
                userInfo: ["configuration": configuration as Any, "error": error as Any]
            )
        }
    }

    @objc private func resetLocalStateTapped() {
        let keys = [
            "HomeWebView_ItemExecStore_1",
            "HomeWebViewConfig_type_1",
            "com.rabigame.bdsdk.first-use-timestamp",
            "DDX_needClear_lastClear_1",
            "EightHourTimerManager.nextFireDate.type_1",
        ]
        for k in keys {
            UserDefaults.standard.removeObject(forKey: k)
        }
        UserDefaults.standard.synchronize()
        appendLog("Reset local 24h cap & first-use timestamp in UserDefaults")
    }

    @objc private func initializationDidFinish(_ notification: Notification) {
        if let error = notification.userInfo?["error"] as? NSError {
            updateStatus("Initialization failed (code \(error.code))", color: .red)
            appendLog("init failed [\(error.code)]: \(error.localizedDescription)")
            return
        }
        updateStatus("Initialization succeeded", color: UIColor(red: 0.09, green: 0.55, blue: 0.28, alpha: 1))
        if let cfg = notification.userInfo?["configuration"] as? BDSDKConfiguration {
            appendLog("init ok -> appId=\(cfg.skyAppID), siteId=\(cfg.skySiteID), delay=\(cfg.startDelay)s")
        } else {
            appendLog("init succeeded")
        }
        openButton.isEnabled = true
        openButton.alpha = 1
    }

    @objc private func openGameCenterTapped() {
        openButton.isEnabled = false
        appendLog("Calling openGameCenter")

        BDSDKManager.shared.openGameCenter(from: self) { [weak self] event, error in
            guard let self = self else { return }
            switch event {
            case .opened:
                self.appendLog("openGameCenter: opened")
            case .closed:
                self.appendLog("openGameCenter: closed")
                self.openButton.isEnabled = true
            case .failed:
                self.appendLog("openGameCenter failed: \(error?.localizedDescription ?? "Unknown error")")
                self.openButton.isEnabled = true
            @unknown default:
                self.appendLog("openGameCenter returned an unknown event")
                self.openButton.isEnabled = true
            }
        }
    }

    private func updateStatus(_ text: String, color: UIColor) {
        statusLabel.text = "Status: \(text)"
        statusLabel.textColor = color
    }

    private func appendLog(_ message: String) {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        let line = "[\(formatter.string(from: Date()))] \(message)"
        logTextView.text = logTextView.text.isEmpty ? line : "\(logTextView.text!)\n\(line)"
        let end = NSRange(location: max(logTextView.text.count - 1, 0), length: 1)
        logTextView.scrollRangeToVisible(end)
    }
}
