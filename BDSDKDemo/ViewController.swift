import BDSDK
import UIKit

final class ViewController: UIViewController {
    private let statusLabel = UILabel()
    private let logTextView = UITextView()
    private let openButton = UIButton(type: .system)

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "BDSDK Demo"
        view.backgroundColor = .white
        configureInterface()
        updateStatus("Initializing...", color: .darkGray)
        appendLog("BDSDK init called from AppDelegate")
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(initializationDidFinish(_:)),
            name: .bdsdkInitializationDidFinish,
            object: nil
        )
    }

    private func configureInterface() {
        let titleLabel = UILabel()
        titleLabel.text = "Game Center Integration"
        titleLabel.font = .boldSystemFont(ofSize: 26)
        titleLabel.textColor = UIColor(red: 0.08, green: 0.18, blue: 0.31, alpha: 1)

        statusLabel.font = .systemFont(ofSize: 16, weight: .semibold)
        statusLabel.numberOfLines = 0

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
            openButton,
            logCaption,
            logTextView,
        ])
        stack.axis = .vertical
        stack.spacing = 12
        stack.setCustomSpacing(22, after: statusLabel)
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)

        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
            stack.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 28),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -20),
            openButton.heightAnchor.constraint(equalToConstant: 48),
        ])
    }

    private func stylePrimaryButton(_ button: UIButton) {
        button.backgroundColor = UIColor(red: 0.11, green: 0.43, blue: 0.82, alpha: 1)
        button.setTitleColor(.white, for: .normal)
        button.titleLabel?.font = .systemFont(ofSize: 16, weight: .semibold)
        button.layer.cornerRadius = 10
    }

    @objc private func initializationDidFinish(_ notification: Notification) {
        if let error = notification.userInfo?["error"] as? NSError {
            updateStatus("Initialization failed", color: .red)
            appendLog("init failed: \(error.code)")
            return
        }
        updateStatus("Initialization succeeded", color: UIColor(red: 0.09, green: 0.55, blue: 0.28, alpha: 1))
        appendLog("init successed")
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
