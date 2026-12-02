import BDSDK
import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        BDSDKManager.shared.initialize(launchOptions: launchOptions) { configuration, error in
            NotificationCenter.default.post(
                name: .bdsdkInitializationDidFinish,
                object: nil,
                userInfo: ["configuration": configuration as Any, "error": error as Any]
            )
        }

        let window = UIWindow(frame: UIScreen.main.bounds)
        let viewController = ViewController()
        window.rootViewController = UINavigationController(rootViewController: viewController)
        window.makeKeyAndVisible()
        self.window = window
        return true
    }
}

extension Notification.Name {
    static let bdsdkInitializationDidFinish = Notification.Name("bdsdkInitializationDidFinish")
}
