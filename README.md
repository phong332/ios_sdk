# BDSDK iOS Demo

This Swift demo shows the partner integration flow documented in the BDSDK integration guide:

1. Open `BDSDKDemo.xcodeproj` in Xcode. The compiled SDK is included at `Frameworks/BDSDK.xcframework`.
2. Select the `BDSDKDemo` scheme and run on an iOS 12.0 or later iPhone/iPad device, iOS Simulator, or **My Mac (Designed for iPhone/iPad)** on an Apple Silicon Mac.
3. Confirm that the Xcode console contains `[DDX] register success`, then tap **Open Game Center**.

The application calls only the public BDSDK initialization and Game Center APIs. `AppDelegate` passes the `launchOptions` received by `didFinishLaunchingWithOptions` into the initialization call. Callback results appear in the on-screen log. The public entry point is `BDSDKManager.shared`.

For a physical device, select a valid development team under **Signing & Capabilities**. The bundled `BDSDK.xcframework` is already configured as **Embed & Sign**. After rebuilding or replacing the XCFramework, use **Product > Clean Build Folder** before running so Xcode does not reuse an older embedded framework from DerivedData.
