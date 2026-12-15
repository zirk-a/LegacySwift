# LegacySwift 0.1

Swift 5.6.3 frontend targeting ARMv7, with an iOS 5 compatibility runtime and standalone Mach-O linking, post-linking and IPA packaging.

## Components

- macOS ARM64 and x86_64 frontends
- iOS ARM64 frontend
- iOS 5 ARMv7 compatibility runtime, including all Frameworks and LinkSupport files
- `Tools/legacy-link`, `Tools/legacy-postlink` and `Tools/legacy-ipa`

For the macOS frontend, install the matching Swift 5.6.3 host toolchain and Xcode 13.4.1 with the iPhoneOS 15.5 SDK. Set `LEGACYSWIFT_HOST_TOOLCHAIN`, `LEGACYSWIFT_SDK` and `DEVELOPER_DIR` as necessary. The Swift compiler target is `armv7-apple-ios7.0`; the compatibility linker and post-linker produce an iOS 5 ARMv7 executable.

The package tools accept explicitly selected object files, static archives, resources and runtime locations. Use `--help` for each entry point. `legacy-link` emits a raw linked executable; `legacy-postlink` accepts a raw executable; `legacy-ipa` performs the complete pipeline. `ldid` is required for ad-hoc signing for a compatible jailbroken device. Entitlements are only supplied when explicitly requested.

The tested profile uses programmatic UIKit. Modern storyboards, scenes, frameworks and unsupported language/runtime features are not automatically backported. Device and simulator compatibility beyond the tested profile is not implied.

## Credits

Swift and its runtime are based on the Swift project. See the accompanying upstream license notices. The early Swift-on-legacy-iOS work by J_W_I_ is acknowledged:
- https://j-w-i.org/swiftios6.html
- https://j-w-i.org/swiftonios6guidepart1.html

Third-party components retain their own licenses. Apple SDK and toolchain dependencies must be obtained separately through legitimate installations.
