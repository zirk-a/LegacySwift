# LegacySwift

Swift runtime and linking support for native ARMv7 iOS applications. LegacySwift enables Swift 5.6.3 code to run on older iOS releases by combining compiler resources, runtime libraries and compatibility providers for system APIs. It is the shared runtime used by [LegacyXcode](https://github.com/zirk-a/LegacyXcode), and also provides standalone linking tools.

## Features

- Target-specific compatibility profiles for iOS 5–10 and experimental iOS 4.1, with iOS 4.x hardware validation limited to iOS 4.3.5 and additional validation on representative later releases.
- Swift runtime and standard library overlays, Objective-C and UIKit compatibility, Dispatch support and historical system-library routing through Atlas and ASCL.
- Linking, post-linking and IPA packaging for ARMv7 applications.

## Downloads

| Package | Purpose |
| --- | --- |
| [ARMv7 runtime](https://github.com/zirk-a/LegacySwift/releases/download/v0.1/LegacySwift-0.1-runtime-ios-armv7.tar.gz) | Required runtime, SDK resources and link support |
| [Source archive](https://github.com/zirk-a/LegacySwift/releases/download/v0.1/LegacySwift-0.1-sources.tar.gz) | Compatibility tooling and standalone sources |
| [macOS ARM64 compiler](https://github.com/zirk-a/LegacyXcode/releases/download/v0.1/LegacySwift-0.1-macos-arm64.tar.gz) | Apple Silicon Swift 5.6.3 frontend |
| [macOS x86_64 compiler](https://github.com/zirk-a/LegacyXcode/releases/download/v0.1/LegacySwift-0.1-macos-x86_64.tar.gz) | Intel Swift 5.6.3 frontend |
| [iOS ARM64 compilers](https://github.com/zirk-a/LegacyXcode/releases/download/v0.1/LegacySwift-0.1-ios-arm64.tar.gz) | Standalone frontends for compatible jailbroken iOS hosts |

## Use with LegacyXcode

Download the ARMv7 runtime and the compiler for your Mac, keep both archives compressed, and follow the [LegacyXcode installation guide](https://github.com/zirk-a/LegacyXcode#install). Select the LegacySwift backend and the desired deployment target in Xcode. LegacyXcode manages the compiler, target runtime and linking steps, including Adaptive packaging when selected.

## Standalone use

For command-line development, see the [standalone guide](Standalone/README.md). It documents `legacy-link`, `legacy-postlink` and `legacy-ipa` for the iOS 5 profile, with explicit inputs and runtime paths. The current integrated linkers are published in [RuntimeLinkers/](RuntimeLinkers/); these are distinct from the standalone implementation. For on-device compiler hosts see [iOS host support](Standalone/iOS-Host-Support/README.md).

## Limitations

The compiler's ARMv7 Swift target is iOS 7; the compatibility link and post-link stages produce the selected legacy deployment profile. The iOS 4 file-coordination provider is process-local. Not all modern frameworks, Swift features or third-party libraries are compatible. Host validation to date covers Apple Silicon only. A compatible jailbreak is required to run the generated legacy applications.

## Related projects

| Project | Purpose |
| --- | --- |
| [LegacyXcode](https://github.com/zirk-a/LegacyXcode) | Xcode integration, project templates and application packaging |
| [LegacySwift](https://github.com/zirk-a/LegacySwift) | Swift runtime and compatibility linkers |
| [LegacyGo](https://github.com/zirk-a/LegacyGo) | Go compiler and ARMv7 runtime |
| [LegacyRust](https://github.com/zirk-a/LegacyRust) | Rust compiler and ARMv7 target |
| [LegacyWasm](https://github.com/zirk-a/LegacyWasm) | WAMR and CyberKit embedded runtimes |

## Credits and licenses

See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and the `licenses/` directory for upstream components and their respective licenses. Apple SDKs and tools must be obtained separately through legitimate installations.

Special thanks to [J_W_I_](https://j-w-i.org/swiftios6.html) for the original Swift on iOS 6 research and inspiration. See also the [original guide](https://j-w-i.org/swiftonios6guidepart1.html).
Built on Swift and LLVM/Clang, with their upstream license notices retained.
