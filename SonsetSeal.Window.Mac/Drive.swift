#if DRIVE
import SwiftUI

/// Only in the test build (swiftc -D DRIVE), never in the program that ships: does what the buttons do, one step at a time, and saves a picture of the real window after each.
/// FILESEAL_DRIVE="practice;check:/a|/b;seal:/a;shot:name"   FILESEAL_SHOTS=/folder
enum Drive {
    @MainActor static func run(_ m: Model) async {
        let env = ProcessInfo.processInfo.environment
        guard let steps = env["FILESEAL_DRIVE"], let folder = env["FILESEAL_SHOTS"] else { return }
        try? await Task.sleep(nanoseconds: 1_500_000_000)
        for step in steps.split(separator: ";") {
            let p = step.split(separator: ":", maxSplits: 1).map(String.init), files = p.count > 1 ? p[1].split(separator: "|").map(String.init) : []
            switch p[0] {
            case "practice": m.practice(true)
            case "stop": m.practice(false)
            case "check": m.tab = .check; m.check(files)
            case "open": NotificationCenter.default.post(name: .init("DriveOpen"), object: p[1])
            case "again": m.checkAnother()
            case "sealtab": m.tab = .seal; m.sealing = .ready
            case "form": m.tab = .seal; m.sealing = .form(files)
            case "seal": m.tab = .seal; m.seal(files, what: files.count == 1 ? "Boiler service note" : nil, madeFor: "Leasing team", madeBy: "J. Smith")
            case "paste": NotificationCenter.default.post(name: .init("DrivePaste"), object: p[1])
            case "press": NotificationCenter.default.post(name: .init("DrivePress"), object: p[1])
            case "joining": m.joining = true
            case "join": _ = await m.join(p[1], "Marketing Department")
            case "size": let s = p[1].split(separator: "x").compactMap { Double($0) }; window?.setContentSize(NSSize(width: s[0], height: s[1]))
            case "wait": try? await Task.sleep(nanoseconds: UInt64(Double(p[1])! * 1e9))
            case "shot":
                try? await Task.sleep(nanoseconds: 900_000_000)
                if let v = window?.contentView?.superview ?? window?.contentView, let r = v.bitmapImageRepForCachingDisplay(in: v.bounds) {
                    v.cacheDisplay(in: v.bounds, to: r); try? r.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: folder + "/" + p[1] + ".png"))
                }
            default: break
            }
            try? await Task.sleep(nanoseconds: 1_200_000_000)
        }
        NSApp.terminate(nil)
    }
    @MainActor private static var window: NSWindow? { NSApp.windows.first { $0.isVisible && $0.contentView != nil } }
}
#endif
