import SwiftUI

@MainActor final class Delegate: NSObject, NSApplicationDelegate {
    static let model = Model()
    func application(_ application: NSApplication, open urls: [URL]) { let files = urls.filter(\.isFileURL).map(\.path); if !files.isEmpty { Self.model.received(files) } }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main struct FileSeal: App {
    @NSApplicationDelegateAdaptor private var delegate: Delegate
    var body: some Scene {
        Window("File Seal", id: "main") {
            Root().environmentObject(Delegate.model).preferredColorScheme(.light)
                #if DRIVE
                .task { await Drive.run(Delegate.model) }
                #endif
        }
        .windowStyle(.hiddenTitleBar).defaultSize(width: 760, height: 700).windowResizability(.contentMinSize)
        .commands { CommandGroup(replacing: .newItem) {}; CommandGroup(replacing: .help) {} }
    }
}
