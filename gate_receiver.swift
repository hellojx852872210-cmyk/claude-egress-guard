import AppKit
final class Receiver: NSObject, NSApplicationDelegate {
    func application(_ application: NSApplication, open urls: [URL]) {
        let marker = Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("received.txt")
        let old = (try? String(contentsOf: marker, encoding: .utf8)) ?? ""
        try? (old + "received\n").write(to: marker, atomically: true, encoding: .utf8)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { NSApp.terminate(nil) }
    }
}
let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
let receiver = Receiver()
app.delegate = receiver
app.run()
