import AppKit
let url = URL(string: CommandLine.arguments[1])!
let receiver = URL(fileURLWithPath: CommandLine.arguments[2])
var completed = false
var opened = false
NSWorkspace.shared.open([url], withApplicationAt: receiver, configuration: NSWorkspace.OpenConfiguration()) { app, error in
    opened = app != nil && error == nil
    completed = true
    if let error { fputs("open error: \((error as NSError).domain) \((error as NSError).code)\n", stderr) }
}
let deadline = Date().addingTimeInterval(5)
while !completed && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
print(opened ? "OPENED" : "BLOCKED")
