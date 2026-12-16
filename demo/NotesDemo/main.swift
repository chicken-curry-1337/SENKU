// senku notes demo (spec 11, M5): a tiny terminal notes app on top of the
// Swift bindings. Open it on two machines, `pair`/`add` once, and edits
// merge live over mDNS — offline-first, character-level CRDT text.

import Foundation

// line-buffer stdout so piped/redirected output streams like a terminal
setvbuf(stdout, nil, _IOLBF, 0)

let args = CommandLine.arguments
guard args.count >= 3 else {
    print("usage: notes-demo <db-path> <device-name>")
    exit(1)
}

let engine: NotesEngine
do {
    engine = try NotesEngine.open(path: args[1], name: args[2], discover: true)
} catch {
    print("failed to open engine: \(error)")
    exit(1)
}

print("senku notes — device \(engine.deviceId())")
print("mDNS on: paired peers on this network are found automatically")
print("pairing is mutual: run `pair` on both devices, then `add` each code on the other")
print("commands: list | new <doc> <text> | del <doc> | pair | add <qr> | connect <ip:port> | status | quit")

final class LivePrinter: ChangeCallback {
    func onChange(collection: String, docId: String, origin: String) {
        print("  ⟳ \(docId) updated (\(origin))")
    }
}
engine.subscribe(callback: LivePrinter())

while true {
    guard let line = readLine() else { break }
    let trimmed = line.trimmingCharacters(in: .whitespaces)
    guard !trimmed.isEmpty else { continue }
    let parts = trimmed.split(separator: " ", maxSplits: 2).map(String.init)
    do {
        switch parts[0] {
        case "list":
            for doc in try engine.listDocs() {
                let text = (try engine.getText(doc: doc)) ?? ""
                let preview = text.replacingOccurrences(of: "\n", with: " ⏎ ")
                print("  \(doc): \(preview)")
            }
        case "new", "edit":
            guard parts.count == 3 else { print("usage: \(parts[0]) <doc> <text>"); continue }
            try engine.putText(doc: parts[1], text: parts[2])
        case "del":
            guard parts.count == 2 else { print("usage: del <doc>"); continue }
            try engine.delete(doc: parts[1])
        case "pair":
            print(try engine.pairQr())
        case "add":
            let qr = trimmed.dropFirst(4).trimmingCharacters(in: .whitespaces)
            try engine.addPeer(qr: qr)
            print("peer added")
        case "connect":
            guard parts.count == 2 else { print("usage: connect <ip:port>"); continue }
            let r = try engine.connect(addr: parts[1])
            print("sent \(r.sent) received \(r.received) applied \(r.applied)")
        case "status":
            print(try engine.statusJson())
        case "quit":
            exit(0)
        default:
            print("unknown command: \(parts[0])")
        }
    } catch {
        print("error: \(error)")
    }
}
