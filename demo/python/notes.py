#!/usr/bin/env python3
"""senku notes demo (spec 11, M5): two engines paired and synced over a real
TCP session through the Python bindings.

Run from the repo root:
    DYLD_LIBRARY_PATH=target/debug python3 demo/python/notes.py
"""

import json
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "bindings", "python"))

# the generated loader looks for the dylib next to itself; DYLD_LIBRARY_PATH
# is stripped by the signed system python, so link it here after cargo build
_dylib = os.path.join(ROOT, "bindings", "python", "libsenku_ffi.dylib")
_built = os.path.join(ROOT, "target", "debug", "libsenku_ffi.dylib")
if not os.path.exists(_dylib) and os.path.exists(_built):
    os.symlink(os.path.relpath(_built, os.path.dirname(_dylib)), _dylib)

from senku_ffi import ChangeCallback, NotesEngine  # noqa: E402


class Recorder(ChangeCallback):
    def __init__(self):
        self.events = []

    def on_change(self, collection, doc_id, origin):
        self.events.append((doc_id, origin))


def main():
    tmp = tempfile.mkdtemp(prefix="senku-py-")
    a = NotesEngine.open(os.path.join(tmp, "a.db"), "alice", False)
    b = NotesEngine.open(os.path.join(tmp, "b.db"), "bob", False)
    print(f"alice: {a.device_id()[:8]}…  bob: {b.device_id()[:8]}…")

    # mutual pairing, like scanning each other's QR codes
    a.add_peer(b.pair_qr())
    b.add_peer(a.pair_qr())

    rec = Recorder()
    b.subscribe(rec)

    port = json.loads(a.status_json())["listen"].rsplit(":", 1)[1]
    stats = b.connect(f"127.0.0.1:{port}")
    print(f"connect: sent {stats.sent} received {stats.received} applied {stats.applied}")

    a.put_text("shopping", "milk and bread")
    time.sleep(1.0)
    assert b.get_text("shopping") == "milk and bread", "edit did not reach bob"

    b.put_text("shopping", "milk, bread and cheese")
    time.sleep(1.0)
    assert a.get_text("shopping") == "milk, bread and cheese", "edit did not reach alice"

    assert ("shopping", "network") in rec.events, f"no network callback: {rec.events}"
    assert a.list_docs() == ["shopping"] == b.list_docs()
    print(f"live events on bob: {rec.events}")
    print("PASS: offline-first notes synced both ways with live callbacks")


if __name__ == "__main__":
    main()
