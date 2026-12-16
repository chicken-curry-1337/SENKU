#!/bin/sh
# Build the Swift notes demo against the uniffi bindings.
set -e
cd "$(dirname "$0")/.."
ROOT=$(pwd)
cargo build -p senku-ffi
mkdir -p target/demo
swiftc \
  bindings/swift/senku_ffi.swift \
  demo/NotesDemo/main.swift \
  -import-objc-header bindings/swift/senku_ffiFFI.h \
  -L target/debug -lsenku_ffi \
  -Xlinker -rpath -Xlinker "$ROOT/target/debug" \
  -o target/demo/notes-demo
echo "built target/demo/notes-demo"
echo "try it: ./target/demo/notes-demo /tmp/notes-a.db alice"
