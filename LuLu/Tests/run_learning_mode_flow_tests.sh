#!/bin/bash

#
# run_learning_mode_flow_tests.sh
# compiles the real extension sources (minus main.m) w/ the learning mode flow tests, and runs them
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXT_DIR="$SCRIPT_DIR/../Extension"
SHARED_DIR="$SCRIPT_DIR/../Shared"
TEST_BINARY="$(mktemp -d)/test_learning_mode_flows"

#extension sources, except its entry point (the test provides the globals)
SOURCES=()
for source in "$EXT_DIR"/*.m "$SHARED_DIR"/*.m; do
    [ "$(basename "$source")" = "main.m" ] && continue
    SOURCES+=("$source")
done

clang -fobjc-arc -fmodules -w \
      -framework Foundation -framework NetworkExtension -framework Security -framework AppKit \
      -lbsm -lEndpointSecurity \
      -I "$EXT_DIR" -I "$SHARED_DIR" -I "$SCRIPT_DIR/../App" \
      -o "$TEST_BINARY" \
      "$SCRIPT_DIR/test_learning_mode_flows.m" "${SOURCES[@]}"

"$TEST_BINARY"
