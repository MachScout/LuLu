#!/bin/bash

#
# run_learning_sessions_tests.sh
# compiles (against the real Extension/LearningSessions.m) and runs the learning sessions tests
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXT_DIR="$SCRIPT_DIR/../Extension"
TEST_BINARY="$(mktemp -d)/test_learning_sessions"

clang -fobjc-arc -fmodules -framework Foundation \
      -I "$EXT_DIR" -I "$SCRIPT_DIR/../Shared" \
      -o "$TEST_BINARY" \
      "$SCRIPT_DIR/test_learning_sessions.m" \
      "$EXT_DIR/LearningSessions.m"

"$TEST_BINARY"
