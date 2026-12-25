#!/usr/bin/env bash

set -euo pipefail

echo "SCRIPT_DIR: $SCRIPT_DIR"
echo "Target platform set to: $TARGET"
echo "Rust target: $TARGET_ARCH"
echo "Docker architecture: $DOCKER_ARCH"

echo "构建 Vue 项目..."
cd "$SCRIPT_DIR"

pnpm_cmd install --frozen-lockfile

"$SCRIPT_DIR/gen_ts_bindings.sh" --if-stale

pnpm_cmd --filter landscape-webui build

rm -rf "$SCRIPT_DIR/output/static"
mkdir -p "$SCRIPT_DIR/output/static"

echo "复制 Vue 构建产物到 output/static..."
cp -r "$SCRIPT_DIR/landscape-webui/dist/." "$SCRIPT_DIR/output/static/"
