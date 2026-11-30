#!/bin/sh
# Action2MCP 后台启动脚本（Linux / macOS 终端）
cd "$(dirname "$0")" || exit 1
chmod +x ./a2m 2>/dev/null
exec ./a2m start "$@"
