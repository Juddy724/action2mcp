#!/bin/sh
# Action2MCP 后台启动脚本（macOS；推荐直接双击 Action2MCP.app 完全无终端启动）
cd "$(dirname "$0")" || exit 1
# 解除 macOS 对下载文件的隔离标记，否则未签名程序会被拦截
xattr -dr com.apple.quarantine . 2>/dev/null
chmod +x ./a2m 2>/dev/null
if ./a2m start; then
  # 服务已在后台独立运行，自动关闭本终端窗口（即使手动关闭窗口也不会停止服务）
  osascript -e 'tell application "Terminal" to close (every window whose frontmost is true)' >/dev/null 2>&1 &
else
  echo ""
  echo "启动失败，按回车键关闭此窗口…"
  read -r _
  exit 1
fi
