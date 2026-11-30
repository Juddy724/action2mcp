' Action2MCP 无终端后台启动脚本（Windows 双击运行）
Option Explicit
Dim fso, shell, dir, exe
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
exe = dir & "\a2m.exe"
shell.CurrentDirectory = dir
' 0 = 完全隐藏命令行窗口，False = 不阻塞等待
shell.Run """" & exe & """ start", 0, False
