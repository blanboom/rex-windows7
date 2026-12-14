# 构建说明 / Build instructions

## 准备 payload 目录（中文）

`build_onefile.py` 需要一个按如下布局准备好的 `RexWin7/` 目录（与脚本同目录）：

```
RexWin7/
  rex.exe            <- patcher/rebase_latest.py 输出的补丁后 rex 主程序
  server/            <- rex 官方安装中的 bin\ 运行时文件（api-ms-*.dll、ucrtbase.dll、
                        字体、以及其他 rex 自带运行时），获取方式：在任意一台 Win10+
                        机器上正常安装一次官方 rex，复制 %LOCALAPPDATA%\Superlogical\Rex\bin\
                        下的内容（rex-server.exe / OpenConsole.exe / rex-server.hash 不需要，
                        它们由补丁后的 rex.exe 内嵌 zip 自解压）
  server/k32w7.dll   <- shims/prebuilt/ 中的预编译 shim（或自行用源码编译）
  server/ntw7.dll、u32w7.dll、uiaw7.dll、k32w7xxx.dll、w7bcryptprimitiv.dll、
  server/pathw7.dll、rtw7.dll、dxw7.dll
  server/winpty.dll、winpty-agent.exe  <- third_party/winpty/
  openssh/           <- Microsoft Win32-OpenSSH release 解压出的 ssh.exe/scp.exe/sftp.exe 等
  d3d11.dll、dxgi.dll    <- 可选：DXVK 1.10.3 x64，用于 Vulkan GPU 路径
  vulkan-1.dll           <- 可选：Vulkan loader，用于 Vulkan GPU 路径
```

然后：

```bat
python build_onefile.py ..\launcher\rexonefile.exe Rex-Win7-onefile.exe
```

## Payload layout (English)

`build_onefile.py` expects a `RexWin7/` directory next to it:

- `rex.exe` — output of `patcher/rebase_latest.py`
- `server/` — the runtime files from an official rex install's `bin\` directory
  (install official rex once on any Windows 10+ machine and copy
  `%LOCALAPPDATA%\Superlogical\Rex\bin\`; `rex-server.exe`, `OpenConsole.exe` and
  `rex-server.hash` are not needed — they self-extract from the patched rex.exe)
- `server/*.dll` — the shim DLLs from `shims/prebuilt/` (or built from source)
- `server/winpty.dll`, `winpty-agent.exe` — from `third_party/winpty/`
- `openssh/` — the Microsoft Win32-OpenSSH release binaries
- `d3d11.dll`, `dxgi.dll` — optional DXVK 1.10.3 x64 files for the Vulkan GPU path
- `vulkan-1.dll` — optional Vulkan loader for the Vulkan GPU path

Then run `python build_onefile.py ..\launcher\rexonefile.exe Rex-Win7-onefile.exe`.
