# rex-windows7

**English README: [README.md](README.md)**

让 [Rex](https://superlogical.com)（终端 / SSH 工具）在 Windows 7 SP1 上运行的兼容层与补丁管线。

---

## 重要声明

- **Rex 的 Windows 版目前处于内测阶段，本项目不包含、也不提供任何 Rex 二进制或下载链接。你必须自行合法获得 rex-win32 安装程序（`rex.exe`），并遵守 Rex 自身的许可条款。**
- 本项目仅包含：补丁脚本（对**你自己持有的** rex 二进制做字节级修补）、自主编写的兼容 shim 源码及预编译 DLL、单文件启动器源码与构建脚本。
- 补丁后的产物含有 Rex 的代码，请勿再分发；仅供个人在自己机器上使用。

## 实测可用版本

- **rex-win32 `0.1.1-preview.53`**（补丁管线机械化重建，补丁点按字节模式自动定位，理论上也适用于相邻 preview 版本；版本更新后重新运行 `rebase_latest.py` 即可）
- 宿主验证环境：Windows 7 SP1 x64（QEMU 虚拟机与 Intel 核显物理机双环境实测）
- 远程测试目标：OpenSSH sshd（Windows/Linux）

## 已验证功能矩阵

| 功能 | 状态 | 验证环境 |
|---|---|---|
| GUI 启动、DXGI/D3D11 渲染 | 通过 | 物理机（Intel 核显）+ QEMU |
| rex-server 命名管道服务链 | 通过 | QEMU + 物理机 |
| ssh 连接（密码认证） | 通过 | QEMU + 物理机 + Server 2022 |
| **原生 "Enter Password" 密码框**（rex 自己渲染） | 通过 | QEMU Win7 实测，sshd 日志确认 Accepted |
| **原生 "Trust This Host?" host key 确认框**（按钮式） | 通过 | Server 2022 实测，known_hosts 自动写入 |
| 密码内存缓存（同一会话新终端免密） | 通过 | QEMU Win7——输一次密码后 4 个终端自动静默认证（sshd 日志实证） |
| GBK/中文输出（CP936→UTF-8 转码） | 通过 | QEMU |
| winpty 交互式输入 | 通过 | QEMU |
| 交互终端创建（伪控制台全链） | 通过 | QEMU（rex-server new → powershell 交互输入输出实测） |
| 复杂 TUI / OSC 序列 | 通过 | QEMU |

## 原理

Rex 面向 Windows 10+，在 Windows 7 上缺失三类能力，本项目逐项补齐：

1. **API 缺口**：rex 依赖的大量 `kernel32/ntdll/user32/uiautomationcore/advapi32/bcryptprimitives` 新 API 在 Win7 不存在。
   做法是 PE import 重定向：把 rex.exe（及内嵌 zip 里的 rex-server.exe / OpenConsole.exe）的导入表改写到一组 shim DLL（`k32w7.dll`、`ntw7.dll`、`u32w7.dll`、`uiaw7.dll`、`k32w7xxx.dll`、`w7bcryptprimitiv.dll` 等），shim 里缺失的函数用 Win7 等价物实现，存在的直接转发。此思路与 vxkex 类似。
2. **ConPTY 缺口**：rex 的终端架构依赖 Windows 10 的伪控制台（ConPTY）。`k32w7.dll` 实现了一套假 ConPTY（`CreatePseudoConsole` 等），底层驱动开源项目 **winpty** 的 agent，并做 CP936(GBK)→UTF-8 编码转换。
3. **单文件封装 + 原版形态安装**：`launcher/rex_onefile.c` 只负责解包运行时并启动安装后的入口。安装目录根部的 `rex.exe` 就是补丁后的 Rex 本体，不再是代理；没有 `rex-core.exe`，也没有第二层 launcher 进程。`bin/` 为 server 运行时与 OpenSSH。`k32w7.dll` 在进程加载时把自身目录及相邻 `bin` 目录注入该进程私有 PATH，因此资源管理器、快捷方式和第三方软件直接启动 `rex.exe` 时也能解析 `ssh.exe`，且不写注册表、不污染系统 PATH。Rex 运行时还会监听其安装器写入的自定义安装位置，把私有 shim 同步到该目录，在无额外代理进程的情况下保留原来的安装修复能力。

密码与 host key 完全使用 rex 原生链路（ssh → `SSH_ASKPASS=rex-server.exe` → rex GUI 原生对话框），内存级密码缓存也是 rex 原生 `rememberedAnswer` 机制——本项目不做任何替代实现，体验与原版一致。QEMU Windows 7 中端到端实测：原生密码框输入一次密码后，多个独立终端连接全部自动静默认证、零重复弹窗（sshd Accepted 日志实证）。

## 构建

准备：

- Windows 10+ 构建机，Python 3 + `pip install pefile`
- [w64devkit](https://github.com/skeeto/w64devkit)（或任意 mingw-w64 GCC）
- 你自己持有的 rex-win32 内测二进制（`rex.exe`）
- Microsoft Win32-OpenSSH（[官方 releases](https://github.com/PowerShell/Win32-OpenSSH/releases)）

步骤：

```bat
rem 1. 补丁 rex 主程序与其内嵌 zip（server/OpenConsole）
python patcher\rebase_latest.py rex.exe rex-patched.exe

rem 2. 编译启动器（可用 shims\prebuilt 里的预编译 shim DLL）
cd launcher
windres rexicon.rc rexicon.o
gcc -Os -ffreestanding -nostdlib -mno-stack-arg-probe -mwindows -o rexonefile.exe rex_onefile.c rexicon.o -lkernel32 -Wl,--no-insert-timestamp

rem 3. 组装单文件安装包（按 build_onefile.py 顶部注释准备 payload 目录）
python build\build_onefile.py launcher\rexonefile.exe Rex-Win7-onefile.exe
```

## 致谢 / 使用的开源项目

- [winpty](https://github.com/rprichard/winpty)（MIT）—— Windows 伪终端，Win7 上的 ConPTY 替代
- [Win32-OpenSSH](https://github.com/PowerShell/Win32-OpenSSH)（BSD 风格许可证）—— ssh/scp/sftp 客户端套件
- [w64devkit](https://github.com/skeeto/w64devkit)（Unlicense）—— mingw-w64 构建工具链
- [pefile](https://github.com/erocarrera/pefile)（MIT）—— PE 文件解析，补丁管线依赖
- [QEMU](https://www.qemu.org)（GPLv2）—— Windows 7 虚拟机验证环境

`shims/` 与 `launcher/` 下的代码为本项目原创，以 MIT 许可证发布。`third_party/winpty/` 中的二进制来自 winpty 项目（MIT），版权归原作者所有。
