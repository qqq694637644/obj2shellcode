#!/usr/bin/env python3
r"""
一键构建 Shanghai 三段位置无关 shellcode：

1. 用现有 obj-shellcode 工程重建 Win32 生成器（Release|Win32）。
2. 用现有 payload 工程分别构建三个单文件配置：
   ShellOEP / ShellInitEnv / ShellFindHash（均为 Win32，参数取自“大小优化”）。
3. 对每个 lib 运行生成器，输出：
   上海冲锋\ShellCodeOEP.bin + .json
   上海冲锋\InitEnv.bin + .json
   上海冲锋\FindHash.bin + .json

用法：
    python 上海冲锋\build_three_stage.py

环境变量：
    VCPKG_INCLUDE  nlohmann/json.hpp 所在 include 目录。
                   缺省使用本机 vcpkg 路径。
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "上海冲锋"
OBJ_PROJ = ROOT / "obj-shellcode" / "obj-shellcode.vcxproj"
OBJ_EXE = ROOT / "obj-shellcode" / "bin" / "obj-shellcode_Win32_Release.exe"
PAYLOAD_PROJ = ROOT / "payload - 副本" / "payload.vcxproj"

BUILD_JOBS = [
    ("ShellOEP", "payload_ShellOEP_Win32.lib", "ShellCodeOEP"),
    ("ShellInitEnv", "payload_ShellInitEnv_Win32.lib", "InitEnv"),
    ("ShellFindHash", "payload_ShellFindHash_Win32.lib", "FindHash"),
]

DEFAULT_VCPKG_INCLUDE = (
    r"F:\Maye-13.6.0.230528\Tools\vcpkg-master\installed\x64-windows\include"
)


def find_msbuild() -> str:
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe"
    )
    if vswhere.exists():
        try:
            out = subprocess.check_output(
                [
                    str(vswhere),
                    "-latest",
                    "-products",
                    "*",
                    "-requires",
                    "Microsoft.Component.MSBuild",
                    "-find",
                    r"MSBuild\**\Bin\MSBuild.exe",
                ],
                text=True,
                encoding="utf-8",
                errors="replace",
            ).strip()
            for line in out.splitlines():
                if line.lower().endswith("msbuild.exe"):
                    return line.strip()
        except subprocess.CalledProcessError:
            pass
    candidates = [
        r"C:\Program Files\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\MSBuild.exe",
        r"C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe",
        r"C:\Program Files\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe",
    ]
    for cand in candidates:
        if Path(cand).exists():
            return cand
    raise RuntimeError("MSBuild.exe not found")


def build_env():
    # Python 在 Windows 上会把 os.environ 的 key 统一转成大写，
    # 正好规避 MSBuild 对 HTTP_PROXY/http_proxy 这类重复大小写键的报错。
    env = dict(os.environ)
    vcpkg_include = env.get("VCPKG_INCLUDE", DEFAULT_VCPKG_INCLUDE)
    old_include = env.get("INCLUDE", "")
    env["INCLUDE"] = (
        vcpkg_include + (";" + old_include if old_include else "")
    )
    return env


def safe_print(text: str):
    enc = sys.stdout.encoding or "utf-8"
    try:
        print(text)
    except UnicodeEncodeError:
        print(text.encode(enc, "replace").decode(enc, "replace"))


def run(cmd, cwd=None):
    print("[run]", " ".join(str(c) for c in cmd))
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=build_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if proc.stdout:
        text = proc.stdout.decode("mbcs", "replace")
        safe_print(text[-4000:])
    if proc.returncode != 0:
        raise RuntimeError("command failed with code %d: %s" % (proc.returncode, cmd))


def build_generator(msbuild: str):
    run(
        [
            msbuild,
            OBJ_PROJ,
            "/t:Rebuild",
            "/p:Configuration=Release",
            "/p:Platform=Win32",
            "/m",
            "/nologo",
            "/v:m",
        ]
    )


def build_payloads(msbuild: str):
    for config, _lib_name, _out_name in BUILD_JOBS:
        run(
            [
                msbuild,
                PAYLOAD_PROJ,
                "/t:Rebuild",
                "/p:Configuration=" + config,
                "/p:Platform=Win32",
                "/m",
                "/nologo",
                "/v:m",
            ]
        )


def run_generator():
    if not OBJ_EXE.exists():
        raise RuntimeError("generator not built: %s" % OBJ_EXE)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for _config, lib_name, out_name in BUILD_JOBS:
        lib_path = PAYLOAD_PROJ.parent / "bin" / lib_name
        if not lib_path.exists():
            raise RuntimeError("payload lib not built: %s" % lib_path)
        run([OBJ_EXE, lib_path, out_name], cwd=OUT_DIR)
        print("[ok] %s -> %s{.bin,.json}" % (lib_path.name, out_name))


def main() -> int:
    try:
        msbuild = find_msbuild()
        print("[*] MSBuild:", msbuild)
        build_generator(msbuild)
        build_payloads(msbuild)
        run_generator()
        print("[SUCCESS] three-stage shellcode build complete")
        return 0
    except Exception as exc:
        safe_print("[ERROR] " + str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
