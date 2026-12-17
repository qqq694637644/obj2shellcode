#!/usr/bin/env python3
"""
静态校验三段 shellcode 的位置无关元数据：

- relocations(DIR32) 必须为空
- 跨模块引用必须全部是 rel32_imports，且每个 offset 前面一条指令是 E8(call rel32)
- 用一组任意 RVA 模拟导入脚本的链接计算，验证回填后的 call 目标正好落在
  被引用段的导出偏移上（即结果与 ImageBase 无关）

用法：
    python 上海冲锋\verify_three_stage.py
"""

import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BIN_DIR = ROOT

EXPECTED = {
    "ShellCodeOEP": {
        "exports": {"first_ShellCodeOEP": 0},
        "imports": ["export_InitEnv"],
    },
    "InitEnv": {
        "exports": {"export_InitEnv": 0},
        "imports": ["export_FindHash"] * 27,
    },
    "FindHash": {
        "exports": {"export_FindHash": 0},
        "imports": [],
    },
}

# 任意一组互不冲突的模拟 RVA；测试真正的导入脚本时由脚本自行挑选实际 RVA。
SIM_RVAS = {
    "ShellCodeOEP": 0x17110,
    "InitEnv": 0x6B60,
    "FindHash": 0x34690,
}


def load(name: str):
    bin_path = BIN_DIR / (name + ".bin")
    json_path = BIN_DIR / (name + ".json")
    data = bin_path.read_bytes()
    info = json.loads(json_path.read_text(encoding="utf-8"))
    return data, info


def main() -> int:
    loaded = {}
    for name, expected in EXPECTED.items():
        data, info = load(name)
        loaded[name] = (data, info)

        if info.get("relocations"):
            print("[FAIL] %s 仍包含 DIR32 relocations: %s" % (name, info["relocations"]))
            return 1
        if info.get("exports") != expected["exports"]:
            print("[FAIL] %s exports=%s，期望 %s" % (name, info.get("exports"), expected["exports"]))
            return 1

        imports = info.get("rel32_imports", [])
        if [x["symbol"] for x in imports] != expected["imports"]:
            print("[FAIL] %s rel32_imports=%s" % (name, [x["symbol"] for x in imports]))
            return 1

        for item in imports:
            off = int(item["offset"])
            if off < 1 or off + 4 > len(data):
                print("[FAIL] %s import offset out of range: %d" % (name, off))
                return 1
            if data[off - 1] != 0xE8:
                print(
                    "[FAIL] %s offset %d 前面的字节是 0x%02X，期望 E8(call rel32)"
                    % (name, off, data[off - 1])
                )
                return 1

        print("[OK] %-12s size=%d exports=%s imports=%d" % (name, len(data), info["exports"], len(imports)))

    def export_rva(symbol: str) -> int:
        for name, (data, info) in loaded.items():
            if symbol in info["exports"]:
                return SIM_RVAS[name] + info["exports"][symbol]
        raise KeyError(symbol)

    patched = {}
    for name, (data, info) in loaded.items():
        blob = bytearray(data)
        source_rva = SIM_RVAS[name]
        for item in info.get("rel32_imports", []):
            off = int(item["offset"])
            target_rva = export_rva(item["symbol"])
            site_rva = source_rva + off
            disp = target_rva - (site_rva + 4)
            struct.pack_into("<i", blob, off, disp)
        patched[name] = bytes(blob)

    for name, (data, info) in loaded.items():
        blob = patched[name]
        for item in info.get("rel32_imports", []):
            off = int(item["offset"])
            disp = struct.unpack_from("<i", blob, off)[0]
            next_rva = SIM_RVAS[name] + off + 4
            resolved = (next_rva + disp) & 0xFFFFFFFF
            expected = export_rva(item["symbol"]) & 0xFFFFFFFF
            if resolved != expected:
                print(
                    "[FAIL] %s rel32@0x%X -> 0x%08X，期望 0x%08X"
                    % (name, off, resolved, expected)
                )
                return 1
            print(
                "[OK] %-12s rel32@0x%X (%s) -> RVA 0x%08X (ImageBase 无关)"
                % (name, off, item["symbol"], resolved)
            )

    print("[PASS] three-stage shellcode metadata and REL32 linking are ASLR-independent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
