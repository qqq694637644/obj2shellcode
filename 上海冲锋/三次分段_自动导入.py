#!/usr/bin/env python3
from ast import If
from ctypes.wintypes import BOOL
from logging import config
from math import inf

# from pickle import TRUE
import subprocess
from tkinter import messagebox
from typing import Dict, Tuple, List, Any
import pefile
import json
import struct
import os
import requests
import psutil
import itertools  # 用于更高效地查找代码空间组合
import ctypes
import tkinter as tk
from tkinter import filedialog, simpledialog, scrolledtext


class Config:
    """
    将所有配置项集中管理，方便修改。
    """

    _SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

    try:
        _CONFIG_PATH = os.path.join(_SCRIPT_DIR, "config.json")
        with open(_CONFIG_PATH, "r", encoding="utf-8") as f:
            _config_data = json.load(f)

        进程名 = _config_data["进程名"]
        BasePath = _config_data["BasePath"]
    except (FileNotFoundError, KeyError) as e:
        print(f"[!] 配置文件 'config.json' 加载失败: {e}")
        print(
            "[!] 请确保 'config.json' 文件存在于脚本同级目录，并包含 '进程名' 和 'BasePath' 键。"
        )
        exit(1)  # 关键配置缺失，直接退出

    输出后缀 = "_output.exe"
    TARGET_PE = BasePath + 进程名
    OUTPUT_PE = TARGET_PE + 输出后缀
    CAVES_JSON_SUFFIX = ".json"
    USED_CAVES_JSON = BasePath + "used_caves.json"
    ip: str = "127.0.0.1"
    port: int = 7878
    # 用于存储 find_suitable_code_caves 返回的 RVA 地址
    Current_found_rvas = {}  # 实例化为字典，用于存储实际找到的RVA地址
    # =========================================================================
    # === 自动链接的核心：将所有Shellcode配置放入一个列表中 ===
    # =========================================================================

    SHELLCODES = [
        {
            "id": "main",  # 唯一标识符，用于内部处理
            "name": "ShellCodeOEP",
            "bin_file": os.path.join(_SCRIPT_DIR, "ShellCodeOEP.bin"),
            "json_file": os.path.join(_SCRIPT_DIR, "ShellCodeOEP.json"),
            "rva": 0,  # 显式初始化为整数，避免类型冲突
        },
        {
            "id": "InitEnv",
            "name": "InitEnv",
            "bin_file": os.path.join(_SCRIPT_DIR, "InitEnv.bin"),
            "json_file": os.path.join(_SCRIPT_DIR, "InitEnv.json"),
            "rva": 0,
        },
        {
            "id": "FindHash",
            "name": "FindHash",
            "bin_file": os.path.join(_SCRIPT_DIR, "FindHash.bin"),
            "json_file": os.path.join(_SCRIPT_DIR, "FindHash.json"),
            "rva": 0,
        },
        # {
        #     "id": "adda",
        #     "name": "adda",
        #     "bin_file": os.path.join(_SCRIPT_DIR, "adda.bin"),
        #     "json_file": os.path.join(_SCRIPT_DIR, "adda.json"),
        #     "rva": 0,
        # },
    ]
    # =========================================================================


def find_suitable_code_cavesold(
    pe: pefile.PE, shellcode_configs: List[dict]
) -> Dict[str, int] | None:
    """
    从JSON文件中为所有给定的shellcode查找独立的、足够大的代码空间。

    核心逻辑:
    - 为 'main' shellcode 从地址最低的可用空间开始搜索 (从前往后)。
    - 为其他 shellcode 从地址最高的可用空间开始搜索 (从后往前)。
    - 使用 itertools.product 高效地查找无冲突的地址组合。
    - 自动跳过之前已使用过的地址。
    """
    caves_json_file = Config.TARGET_PE + Config.CAVES_JSON_SUFFIX
    print(
        f"\n[*] 正在使用 '{caves_json_file}' 为 {len(shellcode_configs)} 个shellcode寻找合适的代码空间..."
    )

    try:
        # 1. 获取所有shellcode的实际大小
        for sc in shellcode_configs:
            sc["size"] = os.path.getsize(sc["bin_file"])
            print(f"    - '{sc['name']}' 需要大小: {sc['size']} 字节。")

        # 2. 读取并解析可用的代码空间列表
        try:
            with open(caves_json_file, "r") as f:
                available_caves = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            print(
                f"    - [!] 警告: '{caves_json_file}' 不存在或为空，将创建并视为空列表。"
            )
            available_caves = []
            with open(caves_json_file, "w") as f:
                json.dump(available_caves, f)
        for cave in available_caves:
            cave["start_address"] = int(str(cave["start_address"]), 16)

        # 3. 读取已使用的地址列表，避免重复使用
        used_addresses = set()
        try:
            with open(Config.USED_CAVES_JSON, "r") as f:
                used_addresses = set(json.load(f))
            print(f"    - 发现 {len(used_addresses)} 个已使用地址，将予以排除。")
        except (FileNotFoundError, json.JSONDecodeError):
            print("    - 未发现已使用地址记录，全新开始。")

    except FileNotFoundError as e:
        print(f"    - [!] 错误: 找不到必要文件: {e.filename}。")
        return None
    except Exception as e:
        print(f"    - [!] 错误: 处理输入文件时出错: {e}")
        return None

    # 4. 筛选出所有符合基本条件的候选空间（排除OEP和已用地址）
    if pe.OPTIONAL_HEADER is None:
        print("[!] 错误: PE文件的OPTIONAL_HEADER为None，文件可能损坏或格式不支持。")
        return None
    oep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    print(f"    - 排除原始入口点: 0x{oep_rva:X}")

    base_candidates = [
        c
        for c in available_caves
        if c["start_address"] != oep_rva and c["start_address"] not in used_addresses
    ]

    # 5. 为每个shellcode生成其候选空间列表，并根据ID应用不同的排序策略
    candidate_lists = []
    # 为了让itertools更快地找到解，可以先处理需求空间较大的shellcode，但当前按size升序也可以工作
    sorted_shellcode_configs = sorted(shellcode_configs, key=lambda x: x["size"])

    for sc in sorted_shellcode_configs:
        # 根据 shellcode ID 决定搜索方向
        if sc["id"] == "main":
            # 对于 'main'，优先使用地址靠前的空间
            # 排序键: (空间大小 升序, 起始地址 升序)
            sort_key = lambda cave: (cave["size"], cave["start_address"])
            print(f"    - 为 '{sc['name']}' (main) 配置搜索策略: 从前往后。")
        else:
            # 对于其他 shellcode，优先使用地址靠后的空间
            # 排序键: (空间大小 升序, 起始地址 降序)
            # 通过对地址取负数来实现降序排列
            sort_key = lambda cave: (cave["size"], -cave["start_address"])
            print(f"    - 为 '{sc['name']}' 配置搜索策略: 从后往前。")

        # 过滤出足够大的空间并排序
        sc_candidates = sorted(
            [c for c in base_candidates if c["size"] >= sc["size"]], key=sort_key
        )

        if not sc_candidates:
            print(f"    - [!] 错误: 找不到适用于 '{sc['name']}' 的代码空间。")
            ctypes.windll.user32.MessageBoxW(0, "文件空间耗尽", "操作完成", 0)
            return None
        candidate_lists.append(sc_candidates)

    # 6. 使用 itertools.product 查找第一个不冲突的组合
    # product 会生成所有候选列表的笛卡尔积，例如 ([c1,c2], [d1,d2]) -> (c1,d1), (c1,d2), (c2,d1), (c2,d2)
    print("[*] 正在计算无冲突的地址组合...")
    for combination in itertools.product(*candidate_lists):
        # 提取组合中所有cave的地址
        addresses = [cave["start_address"] for cave in combination]

        # 检查地址是否有重复，确保每个shellcode注入到独立空间
        if len(addresses) == len(set(addresses)):
            # 找到了一个有效的组合
            found_rvas = {}
            print(f"[+] 成功找到一组可用的注入位置:")
            for i, sc in enumerate(sorted_shellcode_configs):
                cave = combination[i]
                rva = cave["start_address"]
                found_rvas[sc["id"]] = rva
                print(
                    f"    - '{sc['name']}' 将被注入到 RVA 0x{rva:X} (空间大小: {cave['size']})"
                )

            return found_rvas

    print("    - [!] 错误: 无法为所有shellcode找到一组互不冲突的注入位置。")
    ctypes.windll.user32.MessageBoxW(
        0, "错误", "无法为所有shellcode找到一组互不冲突的注入位置", 0
    )

    return None


def find_suitable_code_caves(
    pe: pefile.PE, shellcode_configs: List[dict]
) -> Dict[str, int] | None:
    """
    从JSON文件中为所有给定的shellcode查找独立的、足够大的代码空间。

    修正后的策略:
    1. 优先处理 'main' shellcode，确保其获得尽可能低的地址。
    2. 迭代 'main' 的每一个可能性（从低地址到高地址）。
    3. 在每个可能性下，尝试为所有其他 shellcode 在剩余空间中寻找一个有效的组合（从高地址到低地址）。
    4. 返回找到的第一个完整、有效的组合。
    """
    caves_json_file = Config.TARGET_PE + Config.CAVES_JSON_SUFFIX
    print(
        f"\n[*] 使用 '{caves_json_file}' 为 {len(shellcode_configs)} 个shellcode寻找合适的代码空间 (新策略)..."
    )

    try:
        # 1. 预处理：加载所有必要信息
        for sc in shellcode_configs:
            sc["size"] = os.path.getsize(sc["bin_file"])
        with open(caves_json_file, "r") as f:
            available_caves = [
                {"start_address": int(str(c["start_address"]), 16), "size": c["size"]}
                for c in json.load(f)
            ]
        used_addresses = set()
        try:
            with open(Config.USED_CAVES_JSON, "r") as f:
                used_addresses = set(json.load(f))
        except (FileNotFoundError, json.JSONDecodeError):
            pass  # 文件不存在或为空是正常情况

        if pe.OPTIONAL_HEADER is None:
            print("[!] 错误: PE文件的OPTIONAL_HEADER为None，文件可能损坏或格式不支持。")
            return None
        oep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        base_candidates = [
            c
            for c in available_caves
            if c["start_address"] != oep_rva
            and c["start_address"] not in used_addresses
        ]
        print(
            f"    - 共找到 {len(base_candidates)} 个初始候选空间 (已排除OEP和已用地址)。"
        )

    except FileNotFoundError as e:
        print(f"    - [!] 错误: 找不到必要文件: {e.filename}。")
        return None
    except Exception as e:
        print(f"    - [!] 错误: 预处理文件时出错: {e}")
        return None

    # 2. 分离 'main' 和其他 shellcode
    main_config = next((sc for sc in shellcode_configs if sc["id"] == "main"), None)
    other_configs = [sc for sc in shellcode_configs if sc["id"] != "main"]

    if not main_config:
        print("    - [!] 错误: 在配置中找不到 id 为 'main' 的 shellcode。")
        return None

    # 3. 为 'main' 生成并排序候选列表 (最优先)
    main_candidates = sorted(
        [c for c in base_candidates if c["size"] >= main_config["size"]],
        key=lambda c: c["start_address"],  # 关键：只按地址升序排列
    )
    if not main_candidates:
        print(f"    - [!] 错误: 找不到适用于 '{main_config['name']}' 的代码空间。")
        ctypes.windll.user32.MessageBoxW(0, "文件空间耗尽", "操作完成", 0)
        return None
    print(
        f"[*] 已为 'main' 找到 {len(main_candidates)} 个候选空间，将从最低地址开始尝试。"
    )

    # 4. 迭代 'main' 的每个可能性，并尝试求解剩余部分
    for i, main_cave in enumerate(main_candidates):
        main_rva = main_cave["start_address"]
        print(
            f"\n[->] 尝试第 {i+1} 个 'main' 候选位置: RVA 0x{main_rva:X} (大小: {main_cave['size']})"
        )

        # a. 准备用于其他 shellcode 的剩余空间
        remaining_caves = [c for c in base_candidates if c["start_address"] != main_rva]

        # b. 为其他 shellcode 生成候选列表
        other_candidate_lists = []
        possible = True
        for sc in other_configs:
            # 排序键: (空间大小 升序, 起始地址 降序)
            sort_key = lambda c: (c["size"], -c["start_address"])

            sc_candidates = sorted(
                [c for c in remaining_caves if c["size"] >= sc["size"]], key=sort_key
            )

            if not sc_candidates:
                print(
                    f"    - [!] 在此假设下，无法为 '{sc['name']}' 找到可用空间。尝试下一个 'main' 位置。"
                )
                possible = False
                break
            other_candidate_lists.append(sc_candidates)

        if not possible:
            continue

        # c. 使用 itertools.product 查找其他 shellcode 的组合
        print(
            f"    - 正在为其余 {len(other_configs)} 个 shellcode 在 {len(remaining_caves)} 个剩余空间中寻找组合..."
        )
        for combination in itertools.product(*other_candidate_lists):
            addresses = [cave["start_address"] for cave in combination]
            if len(addresses) == len(set(addresses)):
                # 找到了一个有效的组合！
                print("[+] 成功！找到一个完整的解决方案:")

                found_rvas = {main_config["id"]: main_rva}
                print(
                    f"    - '{main_config['name']}' (main) 将被注入到 RVA 0x{main_rva:X}"
                )

                for j, sc in enumerate(other_configs):
                    cave = combination[j]
                    rva = cave["start_address"]
                    found_rvas[sc["id"]] = rva
                    print(
                        f"    - '{sc['name']}' 将被注入到 RVA 0x{rva:X} (空间大小: {cave['size']})"
                    )

                return found_rvas  # 返回第一个找到的完整解

        ctypes.windll.user32.MessageBoxW(
            0, "错误", "未能为其他 shellcode 找到不冲突的组合", 0
        )
        print("    - 未能为其他 shellcode 找到不冲突的组合。")

    ctypes.windll.user32.MessageBoxW(
        0, "错误", "严重错误: 遍历了所有 'main' 的可能性", 0
    )

    print(
        "\n[!] 严重错误: 遍历了所有 'main' 的可能性，但仍无法找到一个能安置所有 shellcode 的方案。"
    )
    return None


def process_and_patch_shellcode(
    pe: pefile.PE, shellcode_config: dict
) -> Tuple[bytes, dict, int]:
    """
    一个通用的函数，用于加载、重定位并返回处理后的Shellcode。
    """
    bin_file = shellcode_config["bin_file"]
    json_file = shellcode_config["json_file"]
    base_rva = shellcode_config["rva"]

    print(f"\n[*] Processing shellcode from '{bin_file}' at RVA 0x{base_rva:X}...")

    try:
        with open(bin_file, "rb") as f:
            shellcode_bytes = f.read()
        with open(json_file, "r") as f:
            shellcode_info = json.load(f)
    except FileNotFoundError as e:
        print(f"    - [!] Error: Cannot find file {e.filename}. Aborting.")
        raise

    patched_shellcode = bytearray(shellcode_bytes)
    if pe.OPTIONAL_HEADER is None:
        raise RuntimeError("OPTIONAL_HEADER is None, cannot calculate runtime base VA")
    runtime_base_va = pe.OPTIONAL_HEADER.ImageBase + base_rva
    print(f"    - Shellcode runtime base VA for relocation is: 0x{runtime_base_va:X}")

    if "relocations" in shellcode_info and shellcode_info["relocations"]:
        for reloc_offset in shellcode_info["relocations"]:
            current_val_bytes = patched_shellcode[reloc_offset : reloc_offset + 4]
            relative_offset = struct.unpack("<L", current_val_bytes)[0]
            final_addr = runtime_base_va + relative_offset
            patched_shellcode[reloc_offset : reloc_offset + 4] = struct.pack(
                "<L", final_addr
            )
            print(
                f"    - Relocated address at offset {reloc_offset}: relative 0x{relative_offset:X} -> final VA 0x{final_addr:X}"
            )
    else:
        print("    - No self-relocations found in metadata.")

    return bytes(patched_shellcode), shellcode_info, runtime_base_va


def inject_bytes_at_rva(pe: pefile.PE, rva: int, data: bytes):
    """
    在指定的RVA处注入字节。
    """
    try:
        offset = pe.get_offset_from_rva(rva)
        print(
            f"[*] Injecting {len(data)} bytes at RVA 0x{rva:X} (File Offset: 0x{offset:X})"
        )
        pe.set_bytes_at_offset(offset, data)
    except pefile.PEFormatError:
        print(f"[!] Error: Cannot map RVA 0x{rva:X} to a file offset.")
        raise


def 关闭重定位(pe: pefile.PE, 检测是否退出: bool):
    # --- 您可以将其添加到 main 函数的开头 ---
    # 1. 检查并设置 ImageBase
    # 对于32位EXE，首选的基地址通常是 0x400000
    # preferred_image_base = 0x400000
    # if pe.OPTIONAL_HEADER.ImageBase != preferred_image_base:
    #     print(f"    - Current ImageBase is 0x{pe.OPTIONAL_HEADER.ImageBase:X}. Setting it to the preferred 0x{preferred_image_base:X}.")
    #     pe.OPTIONAL_HEADER.ImageBase = preferred_image_base
    # else:
    #     print(f"    - ImageBase is already set to the preferred 0x{preferred_image_base:X}.")

    # 2. 检查并禁用 ASLR (地址空间布局随机化)
    # DYNAMIC_BASE 标志表示该文件是地址无关的，可以被重定位
    dynamic_base_flag = pefile.DLL_CHARACTERISTICS[
        "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE"
    ]
    if pe.OPTIONAL_HEADER.DllCharacteristics & dynamic_base_flag:
        if 检测是否退出:
            exit()
        print("    - ASLR (DYNAMIC_BASE flag) is currently ENABLED.")
        # 使用按位与非操作来移除该标志，从而禁用 ASLR
        pe.OPTIONAL_HEADER.DllCharacteristics &= ~dynamic_base_flag
        print("    - ASLR (DYNAMIC_BASE flag) has been DISABLED.")
    else:
        print("    - ASLR (DYNAMIC_BASE flag) is already DISABLED.")

    # 3. 检查重定位表是否已被剥离
    # 如果 RELOCS_STRIPPED 标志存在, 说明文件已不包含重定位信息，无法重定位
    relocs_stripped_flag = pefile.IMAGE_CHARACTERISTICS["IMAGE_FILE_RELOCS_STRIPPED"]
    if pe.FILE_HEADER.Characteristics & relocs_stripped_flag:
        print(
            "    - Relocation info is already stripped (IMAGE_FILE_RELOCS_STRIPPED flag is set)."
        )
    else:
        print(
            "    - Relocation info is present (IMAGE_FILE_RELOCS_STRIPPED flag is not set)."
        )


def 处理pe() -> bool:
    """
    主执行函数
    """
    try:
        print(f"[*] Loading target PE: {Config.TARGET_PE}")
        pe = pefile.PE(Config.TARGET_PE)
        关闭重定位(pe, True)

        all_shellcodes = Config.SHELLCODES

        # --- 步骤 1: 动态查找所有注入点 ---
        found_rvas = find_suitable_code_cavesold(pe, all_shellcodes)
        if not found_rvas:
            print(
                "\n[!] Critical: Failed to find suitable injection locations. Aborting."
            )
            return False

        Config.Current_found_rvas = found_rvas

        # 将找到的RVA更新到各自的配置中
        for sc_config in all_shellcodes:
            sc_config["rva"] = int(found_rvas[sc_config["id"]])

        # --- 步骤 2: 第一阶段 - 处理所有Shellcode并建立导出表 ---
        processed_data = {}
        export_address_map = {}
        print(
            "\n"
            + "=" * 20
            + " PASS 1: Processing Shellcodes and Collecting Exports "
            + "=" * 20
        )

        for sc_config in all_shellcodes:
            sc_id = sc_config["id"]
            # 处理自身重定位
            patched_bytes, info, runtime_base_va = process_and_patch_shellcode(
                pe, sc_config
            )

            # 1. 将不可变的 bytes 转换为可变的 bytearray
            mutable_patched_bytes = bytearray(patched_bytes)

            if sc_id == "main":
                port_bytes = struct.pack(
                    "<H", Config.port
                )  # 使用 <H 表示2字节的端口号更标准
                mutable_patched_bytes[
                    info["exports"]["Port"] : info["exports"]["Port"] + 2
                ] = port_bytes

                ip_parts: List[int] = [int(part) for part in Config.ip.split(".")]

                ip_bytes1 = struct.pack("<B", ip_parts[0])
                ip_bytes2 = struct.pack("<B", ip_parts[1])
                ip_bytes3 = struct.pack("<B", ip_parts[2])
                ip_bytes4 = struct.pack("<B", ip_parts[3])

                mutable_patched_bytes[
                    info["exports"]["ip1"] : info["exports"]["ip1"] + 1
                ] = ip_bytes1
                mutable_patched_bytes[
                    info["exports"]["ip2"] : info["exports"]["ip2"] + 1
                ] = ip_bytes2
                mutable_patched_bytes[
                    info["exports"]["ip3"] : info["exports"]["ip3"] + 1
                ] = ip_bytes3
                mutable_patched_bytes[
                    info["exports"]["ip4"] : info["exports"]["ip4"] + 1
                ] = ip_bytes4

            # 存储处理后的数据
            processed_data[sc_id] = {
                "bytes": mutable_patched_bytes,  # 使用 bytearray 以便后续修改
                "info": info,
                "base_va": runtime_base_va,
            }

            # 扫描并注册导出函数
            if "exports" in info:
                for name, offset in info["exports"].items():
                    if name.startswith("export_"):
                        export_name = name[len("export_") :]
                        export_va = runtime_base_va + offset
                        if export_name in export_address_map:
                            print(
                                f"    - [!] Warning: Duplicate export '{export_name}' found! Overwriting previous entry."
                            )
                        export_address_map[export_name] = export_va
                        print(
                            f"[+] Registered export '{export_name}' from '{sc_config['name']}' at VA 0x{export_va:X}"
                        )

        print(f"\n[*] Export table constructed with {len(export_address_map)} entries.")

        # --- 步骤 3: 第二阶段 - 解析导入并链接 ---
        print("\n" + "=" * 20 + " PASS 2: Resolving Imports and Linking " + "=" * 20)

        for sc_id, data in processed_data.items():
            sc_name = next(sc["name"] for sc in all_shellcodes if sc["id"] == sc_id)
            print(f"\n[*] Linking imports for '{sc_name}'...")
            if "exports" in data["info"]:
                found_imports = False
                for name, offset in data["info"]["exports"].items():
                    if name.startswith("import_"):
                        found_imports = True
                        import_name = name[len("import_") :]

                        if import_name in export_address_map:
                            target_va = export_address_map[import_name]
                            # 将解析到的地址写入shellcode
                            data["bytes"][offset : offset + 4] = struct.pack(
                                "<L", target_va
                            )
                            print(
                                f"    - Resolved import '{import_name}': Patched VA 0x{target_va:X} at offset {offset}."
                            )
                        else:
                            print(
                                f"    - [!] Critical Error: Unresolved import '{import_name}' for shellcode '{sc_name}'. Aborting."
                            )
                            raise KeyError(f"Unresolved import: {import_name}")
                if not found_imports:
                    print("    - No imports found to link.")

        # --- 步骤 4: 注入所有已链接的Shellcode ---
        print("\n" + "=" * 20 + " Final Pass: Injecting Patched Shellcodes " + "=" * 20)
        for sc_config in all_shellcodes:
            sc_id = sc_config["id"]
            final_bytes = bytes(processed_data[sc_id]["bytes"])
            inject_bytes_at_rva(pe, sc_config["rva"], final_bytes)

        # --- 步骤 5: 保存修改后的文件 ---
        print(f"\n[*] Writing final patched PE to: {Config.OUTPUT_PE}")
        pe.write(Config.OUTPUT_PE)
        print(f"\n[SUCCESS] PE file '{Config.OUTPUT_PE}' patched successfully.")

        # --- 步骤 6: 记录本次使用的全部地址 ---
        print(f"[*] Recording used addresses to '{Config.USED_CAVES_JSON}'...")
        try:
            with open(Config.USED_CAVES_JSON, "r") as f:
                used_list = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            used_list = []

        used_set = set(used_list)
        for rva in found_rvas.values():
            used_set.add(rva)

        with open(Config.USED_CAVES_JSON, "w") as f:
            json.dump(list(used_set), f, indent=4)
        print("    - Successfully updated used addresses record.")

    except KeyError as e:
        print(f"\n[!] An unexpected error occurred: {e}")
        print(
            "    - Please check if your shellcode JSON files contain all required 'exports' and that all 'imports' have a matching 'export'."
        )
        return False
    except Exception as e:
        print(f"\n[!] An unexpected error occurred: {e}")
        return False
    finally:
        if "pe" in locals() and pe:
            pe.close()
            return True

    return False


# =========================================================================
# === 以下函数与核心逻辑无关，保持不变 ===
# =========================================================================


def 检测是否成功() -> bool:
    """
    检查服务端的 /status 接口，
    如果 server_running 为 true 且 connected_clients > 0，则返回 True。
    否则返回 False。
    """
    url = "http://127.0.0.1:8000/status"  # FastAPI 服务的地址
    try:
        response = requests.get(url, timeout=0.05)
        if response.status_code == 200:
            data = response.json()
            print(f"server data:{data}")
            if (
                data.get("server_running") is True
                and data.get("connected_clients", 0) > 0
            ):
                return True
    except requests.exceptions.RequestException:
        # 在快速循环中，连接失败是正常的，可以不打印
        return False
    except Exception as e:
        print(f"发生未知错误: {e}")
        return False
    return False


def 进程是否存在() -> bool:
    """
    通过进程名检查并结束目标进程。
    """
    process_name = Config.进程名 + Config.输出后缀

    for proc in psutil.process_iter(["pid", "name"]):
        try:
            if proc.info["name"].lower() == process_name.lower():
                p = psutil.Process(proc.pid)
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired) as e:
            print(f"进程管理：结束进程 {proc.pid} 时出错: {e}")
            return False

    print(f"进程管理：未找到名为 '{process_name}' 的正在运行的进程。")
    return False


def 检测并结束进程():
    """
    通过进程名检查并结束目标进程。
    """
    process_name = Config.进程名 + Config.输出后缀
    print(f"进程管理：正在查找并结束名为 '{process_name}' 的进程...")

    found_and_terminated = False
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            if proc.info["name"].lower() == process_name.lower():
                print(f"进程管理：发现正在运行的进程 (PID: {proc.pid})，正在结束它...")
                p = psutil.Process(proc.pid)
                p.terminate()
                p.wait(timeout=3)
                print(f"进程管理：进程 {proc.pid} 已成功结束。")
                found_and_terminated = True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired) as e:
            print(f"进程管理：结束进程 {proc.pid} 时出错: {e}")

    if not found_and_terminated:
        print(f"进程管理：未找到名为 '{process_name}' 的正在运行的进程。")


import win32process
import win32con
import win32api


def 启动进程():
    subprocess.Popen(Config.OUTPUT_PE)


def 启动并暂停进程():
    """
    以暂停状态启动一个进程，并返回进程信息。
    """
    pe_path = Config.OUTPUT_PE
    # STARTUPINFO 结构用于指定新进程的主窗口特性
    startup_info = win32process.STARTUPINFO()

    # 调用 CreateProcess 函数
    # 关键参数是 dwCreationFlags，我们设置为 CREATE_SUSPENDED
    try:
        hProcess, hThread, dwProcessId, dwThreadId = win32process.CreateProcess(
            None,  # appName
            f'"{pe_path}"',  # commandLine, 为路径加上引号以处理空格
            None,  # processAttributes
            None,  # threadAttributes
            False,  # bInheritHandles
            win32con.CREATE_SUSPENDED,  # dwCreationFlags: 以挂起状态创建
            None,  # newEnvironment
            None,  # currentDirectory
            startup_info,  # startupinfo
        )
        print(f"进程 '{pe_path}' 已成功启动，但处于暂停状态。")
        print(f"进程ID (PID): {dwProcessId}")
        return hProcess, hThread, dwProcessId, dwThreadId
    except Exception as e:
        print(f"启动进程失败: {e}")
        return None, None, None, None


def 恢复进程(hThread):
    """
    恢复一个被暂停的线程，从而让整个进程开始运行。
    """
    if hThread:
        win32process.ResumeThread(hThread)
        print("进程已恢复运行。")
        win32api.CloseHandle(hThread)  # 关闭线程句柄


import time


def main():
    需要完成次数 = 1
    while True:
        检测并结束进程()
        if 处理pe() == False:
            messagebox.showinfo("无code空间", "成功")
            exit()
        # 启动进程()
        hProcess, hThread, pid, tid = 启动并暂停进程()
        恢复进程(hThread)
        timeout_seconds = 1
        start_time = time.time()
        success = False
        print(f"[*] Waiting for process to connect (timeout: {timeout_seconds}s)...")

        while time.time() - start_time < timeout_seconds:
            if 进程是否存在() == False:
                break
            if 检测是否成功():
                print("\n[SUCCESS] Process connected successfully!")
                success = True
                break
            # 短暂休眠避免CPU占用过高
            time.sleep(0.01)

        检测并结束进程()
        if not success:
            print(
                f"\n[!] Timeout: Process did not connect within {timeout_seconds} seconds."
            )
        else:
            canuse_json_file = Config.TARGET_PE + "_canuse.json"

            # 1. 尝试读取并加载现有的记录
            try:
                with open(canuse_json_file, "r") as f:
                    # 文件存在，加载其内容到列表中
                    all_successful_rvas = json.load(f)
                    # 确保加载的是一个列表
                    if not isinstance(all_successful_rvas, list):
                        all_successful_rvas = []  # 如果格式不对，则重置为空列表
            except (FileNotFoundError, json.JSONDecodeError):
                # 文件不存在或为空/格式错误，初始化一个空列表
                all_successful_rvas = []

            print(f"{all_successful_rvas.__len__()}")
            # 2. 检查当前成功的地址组合是否已存在于列表中
            if Config.Current_found_rvas not in all_successful_rvas:
                # 如果不存在，则追加
                all_successful_rvas.append(Config.Current_found_rvas)
                # 3. 将更新后的列表写回文件
                with open(canuse_json_file, "w") as f:
                    json.dump(all_successful_rvas, f, indent=4)

            print(
                f"\n[SUCCESS] Successfully appended new RVA set to '{canuse_json_file}'."
            )

            # messagebox.showinfo("操作完成", "成功")
            if all_successful_rvas.__len__() >= 需要完成次数:
                # ctypes.windll.user32.MessageBoxW(0, "成功", "操作完成", 0)
                break


if __name__ == "__main__":
    main()
