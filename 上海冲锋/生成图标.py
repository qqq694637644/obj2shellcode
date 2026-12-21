import struct
import win32api
import win32con
import os
import json
import random
import shutil  # 新增：用于移动文件
import re      # 新增：用于正则表达式

# def replace_icon(exe_path, icon_path):
#     """
#     将指定路径的 .ico 图标应用到 .exe 文件中。
#     """
#     if not os.path.exists(exe_path):
#         print(f"错误: 找不到 exe 文件: {exe_path}")
#         return
#     if not os.path.exists(icon_path):
#         print(f"错误: 找不到 ico 文件: {icon_path}")
#         return

#     try:
#         # 1. 读取并解析 .ico 文件
#         with open(icon_path, 'rb') as f:
#             # 读取 ICO 文件头 (6 bytes)
#             header = f.read(6)
#             id_reserved, id_type, id_count = struct.unpack('hhh', header)

#             if id_type != 1:
#                 print("错误: 不是有效的图标文件 (Type != 1)")
#                 return

#             # 读取图标目录条目
#             icon_dir_entries = []
#             icon_data_list = []

#             for i in range(id_count):
#                 entry_data = f.read(16)
#                 icon_dir_entries.append(entry_data)

#             # 读取具体的图像数据
#             for i in range(id_count):
#                 entry = icon_dir_entries[i]
#                 # 偏移量在最后 4 字节
#                 data_size, offset = struct.unpack('II', entry[8:16])

#                 current_pos = f.tell()
#                 f.seek(offset)
#                 icon_data = f.read(data_size)
#                 f.seek(current_pos)

#                 icon_data_list.append(icon_data)

#         # 2. 准备写入 EXE 的资源数据
#         # 构建新的 Group Icon 头部
#         grp_header = struct.pack('hhh', id_reserved, id_type, id_count)
#         grp_data = bytearray(grp_header)

#         icon_id_start = 1

#         for i in range(id_count):
#             entry = icon_dir_entries[i]
#             # 解析原条目 (8个数据)
#             # bWidth, bHeight, bColorCount, bReserved, wPlanes, wBitCount, dwBytesInRes, dwImageOffset
#             parts = struct.unpack('BBBBhhII', entry)

#             # --- 修正点在这里 ---
#             # 构建内存中的条目 (GRPICONDIRENTRY)
#             # 格式字符串修改为: 'BBBBhhIH'
#             # B(1) B(1) B(1) B(1) h(2) h(2) I(4) H(2) = 14 bytes
#             # 对应: Width, Height, Colors, Reserved, Planes, BitCount, BytesInRes, ID
#             new_entry = struct.pack('BBBBhhIH',
#                                     parts[0], # Width
#                                     parts[1], # Height
#                                     parts[2], # ColorCount
#                                     parts[3], # Reserved
#                                     parts[4], # Planes
#                                     parts[5], # BitCount
#                                     parts[6], # BytesInRes (之前漏掉了这个对应的 'I')
#                                     icon_id_start + i) # ID
#             grp_data.extend(new_entry)

#         # 3. 开始更新 EXE 资源
#         h_update = win32api.BeginUpdateResource(exe_path, False)

#         if not h_update:
#             print("错误: 无法打开 exe 文件进行写入。")
#             return

#         # 写入具体的图标数据 (RT_ICON)
#         for i in range(id_count):
#             win32api.UpdateResource(
#                 h_update,
#                 win32con.RT_ICON,
#                 icon_id_start + i,
#                 icon_data_list[i]
#             )

#         # 写入图标组信息 (RT_GROUP_ICON)
#         win32api.UpdateResource(
#             h_update,
#             win32con.RT_GROUP_ICON,
#             1, # 通常 Main Icon ID 为 1
#             grp_data
#         )

#         # 4. 提交更改
#         win32api.EndUpdateResource(h_update, False)
#         print(f"成功: 图标已更新到 {exe_path}")

#     except Exception as e:
#         print(f"发生异常: {e}")
#         try:
#             if 'h_update' in locals() and h_update:
#                 win32api.EndUpdateResource(h_update, True)
#         except:
#             pass
from replace_icon_safe_v2 import replace_icon


# ==========================================
# 新增功能：批量随机处理
# ==========================================
def batch_process_icons(exe_dir, icon_dir, format_condition=None, exe_names=None, strict=True):
    """
    强制给 exe_dir 下的 exe 替换 pdf 图标。

    exe_names        显式指定要处理的 exe(文件名或绝对路径), 必须存在
    format_condition 未给 exe_names 时按文件名子串筛选; 为 None 表示整个目录的 .exe
    strict=True      没目标 exe / 没 ico / 替换失败 -> SystemExit(1), 不静默跳过
    """
    # 1. 目标 EXE
    if not os.path.isdir(exe_dir):
        print(f"[!] EXE 目录不存在 -> {exe_dir}")
        if strict:
            raise SystemExit(1)
        return []

    if exe_names:
        full_paths = []
        for name in exe_names:
            path = name if os.path.isabs(name) else os.path.join(exe_dir, name)
            if not os.path.isfile(path):
                print(f"[!] 目标 EXE 不存在 -> {path}")
                if strict:
                    raise SystemExit(1)
                continue
            full_paths.append(path)
    else:
        target = [f for f in os.listdir(exe_dir) if f.lower().endswith('.exe')]
        if format_condition:
            target = [f for f in target if format_condition.lower() in f.lower()]
        target.sort()
        full_paths = [os.path.join(exe_dir, f) for f in target]

    if not full_paths:
        print(f"[!] 未找到需要替换图标的 EXE (筛选条件: {format_condition or '全部 .exe'})")
        if strict:
            raise SystemExit(1)
        return []

    # 2. 图标文件
    if not os.path.isdir(icon_dir):
        print(f"[!] 图标目录不存在 -> {icon_dir}")
        if strict:
            raise SystemExit(1)
        return []

    target_icons = sorted(f for f in os.listdir(icon_dir) if f.lower().endswith('.ico'))
    if not target_icons:
        print(f"[!] 图标目录里没有任何 .ico -> {icon_dir}")
        if strict:
            raise SystemExit(1)
        return []

    print(f"[*] 待替换图标的 EXE: {len(full_paths)} 个")
    print(f"[*] 可用图标: {len(target_icons)} 个")
    print("-" * 30)

    # 3. 逐个强制替换(每个 exe 随机挑一个图标)
    done = 0
    for exe_path in full_paths:
        icon_name = random.choice(target_icons)
        icon_path = os.path.join(icon_dir, icon_name)
        before = os.path.getsize(exe_path)
        print(f"[*] {os.path.basename(exe_path)}  <-  {icon_name}")
        try:
            replace_icon(exe_path, icon_path)
        except Exception as e:
            print(f"[!] 图标替换失败: {exe_path} ({e})")
            if strict:
                raise SystemExit(1)
            continue
        after = os.path.getsize(exe_path)
        if after == 0:
            print(f"[!] 替换后文件变成 0 字节: {exe_path}")
            if strict:
                raise SystemExit(1)
            continue
        print(f"[+] 完成: {os.path.basename(exe_path)}  {before:,} -> {after:,} bytes")
        done += 1

    if done == 0:
        print("[!] 一个都没替换成功")
        if strict:
            raise SystemExit(1)
    print(f"[+] 图标替换结果: {done}/{len(full_paths)}")
    return full_paths


# ==========================================
# 新增功能：整理文件夹与重命名
# ==========================================
def organize_and_rename(base_dir):
    """
    1. 新建 '男一' 和 '女一' 文件夹
    2. 移动包含对应关键词的文件
    3. 在新文件夹内执行正则重命名
    """
    print("\n=== 开始执行文件整理与重命名 ===")

    if not os.path.exists(base_dir):
        print(f"目录不存在: {base_dir}")
        return

    # 定义目标文件夹
    folders = {
        "男一": os.path.join(base_dir, "男一"),
        "女一": os.path.join(base_dir, "女一")
    }

    # 1. 创建文件夹
    for name, path in folders.items():
        if not os.path.exists(path):
            os.makedirs(path)
            print(f"新建文件夹: {name}")

    # 2. 移动文件
    # 获取当前目录下所有文件（不包含子目录）
    for filename in os.listdir(base_dir):
        src_path = os.path.join(base_dir, filename)

        # 跳过文件夹
        if not os.path.isfile(src_path):
            continue

        target_folder = None
        if "男一" in filename:
            target_folder = folders["男一"]
        elif "女一" in filename:
            target_folder = folders["女一"]

        if target_folder:
            try:
                dst_path = os.path.join(target_folder, filename)
                shutil.move(src_path, dst_path)
                print(f"移动文件: {filename} -> {os.path.basename(target_folder)}")
            except Exception as e:
                print(f"移动失败 {filename}: {e}")

    # 3. 在目标文件夹内执行正则重命名
    # 规则:
    # (1) 去掉开头的 "男一" 或 "女一"
    # (2) 去掉扩展名前的 "_0"

    for folder_path in folders.values():
        if not os.path.exists(folder_path):
            continue

        print(f"\n正在处理文件夹: {os.path.basename(folder_path)}")

        for filename in os.listdir(folder_path):
            file_path = os.path.join(folder_path, filename)
            if not os.path.isfile(file_path):
                continue

            # Python 正则替换
            # re.sub(pattern, repl, string)

            # 1. ^(男一|女一) : 匹配开头
            new_name = re.sub(r'^(男一|女一)', '', filename)

            # 2. _0(\.[^\.]+)$ : 匹配扩展名点号前的 "_0"
            # \1 代表保留扩展名部分
            new_name = re.sub(r'_0(\.[^\.]+)$', r'\1', new_name)

            if new_name != filename:
                new_full_path = os.path.join(folder_path, new_name)
                try:
                    os.rename(file_path, new_full_path)
                    print(f"重命名: {filename} -> {new_name}")
                except Exception as e:
                    print(f"重命名失败 {filename}: {e}")

def _targets_from_batch_config(exe_folder):
    """回退方案: 按 batch_config.json 的 output_name, 在 exe_folder 里找出本流程产出的 exe。"""
    cfg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'batch_config.json')
    if not os.path.exists(cfg_path):
        return []
    try:
        with open(cfg_path, 'r', encoding='utf-8') as f:
            configs = json.load(f)
    except Exception as e:
        print(f"[!] 读取 batch_config.json 失败: {e}")
        return []
    names = [c.get('output_name') for c in configs
             if isinstance(c, dict) and c.get('output_name')]
    found = []
    for name in names:
        pat = re.compile(r'^' + re.escape(name) + r'(_\d+)?\.exe$', re.IGNORECASE)
        for f in os.listdir(exe_folder):
            if pat.match(f):
                found.append(os.path.join(exe_folder, f))
    return sorted(set(found))


def totalall(target_exes=None, strict=True):
    """流程收尾: 强制给本次产出的 exe 换 pdf 图标, 再整理目录。

    target_exes 显式传入本次产出的 exe(绝对路径或文件名列表);
    不传则按 batch_config.json 的 output_name 在 BasePath 里匹配。
    没有目标 exe / 没有 ico / 替换失败 -> strict=True 时 SystemExit(1)。
    """
    _SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
    _CONFIG_PATH = os.path.join(_SCRIPT_DIR, 'config.json')
    with open(_CONFIG_PATH, 'r', encoding='utf-8') as f:
        _config_data = json.load(f)

    BasePath = _config_data['BasePath']
    exe_folder = BasePath

    # 图标目录 (pdf 图标)
    pdf_folder = r"C:\Users\Administrator\Downloads\pdfico"

    print("\n" + "=" * 20 + " 强制替换 PDF 图标 " + "=" * 20)

    if not os.path.isdir(exe_folder):
        print(f"[!] BasePath 不存在 -> {exe_folder}")
        raise SystemExit(1)

    if not target_exes:
        target_exes = _targets_from_batch_config(exe_folder)
        print(f"[*] 未显式传入目标, 按 batch_config.json 匹配到 {len(target_exes)} 个 exe")
    if not target_exes:
        print("[!] 没有找到任何由本流程产出的 exe, 图标替换无法执行")
        if strict:
            raise SystemExit(1)
        return

    batch_process_icons(exe_folder, pdf_folder, format_condition=None,
                        exe_names=list(target_exes), strict=strict)

    # --- 2. 运行文件整理与重命名 ---
    organize_and_rename(exe_folder)
    print("[+] 图标替换与目录整理已完成")


def replace_icons_only(target_exes, strict=True):
    """只给指定 exe 替换图标，不整理或重命名目录。"""
    if isinstance(target_exes, (str, os.PathLike)):
        targets = [str(target_exes)]
    else:
        targets = [str(p) for p in target_exes]

    pdf_folder = r"C:\Users\Administrator\Downloads\pdfico"
    processed = []
    for exe_path in targets:
        exe_path = os.path.abspath(exe_path)
        if not os.path.isfile(exe_path):
            print(f"[!] 目标 EXE 不存在 -> {exe_path}")
            if strict:
                raise SystemExit(1)
            continue
        batch_process_icons(
            os.path.dirname(exe_path),
            pdf_folder,
            format_condition=None,
            exe_names=[exe_path],
            strict=strict,
        )
        processed.append(exe_path)
    return processed


if __name__ == "__main__":
    # 单独运行时: 走和流程收尾完全一致的逻辑(强制替换, 失败即报错退出)
    totalall()
