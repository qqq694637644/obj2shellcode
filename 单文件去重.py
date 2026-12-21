#!/usr/bin/env python3
"""按公司名和文件名稳定去重，保留第一份输入的扫描统计。"""

import argparse
import json
import ntpath
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import NamedTemporaryFile

FIELDS = ("path", "company", "size", "image_base", "aslr", "cfg")


def reject_constant(value):
    raise ValueError(f"非法 JSON 数值 {value}")


def read_summary(path):
    try:
        with path.open(encoding="utf-8-sig") as src:
            data = json.load(src, parse_constant=reject_constant)
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"{path} 读取失败：{exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("statistics"), dict):
        raise ValueError(f"{path} 缺少 statistics 或其类型不是对象")
    rows = data.get("matched_files")
    if not isinstance(rows, list):
        raise ValueError(f"{path} 缺少 matched_files 或其类型不是数组")

    unique = {}
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"{path} matched_files[{index}] 必须是对象")
        for field in FIELDS:
            if field not in row:
                raise ValueError(f"{path} matched_files[{index}] 缺少字段 {field}")
        company = row["company"]
        # 原扫描器无法提取 CN 时会写入 null，与空字符串分开处理。
        if company is not None:
            if not isinstance(company, str):
                raise ValueError(f"{path} matched_files[{index}].company 必须是字符串或 null")
            company = company.casefold()
        name = ntpath.basename(row["path"]) if isinstance(row["path"], str) else ""
        if not name:
            raise ValueError(f"{path} matched_files[{index}].path 缺少有效文件名")
        unique.setdefault((company, name.casefold()), row)
    return data["statistics"], unique, len(rows)


def merge(paths):
    # 限制预读窗口，避免首个文件较慢时所有后续结果都堆在内存中。
    workers = min(8, len(paths))
    remaining = iter(paths)
    merged = {}
    stats = None
    total = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        pending = deque(pool.submit(read_summary, next(remaining)) for _ in range(workers))
        while pending:
            current, rows, count = pending.popleft().result()
            following = next(remaining, None)
            if following is not None:
                pending.append(pool.submit(read_summary, following))
            if stats is None:
                stats = current
            total += count
            for key, row in rows.items():
                merged.setdefault(key, row)
            del rows
    return {"statistics": stats, "matched_files": list(merged.values())}, total


def save_summary(output, data):
    # 同目录临时文件写完并关闭后再替换，避免失败时留下半份 JSON。
    temp = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent,
                                delete=False) as dst:
            temp = Path(dst.name)
            json.dump(data, dst, indent=2, ensure_ascii=False, allow_nan=False)
        temp.replace(output)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path, help="按保留优先级排列的汇总 JSON")
    parser.add_argument("-o", "--output", type=Path, default=Path("scan_results_dedup.json"),
                        help="输出路径（默认 %(default)s）")
    args = parser.parse_args()
    try:
        data, total = merge(args.inputs)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        save_summary(args.output, data)
    except (OSError, ValueError, RecursionError) as exc:
        parser.error(f"{args.output} 写入失败：{exc}")
    kept = len(data["matched_files"])
    print(f"输入 {total} 条，保留 {kept} 条，去重删除 {total - kept} 条。输出 {args.output}")


if __name__ == "__main__":
    main()
