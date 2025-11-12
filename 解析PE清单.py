#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PE清单解析修改工具
功能：解析PE文件的manifest，将UAC执行级别从asInvoker修改为requireAdministrator
支持单文件和批量处理
"""

import pefile
import xml.etree.ElementTree as ET
import sys
import os
import shutil
from pathlib import Path


def extract_manifest(pe_path):
    """
    从PE文件中提取manifest资源
    
    Args:
        pe_path: PE文件路径
        
    Returns:
        tuple: (manifest_xml字符串, resource_type, resource_id, language_id) 或 None
    """
    try:
        pe = pefile.PE(pe_path)
        
        # RT_MANIFEST的资源类型ID是24
        RT_MANIFEST = 24
        
        if not hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
            print(f"  [!] 文件没有资源段")
            return None
        
        # 遍历资源目录查找manifest
        for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if resource_type.id == RT_MANIFEST:
                for resource_id in resource_type.directory.entries:
                    for resource_lang in resource_id.directory.entries:
                        # 获取资源数据
                        data_rva = resource_lang.data.struct.OffsetToData
                        size = resource_lang.data.struct.Size
                        data = pe.get_memory_mapped_image()[data_rva:data_rva + size]
                        
                        # 尝试解码为字符串
                        try:
                            manifest_str = data.decode('utf-8')
                        except UnicodeDecodeError:
                            try:
                                manifest_str = data.decode('utf-16')
                            except:
                                manifest_str = data.decode('latin-1')
                        
                        return (manifest_str, resource_type.id, resource_id.id, resource_lang.id)
        
        print(f"  [!] 文件中没有找到manifest资源")
        return None
        
    except pefile.PEFormatError as e:
        print(f"  [-] PE格式错误: {e}")
        return None
    except Exception as e:
        print(f"  [-] 提取manifest失败: {e}")
        return None


def modify_manifest_xml(manifest_xml):
    """
    修改manifest XML中的requestedExecutionLevel
    使用字符串替换方法保持原始格式不变
    
    Args:
        manifest_xml: manifest的XML字符串
        
    Returns:
        tuple: (修改后的XML字符串, 是否修改) 或 None
    """
    try:
        # 移除可能的BOM
        original_xml = manifest_xml
        if manifest_xml.startswith('\ufeff'):
            manifest_xml = manifest_xml[1:]
        
        # 首先检查当前执行级别
        import re
        
        # 查找 level 属性值
        level_pattern = r'level="([^"]+)"'
        match = re.search(level_pattern, manifest_xml)
        
        if not match:
            print(f"  [!] 未找到level属性")
            return None
        
        current_level = match.group(1)
        print(f"  [+] 当前执行级别: {current_level}")
        
        if current_level == 'requireAdministrator':
            print(f"  [!] 已经是requireAdministrator，无需修改")
            return None
        elif current_level == 'asInvoker':
            # 使用字符串替换
            modified_xml = manifest_xml.replace('level="asInvoker"', 'level="requireAdministrator"')
            
            # 压缩空白字符以节省空间（移除多余的空格、换行、制表符）
            # 保留标签之间必要的空格
            import re
            # 移除标签内的多余空白
            modified_xml = re.sub(r'>\s+<', '><', modified_xml)
            # 移除行首行尾空白
            modified_xml = re.sub(r'^\s+|\s+$', '', modified_xml, flags=re.MULTILINE)
            # 合并多个空格为一个
            modified_xml = re.sub(r'\s+', ' ', modified_xml)
            # 移除属性周围的多余空格
            modified_xml = re.sub(r'\s*=\s*', '=', modified_xml)
            
            print(f"  [+] 已修改为: requireAdministrator")
            print(f"  [*] 已压缩空白字符以节省空间")
            
            # 如果原始有BOM，保留BOM
            if original_xml.startswith('\ufeff'):
                modified_xml = '\ufeff' + modified_xml
            
            return (modified_xml, True)
        else:
            print(f"  [!] 未知的执行级别: {current_level}")
            print(f"  [*] 尝试修改为requireAdministrator...")
            modified_xml = re.sub(r'level="[^"]+"', 'level="requireAdministrator"', manifest_xml, count=1)
            
            if original_xml.startswith('\ufeff'):
                modified_xml = '\ufeff' + modified_xml
            
            return (modified_xml, True)
        
    except Exception as e:
        print(f"  [-] 修改manifest失败: {e}")
        return None


def update_pe_manifest(pe_path, new_manifest_xml, output_path):
    """
    将修改后的manifest写回PE文件
    
    Args:
        pe_path: 原始PE文件路径
        new_manifest_xml: 新的manifest XML字符串
        output_path: 输出文件路径
        
    Returns:
        bool: 是否成功
    """
    try:
        # 复制原文件到输出路径
        shutil.copy2(pe_path, output_path)
        
        # 打开PE文件
        pe = pefile.PE(output_path)
        
        RT_MANIFEST = 24
        
        # 查找并替换manifest资源
        for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if resource_type.id == RT_MANIFEST:
                for resource_id in resource_type.directory.entries:
                    for resource_lang in resource_id.directory.entries:
                        # 编码新的manifest (尝试不同编码)
                        # 先尝试检测原始编码
                        data_rva = resource_lang.data.struct.OffsetToData
                        old_size = resource_lang.data.struct.Size
                        offset = pe.get_offset_from_rva(data_rva)
                        
                        # 读取原始数据检测编码
                        old_data = pe.get_memory_mapped_image()[data_rva:data_rva + old_size]
                        
                        # 尝试使用相同的编码
                        if old_data.startswith(b'\xff\xfe'):  # UTF-16 LE BOM
                            new_data = new_manifest_xml.encode('utf-16-le')
                        elif old_data.startswith(b'\xfe\xff'):  # UTF-16 BE BOM
                            new_data = new_manifest_xml.encode('utf-16-be')
                        else:  # UTF-8 或无BOM
                            new_data = new_manifest_xml.encode('utf-8')
                        
                        print(f"  [*] 原始大小: {old_size} 字节")
                        print(f"  [*] 新数据大小: {len(new_data)} 字节")
                        
                        # 检查大小
                        if len(new_data) > old_size:
                            print(f"  [!] 错误: 新manifest大小({len(new_data)})超过原始大小({old_size})")
                            print(f"  [!] 差异: {len(new_data) - old_size} 字节")
                            print(f"  [-] 无法写入，可能导致PE文件损坏")
                            return False
                        
                        # 直接写入
                        pe.set_bytes_at_offset(offset, new_data)
                        
                        # 如果更小，用0填充剩余空间
                        if len(new_data) < old_size:
                            padding = b'\x00' * (old_size - len(new_data))
                            pe.set_bytes_at_offset(offset + len(new_data), padding)
                        
                        # 更新资源大小
                        resource_lang.data.struct.Size = len(new_data)
                        
                        # 写入修改后的PE文件
                        pe.write(output_path)
                        print(f"  [+] 成功写入: {output_path}")
                        return True
        
        print(f"  [-] 未找到manifest资源进行更新")
        return False
        
    except Exception as e:
        print(f"  [-] 更新PE文件失败: {e}")
        import traceback
        traceback.print_exc()
        # 如果失败，删除输出文件
        if os.path.exists(output_path) and output_path != pe_path:
            try:
                os.remove(output_path)
            except:
                pass
        return False


def verify_modified_manifest(file_path):
    """
    验证修改后的PE文件manifest
    
    Args:
        file_path: PE文件路径
        
    Returns:
        bool: manifest是否包含requireAdministrator
    """
    try:
        result = extract_manifest(file_path)
        if result is None:
            return False
        
        manifest_xml, _, _, _ = result
        
        if 'level="requireAdministrator"' in manifest_xml:
            print(f"  [✓] 验证成功: 新文件包含 requireAdministrator")
            return True
        else:
            print(f"  [✗] 验证失败: 新文件不包含 requireAdministrator")
            return False
    except Exception as e:
        print(f"  [✗] 验证失败: {e}")
        return False


def process_file(file_path):
    """
    处理单个PE文件
    
    Args:
        file_path: PE文件路径
        
    Returns:
        bool: 是否成功处理
    """
    print(f"\n[*] 处理文件: {file_path}")
    
    # 1. 提取manifest
    result = extract_manifest(file_path)
    if result is None:
        return False
    
    manifest_xml, res_type, res_id, lang_id = result
    
    print(f"  [+] 成功提取manifest")
    print(f"  [+] 资源位置: Type={res_type}, ID={res_id}, Lang={lang_id}")
    print(f"\n  原始Manifest内容:")
    print("  " + "-" * 60)
    for line in manifest_xml.split('\n')[:20]:  # 只显示前20行
        print(f"  {line}")
    if len(manifest_xml.split('\n')) > 20:
        print(f"  ... (共{len(manifest_xml.split('\n'))}行)")
    print("  " + "-" * 60)
    
    # 2. 修改manifest
    result = modify_manifest_xml(manifest_xml)
    if result is None:
        return False
    
    modified_xml, was_modified = result
    if not was_modified:
        return False
    
    # 3. 生成输出文件名
    file_path_obj = Path(file_path)
    output_path = file_path_obj.parent / f"{file_path_obj.stem}_admin{file_path_obj.suffix}"
    
    # 4. 更新PE文件
    success = update_pe_manifest(file_path, modified_xml, str(output_path))
    
    if success:
        print(f"  [✓] 处理成功!")
        
        # 5. 验证修改后的文件
        print(f"\n  [*] 验证修改后的文件...")
        verify_modified_manifest(str(output_path))
    
    return success


def process_batch(path):
    """
    批量处理PE文件
    
    Args:
        path: 文件或目录路径
    """
    path_obj = Path(path)
    
    if path_obj.is_file():
        # 单文件处理
        process_file(str(path_obj))
    elif path_obj.is_dir():
        # 目录批量处理
        print(f"\n{'='*70}")
        print(f"批量处理目录: {path}")
        print(f"{'='*70}")
        
        # 查找所有.exe文件
        exe_files = list(path_obj.glob('*.exe'))
        
        if not exe_files:
            print(f"[!] 目录中没有找到.exe文件")
            return
        
        print(f"\n[*] 找到 {len(exe_files)} 个.exe文件")
        
        success_count = 0
        failed_count = 0
        skipped_count = 0
        
        for exe_file in exe_files:
            # 跳过已经生成的_admin文件
            if '_admin' in exe_file.stem:
                skipped_count += 1
                continue
            
            if process_file(str(exe_file)):
                success_count += 1
            else:
                failed_count += 1
        
        # 统计输出
        print(f"\n{'='*70}")
        print(f"处理完成!")
        print(f"  成功: {success_count}")
        print(f"  失败: {failed_count}")
        print(f"  跳过: {skipped_count}")
        print(f"{'='*70}")
    else:
        print(f"[-] 路径不存在: {path}")


def main():
    """主函数"""
    print(f"\n{'='*70}")
    print(f"PE清单解析修改工具")
    print(f"功能: 将UAC执行级别从 asInvoker 修改为 requireAdministrator")
    print(f"{'='*70}")
    
    if len(sys.argv) < 2:
        print("\n使用方法:")
        print("  单文件处理: python 解析PE清单.py <file.exe>")
        print("  批量处理:   python 解析PE清单.py <directory>")
        print("\n示例:")
        print("  python 解析PE清单.py test.exe")
        print("  python 解析PE清单.py .")
        print("  python 解析PE清单.py C:\\Users\\Administrator\\Desktop\\")
        sys.exit(1)
    
    target_path = sys.argv[1]
    process_batch(target_path)


if __name__ == '__main__':
    main()

