import lief
import sys
import os

def modify_uac_manifest(filepath):
    """
    使用最新版 LIEF 库修改 PE 文件的 UAC 清单。
    这个版本使用了现代、高级的 API，简洁且可靠。
    """
    # 检查文件是否存在
    if not os.path.exists(filepath):
        print(f"[-] 错误: 文件 '{filepath}' 不存在。")
        return

    print(f"[+] 正在解析文件: {filepath}")
    try:
        # 1. 解析 PE 文件
        binary = lief.parse(filepath)
        if not binary:
            print(f"[-] 无法解析文件，可能不是有效的 PE 文件。")
            return

        # 2. 直接访问 Manifest 属性 (这是现代 LIEF 的高级功能)
        #    之前的失败就是因为旧版没有这个属性。
        if not binary.has_resources or not hasattr(binary.resources, 'manifest'):
            print(f"[-] 文件中没有找到 Manifest 资源。")
            return

        manifest = binary.resources.manifest
        print(f"[+] 找到原始 Manifest:\n--------------------\n{manifest}\n--------------------")

        # 3. 修改 Manifest 内容
        if 'level="asInvoker"' in manifest:
            new_manifest = manifest.replace('level="asInvoker"', 'level="requireAdministrator"')
            binary.resources.manifest = new_manifest
            print(f"\n[+] Manifest 已在内存中修改。")
        elif 'level="requireAdministrator"' in manifest:
            print("[!] Manifest 已是 'requireAdministrator'，无需修改。")
            return
        else:
            print("[!] 未找到 'asInvoker'，脚本未执行修改。")
            return

        # 4. 构建并保存新文件
        output_path = filepath.rsplit('.', 1)[0] + '_admin.exe'
        print(f"[*] 正在写入新文件: {output_path}")
        binary.write(output_path)
        
        print(f"\n[SUCCESS] UAC 清单修改成功！已保存为: {output_path}")

    except lief.bad_file as e:
        print(f"[-] LIEF 错误: 文件格式无效或已损坏 - {e}")
    except Exception as e:
        print(f"[-] 发生未知错误: {e}")

if __name__ == '__main__':
        #modify_uac_manifest(sys.argv[1])
        file_path = "C:\\Users\\Administrator\\Desktop\\1.exe"
        #file_path = "C:\\Windows\\explorer.exe"
        modify_uac_manifest(file_path)