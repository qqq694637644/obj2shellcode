#!/usr/bin/env python3
"""
扫描指定盘符的.exe文件
筛选条件：
1. 32位.exe文件
2. MT编译文件（静态链接CRT）
3. 有数字签名且签名有效
4. 排除指定公司的签名
5. DllCharacteristics 必须包含 DYNAMIC_BASE（启用 ASLR；固定基址文件排除）
"""

import os
import sys
import pefile
import subprocess
import shutil
from pathlib import Path
from typing import List, Dict, Optional, Set
import json


# 配置部分
EXCLUDED_COMPANIES = [
    "Microsoft Corporation",
    "Microsoft Windows",
    "Adobe Systems",
    "Google LLC",
    "Apple Inc.",
    # 添加更多要排除的公司名称
]

# MT运行时库的特征 - 静态链接的CRT库
MT_RUNTIME_LIBS = [
    "libcmt.lib",      # Release MT
    "libcmtd.lib",     # Debug MT
]

# MD运行时库的特征 - 动态链接的CRT库（需要排除）
MD_RUNTIME_DLLS = [
    "msvcr",    # MSVC Runtime DLL (msvcr90.dll, msvcr100.dll, etc.)
    "msvcp",    # MSVC++ Runtime DLL
    "vcruntime", # Visual C++ Runtime
    "ucrtbase", # Universal CRT
]


class PEScanner:
    def __init__(self, drive_letter: str):
        """
        初始化PE扫描器
        Args:
            drive_letter: 要扫描的盘符，如 "C:" 或 "D:"
        """
        self.drive_letter = drive_letter.rstrip("\\")
        self.matched_files = []
        self.scan_stats = {
            "total_exe": 0,
            "is_32bit": 0,
            "has_mt_runtime": 0,
            "has_signature": 0,
            "signature_valid": 0,
            "has_dynamic_base": 0,
            "passed_all": 0,
            "errors": 0
        }

    def is_32bit_pe(self, pe: pefile.PE) -> bool:
        """检查是否为32位PE文件"""
        try:
            if hasattr(pe, 'FILE_HEADER'):
                machine_type = pe.FILE_HEADER.Machine
                return machine_type == pefile.MACHINE_TYPE['IMAGE_FILE_MACHINE_I386']
        except Exception as e:
            print(f"  [!] Error checking architecture: {e}")
        return False

    def is_mt_compiled(self, pe: pefile.PE) -> bool:
        """
        检查是否为MT编译（静态链接CRT）
        通过检查导入表，如果不包含MD运行时DLL，则认为是MT编译
        """
        try:
            if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                # 没有导入表，可能是静态链接
                return True
            
            imported_dlls = []
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode('utf-8', errors='ignore').lower()
                imported_dlls.append(dll_name)
            
            # 检查是否导入了MD运行时DLL
            for dll in imported_dlls:
                for md_runtime in MD_RUNTIME_DLLS:
                    if md_runtime.lower() in dll:
                        return False  # 找到MD运行时DLL，不是MT编译
            
            return True  # 没有找到MD运行时DLL，认为是MT编译
        except Exception as e:
            print(f"  [!] Error checking runtime: {e}")
            return False

    def has_digital_signature(self, pe: pefile.PE) -> bool:
        """检查PE文件是否有数字签名"""
        try:
            # 检查安全目录表
            security_dir_idx = pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY']
            if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > security_dir_idx:
                security_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[security_dir_idx]
                return security_dir.VirtualAddress != 0 and security_dir.Size != 0
        except Exception as e:
            print(f"  [!] Error checking signature: {e}")
        return False

    def verify_signature(self, file_path: str) -> tuple[bool, Optional[str]]:
        """
        验证数字签名的有效性，并获取签名的公司名称
        使用Windows的signtool.exe或PowerShell验证
        Returns:
            (is_valid, company_name)
        """
        try:
            # 优先用 PowerShell 7 (pwsh)；Windows PowerShell 5.1 在继承 pwsh 的
            # PSModulePath 时可能加载不到 Security 模块。
            ps_exe = shutil.which("pwsh") or shutil.which("powershell")
            if not ps_exe:
                return False, None

            escaped_path = file_path.replace("'", "''")
            ps_command = f'''
            $sig = Get-AuthenticodeSignature -LiteralPath '{escaped_path}'
            $status = $sig.Status
            $subject = $sig.SignerCertificate.Subject
            Write-Output "$status|$subject"
            '''

            result = subprocess.run(
                [ps_exe, "-NoProfile", "-Command", ps_command],
                capture_output=True,
                timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            encoding = "utf-8" if os.path.basename(ps_exe).lower().startswith("pwsh") else "mbcs"
            output = (result.stdout or b"").decode(encoding, "replace").strip()
            if result.returncode == 0:
                if output:
                    parts = output.split('|')
                    status = parts[0].strip()
                    subject = parts[1].strip() if len(parts) > 1 else ""
                    
                    # 提取公司名称 (CN=...)
                    company_name = None
                    for part in subject.split(','):
                        part = part.strip()
                        if part.startswith('CN='):
                            company_name = part[3:].strip('"')
                            break
                    
                    # 检查签名状态
                    is_valid = status == "Valid"
                    return is_valid, company_name
                    
        except subprocess.TimeoutExpired:
            print(f"  [!] Signature verification timed out")
        except Exception as e:
            print(f"  [!] Error verifying signature: {e}")
        
        return False, None

    def check_dynamic_base(self, pe: pefile.PE) -> bool:
        """
        检查DllCharacteristics是否包含DYNAMIC_BASE标志
        Returns:
            True if DYNAMIC_BASE is set（启用动态基址/ASLR，符合要求）
            False if DYNAMIC_BASE is NOT set（固定基址，排除）
        """
        try:
            dll_characteristics = pe.OPTIONAL_HEADER.DllCharacteristics
            DYNAMIC_BASE = 0x0040  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE

            # 返回True表示启用了DYNAMIC_BASE（动态基址）
            return (dll_characteristics & DYNAMIC_BASE) != 0
        except Exception as e:
            print(f"  [!] Error checking DllCharacteristics: {e}")
            return False

    def is_company_excluded(self, company_name: Optional[str]) -> bool:
        """检查公司名称是否在排除列表中"""
        if not company_name:
            return False
        
        company_lower = company_name.lower()
        for excluded in EXCLUDED_COMPANIES:
            if excluded.lower() in company_lower:
                return True
        return False

    def scan_file(self, file_path: str) -> Optional[Dict]:
        """
        扫描单个文件，检查是否符合所有条件
        Returns:
            如果符合所有条件，返回文件信息字典；否则返回None
        """
        self.scan_stats["total_exe"] += 1
        
        print(f"\n[*] Scanning: {file_path}")
        
        try:
            # 加载PE文件
            pe = pefile.PE(file_path, fast_load=True)
            pe.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY'],
                ]
            )
            
            # 检查1: 32位
            if not self.is_32bit_pe(pe):
                print("  [X] Not 32-bit")
                pe.close()
                return None
            print("  [OK] 32-bit")
            self.scan_stats["is_32bit"] += 1
            
            # 检查2: MT编译
            if not self.is_mt_compiled(pe):
                print("  [X] Not MT compiled (uses dynamic CRT)")
                pe.close()
                return None
            print("  [OK] MT compiled (static CRT)")
            self.scan_stats["has_mt_runtime"] += 1
            
            # 检查3: 有数字签名
            if not self.has_digital_signature(pe):
                print("  [X] No digital signature")
                pe.close()
                return None
            print("  [OK] Has digital signature")
            self.scan_stats["has_signature"] += 1
            
            pe.close()  # 关闭PE对象，因为签名验证需要访问文件
            
            # 检查4: 签名有效性和公司名称
            is_valid, company_name = self.verify_signature(file_path)
            if not is_valid:
                print("  [X] Invalid signature")
                return None
            print(f"  [OK] Valid signature (Company: {company_name})")
            self.scan_stats["signature_valid"] += 1
            
            # 检查5: 排除指定公司
            if self.is_company_excluded(company_name):
                print(f"  [X] Company excluded: {company_name}")
                return None
            print("  [OK] Company not in exclusion list")
            
            # 重新读取 PE 头，检查动态基址并记录 ImageBase/ASLR/CFG 信息
            pe = pefile.PE(file_path, fast_load=True)
            if not self.check_dynamic_base(pe):
                print("  [X] Fixed base (DYNAMIC_BASE not set)")
                pe.close()
                return None
            print("  [OK] Dynamic base (ASLR enabled)")
            self.scan_stats["has_dynamic_base"] += 1
            dll_characteristics = pe.OPTIONAL_HEADER.DllCharacteristics
            image_base = pe.OPTIONAL_HEADER.ImageBase
            has_aslr = bool(dll_characteristics & 0x0040)
            has_cfg = bool(dll_characteristics & 0x4000)
            pe.close()

            # 所有检查通过
            print("  [PASS] ALL CHECKS PASSED!")
            print(f"  [i] ImageBase=0x{image_base:X}, ASLR={has_aslr}, CFG={has_cfg}")
            self.scan_stats["passed_all"] += 1

            file_info = {
                "path": file_path,
                "size": os.path.getsize(file_path),
                "company": company_name,
                "image_base": hex(image_base),
                "aslr": has_aslr,
                "cfg": has_cfg,
            }
            
            return file_info
            
        except pefile.PEFormatError:
            print("  [X] Invalid PE format")
            self.scan_stats["errors"] += 1
            return None
        except PermissionError:
            print("  [X] Permission denied")
            self.scan_stats["errors"] += 1
            return None
        except Exception as e:
            print(f"  [X] Error: {e}")
            self.scan_stats["errors"] += 1
            return None

    def scan_directory(self, start_path: str, max_files: int = None):
        """
        递归扫描目录中的所有.exe文件
        Args:
            start_path: 开始扫描的路径
            max_files: 最大扫描文件数（可选，用于测试）
        """
        print(f"\n[+] Starting scan from: {start_path}")
        print(f"[+] Excluded companies: {', '.join(EXCLUDED_COMPANIES)}")
        print("=" * 80)
        
        try:
            for root, dirs, files in os.walk(start_path):
                # 跳过一些系统目录
                dirs[:] = [d for d in dirs if d.lower() not in 
                          ['$recycle.bin', 'system volume information', 
                           'windows', 'program files', 'program files (x86)']]
                
                for file in files:
                    if file.lower().endswith('.exe'):
                        if max_files and self.scan_stats["total_exe"] >= max_files:
                            print(f"\n[!] Reached maximum file limit: {max_files}")
                            return
                        
                        file_path = os.path.join(root, file)
                        result = self.scan_file(file_path)
                        
                        if result:
                            self.matched_files.append(result)
                            
        except KeyboardInterrupt:
            print("\n\n[!] Scan interrupted by user")
        except Exception as e:
            print(f"\n[!] Error during directory scan: {e}")

    def print_results(self):
        """打印扫描结果"""
        print("\n")
        print("=" * 80)
        print("[+] SCAN COMPLETE")
        print("=" * 80)
        print(f"\nStatistics:")
        print(f"  Total .exe files scanned:     {self.scan_stats['total_exe']}")
        print(f"  32-bit PE files:              {self.scan_stats['is_32bit']}")
        print(f"  MT compiled files:            {self.scan_stats['has_mt_runtime']}")
        print(f"  Files with signature:         {self.scan_stats['has_signature']}")
        print(f"  Files with valid signature:   {self.scan_stats['signature_valid']}")
        print(f"  Files with DYNAMIC_BASE:      {self.scan_stats['has_dynamic_base']}")
        print(f"  Files passed all checks:      {self.scan_stats['passed_all']}")
        print(f"  Errors encountered:           {self.scan_stats['errors']}")
        
        if self.matched_files:
            print(f"\n[+] Found {len(self.matched_files)} matching files:")
            print("-" * 80)
            for i, file_info in enumerate(self.matched_files, 1):
                size_mb = file_info['size'] / (1024 * 1024)
                print(f"{i}. {file_info['path']}")
                print(
                    f"   Size: {size_mb:.2f} MB, Company: {file_info['company']}, "
                    f"ImageBase: {file_info.get('image_base', '?')}, "
                    f"ASLR: {file_info.get('aslr', '?')}, CFG: {file_info.get('cfg', '?')}"
                )
        else:
            print("\n[!] No files matched all criteria.")

    def save_results(self, output_file: str = "scan_results.json"):
        """保存扫描结果到JSON文件"""
        results = {
            "statistics": self.scan_stats,
            "matched_files": self.matched_files
        }
        
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=2, ensure_ascii=False)
            print(f"\n[+] Results saved to: {output_file}")
        except Exception as e:
            print(f"\n[!] Error saving results: {e}")


def main():
    """主函数"""
    print("=" * 80)
    print("PE File Scanner")
    print("Filters: 32-bit, MT compiled, Valid signature, DYNAMIC_BASE required (fixed base excluded)")
    print("=" * 80)
    
    # 获取要扫描的路径（盘符或目录）
    if len(sys.argv) > 1:
        scan_path = sys.argv[1]
    else:
        scan_path = input("\nEnter drive letter or directory to scan (e.g., C:, D:\\test): ").strip()
    
    if not scan_path:
        print("[!] No path specified. Exiting.")
        return
    
    # 目录直接使用；盘符补上冒号
    if not os.path.isdir(scan_path) and not scan_path.endswith(':'):
        scan_path += ':'
    
    if not os.path.exists(scan_path + "\\"):
        print(f"[!] Path {scan_path} does not exist or is not accessible.")
        return
    drive = scan_path
    
    # 可选：限制扫描文件数（用于测试）
    max_files = None
    if len(sys.argv) > 2:
        try:
            max_files = int(sys.argv[2])
            print(f"[*] Limiting scan to {max_files} files (test mode)")
        except ValueError:
            pass
    
    # 创建扫描器并开始扫描
    scanner = PEScanner(drive)
    scanner.scan_directory(drive + "\\", max_files=max_files)
    
    # 打印和保存结果
    scanner.print_results()
    scanner.save_results(f"scan_results_{drive[0]}.json")


if __name__ == '__main__':
    main()

