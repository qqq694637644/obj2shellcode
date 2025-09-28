#!/usr/bin/env python3
import pefile
import os

# --- 配置 ---
# 将此设置为您用我之前的脚本生成的那个无效文件
BROKEN_PE_FILE = "FeiQ_patched_final.exe" 
# 将此设置为原始的、正常的PE文件，用于对比
ORIGINAL_PE_FILE = "FeiQ.1060559168.exe"

def analyze():
    """
    分析一个PE文件，检查其节头表中的指针与实际数据是否一致。
    """
    if not os.path.exists(BROKEN_PE_FILE):
        print(f"[ERROR] The broken file '{BROKEN_PE_FILE}' does not exist. Please generate it first.")
        return

    print(f"--- Analyzing Broken File: {BROKEN_PE_FILE} ---")

    try:
        pe = pefile.PE(BROKEN_PE_FILE)
    except pefile.PEFormatError as e:
        print(f"\n[!!!] CRITICAL FAILURE: pefile could not even parse the file. This means the core headers are corrupt.")
        print(f"      Error: {e}")
        return

    print("\n[1] Basic Header Info:")
    print(f"    - ImageBase: 0x{pe.OPTIONAL_HEADER.ImageBase:X}")
    print(f"    - AddressOfEntryPoint: 0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:X}")
    print(f"    - SizeOfHeaders: 0x{pe.OPTIONAL_HEADER.SizeOfHeaders:X}")
    print(f"    - NumberOfSections: {pe.FILE_HEADER.NumberOfSections}")

    print("\n[2] Section Analysis (Header vs. Actual Data):")
    
    # 加载原始文件用于对比节区起始字节
    original_pe = pefile.PE(ORIGINAL_PE_FILE)
    
    with open(BROKEN_PE_FILE, 'rb') as f:
        for i, section in enumerate(pe.sections):
            name = section.Name.decode().strip('\x00')
            ptr_raw_data = section.PointerToRawData
            size_raw_data = section.SizeOfRawData
            
            print(f"\n  -> Section #{i}: '{name}'")
            print(f"     - Header says: Starts at file offset 0x{ptr_raw_data:X}, Size is 0x{size_raw_data:X}")

            # 检查指针是否有效
            if ptr_raw_data == 0 or size_raw_data == 0:
                print("     - WARNING: Pointer or Size is zero. This section might be empty by design.")
                continue
            
            # 读取实际数据
            f.seek(ptr_raw_data)
            actual_bytes = f.read(16) # 读取前16个字节作为样本
            
            print(f"     - Actual bytes at 0x{ptr_raw_data:X}: {actual_bytes.hex(' ')}")

            # 对比原始文件
            try:
                original_section = next(s for s in original_pe.sections if s.Name.decode().strip('\x00') == name)
                original_data_sample = original_section.get_data()[:16]
                print(f"     - Original bytes should be:   {original_data_sample.hex(' ')}")
                
                if actual_bytes != original_data_sample:
                    print("     - [!!!] MISMATCH DETECTED! The data at the specified offset is NOT the correct section data.")
                else:
                    print("     - [OK] Data sample matches the original section.")

            except StopIteration:
                print("     - INFO: This is a new section, no original to compare against.")

    pe.close()
    original_pe.close()
    print("\n--- Analysis Complete ---")

if __name__ == '__main__':
    analyze()