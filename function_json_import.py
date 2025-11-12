import idautils
import idc
import ida_funcs
import json
import os
import ida_nalt  # 导入 ida_nalt 模块


def get_all_functions_info():
    """
    遍历IDA中的所有函数，并以JSON格式返回它们的名称、起始地址和大小。
    """
    all_functions = []
    imagebase = ida_nalt.get_imagebase()
    # 遍历所有函数
    for func_ea in idautils.Functions():
        # 获取函数对象
        func = ida_funcs.get_func(func_ea)
        
        if func:
            # 获取函数名称
            function_name = idc.get_func_name(func.start_ea)
            
            # 获取函数的起始和结束地址
            start_address = func.start_ea
            end_address = func.end_ea
            
            # 计算函数大小
            function_size = end_address - start_address
            
            # 将函数信息存入字典
            func_info = {
                "name": function_name,
                "start_address": hex(start_address-imagebase),
                "size": function_size
            }
            
            # 将字典添加到列表中
            all_functions.append(func_info)

    return all_functions

# 主程序
if __name__ == "__main__":
    functions_data = get_all_functions_info()
    # 打印JSON结果
    #print(json_output)
    idb_path = idc.get_idb_path()
                        
    base_name = os.path.splitext(idb_path)[0]
    
    # 3. 构建新的JSON文件路径
    json_file_path = base_name + ".json"
    
    # 4. 将数据写入文件
    try:
        # 使用 'w' 模式打开文件进行写入，如果文件已存在则会覆盖
        # encoding='utf-8' 确保能正确处理各种函数名
        with open(json_file_path, 'w', encoding='utf-8') as json_file:
            # json.dump() 将Python对象序列化为JSON格式并写入文件
            # indent=4 使文件内容格式化，易于阅读
            json.dump(functions_data, json_file, indent=4, ensure_ascii=False)
        
        print(f"\n[+] 成功将函数信息保存到: {json_file_path}")
    
    except IOError as e:
        print(f"\n[-] 保存文件时发生错误: {e}")