#include "lib.h"
#include <string>
#include <iostream>
#include <iomanip> 
#include <nlohmann/json.hpp>
#include <fstream>
#include "misc.hpp"
#include "rang_impl.hpp"

using json = nlohmann::json;
using namespace weaponslib2;

//#define 重定位加在末尾
// 修改: section_mapped_info 结构体增加 is_code 字段
// 用于标识节被映射到了代码区还是数据区
struct section_mapped_info {
    uint32_t maped_va; // 在其对应 vector (code_bytes 或 data_bytes) 中的偏移
    uint32_t maped_size;
    bool is_code;      // 如果在 code_bytes 中则为 true
};

// 新增: RelocToFix 结构体
// 用于存储延迟修补所需的重定位信息
struct RelocToFix {
    bool is_code_section;        // 包含此重定位的节是否是代码节
    uint32_t patch_offset_in_vec;  // 需要修补的位置在其 vector 中的偏移
    uint32_t location_base_in_vec; // 进行相对寻址计算的基地址在其 vector 中的偏移
    std::string target_sym_name;   // 重定位目标符号的名称
    uint16_t type;                 // 重定位类型 (例如 IMAGE_REL_I386_REL32)
    bool external = false;         // true: 跨模块符号，由外部链接器按 RVA 回填 REL32
};

// 与 JSON 导出名保持一致的符号名规整规则：去掉前导 '_' 与 stdcall 的 @N 后缀。
static std::string normalize_symbol_name(std::string name) {
    if (!name.empty() && name.front() == '_') {
        name.erase(name.begin());
    }
    size_t at_pos = name.find('@');
    if (at_pos != std::string::npos) {
        name.erase(at_pos);
    }
    return name;
}

// 在当前 lib 的所有 obj 中寻找符号定义。
static bool find_symbol_definition(std::vector<lib>& libs, const std::string& name,
    PIMAGE_SYMBOL* out_sym, obj** out_obj) {
    for (auto& lib : libs) {
        for (auto& obj_iter : lib.objs()) {
            bool found = false;
            obj_iter.walkSymbols([&](IMAGE_SYMBOL& Sym) {
                if (found) return;
                if (name == obj_iter.getSymbolNameByImageSymble(Sym)) {
                    if (Sym.SectionNumber > IMAGE_SYM_UNDEFINED ||
                        (Sym.StorageClass == IMAGE_SYM_CLASS_EXTERNAL && Sym.Value > 0)) {
                        *out_sym = &Sym;
                        *out_obj = &obj_iter;
                        found = true;
                    }
                }
            });
            if (found) return true;
        }
    }
    return false;
}


// 修改: 函数签名更新以支持新的分离式布局和延迟修补
void recursive_lookup_relocations(std::vector<lib>& libs,
    std::tuple<PIMAGE_SYMBOL, obj*> sym,
    std::unordered_map<PIMAGE_SECTION_HEADER, section_mapped_info>& section_mapped,
    std::unordered_map<std::string, std::pair<int, bool>>& sym_mapped, // {offset, is_code}
    std::vector<uint8_t>& code_bytes,
    std::vector<uint8_t>& data_bytes,
    std::vector<RelocToFix>& relocs_to_fix);


void print_shellcode_hpp_file(std::string                                                    resource_name,
    std::unordered_map<std::string, int>& sym_mapped,
    std::vector<uint8_t>& shellcodebytes,
    std::unordered_map<std::string, std::tuple<PIMAGE_SYMBOL, weaponslib2::obj*>>& export_syms);


int main(int argc, char** argv)
{
    // 读取lib： argv[1] 为 lib 路径，argv[2] 为输出基名（生成 <基名>.bin / <基名>.json）
#ifdef _WIN64
    std::string lib_path = "payload_Release_x64.lib";
#else
    std::string lib_path = "payload_Release_Win32.lib";
#endif // _WIN64
    if (argc > 1) {
        lib_path = argv[1];
    }

    std::string out_bin_name = "shellcode-payload.bin";
    std::string out_json_name = "shellcode_info.json";
    std::string out_hpp_name = "payload";
    if (argc > 2) {
        out_bin_name = std::string(argv[2]) + ".bin";
        out_json_name = std::string(argv[2]) + ".json";
        out_hpp_name = argv[2];
    }

    lib liber(lib_path);

    if (!liber.isLib())
    {
        ERO("lib format error");
        return -1;
    }
    else
        INF("lib format checked");

    std::vector<lib> libs;
    libs.push_back(liber);

    std::unordered_map<std::string, std::tuple<PIMAGE_SYMBOL, obj*>> export_syms;

    for (auto& lib : libs)
    {
        for (auto& obj : lib.objs())
        {
            for (auto& exp : obj.exports())
            {
                obj.walkSymbols([&](IMAGE_SYMBOL& Sym) {
                    if (exp == obj.getSymbolNameByImageSymble(Sym))
                    {
                        if (export_syms.find(exp) == export_syms.end()) {
                            export_syms.insert({ exp, {&Sym, &obj} });
                        }
                        else {
                            throw std::exception("Duplicate export symbol:\"%s\"");
                        }
                    }
                    });
            }
        }
    }

    // --- 修改: 数据结构初始化 ---
    // 使用两个 vector 分别存储代码和数据
    std::vector<uint8_t> code_bytes;
    std::vector<uint8_t> data_bytes;
    std::unordered_map<PIMAGE_SECTION_HEADER, section_mapped_info> section_mapped;
    // sym_mapped 现在存储 {偏移, 是否为代码} 对
    std::unordered_map<std::string, std::pair<int, bool>> sym_mapped;
    // 用于延迟重定位修补的列表
    std::vector<RelocToFix> relocs_to_fix;
    std::vector<uint32_t> dir_offset;

    dir_offset.push_back(0xDEADC0DE);

    // --- 步骤 1: 递归遍历，分离代码和数据，并记录重定位 ---
    // --- 修改: 排序导出，将包含 "first" 的代码导出优先处理 ---

    // 声明两个列表来存储排序后的导出
    // 存储的是 std::tuple<PIMAGE_SYMBOL, obj*>
    std::vector<std::tuple<PIMAGE_SYMBOL, obj*>> first_exports;
    std::vector<std::tuple<PIMAGE_SYMBOL, obj*>> other_exports;

    // 遍历所有导出的符号，进行分类
    for (auto& exp_pair : export_syms)
    {
        const std::string& exp_name = exp_pair.first;
        auto& exp_tuple = exp_pair.second; // This is the std::tuple<...>

        PIMAGE_SYMBOL pSym = std::get<PIMAGE_SYMBOL>(exp_tuple);
        obj* pObj = std::get<obj*>(exp_tuple);

        bool is_code_export = false;

        // 检查符号是否定义在一个代码节中
        if (pSym->SectionNumber > IMAGE_SYM_UNDEFINED)
        {
            auto& sections = pObj->sections();
            if (!sections.empty() && pSym->SectionNumber <= sections.size()) {
                auto& section = sections[static_cast<size_t>(pSym->SectionNumber) - 1];
                // 检查是否为代码节
                if (section.Characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE))
                {
                    is_code_export = true;
                }
            }
        }

        // 如果是代码导出并且名字包含 "first"，放入优先列表
        if (is_code_export && exp_name.find("first") != std::string::npos)
        {
            first_exports.push_back(exp_tuple);
            INF("Prioritizing code export: %s", exp_name.c_str());
        }
        else
        {
            other_exports.push_back(exp_tuple);
        }
    }

    // 1. 首先处理所有 "first" 导出
    // 这将把它们的节(如果是代码节)放在 code_bytes 的最前面
    for (auto& exp_tuple : first_exports)
        recursive_lookup_relocations(libs, exp_tuple, section_mapped, sym_mapped, code_bytes, data_bytes, relocs_to_fix);

    // 2. 然后处理所有其他导出
    for (auto& exp_tuple : other_exports)
        recursive_lookup_relocations(libs, exp_tuple, section_mapped, sym_mapped, code_bytes, data_bytes, relocs_to_fix);

    // --- 排序结束 ---
 // --- 步骤 2: 后处理 - 修补所有延迟的重定位 ---
	const uint32_t final_code_size = code_bytes.size();

	// Lambda 表达式，用于根据符号的相对偏移和所在区域计算最终绝对地址
	auto get_final_address = [&](const std::string& name) -> uint32_t {
		if (sym_mapped.find(name) == sym_mapped.end()) {
			ERO("Internal error: Symbol '%s' not found during relocation fixup.", name.c_str());
			throw std::runtime_error("Unresolved symbol in post-processing");
		}
		const auto& [offset, is_code] = sym_mapped.at(name);
		// 如果是数据，其最终地址是 代码区总大小 + 它在数据区的偏移
		return is_code ? offset : final_code_size + offset;
		};

	for (const auto& reloc : relocs_to_fix) {
		if (reloc.external) {
			continue;
		}
		uint32_t target_addr = get_final_address(reloc.target_sym_name);

		// 根据重定位项所在的节，选择正确的 vector
		std::vector<uint8_t>& target_vec = reloc.is_code_section ? code_bytes : data_bytes;

		// 计算需要打补丁的内存地址指针
		uint8_t* patch_ptr = target_vec.data() + reloc.patch_offset_in_vec;

		// 计算进行相对寻址计算的基地址的最终绝对地址
		uint32_t location_final_addr = reloc.is_code_section ? reloc.location_base_in_vec : final_code_size + reloc.location_base_in_vec;

#ifdef _WIN64
		// ======================= 64-BIT RELOCATIONS (FINAL FIX) =======================
		// 读取指令中已经存在的原始偏移（这通常是成员偏移）
		int32_t original_offset = *reinterpret_cast<int32_t*>(patch_ptr);
		int32_t relative_offset = 0;

		switch (reloc.type) {
		case IMAGE_REL_AMD64_REL32:
			relative_offset = static_cast<int32_t>(target_addr - (location_final_addr + 4));
			*reinterpret_cast<int32_t*>(patch_ptr) = relative_offset + original_offset;
			break;
		case IMAGE_REL_AMD64_REL32_1:
			relative_offset = static_cast<int32_t>(target_addr - (location_final_addr + 5));
			*reinterpret_cast<int32_t*>(patch_ptr) = relative_offset + original_offset;
			break;
		case IMAGE_REL_AMD64_REL32_2:
			relative_offset = static_cast<int32_t>(target_addr - (location_final_addr + 6));
			*reinterpret_cast<int32_t*>(patch_ptr) = relative_offset + original_offset;
			break;
		case IMAGE_REL_AMD64_REL32_3:
			relative_offset = static_cast<int32_t>(target_addr - (location_final_addr + 7));
			*reinterpret_cast<int32_t*>(patch_ptr) = relative_offset + original_offset;
			break;
		case IMAGE_REL_AMD64_REL32_4:
			relative_offset = static_cast<int32_t>(target_addr - (location_final_addr + 8));
			*reinterpret_cast<int32_t*>(patch_ptr) = relative_offset + original_offset;
			break;
		case IMAGE_REL_AMD64_REL32_5:
			relative_offset = static_cast<int32_t>(target_addr - (location_final_addr + 9));
			*reinterpret_cast<int32_t*>(patch_ptr) = relative_offset + original_offset;
			break;

			// 绝对地址重定位（以防万一）
		case IMAGE_REL_AMD64_ADDR64:
			*reinterpret_cast<uint64_t*>(patch_ptr) += target_addr;
			break;
		case IMAGE_REL_AMD64_ADDR32:
			*reinterpret_cast<uint32_t*>(patch_ptr) += target_addr;
			break;
		}
#else
		// ======================= 32-BIT RELOCATIONS (FINAL FIX) =======================
		if (reloc.type == IMAGE_REL_I386_REL32) {
			// 相对地址，通常用于 call/jmp，原始偏移为0，+= 和 = 效果一样
			*reinterpret_cast<int32_t*>(patch_ptr) += static_cast<int32_t>(target_addr - (location_final_addr + 4));
		}
		else if (reloc.type == IMAGE_REL_I386_DIR32) {
			// 绝对地址，用于数据访问，必须用 +=
			*reinterpret_cast<uint32_t*>(patch_ptr) += target_addr;

			// 对于绝对地址重定位，记录其在最终 shellcode 中的位置
			uint32_t final_patch_offset = reloc.is_code_section ? reloc.patch_offset_in_vec : final_code_size + reloc.patch_offset_in_vec;
			dir_offset.push_back(final_patch_offset);
		}
#endif
	}
    // --- 步骤 3: 合并与输出 ---
    // 创建一个包含最终地址的 map 用于输出和生成 hpp
    std::unordered_map<std::string, int> final_sym_mapped;
    for (const auto& pair : sym_mapped) {
        final_sym_mapped[pair.first] = get_final_address(pair.first);
    }

    for (auto& i : final_sym_mapped)
        INF("[ 0x%06x ] for %s", i.second, i.first.c_str());

    // 合并代码和数据区
    std::vector<uint8_t> combined;
    combined.insert(combined.end(), code_bytes.begin(), code_bytes.end());
    combined.insert(combined.end(), data_bytes.begin(), data_bytes.end());

    // 32位模式下的 JSON 输出逻辑
    json output_json;
    json exports_obj = json::object();
    for (const auto& iter : export_syms) {
        if (final_sym_mapped.count(iter.first)) {
            std::string exp = normalize_symbol_name(iter.first);
            exports_obj[exp] = final_sym_mapped.at(iter.first);
        }
    }
    output_json["exports"] = exports_obj;

    if (dir_offset.size() > 1) {
        std::vector<uint32_t> reloc_offsets(dir_offset.begin() + 1, dir_offset.end());
        output_json["relocations"] = reloc_offsets;
    }
    else {
        output_json["relocations"] = json::array();
    }

    // 跨模块 REL32 引用：生成阶段不解析，由导入脚本按各段最终 RVA 回填位移。
    json rel32_imports = json::array();
    for (const auto& reloc : relocs_to_fix) {
        if (!reloc.external) {
            continue;
        }
        uint32_t final_patch_offset = reloc.is_code_section ? reloc.patch_offset_in_vec : final_code_size + reloc.patch_offset_in_vec;
        rel32_imports.push_back({
            { "offset", final_patch_offset },
            { "symbol", normalize_symbol_name(reloc.target_sym_name) }
        });
    }
    output_json["rel32_imports"] = rel32_imports;

#ifndef _WIN64
#ifdef 重定位加在末尾

	// ========================================================================
	// 严格按照 fix() 逻辑构建数组结构
	// 最终结构: [Header Magic] [Code + Data] [Padding] [Tail Magic] [Count] [Offsets]
	// ========================================================================

	// 1. 在最前面插入头部 Magic (0xDEADC0DE)
	// fix() 向后扫描找到它作为 base，然后 base + 0x4 就是后面的 Code 开始的位置
	std::vector<uint32_t> header_magic;
	header_magic.push_back(0xDEADC0DE);

	auto a_header = tcb::span<uint8_t>((uint8_t*)header_magic.data(), sizeof(uint32_t));
	combined.insert(combined.begin(), a_header.begin(), a_header.end());

	// 2. 字节对齐
	// 确保 Code+Data 结束后，尾部的 Magic 也是 4 字节对齐的，防止读取 Count 出错
	while (combined.size() % 4 != 0) {
		combined.push_back(0x90); // 填充 NOP 或 0x00
	}

	// 3. 处理尾部重定位表
	// dir_offset 初始状态: [Magic, Off1, Off2, ...]
	// fix() 读取逻辑: 找到 Magic 后，读取 *(Magic+4) 作为 Count
	// 目标状态: [Magic, Count, Off1, Off2, ...]

	if (!dir_offset.empty()) {
		// 计算重定位项个数 (总大小 - 1个Magic)
		uint32_t reloc_count = (uint32_t)(dir_offset.size() - 1);

		// 在 Magic (index 0) 后面插入 Count
		dir_offset.insert(dir_offset.begin() + 1, reloc_count);
	}

	// 4. 将尾部表追加到 combined 末尾
	auto a_tail = tcb::span<uint8_t>((uint8_t*)dir_offset.data(), dir_offset.size() * sizeof(uint32_t));
	combined.insert(combined.end(), a_tail.begin(), a_tail.end());

	INF("Payload generated: [Magic] [Shellcode] [Magic] [Count] [Offsets]");

#endif // 重定位加在末尾
#endif
    try {
        std::ofstream json_file(out_json_name);
        if (json_file.is_open()) {
            json_file << std::setw(4) << output_json << std::endl;
            SUC("Successfully generated %s", out_json_name.c_str());
        }
        else {
            ERO("Failed to open %s for writing.", out_json_name.c_str());
        }
    }
    catch (const std::exception& e) {
        ERO("An error occurred while writing JSON file: %s", e.what());
    }

    IMP("----------");
    for (auto& exp : export_syms)
        IMP("Export at [ 0x%06x ] for %s", final_sym_mapped[exp.first], exp.first.c_str());
    IMP("----------");

    buffer_to_file_bin(combined.data(), combined.size(), out_bin_name);
    print_shellcode_hpp_file(out_hpp_name, final_sym_mapped, combined, export_syms);
    INF("[ size ] for %X", combined.size());
    SUC("shellcode generator success!");
    return 0;
}

// --- 核心修改: recursive_lookup_relocations 函数 ---
void recursive_lookup_relocations(std::vector<lib>& libs,
    std::tuple<PIMAGE_SYMBOL, obj*> sym_tuple,
    std::unordered_map<PIMAGE_SECTION_HEADER, section_mapped_info>& section_mapped,
    std::unordered_map<std::string, std::pair<int, bool>>& sym_mapped,
    std::vector<uint8_t>& code_bytes,
    std::vector<uint8_t>& data_bytes,
    std::vector<RelocToFix>& relocs_to_fix) {

    PIMAGE_SYMBOL pSym = std::get<PIMAGE_SYMBOL>(sym_tuple);
    obj* pObj = std::get<obj*>(sym_tuple);
    const char* pSymName = pObj->getSymbolNameByImageSymble(*pSym);

    // 如果符号已处理，直接返回
    if (sym_mapped.count(pSymName)) {
        return;
    }

    // Case 1: 符号定义在某个节中
    if (pSym->SectionNumber > IMAGE_SYM_UNDEFINED) {
        auto& section = pObj->sections()[static_cast<size_t>(pSym->SectionNumber) - 1];

        // 确保节被映射，且其重定位被记录
        if (section_mapped.find(&section) == section_mapped.end()) {
            // 判断是代码节还是数据节
            bool is_code = (section.Characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)) != 0;
            std::vector<uint8_t>& target_vec = is_code ? code_bytes : data_bytes;

            size_t oldSize = target_vec.size();
            target_vec.resize(oldSize + section.SizeOfRawData);

            // 复制节内容 (处理未初始化数据)
            if (section.Characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) {
                memset(target_vec.data() + oldSize, 0, section.SizeOfRawData);
            }
            else {
                memcpy(target_vec.data() + oldSize, pObj->getBuffer() + section.PointerToRawData, section.SizeOfRawData);
            }

            // 记录节的映射信息
            section_mapped_info smi{ (uint32_t)oldSize, section.SizeOfRawData, is_code };
            section_mapped[&section] = smi;

            // 为这个新映射的节处理所有重定位
            for (auto& reloca : pObj->relocations(&section)) {
                auto& reloc_symbol = pObj->symbols()[reloca.SymbolTableIndex];
                std::string reloc_name = pObj->getSymbolNameByImageSymble(reloc_symbol);

                bool resolved = false;
                PIMAGE_SYMBOL resolved_sym = nullptr;
                obj* resolved_obj = nullptr;
                bool external_rel32 = false;

                if (reloc_symbol.SectionNumber > IMAGE_SYM_UNDEFINED ||
                    (reloc_symbol.StorageClass == IMAGE_SYM_CLASS_EXTERNAL && reloc_symbol.Value > 0)) {
                    resolved = true;
                    resolved_sym = &reloc_symbol;
                    resolved_obj = pObj;
                }
                else {
                    resolved = find_symbol_definition(libs, reloc_name, &resolved_sym, &resolved_obj);
                }

                if (!resolved) {
#ifndef _WIN64
                    if (reloca.Type == IMAGE_REL_I386_REL32) {
                        // 跨模块调用：本模块先不解析，交由导入脚本按最终 RVA 回填位移。
                        external_rel32 = true;
                    }
                    else
#endif
                    {
                        ERO("Unresolved symbols \"%s\" ", reloc_name.c_str());
                        throw std::exception("Unresolved symbols");
                    }
                }
                else {
                    // 递归处理目标符号
                    recursive_lookup_relocations(libs, { resolved_sym, resolved_obj }, section_mapped, sym_mapped, code_bytes, data_bytes, relocs_to_fix);
                }

                // 记录重定位信息以供后续修补
                RelocToFix rtf;
                rtf.is_code_section = is_code;
                rtf.patch_offset_in_vec = oldSize + reloca.VirtualAddress;
                rtf.location_base_in_vec = oldSize + reloca.VirtualAddress; // 用于 REL32 计算的基址
                rtf.target_sym_name = reloc_name;
                rtf.type = reloca.Type;
                rtf.external = external_rel32;
                relocs_to_fix.push_back(rtf);
            }
        }

        // 此时节肯定已被映射，计算当前符号的地址
        const auto& smi = section_mapped.at(&section);
        sym_mapped[pSymName] = { (int)(smi.maped_va + pSym->Value), smi.is_code };
    }
    // Case 2: 符号是外部引用
    else {
        // COMMON 符号 (未初始化的全局变量)，放入数据区
        if (pSym->StorageClass == IMAGE_SYM_CLASS_EXTERNAL && pSym->Value > 0) {
            size_t oldSize = data_bytes.size();
            data_bytes.resize(oldSize + pSym->Value, 0);
            sym_mapped[pSymName] = { (int)oldSize, false /*is_code*/ };
        }
        // 需要在其他 obj 文件中寻找定义的符号
        else {
            bool canResolve = false;
            for (auto& lib : libs) {
                for (auto& obj_iter : lib.objs()) {
                    if (canResolve) break;
                    obj_iter.walkSymbols([&](IMAGE_SYMBOL& Sym) {
                        if (strcmp(pSymName, obj_iter.getSymbolNameByImageSymble(Sym)) == 0) {
                            if (Sym.SectionNumber > IMAGE_SYM_UNDEFINED || (Sym.StorageClass == IMAGE_SYM_CLASS_EXTERNAL && Sym.Value > 0)) {
                                canResolve = true;
                                // 找到定义，递归处理
                                recursive_lookup_relocations(libs, { &Sym, &obj_iter }, section_mapped, sym_mapped, code_bytes, data_bytes, relocs_to_fix);
                            }
                        }
                        });
                }
                if (canResolve) break;
            }

            if (!canResolve) {
                ERO("Unresolved symbols \"%s\" ", pSymName);
                throw std::exception("Unresolved symbols");
            }
        }
    }
}

void print_shellcode_hpp_file(std::string                                                    resource_name,
    std::unordered_map<std::string, int>& sym_mapped,
    std::vector<uint8_t>& shellcodebytes,
    std::unordered_map<std::string, std::tuple<PIMAGE_SYMBOL, weaponslib2::obj*>>& export_syms) {
    //打开输出文件
    std::ofstream outFile;
    outFile.open(resource_name + ".hpp", std::ios::out);

    if (outFile.is_open()) {
        //输出头部信息
        outFile << "#pragma once" << std::endl;
        outFile << "#include <cstdint>" << std::endl;
        outFile << "namespace shellcode\n{" << std::endl;

        outFile << "namespace rva\n{" << std::endl;

        for (auto& iter : export_syms) {
            if (sym_mapped.count(iter.first)) {
                uint32_t maped_va = sym_mapped[iter.first];
                std::string exp = iter.first;
                if (exp.front() == '_') {
                    exp.erase(exp.begin());
                }
                outFile << "const size_t " << exp << " = 0x" << std::hex << maped_va << ";\n";
            }
        }
        outFile << "\n}\n" << std::endl;

        outFile << "unsigned char " + resource_name + " [] = " << std::endl;
        outFile << "\t{" << std::endl << "\t";

        for (size_t idx = 0; idx < shellcodebytes.size(); idx++) {
            if (idx > 0 && idx % 16 == 0) // 每16个字节换行
                outFile << "\n\t";
            uint8_t code_byte = shellcodebytes[idx];
            outFile << "0x" << std::hex << std::setw(2) << std::setfill('0') << (int)code_byte << ",";
        }

        outFile << "\n\t};" << std::endl;

        outFile << "\n};\n" << std::endl;
        outFile.close();
    }
    else {
        throw std::exception("Cannot open hpp file!");
    }
}

// 这个函数在新的逻辑中不再被直接调用，但保留以供参考
void recursive(const char* exp, obj& obj, tcb::span<IMAGE_SECTION_HEADER>& sections, std::vector<std::string>symname)
{
    auto it = std::find(symname.begin(), symname.end(), exp);

    if (it != symname.end())
        return;

    symname.push_back(exp);

    IMAGE_SYMBOL* img = obj.getImageSymbleBySymbolName(exp);

    IMP("-----------------------------------------------------------------------------");

    // 符号存在于某个节中
    if (img->SectionNumber > 0)
    {
        // 找到节头
        auto& sechdr = sections[img->SectionNumber - 0x1];

        // 获取节的重定位
        for (auto& reloc : obj.relocations(&sechdr))
        {
            // 重定位符号
            auto relocImageSymble = obj.symbols()[reloc.SymbolTableIndex];
            // 重定位符号名
            const char* relocSymbolName = obj.getSymbolNameByImageSymble(relocImageSymble);
            INF("节名：%s 重定位RVA: 0x%x 重定位到符号：%s 重定位类型：%d", sechdr.Name, reloc.VirtualAddress, relocSymbolName, reloc.Type);
            recursive(relocSymbolName, obj, sections, symname);
        }
    }

}