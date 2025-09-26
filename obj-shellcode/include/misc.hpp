#pragma once
#include <fstream>
#include <cstdint>
#include <string>
#include <vector>
#include <stdexcept> // 为 std::runtime_error 添加

inline std::string& replace_all(std::string& str, const std::string& old_value, const std::string& new_value) {
    while (true) {
        std::string::size_type pos(0);
        if ((pos = str.find(old_value)) != std::string::npos)
            str.replace(pos, old_value.length(), new_value);
        else
            break;
    }
    return str;
}
inline void buffer_to_file_bin(unsigned char* buffer, size_t buffer_size, const std::string& filename) {
    // Bug修复：移除了 std::ios_base::app 标志。
    // std::ios_base::out 会在文件存在时默认覆盖它，这符合您的要求。
    std::ofstream file(filename, std::ios_base::out | std::ios_base::binary);

    // --- 新增错误检查 ---
    // 检查文件是否成功打开。如果失败，可能是因为权限问题、路径无效或文件被占用。
    if (!file.is_open()) {
        throw std::runtime_error("Error: Unable to open file for writing: " + filename);
    }

    file.write((const char*)buffer, buffer_size);

    // 操作完成后关闭文件
    file.close();

    // --- 新增错误检查 ---
    // 检查在写入或关闭过程中是否发生错误。
    if (file.fail()) {
        throw std::runtime_error("Error: Failed to write data to file: " + filename);
    }
}
inline void open_binary_file(const std::string& file, std::vector<uint8_t>& data) {
    std::ifstream fstr(file, std::ios::binary);
    fstr.unsetf(std::ios::skipws);
    fstr.seekg(0, std::ios::end);

    const auto file_size = fstr.tellg();

    fstr.seekg(NULL, std::ios::beg);
    data.reserve(static_cast<uint32_t>(file_size));
    data.insert(data.begin(), std::istream_iterator<uint8_t>(fstr), std::istream_iterator<uint8_t>());
}

