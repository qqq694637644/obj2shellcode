好的，完全理解。您已经决定了最优的实现路径。

这是一个非常棒的决定，它将使您的项目达到一个全新的高度。下面是对**方案 C (编译时链接，加载器重定位)** 的完整总结和实现蓝图，您可以按照这个蓝图来构建您的新方案。

### 方案 C：终极方案总结

**核心思想：** 我们不再将 shellcode 视为一个需要自给自足、在运行时解析一切的“寄生虫”，而是将其视为一个与宿主程序共生的“**原生器官**”。我们利用注入工具（Patcher）进行一次性的“手术”，将 shellcode 完美地整合进宿主 PE 文件中，之后的一切重定位和 API 解析工作都交由最高效、最隐蔽的角色——**Windows 操作系统加载器**来完成。

---

### 新的架构：双工具协作

您的项目将演变为两个核心组件：

1.  **`obj2shellcode` (元数据生成器)**
    *   **输入**: `payload.lib` (由 C++ 源码编译而来)。
    *   **输出**:
        *   `payload.bin`: **纯净的**、未重定位的、未链接外部 API 的机器码和数据。
        *   `metadata.json`: 一个描述 `payload.bin` 所有“需求”的**指令集**，包括入口点、内部重定位和外部 API 依赖。
    *   **职责**: 它现在是一个“编译器后端”，负责将 C++ 对象文件翻译成最原始的二进制块和一份详细的“链接说明书”。

2.  **`PE-Patcher` (注入与链接器)**
    *   **输入**: `target.exe` (宿主文件), `payload.bin`, `metadata.json`。
    *   **输出**: `patched.exe` (最终的可执行文件)。
    *   **职责**: 它是一个“PE 手术医生”，负责读取“链接说明书” (`metadata.json`)，并将 `payload.bin` 完美地植入 `target.exe`，处理所有 PE 结构的修改。

---

### 详细实现蓝图

#### 第一步：改造 `obj2shellcode` (元数据生成器)

1.  **修改 C++ `payload` 源码**
    *   **删除所有 API 解析代码**: `InitEnv`, `GetKernel2Base`, `FindHash` 全部删除。
    *   **删除 `SCENV` 结构体**: 不再需要手动管理函数指针。
    *   **直接调用 API**: 代码变得极其简洁，就像写一个普通的程序。
        ```cpp
        // payload.cpp (示例)
        #include <windows.h>
        #include "shellcode.h" // 只需要 SC_EXPORT

        SC_EXPORT void ShellcodeEntry() {
            // 直接调用，不再通过函数指针
            HMODULE hMod = LoadLibraryA("user32.dll");
            if (hMod) {
                MessageBoxA(NULL, "Hello from Patched PE!", "Success", MB_OK);
            }
        }
        ```

2.  **修改 `obj2shellcode` 的解析逻辑**
    *   **提取代码/数据**: 正常提取所有 `.text`, `.rdata`, `.data` 节，合并成 `payload.bin`。
    *   **处理内部重定位 (`IMAGE_REL_I386_DIR32`)**:
        *   当遇到指向 `payload.bin` 内部数据（如字符串）的重定位时，记录下这个重定位发生在 `payload.bin` 的哪个**偏移 (offset)**。
        *   将这些偏移存入 `metadata.json` 的 `relocations` 数组中。
    *   **处理外部 API 调用**:
        *   当遇到一个对外部符号（如 `_LoadLibraryA@4`）的引用时，记录下：
            1.  它属于哪个 DLL (可以通过符号信息或链接器指示符 `.drectve` 获得)。
            2.  函数名是什么 (`LoadLibraryA`)。
            3.  这个 `call` 指令在 `payload.bin` 中的哪个**偏移**处。
        *   将这些信息存入 `metadata.json` 的 `imports` 数组中。
    *   **记录入口点**: 找到 `SC_EXPORT` 标记的入口函数（如 `ShellcodeEntry`）在 `payload.bin` 中的相对偏移，存入 `metadata.json`。

#### 第二步：定义 `metadata.json` 结构

这是两个工具之间的“通信协议”，必须清晰定义。

```json
{
  "entry_point_offset": 4096, // 入口函数相对于 payload.bin 开头的偏移
  "relocations": [
    // 需要进行基址重定位的偏移列表
    // 加载器会将 (实际基址 - 期望基址) 加到这些位置
    { "offset": 128 },
    { "offset": 520 }
  ],
  "imports": [
    // 需要从外部 DLL 导入的函数列表
    {
      "dll": "kernel32.dll",
      "function": "LoadLibraryA",
      // 在 payload.bin 的这些偏移处，需要填入 LoadLibraryA 的真实地址
      "patch_offsets": [ 256 ]
    },
    {
      "dll": "user32.dll",
      "function": "MessageBoxA",
      "patch_offsets": [ 312, 880 ] // 可能有多处调用
    }
  ]
}
```

#### 第三步：实现 `PE-Patcher` (注入与链接器)

这是技术核心，强烈建议使用成熟的 PE 解析库（如 **LIEF**）来简化操作。

1.  **加载文件**: 解析 `target.exe`，并加载 `payload.bin` 和 `metadata.json`。

2.  **分配空间 (推荐：添加新节)**
    *   在 `target.exe` 的节表中添加一个新的节头（例如，命名为 `.shell`）。
    *   设置节的属性：`VirtualSize`, `SizeOfRawData` (等于 `payload.bin` 大小，并对齐), `PointerToRawData`, `Characteristics` (设置为 `IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ`)。
    *   更新 PE 头中的 `NumberOfSections` 和 `SizeOfImage`。
    *   将 `payload.bin` 的内容写入新节对应的文件偏移处。
    *   记下新节的基址 RVA，我们称之为 `shellcode_base_rva`。

3.  **处理重定位 (`relocations`)**
    *   解析 `target.exe` 的 `.reloc` 节。
    *   遍历 `metadata.json` 中的 `relocations` 数组。
    *   对于每一个 `offset`，计算出最终的 RVA：`final_rva = shellcode_base_rva + offset`。
    *   在 `.reloc` 节中为这个 `final_rva` 添加一个新的 `IMAGE_REL_BASED_HIGHLOW` 类型的重定位条目。
    *   更新 `.reloc` 节的大小和 PE 数据目录中对应的大小。

4.  **处理导入 (`imports`)**
    *   遍历 `metadata.json` 中的 `imports` 数组。
    *   对于每一个 `import` 对象 (`dll`, `function`, `patch_offsets`):
        *   **检查 `target.exe` 是否已导入该函数**。
            *   **情况 A (已导入)**: 遍历 `target.exe` 的导入表，找到该函数的 IAT (Import Address Table) 条目。获取该条目的 RVA。
            *   **情况 B (未导入)**: 这是最复杂的部分。您需要向 `target.exe` 的导入结构中**添加这个新的 DLL 和函数**。这通常需要：
                1.  在PE文件中找个地方写入新的DLL名和函数名字符串。
                2.  添加一个新的 `IMAGE_IMPORT_DESCRIPTOR`。
                3.  构建对应的 ILT (Import Lookup Table) 和 IAT。
                4.  更新所有相关的 RVA 和 PE 头信息。
        *   **修补 Shellcode**: 获得该函数在 IAT 中的 RVA 后，遍历 `patch_offsets` 数组。对于每一个 `offset`，计算出 `payload.bin` 中 `call` 指令的操作数地址，并将 IAT 条目的 RVA 写入该地址。
          *   `patch_address_in_file = new_section_file_offset + offset + 1` (call 指令的操作数)
          *   `*(DWORD*)patch_address_in_file = iat_entry_rva`

5.  **修改执行流程**
    *   计算 shellcode 的入口点 RVA: `entry_rva = shellcode_base_rva + metadata.json.entry_point_offset`。
    *   修改 `target.exe` 的 `AddressOfEntryPoint` 为 `entry_rva`，或者找到一个合适的函数并将其开头修改为 `jmp entry_rva`。

6.  **保存文件**: 将所有修改写入新的 `patched.exe` 文件。

### 总结

通过实现方案 C，您将获得一个在技术上极为先进的框架。它将 C++ 的高级语言便利性与底层 PE 注入的极致性能和隐蔽性完美结合。虽然 `PE-Patcher` 的开发具有挑战性，但它带来的收益是巨大的，您的项目将能够生成专业级别的、高度优化的植入代码。