#include "memory.h"
#include "ntdll.h"

#include <filesystem>
#include <vector>
#include <cstring>
#include <cstdio>
#include <cstdlib>

namespace {

// Section table out of the installed DLL. The loader wipes the live headers,
// so this is the only reliable description of where .byfron is.
struct file_section {
    uint32_t rva = 0;
    uint32_t size = 0;
    uint32_t image_size = 0;
};

bool read_file_headers(const std::filesystem::path& path, std::vector<uint8_t>& buffer)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);

    if (file == INVALID_HANDLE_VALUE)
        return false;

    LARGE_INTEGER length{};
    if (!GetFileSizeEx(file, &length) || length.QuadPart < 0x400) {
        CloseHandle(file);
        return false;
    }

    const uint64_t want = length.QuadPart < 0x20000 ? (uint64_t)length.QuadPart : 0x20000;
    buffer.resize((size_t)want);

    DWORD read = 0;
    const BOOL ok = ReadFile(file, buffer.data(), (DWORD)buffer.size(), &read, nullptr);
    CloseHandle(file);

    if (!ok || read < 0x400)
        return false;

    buffer.resize(read);
    return true;
}

bool section_from_buffer(const std::vector<uint8_t>& bytes, const char* name, file_section& out)
{
    if (bytes.size() < sizeof(IMAGE_DOS_HEADER))
        return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return false;

    const uint64_t nt_offset = (uint64_t)dos->e_lfanew;
    if (nt_offset + sizeof(IMAGE_NT_HEADERS) > bytes.size())
        return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(bytes.data() + nt_offset);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return false;

    const WORD count = nt->FileHeader.NumberOfSections;
    if (!count || count > 0x60)
        return false;

    const uint64_t table_offset = nt_offset +
        FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader) +
        nt->FileHeader.SizeOfOptionalHeader;

    if (table_offset + (uint64_t)count * sizeof(IMAGE_SECTION_HEADER) > bytes.size())
        return false;

    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(bytes.data() + table_offset);

    for (WORD i = 0; i < count; ++i) {
        char section_name[9]{};
        memcpy(section_name, sections[i].Name, IMAGE_SIZEOF_SHORT_NAME);
        if (strcmp(section_name, name) != 0)
            continue;

        out.rva = sections[i].VirtualAddress;
        out.size = sections[i].Misc.VirtualSize;
        out.image_size = nt->OptionalHeader.SizeOfImage;
        return out.rva != 0 && out.size != 0;
    }

    return false;
}

// The DLL that belongs to the running exe, for example
// ...\Versions\version-70bb79661b974de9\RobloxPlayerBeta.dll
bool installed_module_path(HANDLE process, const char* module_name, std::filesystem::path& out)
{
    wchar_t buffer[1024]{};
    DWORD length = (DWORD)(sizeof(buffer) / sizeof(wchar_t));

    if (!QueryFullProcessImageNameW(process, 0, buffer, &length))
        return false;

    std::filesystem::path candidate = std::filesystem::path(buffer).parent_path() / module_name;

    std::error_code error;
    if (!std::filesystem::exists(candidate, error))
        return false;

    out = candidate;
    return true;
}

// Read the game header to find the part we want
bool read_section_header(HANDLE process, uintptr_t base, const char* section_name,
    IMAGE_SECTION_HEADER& out, uint32_t* image_size)
{
    IMAGE_DOS_HEADER dos{};
    if (!ReadProcessMemory(process, (LPCVOID)base, &dos, sizeof(dos), nullptr))
        return false;

    if (dos.e_magic != IMAGE_DOS_SIGNATURE)
        return false;

    uintptr_t nt_address = base + dos.e_lfanew;

    IMAGE_NT_HEADERS nt{};
    if (!ReadProcessMemory(process, (LPCVOID)nt_address, &nt, sizeof(nt), nullptr))
        return false;

    WORD count = nt.FileHeader.NumberOfSections;
    if (!count || count > 0x60)
        return false;

    if (image_size)
        *image_size = nt.OptionalHeader.SizeOfImage;

    uintptr_t table = nt_address + FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;

    std::vector<IMAGE_SECTION_HEADER> sections(count);
    if (!ReadProcessMemory(process, (LPCVOID)table, sections.data(), count * sizeof(IMAGE_SECTION_HEADER), nullptr))
        return false;

    for (WORD i = 0; i < count; i++) {
        if (strncmp((const char*)sections[i].Name, section_name, IMAGE_SIZEOF_SHORT_NAME) == 0) {
            out = sections[i];
            return true;
        }
    }

    return false;
}

// PREQ_BYFRON_REMAP=1 opts into replacing the section with a private copy.
// Off by default: see the note in memory.h.
bool remap_enabled()
{
    char value[8]{};
    const DWORD length = GetEnvironmentVariableA("PREQ_BYFRON_REMAP", value, sizeof(value));
    return length > 0 && value[0] == '1';
}

} // namespace

bool find_section(HANDLE process, uintptr_t base, const char* section_name,
    uintptr_t& start, SIZE_T& size)
{
    start = 0;
    size = 0;

    IMAGE_SECTION_HEADER header{};
    if (!read_section_header(process, base, section_name, header, nullptr))
        return false;

    start = base + header.VirtualAddress;
    size = header.Misc.VirtualSize;

    return start != 0 && size != 0;
}

bool image_size_of(HANDLE process, uintptr_t base, uint32_t& size)
{
    size = 0;

    IMAGE_SECTION_HEADER header{};
    return read_section_header(process, base, ".byfron", header, &size) && size != 0;
}

bool find_section_for_module(HANDLE process, uintptr_t base, const char* module_name,
    const char* section_name, uintptr_t& start, SIZE_T& size, uint32_t& image_size,
    section_source& source, uint32_t& section_rva)
{
    start = 0;
    size = 0;
    image_size = 0;
    section_rva = 0;
    source = section_source::none;

    // Best case: the live header is readable and describes exactly what the
    // loader mapped.
    if (find_section(process, base, section_name, start, size)) {
        section_rva = (uint32_t)(start - base);
        if (!image_size_of(process, base, image_size))
            image_size = 0;
        source = section_source::live_header;
        return true;
    }

    // The loader wipes the in-memory PE header, which is normal for this
    // client. The installed DLL next to the process image is the same file
    // that was mapped, so its section table is authoritative.
    std::filesystem::path dll;
    if (!installed_module_path(process, module_name, dll))
        return false;

    std::vector<uint8_t> headers;
    if (!read_file_headers(dll, headers))
        return false;

    file_section section{};
    if (!section_from_buffer(headers, section_name, section))
        return false;

    start = base + section.rva;
    size = section.size;
    image_size = section.image_size;
    section_rva = section.rva;
    source = section_source::installed_file;
    return true;
}

// Make it writable write then put it back how it was
bool write_bytes(HANDLE process, uintptr_t address, const std::vector<uint8_t>& bytes, DWORD protect)
{
    if (!address || bytes.empty())
        return false;

    DWORD old = 0;
    if (!VirtualProtectEx(process, (PVOID)address, bytes.size(), protect, &old))
        return false;

    SIZE_T written = 0;
    BOOL ok = WriteProcessMemory(process, (PVOID)address, bytes.data(), bytes.size(), &written);

    DWORD ignored = 0;
    VirtualProtectEx(process, (PVOID)address, bytes.size(), old, &ignored);

    return ok && written == bytes.size();
}

// Throw the old part away and put our own copy back so the file and the memory
// no match anymore.
//
// Only safe when the section is its own mapped view, because the copy has to
// land at exactly the same address. A section that is part of the image view
// cannot be replaced: the unmap succeeds, but the replacement is a separate
// allocation and VirtualAllocEx rounds the base down to the allocation
// granularity, so the bytes would come back somewhere else and every pointer
// into the loader would be wrong. In that case nothing is touched and the
// caller patches in place.
remap_result remap_section(HANDLE process, uintptr_t base, const char* section_name)
{
    IMAGE_SECTION_HEADER header{};
    if (!read_section_header(process, base, section_name, header, nullptr))
        return remap_result::failed;

    const uintptr_t start = base + header.VirtualAddress;
    const SIZE_T size = header.Misc.VirtualSize;

    if (!start || !size)
        return remap_result::failed;

    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQueryEx(process, (LPCVOID)start, &info, sizeof(info)) != sizeof(info))
        return remap_result::failed;

    if (info.State != MEM_COMMIT)
        return remap_result::failed;

    // A previous attach already made these pages private.
    if (info.Type == MEM_PRIVATE)
        return remap_result::not_needed;

    // Part of a larger mapped view: replacing it is not possible, so leave the
    // loader alone and patch the pages directly.
    if (info.AllocationBase != (PVOID)start)
        return remap_result::not_needed;

    if (!remap_enabled())
        return remap_result::not_needed;

    std::vector<uint8_t> original(size);
    if (!ReadProcessMemory(process, (LPCVOID)start, original.data(), size, nullptr))
        return remap_result::failed;

    if (!NT_SUCCESS(NtUnmapViewOfSection(process, (PVOID)start)))
        return remap_result::failed;

    // Reserve first, then commit: a reservation at the exact base either fits
    // or fails cleanly, while a single commit request can round down.
    PVOID mapped = VirtualAllocEx(process, (PVOID)start, size,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

    if (mapped != (PVOID)start) {
        // The hole cannot be refilled at the original address, so the client
        // must not be resumed.
        if (mapped)
            VirtualFreeEx(process, mapped, 0, MEM_RELEASE);
        return remap_result::failed_torn;
    }

    if (!WriteProcessMemory(process, mapped, original.data(), size, nullptr))
        return remap_result::failed_torn;

    DWORD old = 0;
    VirtualProtectEx(process, mapped, size, PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(process, mapped, size);

    return remap_result::remapped;
}

// Other way to do it never use this one
bool remap_section_file(HANDLE process, uintptr_t base, const char* section_name)
{
    IMAGE_SECTION_HEADER header{};
    if (!read_section_header(process, base, section_name, header, nullptr))
        return false;

    uintptr_t start = base + header.VirtualAddress;
    SIZE_T size = header.Misc.VirtualSize;

    if (!start || !size)
        return false;

    std::vector<uint8_t> original(size);
    if (!ReadProcessMemory(process, (LPCVOID)start, original.data(), size, nullptr))
        return false;

    char temp_path[MAX_PATH]{};
    char temp_file[MAX_PATH]{};

    if (!GetTempPathA(MAX_PATH, temp_path))
        return false;

    if (!GetTempFileNameA(temp_path, "rem", 0, temp_file))
        return false;

    HANDLE file = CreateFileA(temp_file, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_TEMPORARY, nullptr);

    if (file == INVALID_HANDLE_VALUE)
        return false;

    DWORD written = 0;
    if (!WriteFile(file, original.data(), (DWORD)size, &written, nullptr)) {
        CloseHandle(file);
        DeleteFileA(temp_file);
        return false;
    }

    FlushFileBuffers(file);

    HANDLE section = nullptr;
    LARGE_INTEGER maximum{};
    maximum.QuadPart = size;

    NTSTATUS status = NtCreateSection(&section, SECTION_ALL_ACCESS, nullptr, &maximum,
        PAGE_EXECUTE_WRITECOPY, SEC_COMMIT, file);

    if (!NT_SUCCESS(status)) {
        CloseHandle(file);
        DeleteFileA(temp_file);
        return false;
    }

    status = NtUnmapViewOfSection(process, (PVOID)start);

    if (!NT_SUCCESS(status)) {
        CloseHandle(section);
        CloseHandle(file);
        DeleteFileA(temp_file);
        return false;
    }

    PVOID target = (PVOID)start;
    SIZE_T view = 0;

    status = NtMapViewOfSection(section, process, &target, 0, 0, nullptr, &view,
        ViewUnmap, 0, PAGE_EXECUTE_WRITECOPY);

    CloseHandle(section);
    CloseHandle(file);
    DeleteFileA(temp_file);

    if (!NT_SUCCESS(status))
        return false;

    DWORD old = 0;
    VirtualProtectEx(process, target, view, PAGE_EXECUTE_READ, &old);

    return true;
}
