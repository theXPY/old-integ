#include "shellcode.h"

#include <TlHelp32.h>
#include <algorithm>
#include <cstring>

// Copy the function until the empty space after it that where it end
std::vector<uint8_t> copy_function(uintptr_t function)
{
    std::vector<uint8_t> code;

    MEMORY_BASIC_INFORMATION info{};
    if (!VirtualQuery((LPCVOID)function, &info, sizeof(info)))
        return code;

    // don't read past the end or we crash our own self
    uintptr_t region_end = (uintptr_t)info.BaseAddress + info.RegionSize;
    uintptr_t available = region_end - function;
    size_t limit = available < 0x400 ? (size_t)available : 0x400;

    const uint8_t* bytes = (const uint8_t*)function;

    for (size_t i = 0; i < limit; i++) {
        code.push_back(bytes[i]);

        size_t size = code.size();
        if (size >= 3 && code[size - 1] == 0xCC && code[size - 2] == 0xCC && code[size - 3] == 0xCC) {
            code.resize(size - 3);
            break;
        }
    }

    return code;
}

// Find the fake address in the copy and put the real one there. Handles both
// "mov r64, imm64" and the rare moffs "mov al/eax/rax, moffs64" encodings.
void rebase_pointer(std::vector<uint8_t>& code, uint64_t placeholder, uint64_t replacement)
{
    if (code.size() < 10)
        return;

    for (size_t i = 0; i + 10 <= code.size(); i++) {
        if ((code[i] == 0x48 || code[i] == 0x49) && code[i + 1] >= 0xB8 && code[i + 1] <= 0xBF) {
            uint64_t immediate = 0;
            memcpy(&immediate, &code[i + 2], sizeof(immediate));

            if (immediate == placeholder) {
                memcpy(&code[i + 2], &replacement, sizeof(replacement));
                i += 9;
            }

            continue;
        }

        if (code[i] == 0xA1 || code[i] == 0xA2 || code[i] == 0xA3) {
            uint64_t immediate = 0;
            memcpy(&immediate, &code[i + 1], sizeof(immediate));

            if (immediate == placeholder) {
                memcpy(&code[i + 1], &replacement, sizeof(replacement));
                i += 8;
            }
        }
    }
}

// Short jump if it fit long jump if not
std::vector<uint8_t> make_jump(uint64_t from, uint64_t to)
{
    int64_t delta = (int64_t)to - (int64_t)from - 5;

    if (delta >= INT32_MIN && delta <= INT32_MAX) {
        std::vector<uint8_t> jump(5);
        jump[0] = 0xE9;

        int32_t relative = (int32_t)delta;
        memcpy(&jump[1], &relative, sizeof(relative));

        return jump;
    }

    std::vector<uint8_t> jump(14);
    jump[0] = 0xFF;
    jump[1] = 0x25;

    memcpy(&jump[6], &to, sizeof(to));

    return jump;
}

bool make_near_jump(uintptr_t from, uintptr_t to, std::vector<uint8_t>& out)
{
    const int64_t delta = (int64_t)to - (int64_t)from - 5;
    if (delta < INT32_MIN || delta > INT32_MAX)
        return false;

    out.resize(5);
    out[0] = 0xE9;
    const int32_t relative = (int32_t)delta;
    memcpy(&out[1], &relative, sizeof(relative));
    return true;
}

namespace {

bool reachable(uintptr_t from, uintptr_t to)
{
    const int64_t delta = (int64_t)to - (int64_t)from - 5;
    return delta >= INT32_MIN && delta <= INT32_MAX;
}

uintptr_t try_allocate_at(HANDLE process, uintptr_t address, SIZE_T size, uintptr_t target)
{
    void* result = VirtualAllocEx(process, (PVOID)address, size,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

    if (!result)
        return 0;

    const uintptr_t allocated = (uintptr_t)result;
    if (!reachable(target, allocated)) {
        VirtualFreeEx(process, result, 0, MEM_RELEASE);
        return 0;
    }

    return allocated;
}

} // namespace

// Walk the region map instead of probing every 64 KiB slot. Searching outwards
// from the export keeps the trampoline inside the rel32 window on every
// system, even when a large allocation sits right next to ntdll.
uintptr_t allocate_near(HANDLE process, uintptr_t target, SIZE_T size)
{
    SYSTEM_INFO system_info{};
    GetSystemInfo(&system_info);

    const uintptr_t granularity = system_info.dwAllocationGranularity
        ? system_info.dwAllocationGranularity
        : 0x10000;
    const uintptr_t reach = 0x70000000; // safely inside +/-2 GiB
    const uintptr_t low = target > reach ? target - reach : 0x10000;
    const uintptr_t high = target + reach;

    MEMORY_BASIC_INFORMATION info{};

    uintptr_t cursor = (target + granularity) & ~(granularity - 1);
    for (int guard = 0; guard < 1024 && cursor < high; ++guard) {
        if (VirtualQueryEx(process, (LPCVOID)cursor, &info, sizeof(info)) != sizeof(info))
            break;

        const uintptr_t base = (uintptr_t)info.BaseAddress;
        const uintptr_t end = base + info.RegionSize;

        if (info.State == MEM_FREE && info.RegionSize >= size) {
            const uintptr_t allocated = try_allocate_at(process, base, size, target);
            if (allocated)
                return allocated;
        }

        if (end <= cursor)
            break;
        cursor = (end + granularity - 1) & ~(granularity - 1);
    }

    cursor = target & ~(granularity - 1);
    for (int guard = 0; guard < 1024 && cursor >= low; ++guard) {
        if (VirtualQueryEx(process, (LPCVOID)cursor, &info, sizeof(info)) != sizeof(info))
            break;

        const uintptr_t base = (uintptr_t)info.BaseAddress;

        if (info.State == MEM_FREE && info.RegionSize >= size) {
            const uintptr_t allocated = try_allocate_at(process, base, size, target);
            if (allocated)
                return allocated;
        }

        if (base <= low)
            break;

        const uintptr_t next = base - granularity;
        if (next >= cursor)
            break;
        cursor = next;
    }

    return 0;
}

// Stop every thread so nothing look at the memory while we write. Only threads
// that are not already in the list are touched, so a second pass cannot
// double-suspend a thread and deadlock the resume.
int suspend_new_threads(DWORD pid, std::vector<DWORD>& suspended)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;

    int changed = 0;
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);

    if (Thread32First(snapshot, &entry)) {
        do {
            if (entry.th32OwnerProcessID != pid)
                continue;

            const DWORD tid = entry.th32ThreadID;
            if (std::find(suspended.begin(), suspended.end(), tid) != suspended.end())
                continue;

            HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid);
            if (!thread)
                continue;

            if (SuspendThread(thread) != static_cast<DWORD>(-1)) {
                suspended.push_back(tid);
                ++changed;
            }

            CloseHandle(thread);
        } while (Thread32Next(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return changed;
}

void resume_suspended_threads(std::vector<DWORD>& suspended)
{
    for (DWORD tid : suspended) {
        HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid);
        if (!thread)
            continue;
        ResumeThread(thread);
        CloseHandle(thread);
    }
    suspended.clear();
}
