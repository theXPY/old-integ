#include "thread_pool.h"

#include <vector>
#include <cstring>
#include <algorithm>

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

using set_io_completion_fn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, NTSTATUS, ULONG_PTR);

namespace {

constexpr SIZE_T kMaxHandleSnapshot = 0x4000000; // 64 MiB
constexpr ULONG_PTR kFallbackHandleLimit = 8192;
constexpr ACCESS_MASK kCompletionModifyState = 0x0002;

// Grow the snapshot until NtQueryInformationProcess is satisfied, with a hard
// cap so a damaged process cannot turn this into an endless allocation loop.
bool query_handles(HANDLE process, std::vector<uint8_t>& buffer)
{
    if (!process)
        return false;

    if (buffer.size() < 0x10000)
        buffer.resize(0x10000);

    ULONG returned = 0;

    for (int attempt = 0; attempt < 16; ++attempt) {
        const NTSTATUS status = NtQueryInformationProcess(process, (PROCESSINFOCLASS)51,
            buffer.data(), (ULONG)buffer.size(), &returned);

        if (status == STATUS_INFO_LENGTH_MISMATCH) {
            const SIZE_T wanted = returned
                ? (SIZE_T)returned + 0x1000
                : buffer.size() * 2;

            if (wanted <= buffer.size() || wanted > kMaxHandleSnapshot)
                return false;

            buffer.resize(wanted);
            continue;
        }

        return NT_SUCCESS(status);
    }

    return false;
}

const handle_table_entry* snapshot_entries(const std::vector<uint8_t>& buffer)
{
    return reinterpret_cast<const handle_table_entry*>(
        reinterpret_cast<const handle_snapshot*>(buffer.data())->entries);
}

// Every kernel object carries a type index. Create one completion port in this
// process, read the index of that handle from our own table, and then look for
// the same index in the target. This avoids NtQueryObject on arbitrary target
// handles, which can block forever on a synchronous pipe or file.
ULONG completion_type_index()
{
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0);
    if (!port)
        return 0;

    ULONG index = 0;
    std::vector<uint8_t> buffer(0x10000);

    if (query_handles(GetCurrentProcess(), buffer)) {
        const auto* snapshot = reinterpret_cast<const handle_snapshot*>(buffer.data());
        const handle_table_entry* entries = snapshot_entries(buffer);

        for (ULONG_PTR i = 0; i < snapshot->count; ++i) {
            if (entries[i].handle == port) {
                index = entries[i].object_type_index;
                break;
            }
        }
    }

    CloseHandle(port);
    return index;
}

bool duplicate_completion_by_type(HANDLE process, ULONG type_index, HANDLE& out)
{
    out = nullptr;
    if (!type_index)
        return false;

    std::vector<uint8_t> buffer(0x20000);
    if (!query_handles(process, buffer))
        return false;

    const auto* snapshot = reinterpret_cast<const handle_snapshot*>(buffer.data());
    const handle_table_entry* entries = snapshot_entries(buffer);

    // NtSetIoCompletion needs modify state. Prefer a handle that has it and
    // fall back to any completion port if the target only kept query access.
    for (int pass = 0; pass < 2; ++pass) {
        for (ULONG_PTR i = 0; i < snapshot->count; ++i) {
            if (entries[i].object_type_index != type_index)
                continue;
            if (pass == 0 && !(entries[i].granted_access & kCompletionModifyState))
                continue;

            HANDLE duplicate = nullptr;
            if (DuplicateHandle(process, entries[i].handle, GetCurrentProcess(),
                &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                out = duplicate;
                return true;
            }
        }
    }

    return false;
}

// Fallback for kernels that do not expose the type index in the snapshot. This
// is the old per-handle query, now bounded and last resort only.
HANDLE duplicate_completion_by_name(HANDLE process)
{
    std::vector<uint8_t> buffer(0x20000);
    if (!query_handles(process, buffer))
        return nullptr;

    const auto* snapshot = reinterpret_cast<const handle_snapshot*>(buffer.data());
    const handle_table_entry* entries = snapshot_entries(buffer);
    const ULONG_PTR count = (std::min)(snapshot->count, kFallbackHandleLimit);

    std::vector<uint8_t> type_buffer(0x4000);

    for (ULONG_PTR i = 0; i < count; ++i) {
        HANDLE duplicate = nullptr;

        if (!DuplicateHandle(process, entries[i].handle, GetCurrentProcess(),
            &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
            continue;

        ZeroMemory(type_buffer.data(), type_buffer.size());

        const NTSTATUS status = NtQueryObject(duplicate, (OBJECT_INFORMATION_CLASS)2,
            type_buffer.data(), (ULONG)type_buffer.size(), nullptr);

        const auto* type = reinterpret_cast<const object_type_info*>(type_buffer.data());

        if (NT_SUCCESS(status) && type->type_name.Buffer &&
            wcscmp(type->type_name.Buffer, L"IoCompletion") == 0) {
            return duplicate;
        }

        CloseHandle(duplicate);
    }

    return nullptr;
}

// Ask the target for its handle table and pick the completion port it already
// owns, so no thread has to be created in the client.
HANDLE find_completion_handle(HANDLE process)
{
    HANDLE completion = nullptr;

    const ULONG type_index = completion_type_index();
    if (type_index)
        duplicate_completion_by_type(process, type_index, completion);

    if (!completion)
        completion = duplicate_completion_by_name(process);

    return completion;
}

} // namespace

// Put our function in a TP_DIRECT and let the client's own completion port
// dispatch it. No new thread, so nothing sees a CreateRemoteThread.
//
// The block lives on a dedicated page. The old version searched the target for
// 72 zero bytes and wrote the callback pointer there; a zero run inside a live
// heap or engine structure is not free memory, and overwriting it corrupts
// whatever the game stores there next. The page is intentionally leaked: the
// pool owns the completion key until it has finished with it.
bool run_in_thread_pool(HANDLE process, PVOID function)
{
    if (!process || !function)
        return false;

    HANDLE completion = find_completion_handle(process);
    if (!completion)
        return false;

    auto fail = [&]() {
        CloseHandle(completion);
        return false;
    };

    auto* block = reinterpret_cast<tp_direct*>(
        VirtualAllocEx(process, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!block)
        return fail();

    tp_direct direct{};
    direct.callback = function;

    if (!WriteProcessMemory(process, block, &direct, sizeof(direct), nullptr)) {
        VirtualFreeEx(process, block, 0, MEM_RELEASE);
        return fail();
    }

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) {
        VirtualFreeEx(process, block, 0, MEM_RELEASE);
        return fail();
    }

    auto set_io_completion = (set_io_completion_fn)GetProcAddress(ntdll, "NtSetIoCompletion");
    if (!set_io_completion) {
        VirtualFreeEx(process, block, 0, MEM_RELEASE);
        return fail();
    }

    const NTSTATUS status = set_io_completion(completion, block, nullptr, 0, 0);

    CloseHandle(completion);

    if (!NT_SUCCESS(status)) {
        VirtualFreeEx(process, block, 0, MEM_RELEASE);
        return false;
    }

    return true;
}
