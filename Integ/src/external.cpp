#include "external.h"

#include <Psapi.h>
#include <TlHelp32.h>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <thread>
#include <vector>

#include "process.h"
#include "shellcode.h"

#pragma comment(lib, "advapi32.lib")

#define HOOK_SENTINEL 0x10000000000ull
#define STATUS_DENIED ((NTSTATUS)0xC0000022L)

using nt_get_next_thread_fn = NTSTATUS(NTAPI*)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);

namespace {

constexpr ACCESS_MASK kPatchAccess =
    PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
    PROCESS_VM_READ | PROCESS_SUSPEND_RESUME;

// Number for NtOpenProcess on this Windows build. Read it from the live stub
// instead of hard-coding 0x26: the number moves between Windows releases, and
// a wrong number turns the trampoline into a call to some other syscall.
uint32_t open_process_ssn()
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    const uint8_t* function = ntdll
        ? (const uint8_t*)GetProcAddress(ntdll, "NtOpenProcess")
        : nullptr;

    if (!function)
        return 0;

    // A local EDR jump would make the scan read the hook body instead of the
    // real stub, so refuse to derive a number from it.
    if (function[0] == 0xE9 || (function[0] == 0xFF && function[1] == 0x25))
        return 0;

    for (int i = 0; i < 32; i++) {
        if (function[i] != 0xB8)
            continue;

        uint32_t ssn = 0;
        memcpy(&ssn, function + i + 1, sizeof(ssn));
        if (ssn >= 0x1000)
            continue;

        for (int j = i + 5; j < i + 32; j++) {
            if (function[j] == 0x0F && function[j + 1] == 0x05)
                return ssn;
        }
    }

    return 0;
}

// endbr64 first so the trampoline is a valid indirect target on CET systems
std::vector<uint8_t> build_syscall_stub(uint32_t ssn)
{
    return {
        0xF3, 0x0F, 0x1E, 0xFA,
        0x49, 0x89, 0xCA,
        0xB8, (uint8_t)ssn, (uint8_t)(ssn >> 8), (uint8_t)(ssn >> 16), (uint8_t)(ssn >> 24),
        0x0F, 0x05,
        0xC3
    };
}

bool contains_immediate(const std::vector<uint8_t>& code, uint64_t value)
{
    for (size_t i = 0; i + sizeof(value) <= code.size(); ++i) {
        uint64_t immediate = 0;
        memcpy(&immediate, &code[i], sizeof(immediate));
        if (immediate == value)
            return true;
    }
    return false;
}

// This run inside other programs so it can't call anything from here
#pragma optimize("", off)
__declspec(noinline) static NTSTATUS NTAPI nt_open_process_hook(
    PHANDLE process_handle,
    ACCESS_MASK desired_access,
    POBJECT_ATTRIBUTES object_attributes,
    PCLIENT_ID client_id)
{
    auto* ctx = (hook_context*)HOOK_SENTINEL;

    // Scanners ask for MAXIMUM_ALLOWED with a ClientId. Ordinary calls either
    // pass no ClientId or ask for specific rights and still work.
    if (client_id && desired_access == MAXIMUM_ALLOWED)
        return STATUS_DENIED;

    return ctx->original(process_handle, desired_access, object_attributes, client_id);
}
#pragma optimize("", on)

bool is_elevated(HANDLE process)
{
    HANDLE token = nullptr;

    if (!OpenProcessToken(process, TOKEN_QUERY, &token))
        return true; // Unknown: leave the process alone.

    TOKEN_ELEVATION elevation{};
    DWORD size = sizeof(elevation);
    bool elevated = true;

    if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size))
        elevated = elevation.TokenIsElevated != 0;

    CloseHandle(token);
    return elevated;
}

// Skip 32 bit only work on 64
bool is_native(HANDLE process)
{
    BOOL wow64 = TRUE;

    if (!IsWow64Process(process, &wow64))
        return false;

    return wow64 == FALSE;
}

std::vector<uint8_t> token_user(HANDLE process)
{
    std::vector<uint8_t> buffer;

    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token))
        return buffer;

    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);

    if (needed && needed <= 0x4000) {
        buffer.resize(needed);
        if (!GetTokenInformation(token, TokenUser, buffer.data(), needed, &needed))
            buffer.clear();
    }

    CloseHandle(token);
    return buffer;
}

// Only touch processes in this logon session; another user's session (or a
// service) is not something an attach needs to guard.
bool same_user(HANDLE process)
{
    static const std::vector<uint8_t> own = token_user(GetCurrentProcess());
    if (own.empty())
        return true; // Unknown: don't filter.

    const std::vector<uint8_t> other = token_user(process);
    if (other.empty())
        return false;

    const auto* own_user = reinterpret_cast<const TOKEN_USER*>(own.data());
    const auto* other_user = reinterpret_cast<const TOKEN_USER*>(other.data());

    return EqualSid(own_user->User.Sid, other_user->User.Sid) != FALSE;
}

// Every 64 bit, same-user program that is not admin: those are the ones a
// scanner can use to read the client.
void scan_targets(std::vector<DWORD>& out)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return;

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);

    if (!Process32FirstW(snapshot, &entry)) {
        CloseHandle(snapshot);
        return;
    }

    do {
        const DWORD pid = entry.th32ProcessID;

        if (pid == 0 || pid == 4)
            continue;

        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!process)
            continue;

        if (is_native(process) && !is_elevated(process) && same_user(process))
            out.push_back(pid);

        CloseHandle(process);
    } while (Process32NextW(snapshot, &entry));

    CloseHandle(snapshot);
}

nt_get_next_thread_fn resolve_next_thread()
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    return ntdll
        ? (nt_get_next_thread_fn)GetProcAddress(ntdll, "NtGetNextThread")
        : nullptr;
}

struct suspended_thread {
    HANDLE handle = nullptr;
    uint64_t original_rip = 0;
    bool redirected = false;
};

// A thread parked inside the first five bytes of the export has already run
// the register setup the hook expects, so retarget its instruction pointer at
// the trampoline instead of letting it resume into the middle of the new jump.
void suspend_for_patch(HANDLE process, uintptr_t entry, uintptr_t redirect,
    std::vector<HANDLE>& held, std::vector<suspended_thread>& suspended)
{
    const nt_get_next_thread_fn next_thread = resolve_next_thread();
    if (!next_thread)
        return;

    constexpr ACCESS_MASK kThreadAccess =
        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
        THREAD_QUERY_INFORMATION;

    HANDLE cursor = nullptr;

    for (int guard = 0; guard < 8192; ++guard) {
        HANDLE next = nullptr;
        const NTSTATUS status = next_thread(process, cursor, kThreadAccess, 0, 0, &next);
        if (!NT_SUCCESS(status) || !next)
            break;

        held.push_back(next);
        cursor = next;

        if (SuspendThread(next) == static_cast<DWORD>(-1))
            continue;

        suspended_thread thread{};
        thread.handle = next;

        CONTEXT context{};
        context.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(next, &context)) {
            thread.original_rip = context.Rip;
            if (context.Rip >= entry && context.Rip < entry + 5) {
                context.Rip = redirect;
                thread.redirected = SetThreadContext(next, &context) != FALSE;
            }
        }

        suspended.push_back(thread);
    }
}

// Catch threads that were still running when their suspend count went up.
void adjust_suspended_rip(uintptr_t entry, uintptr_t redirect,
    std::vector<suspended_thread>& suspended)
{
    for (suspended_thread& thread : suspended) {
        if (thread.redirected)
            continue;

        CONTEXT context{};
        context.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(thread.handle, &context))
            continue;

        if (context.Rip >= entry && context.Rip < entry + 5) {
            thread.original_rip = context.Rip;
            context.Rip = redirect;
            thread.redirected = SetThreadContext(thread.handle, &context) != FALSE;
        }
    }
}

void restore_suspended_rip(std::vector<suspended_thread>& suspended)
{
    for (suspended_thread& thread : suspended) {
        if (!thread.redirected)
            continue;

        CONTEXT context{};
        context.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(thread.handle, &context))
            continue;

        context.Rip = thread.original_rip;
        SetThreadContext(thread.handle, &context);
    }
}

void resume_threads(std::vector<suspended_thread>& suspended, std::vector<HANDLE>& held)
{
    for (suspended_thread& thread : suspended)
        ResumeThread(thread.handle);
    suspended.clear();

    for (HANDLE handle : held)
        CloseHandle(handle);
    held.clear();
}

// Windows files sit at the same spot in every program, but the base address
// is not guaranteed to match, so resolve the export through the remote ntdll
// base instead of reusing the local address.
bool hook_one(DWORD pid, DWORD target_pid, const std::vector<uint8_t>& stub,
    const std::vector<uint8_t>& syscall_code)
{
    HANDLE process = OpenProcess(kPatchAccess, FALSE, pid);
    if (!process)
        return false;

    HMODULE local_ntdll = GetModuleHandleA("ntdll.dll");
    const uintptr_t local_base = (uintptr_t)local_ntdll;
    const uintptr_t local_export = local_ntdll
        ? (uintptr_t)GetProcAddress(local_ntdll, "NtOpenProcess")
        : 0;
    const uintptr_t remote_base = module_base(process, "ntdll.dll");

    if (!local_base || !local_export || local_export < local_base || !remote_base) {
        CloseHandle(process);
        return false;
    }

    const uintptr_t remote_export_addr = remote_base + (local_export - local_base);

    uint8_t probe[16]{};
    if (!ReadProcessMemory(process, (LPCVOID)remote_export_addr, probe, 2, nullptr)) {
        CloseHandle(process);
        return false;
    }

    // Already hooked by us or by another tool. Do not stack trampolines.
    if (probe[0] == 0xE9 || (probe[0] == 0xFF && probe[1] == 0x25)) {
        CloseHandle(process);
        return false;
    }

    const uintptr_t hook_page = allocate_near(process, remote_export_addr, 0x1000);
    if (!hook_page) {
        CloseHandle(process);
        return false;
    }

    const uintptr_t shared = (uintptr_t)VirtualAllocEx(process, nullptr,
        sizeof(hook_context), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    const uintptr_t syscall_page = (uintptr_t)VirtualAllocEx(process, nullptr,
        syscall_code.size() + 0x100, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

    auto fail = [&]() {
        if (syscall_page)
            VirtualFreeEx(process, (PVOID)syscall_page, 0, MEM_RELEASE);
        if (shared)
            VirtualFreeEx(process, (PVOID)shared, 0, MEM_RELEASE);
        VirtualFreeEx(process, (PVOID)hook_page, 0, MEM_RELEASE);
        CloseHandle(process);
        return false;
    };

    if (!shared || !syscall_page)
        return fail();

    DWORD old = 0;

    if (!WriteProcessMemory(process, (PVOID)syscall_page,
        syscall_code.data(), syscall_code.size(), nullptr))
        return fail();
    if (!VirtualProtectEx(process, (PVOID)syscall_page,
        syscall_code.size(), PAGE_EXECUTE_READ, &old))
        return fail();
    FlushInstructionCache(process, (LPCVOID)syscall_page, syscall_code.size());

    hook_context ctx{};
    ctx.target_pid = target_pid;
    ctx.original = (open_process_fn)syscall_page;

    if (!WriteProcessMemory(process, (PVOID)shared, &ctx, sizeof(ctx), nullptr))
        return fail();

    std::vector<uint8_t> code = stub;
    rebase_pointer(code, HOOK_SENTINEL, shared);

    if (!WriteProcessMemory(process, (PVOID)hook_page, code.data(), code.size(), nullptr))
        return fail();
    if (!VirtualProtectEx(process, (PVOID)hook_page, code.size(), PAGE_EXECUTE_READ, &old))
        return fail();
    FlushInstructionCache(process, (LPCVOID)hook_page, code.size());

    std::vector<uint8_t> jump;
    if (!make_near_jump(remote_export_addr, hook_page, jump))
        return fail();

    uint8_t original[5]{};
    if (!ReadProcessMemory(process, (LPCVOID)remote_export_addr,
        original, sizeof(original), nullptr))
        return fail();

    std::vector<HANDLE> held;
    std::vector<suspended_thread> suspended;

    suspend_for_patch(process, remote_export_addr, hook_page, held, suspended);
    if (suspended.empty()) {
        resume_threads(suspended, held);
        return fail();
    }

    Sleep(20);
    adjust_suspended_rip(remote_export_addr, hook_page, suspended);
    Sleep(10);

    bool written = false;
    if (VirtualProtectEx(process, (PVOID)remote_export_addr, 0x1000,
        PAGE_EXECUTE_READWRITE, &old)) {
        written = WriteProcessMemory(process, (PVOID)remote_export_addr,
            jump.data(), jump.size(), nullptr) != FALSE;
        FlushInstructionCache(process, (LPCVOID)remote_export_addr, jump.size());

        DWORD ignored = 0;
        VirtualProtectEx(process, (PVOID)remote_export_addr, 0x1000, old, &ignored);
    }

    if (!written) {
        DWORD ignored = 0;
        if (VirtualProtectEx(process, (PVOID)remote_export_addr, 0x1000,
            PAGE_EXECUTE_READWRITE, &ignored)) {
            WriteProcessMemory(process, (PVOID)remote_export_addr,
                original, sizeof(original), nullptr);
            VirtualProtectEx(process, (PVOID)remote_export_addr, 0x1000,
                ignored, &ignored);
        }
        restore_suspended_rip(suspended);
        resume_threads(suspended, held);
        return fail();
    }

    resume_threads(suspended, held);
    CloseHandle(process);
    return true;
}

struct hook_job {
    const std::vector<DWORD>* targets;
    size_t start;
    size_t step;
    DWORD target_pid;
    const std::vector<uint8_t>* stub;
    const std::vector<uint8_t>* syscall_code;
    std::atomic<int>* hooked;
};

static DWORD WINAPI hook_worker(LPVOID param)
{
    auto* job = (hook_job*)param;

    for (size_t i = job->start; i < job->targets->size(); i += job->step) {
        const DWORD pid = (*job->targets)[i];
        if (pid == job->target_pid || pid == GetCurrentProcessId())
            continue;

        if (hook_one(pid, job->target_pid, *job->stub, *job->syscall_code))
            job->hooked->fetch_add(1, std::memory_order_relaxed);
    }

    delete job;
    return 0;
}

} // namespace

// How many worked; some fail because we are not admin
int hook_external_scanners()
{
    SYSTEM_INFO system_info{};
    GetNativeSystemInfo(&system_info);
    if (system_info.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64)
        return 0;

    std::vector<uint8_t> stub = copy_function((uintptr_t)&nt_open_process_hook);

    if (stub.size() < 16 || !contains_immediate(stub, HOOK_SENTINEL))
        return 0;

    const uint32_t ssn = open_process_ssn();
    if (!ssn)
        return 0;

    const std::vector<uint8_t> syscall_code = build_syscall_stub(ssn);

    const DWORD target = find_process("RobloxPlayerBeta.exe");

    std::vector<DWORD> targets;
    scan_targets(targets);

    const size_t workers = (std::min)(targets.size(), (size_t)8);
    if (!workers)
        return 0;

    std::atomic<int> hooked{ 0 };
    std::vector<HANDLE> threads;
    threads.reserve(workers);

    for (size_t i = 0; i < workers; ++i) {
        auto* job = new hook_job{ &targets, i, workers, target, &stub, &syscall_code, &hooked };
        HANDLE thread = CreateThread(nullptr, 0, hook_worker, job, 0, nullptr);

        if (thread)
            threads.push_back(thread);
        else
            delete job;
    }

    // WaitForMultipleObjects breaks above 64; wait in batches
    for (size_t i = 0; i < threads.size(); i += MAXIMUM_WAIT_OBJECTS) {
        const size_t left = threads.size() - i;
        const DWORD batch = (DWORD)(left > MAXIMUM_WAIT_OBJECTS ? MAXIMUM_WAIT_OBJECTS : left);

        WaitForMultipleObjects(batch, threads.data() + i, TRUE, INFINITE);
    }

    for (HANDLE thread : threads)
        CloseHandle(thread);

    return hooked.load();
}