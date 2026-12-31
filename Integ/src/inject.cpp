#include "inject.h"

#include <cstddef>
#include <filesystem>
#include <cstring>

#include "process.h"
#include "shellcode.h"
#include "thread_pool.h"

// Fake address in the stub we swap it for the real one
#define CONTEXT_SENTINEL 0x1000000000ull

// Stop the compiler touching this we copy the bytes. The body may only touch
// its own arguments and the sentinel context: it runs inside Roblox, so it
// cannot call anything from this executable.
#pragma optimize("", off)
__declspec(noinline) static void loader_stub()
{
    auto* ctx = (inject_context*)CONTEXT_SENTINEL;
    ctx->module = (uint64_t)(uintptr_t)ctx->load_library(ctx->dll_path);
    ctx->done = 1;

    // Do not return into the stub page while the injector frees it. Wait for
    // an explicit ack with a bounded timeout so a dead parent cannot pin a
    // pool thread forever.
    for (int i = 0; i < 5000; ++i) {
        if (ctx->ack)
            break;
        ctx->sleep(1);
    }
}
#pragma optimize("", on)

// Put our stuff in the game copy the stub fix the address run it
bool inject_dll(HANDLE process, const std::string& dll_path)
{
    std::error_code error;
    std::filesystem::path path(dll_path);

    // Relative names resolve against the injector working directory
    if (!path.is_absolute())
        path = std::filesystem::current_path(error) / path;

    if (error || !std::filesystem::exists(path))
        return false;

    const std::string dll_name = path.filename().string();
    const std::string full = path.string();

    inject_context ctx{};
    if (full.size() >= sizeof(ctx.dll_path))
        return false;

    strcpy_s(ctx.dll_path, full.c_str());

    uintptr_t remote_ctx = (uintptr_t)VirtualAllocEx(process, nullptr, sizeof(inject_context),
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    if (!remote_ctx)
        return false;

    auto free_context = [&]() {
        VirtualFreeEx(process, (PVOID)remote_ctx, 0, MEM_RELEASE);
    };

    const uintptr_t kernel32 = module_base(process, "kernel32.dll");
    if (!kernel32) {
        free_context();
        return false;
    }

    ctx.load_library = (decltype(&LoadLibraryA))remote_export(process, kernel32, "LoadLibraryA");
    ctx.sleep = (decltype(&Sleep))remote_export(process, kernel32, "Sleep");

    if (!ctx.load_library || !ctx.sleep) {
        free_context();
        return false;
    }

    if (!WriteProcessMemory(process, (PVOID)remote_ctx, &ctx, sizeof(ctx), nullptr)) {
        free_context();
        return false;
    }

    auto code = copy_function((uintptr_t)loader_stub);

    // If the copy is too short it broke and we jump into nothing
    if (code.size() < 16) {
        free_context();
        return false;
    }

    rebase_pointer(code, CONTEXT_SENTINEL, remote_ctx);

    uintptr_t remote_code = (uintptr_t)VirtualAllocEx(process, nullptr, code.size(),
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

    if (!remote_code) {
        free_context();
        return false;
    }

    if (!WriteProcessMemory(process, (PVOID)remote_code, code.data(), code.size(), nullptr)) {
        VirtualFreeEx(process, (PVOID)remote_code, 0, MEM_RELEASE);
        free_context();
        return false;
    }

    if (!run_in_thread_pool(process, (PVOID)remote_code)) {
        VirtualFreeEx(process, (PVOID)remote_code, 0, MEM_RELEASE);
        free_context();
        return false;
    }

    // 10 seconds is plenty for a cold LoadLibrary of the module
    bool finished = false;
    uintptr_t module = 0;

    for (int i = 0; i < 2000; ++i) {
        LONG done = 0;
        if (ReadProcessMemory(process,
            (LPCVOID)(remote_ctx + offsetof(inject_context, done)),
            &done, sizeof(done), nullptr) && done) {
            finished = true;
            ReadProcessMemory(process,
                (LPCVOID)(remote_ctx + offsetof(inject_context, module)),
                &module, sizeof(module), nullptr);
            break;
        }
        Sleep(5);
    }

    if (finished) {
        // Let the stub leave the page before it is released
        LONG ack = 1;
        WriteProcessMemory(process,
            (PVOID)(remote_ctx + offsetof(inject_context, ack)),
            &ack, sizeof(ack), nullptr);
        Sleep(100);
        VirtualFreeEx(process, (PVOID)remote_code, 0, MEM_RELEASE);
        free_context();
    }

    if (!finished)
        return false;

    if (!module) {
        // LoadLibrary returned null. fall through to the loader list as a
        // second opinion in case the module already existed.
        return module_base(process, dll_name.c_str()) != 0;
    }

    return true;
}
