#include <Windows.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <mutex>
#include <random>
#include <string>
#include <vector>

#include "patches.h"
#include "process.h"
#include "memory.h"
#include "shellcode.h"
#include "inject.h"
#include "external.h"

#define TARGET_EXE "RobloxPlayerBeta.exe"
#define TARGET_DLL "RobloxPlayerBeta.dll"
#define MODULE_DLL "preQ-Module.dll" // default when launched without an explicit name

// Only sit around waiting for a keypress when a human double-clicked this
static bool g_pause = true;

// ---------------------------------------------------------------------------
// Diagnostics: every attach writes a timestamped trace to
// %APPDATA%\preQ\injector.log, mirrored to stdout. The UI captures stdout, but
// a failed attach has to be diagnosable from a file even when nothing shows up
// in the console, so the log is the primary record.
// ---------------------------------------------------------------------------

namespace {

std::mutex g_log_mutex;
FILE* g_log = nullptr;
ULONGLONG g_start_tick = 0;
std::atomic<int> g_stage{ 0 };
std::atomic<bool> g_running{ true };

const char* const kStageNames[] = {
    "startup",
    "open-process",
    "locate-loader",
    "scanner-guard",
    "suspend",
    "classify",
    "remap",
    "patch",
    "resume",
    "inject",
    "done"
};

const char* stage_name()
{
    const int index = g_stage.load();
    if (index < 0 || index >= (int)(sizeof(kStageNames) / sizeof(kStageNames[0])))
        return "?";
    return kStageNames[index];
}

unsigned long long elapsed_ms()
{
    return (unsigned long long)(GetTickCount64() - g_start_tick);
}

std::string log_path()
{
    char appdata[MAX_PATH]{};
    const DWORD length = GetEnvironmentVariableA("APPDATA", appdata, MAX_PATH);

    std::filesystem::path directory = length && length < MAX_PATH
        ? std::filesystem::path(appdata) / "preQ"
        : std::filesystem::current_path();

    std::error_code error;
    std::filesystem::create_directories(directory, error);
    return (directory / "injector.log").string();
}

void log_open()
{
    const std::string path = log_path();

    std::error_code error;
    const auto size = std::filesystem::file_size(path, error);
    if (!error && size > 1024 * 1024) {
        std::filesystem::remove(path + ".prev", error);
        std::filesystem::rename(path, path + ".prev", error);
    }

    g_log = nullptr;
    if (fopen_s(&g_log, path.c_str(), "a") != 0)
        g_log = nullptr;
}

void log_close()
{
    std::lock_guard<std::mutex> lock(g_log_mutex);
    if (g_log) {
        fclose(g_log);
        g_log = nullptr;
    }
}

void logf(const char* format, ...)
{
    char body[2048]{};

    va_list args;
    va_start(args, format);
    vsnprintf(body, sizeof(body), format, args);
    va_end(args);

    std::lock_guard<std::mutex> lock(g_log_mutex);

    char line[2200]{};
    snprintf(line, sizeof(line), "[%6llums] %s\n", elapsed_ms(), body);

    fputs(line, stdout);
    fflush(stdout);

    if (g_log) {
        fputs(line, g_log);
        fflush(g_log);
    }
}

// Set the stage and log the reason it changed, in one call, so the log never
// disagrees with the last thing that happened.
void stage(int index, const char* format, ...)
{
    g_stage.store(index);

    char body[2048]{};

    va_list args;
    va_start(args, format);
    vsnprintf(body, sizeof(body), format, args);
    va_end(args);

    logf("== %s: %s", stage_name(), body);
}

// If something blocks for minutes, the last stage plus this heartbeat names it
// without needing a debugger.
DWORD WINAPI heartbeat_thread(LPVOID)
{
    for (;;) {
        for (int i = 0; i < 50; ++i) {
            if (!g_running.load())
                return 0;
            Sleep(100);
        }

        if (!g_running.load())
            return 0;

        logf("[hb] still in %s after %llu ms", stage_name(), elapsed_ms());
    }
}

void start_heartbeat()
{
    HANDLE thread = CreateThread(nullptr, 0, heartbeat_thread, nullptr, 0, nullptr);
    if (thread)
        CloseHandle(thread);
}

std::string hex(const std::vector<uint8_t>& bytes)
{
    std::string out;
    char item[8]{};

    for (size_t i = 0; i < bytes.size(); ++i) {
        snprintf(item, sizeof(item), "%02X ", bytes[i]);
        out += item;
    }

    if (!out.empty())
        out.pop_back();

    return out;
}

unsigned long long g_finish_stage = 0;

} // namespace

static void finish(int code)
{
    g_running.store(false);
    logf("exit code %d", code);
    log_close();

    if (g_pause) {
        printf("press enter to close\n");
        fflush(stdout);
        (void)getchar();
    }
    exit(code);
}

static void die(const char* message)
{
    logf("[!] %s", message);
    finish(1);
}

static std::filesystem::path exe_dir()
{
    char buffer[MAX_PATH]{};
    DWORD length = GetModuleFileNameA(nullptr, buffer, MAX_PATH);
    if (!length || length >= MAX_PATH)
        return std::filesystem::current_path();
    return std::filesystem::path(buffer).parent_path();
}

// The UI drops the module next to the injector and just passes the pid, so we
// have to find the dll ourselves: explicit name first, then any *-Module.dll
static std::filesystem::path resolve_module(const char* requested)
{
    std::filesystem::path dirs[] = { exe_dir(), std::filesystem::current_path() };

    for (const auto& dir : dirs) {
        std::error_code error;
        auto candidate = dir / requested;
        if (std::filesystem::exists(candidate, error))
            return candidate;
    }

    for (const auto& dir : dirs) {
        std::error_code error;
        for (const auto& entry : std::filesystem::directory_iterator(dir, error)) {
            const std::string name = entry.path().filename().string();
            if (name.size() > 11 && name.ends_with("-Module.dll"))
                return entry.path();
        }
    }

    return {};
}

int main(int argc, char** argv)
{
    g_start_tick = GetTickCount64();
    SetConsoleTitleA("preQ");
    setvbuf(stdout, nullptr, _IONBF, 0);

    g_pause = argc <= 1;

    log_open();
    start_heartbeat();

    stage(0, "injector start (args=%d)", argc);

    DWORD pid = argc > 1 ? (DWORD)strtoul(argv[1], nullptr, 10) : 0;
    if (!pid)
        pid = find_process(TARGET_EXE);
    const char* module_name = (argc > 2 && argv[2] && argv[2][0]) ? argv[2] : MODULE_DLL;

    if (!pid)
        die("Roblox is not running. Start it first.");

    logf("[*] pid %lu", pid);

    stage(1, "opening process");
    HANDLE process = OpenProcess(PROCESS_ALL_ACCESS & ~PROCESS_TERMINATE, FALSE, pid);
    if (!process)
        die("OpenProcess failed. Run the injector as administrator.");

    stage(2, "locating loader");
    uintptr_t module = module_base(process, TARGET_DLL);
    if (!module) {
        CloseHandle(process);
        die("RobloxPlayerBeta.dll not found. Wrong pid?");
    }

    logf("[*] %s at 0x%llX", TARGET_DLL, (unsigned long long)module);

    auto module_path = resolve_module(module_name);
    if (module_path.empty()) {
        CloseHandle(process);
        die("module dll not found next to Injector.exe (looked for the name you passed and any *-Module.dll)");
    }

    logf("[*] module %s", module_path.string().c_str());

    // The patch table is tied to one loader. Report its fingerprint so a
    // mismatch is obvious before anything is written.
    uintptr_t section_start = 0;
    SIZE_T section_size = 0;
    uint32_t image_size = 0;
    uint32_t section_rva = 0;
    section_source source = section_source::none;

    if (!find_section_for_module(process, module, TARGET_DLL, ".byfron",
        section_start, section_size, image_size, source, section_rva)) {
        CloseHandle(process);
        die("Could not resolve the loader sections in RobloxPlayerBeta.dll. This is not the supported 0.750 client.");
    }

    logf("[*] image 0x%X, .byfron rva 0x%X size 0x%llX (from %s)",
        image_size, section_rva, (unsigned long long)section_size,
        source == section_source::live_header ? "live header" : "installed dll");

    if (section_rva != kSupportedByfronRva || section_size != kSupportedByfronSize) {
        logf("[!] loader layout differs from the table fingerprint (expected rva 0x%X size 0x%X)",
            kSupportedByfronRva, kSupportedByfronSize);
    }

    MEMORY_BASIC_INFORMATION section_info{};
    if (VirtualQueryEx(process, (LPCVOID)section_start, &section_info, sizeof(section_info)) == sizeof(section_info)) {
        logf("[*] .byfron memory: state=0x%lX type=0x%lX protect=0x%lX allocbase=0x%llX (own-view=%d)",
            section_info.State, section_info.Type, section_info.Protect,
            (unsigned long long)section_info.AllocationBase,
            section_info.AllocationBase == (PVOID)section_start);
    }

    // Block the scanners before we touch anything
    stage(3, "hooking external scanners");
    const unsigned long long guard_start = elapsed_ms();
    const int hooked = hook_external_scanners();
    logf("[*] external scanner guard: %d process(es) in %llu ms",
        hooked, elapsed_ms() - guard_start);

    // Freeze the client. SuspendThread is asynchronous, so give every thread a
    // moment to park and then take another pass to catch threads created while
    // the first pass was running.
    stage(4, "suspending client threads");

    std::vector<DWORD> suspended_threads;
    const int suspended = suspend_new_threads(pid, suspended_threads);
    if (suspended <= 0) {
        CloseHandle(process);
        die("Could not suspend the client threads; attach aborted.");
    }

    Sleep(40);
    for (int pass = 0; pass < 4; ++pass) {
        const int late = suspend_new_threads(pid, suspended_threads);
        if (late <= 0)
            break;
        Sleep(10);
    }

    logf("[*] suspended %llu thread(s)", (unsigned long long)suspended_threads.size());

    auto resume = [&]() {
        resume_suspended_threads(suspended_threads);
    };

    // Classify every site while the client is frozen: expected means it still
    // needs the patch, bytes means a previous attach already wrote it, and
    // anything else means this site does not match the table. A handful of
    // mismatches are normal (a relocated absolute operand inside the window),
    // so those sites are skipped individually. A majority means this is simply
    // not the loader the table came from.
    stage(5, "classifying %llu patch sites", (unsigned long long)patches.size());

    const size_t count = patches.size();
    std::vector<size_t> todo;
    std::vector<uint8_t> actual;
    size_t pending = 0;
    size_t already = 0;
    size_t unknown = 0;
    size_t invalid = 0;
    int reported = 0;

    for (size_t i = 0; i < count; ++i) {
        const patch_site& site = patches[i];

        const bool bad =
            site.bytes.empty() ||
            site.bytes.size() != site.expected.size() ||
            site.rva < section_start - module ||
            (uint64_t)site.rva + site.bytes.size() >
                (uint64_t)(section_start - module) + section_size;

        if (bad) {
            if (reported < 12) {
                logf("[?] site %llu bogus entry (rva 0x%X, %llu/%llu bytes)",
                    (unsigned long long)i, site.rva,
                    (unsigned long long)site.bytes.size(),
                    (unsigned long long)site.expected.size());
                ++reported;
            }
            ++invalid;
            ++unknown;
            continue;
        }

        actual.resize(site.bytes.size());
        if (!ReadProcessMemory(process, (LPCVOID)(module + site.rva),
            actual.data(), actual.size(), nullptr)) {
            if (reported < 12) {
                logf("[?] site %llu unreadable at rva 0x%X", (unsigned long long)i, site.rva);
                ++reported;
            }
            ++unknown;
            continue;
        }

        if (actual == site.bytes) {
            ++already;
        } else if (actual == site.expected) {
            todo.push_back(i);
            ++pending;
        } else {
            if (reported < 12) {
                logf("[?] site %llu rva 0x%X live=[%s] expected=[%s]",
                    (unsigned long long)i, site.rva,
                    hex(actual).c_str(), hex(site.expected).c_str());
                ++reported;
            }
            ++unknown;
        }
    }

    logf("[*] patch sites: %llu pending, %llu already applied, %llu unknown (%llu invalid)",
        (unsigned long long)pending, (unsigned long long)already,
        (unsigned long long)unknown, (unsigned long long)invalid);

    if (unknown > count / 2) {
        resume();
        CloseHandle(process);
        char message[256]{};
        snprintf(message, sizeof(message),
            "This client build does not match the supported 0.750 loader (%llu/%llu sites unknown). Nothing was written; update the injector.",
            (unsigned long long)unknown, (unsigned long long)count);
        die(message);
    }

    stage(6, "checking loader section mapping");
    const remap_result remap = remap_section(process, module, ".byfron");

    if (remap == remap_result::failed_torn) {
        // Only reachable when PREQ_BYFRON_REMAP=1. The original view is gone
        // and could not be replaced, so resuming would run whatever is left of
        // the old mapping.
        logf("[!] loader section torn during the remap; stopping the client");
        TerminateProcess(process, 0xE0000001);
        CloseHandle(process);
        die("The loader section was torn during the remap. The client was stopped instead of resuming into invalid code.");
    }

    if (remap == remap_result::failed) {
        // The original mapping is intact, so patching in place is still safe.
        logf("[!] loader section could not be remapped; patching in place");
    } else if (remap == remap_result::remapped) {
        logf("[+] loader section replaced with a private copy");
    } else {
        logf("[*] loader section left as mapped; patching in place");
    }

    stage(7, "writing %llu patch(es)", (unsigned long long)todo.size());

    std::vector<size_t> order = todo;
    std::mt19937 rng((unsigned)std::chrono::high_resolution_clock::now().time_since_epoch().count());
    std::shuffle(order.begin(), order.end(), rng);

    size_t applied = 0;
    size_t failed = 0;

    for (size_t index : order) {
        const patch_site& site = patches[index];

        if (!write_bytes(process, module + site.rva, site.bytes)) {
            logf("[?] write failed at rva 0x%X (error %lu)", site.rva, GetLastError());
            ++failed;
            continue;
        }

        actual.resize(site.bytes.size());
        if (ReadProcessMemory(process, (LPCVOID)(module + site.rva),
            actual.data(), actual.size(), nullptr) && actual == site.bytes)
            ++applied;
        else {
            logf("[?] verify failed at rva 0x%X", site.rva);
            ++failed;
        }
    }

    // Every write happened while the target was frozen; flush the whole
    // section once so no core keeps a stale decoded copy of a rewritten branch.
    FlushInstructionCache(process, (LPCVOID)section_start, section_size);

    logf("[+] patches applied %llu/%llu (%llu failed)",
        (unsigned long long)applied, (unsigned long long)todo.size(),
        (unsigned long long)failed);

    if (failed) {
        resume();
        CloseHandle(process);
        die("The patch pass did not complete. The client was left untouched where possible; attach aborted.");
    }

    stage(8, "resuming client");
    resume();
    logf("[+] client resumed");

    stage(9, "injecting %s", module_path.filename().string().c_str());
    const unsigned long long inject_start = elapsed_ms();
    const bool injected = inject_dll(process, module_path.string());
    logf("[*] injection finished in %llu ms", elapsed_ms() - inject_start);

    if (!injected) {
        CloseHandle(process);
        char failure[512]{};
        snprintf(failure, sizeof(failure),
            "injection failed: %s could not be loaded (path %s)",
            module_path.filename().string().c_str(), module_path.string().c_str());
        die(failure);
    }

    stage(10, "%s loaded", module_path.filename().string().c_str());

    CloseHandle(process);
    finish(0);

    return 0;
}
