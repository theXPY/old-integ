#pragma once

#include <Windows.h>
#include <string>

// Both sides must agree on this layout: the copied stub reads dll_path first
// and the function pointer after it. done/module let the parent wait for the
// exact result instead of polling the loader lists, which the module hides
// itself from in DllMain.
struct inject_context {
    char dll_path[MAX_PATH];
    decltype(&LoadLibraryA) load_library;
    decltype(&Sleep) sleep;
    volatile LONG done;
    volatile LONG ack;
    uint64_t module;
};

bool inject_dll(HANDLE process, const std::string& dll_path);
