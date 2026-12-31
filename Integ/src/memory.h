#pragma once

#include <Windows.h>
#include <cstdint>
#include <vector>

// What happened to the .byfron mapping.
enum class remap_result {
    // Nothing was done: either the section is already private, or it is part of
    // the image view and cannot be replaced on its own. Either way the caller
    // patches in place, which is what every shipped build has done.
    not_needed,
    // A private copy now sits at the original address.
    remapped,
    // The remap was attempted and failed, but the original mapping is intact.
    failed,
    // The view was unmapped and could not be replaced. The caller must not
    // resume the process: every pointer into .byfron now points at a hole.
    failed_torn
};

bool write_bytes(HANDLE process, uintptr_t address, const std::vector<uint8_t>& bytes,
    DWORD protect = PAGE_EXECUTE_READWRITE);

// Locate an image section by name. start/size are the remote virtual range.
//
// The live PE header is the first choice, but the loader wipes the in-memory
// headers of RobloxPlayerBeta.dll, so this can fail even though the section is
// mapped. find_section_for_module falls back to the installed DLL next to the
// process image, which is the same file the loader mapped.
bool find_section(HANDLE process, uintptr_t base, const char* section_name,
    uintptr_t& start, SIZE_T& size);

// Read SizeOfImage from the remote PE header.
bool image_size_of(HANDLE process, uintptr_t base, uint32_t& size);

// Resolve a section through the live header, then through the installed module
// on disk. Also reports which source answered and the section RVA so a build
// mismatch is visible in the log. module_name is the file name (for example
// RobloxPlayerBeta.dll) used for the on-disk lookup.
enum class section_source {
    live_header,
    installed_file,
    none
};

bool find_section_for_module(HANDLE process, uintptr_t base, const char* module_name,
    const char* section_name, uintptr_t& start, SIZE_T& size, uint32_t& image_size,
    section_source& source, uint32_t& section_rva);

// Replace the .byfron view with a private copy of the same bytes so the loader
// no longer matches the on-disk image and its pages can be patched.
//
// This only runs when the section is its own mapped view AND
// PREQ_BYFRON_REMAP is set. A section that lives inside the image view cannot
// be replaced at all: NtUnmapViewOfSection accepts a sub-range, but
// VirtualAllocEx rounds the base down to 64 KiB, so the bytes can only be put
// back at a different address. Doing that destroys the client, so the default
// path skips the remap and patches in place.
remap_result remap_section(HANDLE process, uintptr_t base, const char* section_name);

// Kept for reference: file-backed remap, never used by the attach path.
bool remap_section_file(HANDLE process, uintptr_t base, const char* section_name);
