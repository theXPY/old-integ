#pragma once

#include <Windows.h>
#include <cstdint>
#include <vector>

// Copy a function body out of this process so it can be written into the
// target. Stops at the int3 padding the compiler emits after the body.
std::vector<uint8_t> copy_function(uintptr_t function);

// Replace the sentinel immediate encoded in a copied stub with the real
// address of the context block that lives in the target.
void rebase_pointer(std::vector<uint8_t>& code, uint64_t placeholder, uint64_t replacement);

// 5-byte rel32 jump when it fits, otherwise the 14-byte indirect form.
std::vector<uint8_t> make_jump(uint64_t from, uint64_t to);

// Used by the trampoline code: only a rel32 jump is written over live code,
// because a 14-byte patch would straddle instruction boundaries that a
// suspended thread might resume on.
bool make_near_jump(uintptr_t from, uintptr_t to, std::vector<uint8_t>& out);

// Allocate one page in the target within +/-2 GiB of `target`, so a rel32
// jump can reach it.
uintptr_t allocate_near(HANDLE process, uintptr_t target, SIZE_T size);

// Suspend every thread of `pid` that is not already in `suspended`. Keeping
// the id list means late passes only touch threads created after the first
// one, and every thread is resumed exactly once.
int suspend_new_threads(DWORD pid, std::vector<DWORD>& suspended);
void resume_suspended_threads(std::vector<DWORD>& suspended);
