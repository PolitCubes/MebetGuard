// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Step 1 of the wrapper (ТЗ §4): DLL search order, extension points, environment.
// Runs before any DLL other than ntdll/kernel32/kernelbase is in the process, so it may
// use only kernel32 (the wrapper imports nothing else, ТЗ §4 «Импорты exe»).
#pragma once

#include "boot_info.hpp"
#include "nt.hpp"

namespace mebet::win {

void harden_process(BootInfo& boot);

// The process DACL of the agent (process/dacl.cpp), set first thing in the wrapper, and the same thread
// DACL on the main thread: no window before step 6 in which a program of the same user opens the game
// for its memory or its main thread for its context.
void protect_process_early();

// The same two DACLs as security descriptors, for the wrapper's first stage to create the game with
// (CreateProcess lpProcessAttributes / lpThreadAttributes): the game's process and main thread never
// exist with the default DACL at all, not even while suspended. False when the module is off or the user
// cannot be read (the game is then created with the default, and protects itself as before).
struct GameSecurity {
    alignas(8) unsigned char user[256];
    SECURITY_DESCRIPTOR process;
    SECURITY_DESCRIPTOR thread;
    alignas(8) unsigned char process_acl[512];
    alignas(8) unsigned char thread_acl[512];
};
bool game_security(GameSecurity& out);

// Windows 8+ policy query used by the agent to confirm step 1 (and to report if not).
bool extension_points_disabled();

}  // namespace mebet::win
