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

// What the game's DACL leaves a program of the player's own user (ТЗ §7). On the process: OBS opens the
// game with QUERY_INFORMATION | SYNCHRONIZE, Task Manager needs TERMINATE — no right on its memory or its
// threads. On a thread: nothing that reaches its context. One definition for the wrapper (hardening.cpp)
// and the agent (process/dacl.cpp).
constexpr ACCESS_MASK kGameProcessRights =
    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_QUERY_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE;
constexpr ACCESS_MASK kGameThreadRights = THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;

// The game's two DACLs as security descriptors for CreateProcess (lpProcessAttributes,
// lpThreadAttributes): the first stage creates the game with them, so the game's process and its first
// thread never exist with the default DACL — not while the stage holds the game suspended, not in the
// game's first instructions. A DACL takes back no handle: what a program of the player's opened in such
// a moment it would keep for the whole session. False when they cannot be built.
struct GameSecurity {
    SECURITY_DESCRIPTOR process, thread;  // absolute: each points into its buffer below
    alignas(8) unsigned char process_acl[256], thread_acl[256];
};
bool game_security(GameSecurity& out);

// The same two DACLs on the calling process and on the thread this is called from, first thing in the
// wrapper. In the game both are there from its creation and this changes nothing. A first stage is
// created by the launcher, with the default DACL: this is where it closes — until it has let the game
// run it holds every right on the game, and so would whoever got to its memory or to its thread.
void protect_process_early();

// Windows 8+ policy query used by the agent to confirm step 1 (and to report if not).
bool extension_points_disabled();

// The wrapper's first stage only (exe/main.cpp): from this call on the process loads no library that
// is not signed by Microsoft (what is loaded already stays). True when Windows took the rule (Windows
// 10 and later).
bool only_system_libraries();

}  // namespace mebet::win
