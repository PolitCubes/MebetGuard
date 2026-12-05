// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Foreign handles on the game process (ТЗ §7).
//
// The DACL keeps out a program of the player's own user. An administrator's program with
// SeDebugPrivilege opens the game past any DACL, and one that only reads or writes memory
// (ReadProcessMemory / WriteProcessMemory: an ESP, a value editor) leaves nothing in the game for
// the other layers to find — no module, no executable memory, no thread. What it cannot hide from
// user mode is the handle it holds. So the system's handle table is looked at periodically: a
// handle on this process, held by another one, that can read or write its memory or start a thread
// in it, is judged by the program holding it.
//
// The same goes for a handle on a thread of the game that can move the thread or queue it work.
//
// Let off: the kernel, and every program whose executable the trust engine allows (Microsoft, trusted
// publishers — csrss, conhost, Task Manager, an overlay's helper, an antivirus service). Among those,
// never: the guard's own executable (the game's parent is the wrapper's first stage, exe/main.cpp, which
// keeps no right on the game that this sweep looks at), a program of the Java the game runs on, and a
// program that runs whatever script or library it is given (PowerShell, rundll32, a debugger) — known by
// its file's name and by the name the file carries inside, so under any name.
// A service (session 0 beside a game in a player's session) is judged the same way for a handle that
// can change the game; one that can only read the game's memory is let be — reading cannot be kept
// from a program an administrator installed, and a close would stop only a player whose antivirus this
// guard has not heard of.
// A holder whose file could not be checked to the end (a signature check out of time, a file that
// stopped reading) is asked about again on a later sweep, a limited number of times for the whole run
// (options.json holder_recheck_max); after that it is a foreign program.
// A program in the player's session whose executable cannot be told (neither through a handle nor
// from the kernel by its id) counts as foreign:
// that is what an elevated program that set its own DACL looks like.
//
// Where the system hides kernel object addresses from the game (Windows 11 24H2+ without
// SeDebugPrivilege) a handle is tied to this process by duplicating it from its owner instead —
// possible only for owners the game may open. There a holder the game may not open stays out of sight:
// an elevated program, or one that closed itself to the player's programs the way the game does.
#pragma once

namespace mebet::handles {

// Periodic (worker).
void sweep();

}  // namespace mebet::handles
