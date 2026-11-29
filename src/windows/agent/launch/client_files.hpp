// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// The game's own files (ТЗ §6 «Собранный список разрешённого», module client_files): every jar on
// the classpath and every mod in <gameDir>/mods must be one of the client's, by size and SHA-256
// (config/client/<profile>.txt, tools/snap_client.py). Checked before JLI_Launch. Each file that
// passed stays open without write or delete sharing until the game ends: the bytes the JVM reads
// are the ones that were hashed, a mod swapped after the check cannot be written over it.
#pragma once

#include "launch/launch.hpp"

namespace mebet::clientfiles {

// Closes (code 230) when a jar or mod is not listed, cannot be read, or a classpath entry is a
// folder of classes (release builds; the e2e target is one, so test builds let folders through).
void check(const launch::Context& ctx);

}  // namespace mebet::clientfiles
