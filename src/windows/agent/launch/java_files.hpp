// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// The files of the game's Java that are not code images (module java_files): lib/modules — every
// class of the JDK, java.base included —, the CDS archives, jvm.cfg, conf/** and the rest. A patched
// lib/modules or a class archive put next to jvm.dll changes the JDK's own classes, past every check
// inside the JVM; its DLLs and EXEs stay the load gate's. Each file must be one of the client
// runtime's (config/java/<os>-<arch>.txt, tools/snap_java.py) by size and SHA-256; checked before
// JLI_Launch and held open without write or delete sharing until the game ends.
#pragma once

#include "launch/launch.hpp"

namespace mebet::javafiles {

// Closes (code 231) on a file not of the listed runtime. Test builds skip a Java whose lib/modules is
// on no list (the CI runner's JDK): there is nothing to compare it with.
void check(const launch::Context& ctx);

}  // namespace mebet::javafiles
