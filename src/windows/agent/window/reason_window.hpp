// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Window with the reason and the code of a close (ТЗ §3). The look and the texts are a
// draft: the final window comes after the animated mockups (ТЗ §3, «сначала макеты»).
#pragma once

#include <string>

#include <windows.h>

namespace mebet::reason_window {

// Shown until the player dismisses it. `what` (UINT): 1 dismissed, 0 no window, 2 the call failed;
// a 0 writes its reason code (0 alone = could not create it) to `last_error`.
void show(const std::wstring& title, const std::wstring& text, UINT* what, unsigned* last_error);

}  // namespace mebet::reason_window
