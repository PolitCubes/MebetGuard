// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
//
// A harmless class that stands in for a cheat mod: a jar the client does not have, put on the
// classpath or into mods/. Loading it only prints a marker. The runner packs it into mebet-mod.jar
// at test time, so its hash is on no list.
public final class MebetMarkerMod {
    static {
        System.out.println("ATTACK unlisted mod code ran");
        System.out.flush();
    }
}
