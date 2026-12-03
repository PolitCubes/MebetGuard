// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
//
// A harmless system class loader that stands in for code put in front of the game's own classes
// through a JVM option (-Djava.system.class.loader=MebetMarkerLoader): the JVM creates it before
// the main class, so whatever it loads would be the game's classes. It only prints a marker and
// delegates everything to the application class loader. The runner compiles it next to the target.
public final class MebetMarkerLoader extends ClassLoader {
    public MebetMarkerLoader(ClassLoader parent) {
        super(parent);
        System.out.println("ATTACK system class loader ran");
        System.out.flush();
    }
}
