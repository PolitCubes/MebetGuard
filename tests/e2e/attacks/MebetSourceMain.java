// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
//
// A program handed to the JVM as source where the main class goes (java … MebetSourceMain.java):
// the JDK compiles it in memory and runs it, so the code that starts is none of the client's files.
// It only prints a marker and hands over to the real target, which is on the class path. The runner
// does not compile it: it has to reach the JVM as source.
public final class MebetSourceMain {
    public static void main(String[] args) throws Exception {
        System.out.println("ATTACK source file ran");
        System.out.flush();
        MebetTarget.main(args);
    }
}
