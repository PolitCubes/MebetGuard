// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
//
// Holds another process open and does nothing else: the Java twin of the harness's Python holder
// (harness.py _HOLD_SCRIPT), so that the program holding the game is java.exe of the Java the game
// itself runs on. Usage: MebetHolder <pid> <seconds>. Prints "opened" or "denied". Java 22+ (the
// Foreign Function & Memory API).

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

public final class MebetHolder {
    private static final int PROCESS_VM_READ = 0x0010, PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    private MebetHolder() {}

    public static void main(String[] args) throws Throwable {
        SymbolLookup kernel32 = SymbolLookup.libraryLookup("kernel32", Arena.global());
        MethodHandle openProcess = Linker.nativeLinker().downcallHandle(
                kernel32.find("OpenProcess").orElseThrow(), FunctionDescriptor.of(ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT));
        MemorySegment handle = (MemorySegment) openProcess.invokeExact(
                PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, 0, Integer.parseInt(args[0]));
        boolean opened = handle.address() != 0;
        System.out.println(opened ? "opened" : "denied");
        if (opened) Thread.sleep(Long.parseLong(args[1]) * 1000L);
    }
}
