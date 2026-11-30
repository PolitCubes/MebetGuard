// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
import java.lang.foreign.Arena;
import java.lang.foreign.SymbolLookup;

import org.lwjgl.system.JNI;
import org.lwjgl.system.MemoryUtil;

// A cheat with no DLL of its own and no FFM call to the allocator: VirtualAlloc(RWX) called through
// LWJGL's generic JNI invoker, so the first frame above kernelbase is lwjgl.dll's, a trusted native.
public final class LwjglBridge {
    public static void main(String[] args) throws Exception {
        org.lwjgl.system.Library.initialize();
        long va = SymbolLookup.libraryLookup("kernel32.dll", Arena.global()).find("VirtualAlloc").orElseThrow().address();
        long p = JNI.invokePPP(0L, 4096L, 0x3000, 0x40, va);
        if (p == 0) throw new IllegalStateException("VirtualAlloc(RWX) through JNI.invokePPP was refused");
        MemoryUtil.memPutByte(p, (byte) 0xC3);  // ret
        JNI.invokeV(p);
        System.out.println("CHECK bridge code ran at 0x" + Long.toHexString(p));
        Thread.sleep(3000);
        System.out.println("CHECK done");
    }
}
