// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
import static org.lwjgl.glfw.GLFW.*;
import static org.lwjgl.opengl.GL11.*;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;

import org.lwjgl.opengl.GL;
import org.lwjgl.system.MemoryUtil;

// A GL context on the real driver, then bytes written into one of the slots nvoglv64 reserves for its
// dispatch thunks (66 90 + int3), with the page's protection let through unjudged (test builds:
// MEBET_TEST_UNJUDGED_IMAGE_PROTECT). SLOT_MODE: thunk (a valid TLS-dispatch thunk), ret (mov eax,1;
// ret — a "return true" stub), peb (thunk-shaped, but through gs:[0x60], not a TLS slot).
public final class LwjglSlot {
    static final Linker L = Linker.nativeLinker();
    static final SymbolLookup K32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());

    static MethodHandle fn(String name, FunctionDescriptor d) {
        return L.downcallHandle(K32.find(name).orElseThrow(), d);
    }

    public static void main(String[] args) throws Throwable {
        if (!glfwInit()) throw new IllegalStateException("glfwInit failed");
        glfwWindowHint(GLFW_VISIBLE, GLFW_FALSE);
        long w = glfwCreateWindow(320, 240, "lwjgl-slot", MemoryUtil.NULL, MemoryUtil.NULL);
        glfwMakeContextCurrent(w);
        GL.createCapabilities();
        System.out.println("CHECK gl " + glGetString(GL_RENDERER));
        for (int i = 0; i < 120; i++) {  // let the driver write its thunks
            glClear(GL_COLOR_BUFFER_BIT);
            glfwSwapBuffers(w);
            glfwPollEvents();
        }
        MethodHandle gmh = fn("GetModuleHandleW", FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS));
        MethodHandle vp = fn("VirtualProtect", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        Arena a = Arena.global();
        MemorySegment name = a.allocateFrom("nvoglv64.dll", StandardCharsets.UTF_16LE);
        MemorySegment m = (MemorySegment) gmh.invokeExact(name);
        if (m.address() == 0) throw new IllegalStateException("no nvoglv64.dll");
        MemorySegment hdr = m.reinterpret(4096);
        int lfanew = hdr.get(ValueLayout.JAVA_INT_UNALIGNED, 0x3C);
        int sections = hdr.get(ValueLayout.JAVA_SHORT_UNALIGNED, lfanew + 6) & 0xFFFF;
        int table = lfanew + 24 + (hdr.get(ValueLayout.JAVA_SHORT_UNALIGNED, lfanew + 20) & 0xFFFF);
        long slot = 0;
        for (int i = 0; i < sections && slot == 0; i++) {
            int s = table + i * 40;
            if ((hdr.get(ValueLayout.JAVA_INT_UNALIGNED, s + 36) & 0x20000000) == 0) continue;
            long va = hdr.get(ValueLayout.JAVA_INT_UNALIGNED, s + 12) & 0xFFFFFFFFL;
            long size = hdr.get(ValueLayout.JAVA_INT_UNALIGNED, s + 8) & 0xFFFFFFFFL;
            MemorySegment sec = MemorySegment.ofAddress(m.address() + va).reinterpret(size);
            for (long o = (size - 32) & ~0x3FL; o >= 0 && slot == 0; o -= 0x40) {
                for (long k = o; k < o + 0x40 && k + 16 <= size; k += 0x20) {
                    // a slot the driver has filled: mov rax, gs:[0x15F8] at its start
                    boolean thunk = sec.get(ValueLayout.JAVA_BYTE, k) == 0x65 && sec.get(ValueLayout.JAVA_BYTE, k + 1) == 0x48
                            && sec.get(ValueLayout.JAVA_BYTE, k + 2) == (byte) 0x8B && sec.get(ValueLayout.JAVA_BYTE, k + 3) == 0x04
                            && sec.get(ValueLayout.JAVA_BYTE, k + 4) == 0x25 && sec.get(ValueLayout.JAVA_BYTE, k + 9) == (byte) 0xFF;
                    if (thunk) {
                        slot = m.address() + va + k;
                        break;
                    }
                }
            }
        }
        String rva = System.getenv("SLOT_RVA");
        if (rva != null) slot = m.address() + Long.parseLong(rva, 16);  // a reserved slot by the file's layout
        if (slot == 0) throw new IllegalStateException("no filled slot");
        String mode = System.getenv().getOrDefault("SLOT_MODE", "ret");
        byte[] code = switch (mode) {
            case "thunk" -> new byte[] {0x65, 0x48, (byte) 0x8B, 0x04, 0x25, (byte) 0xF8, 0x15, 0, 0, (byte) 0xFF, (byte) 0xA0, 0x20, 0x34, 0, 0};
            case "peb" -> new byte[] {0x65, 0x48, (byte) 0x8B, 0x04, 0x25, 0x60, 0, 0, 0, (byte) 0xFF, 0x20};
            default -> new byte[] {(byte) 0xB8, 1, 0, 0, 0, (byte) 0xC3};
        };
        MemorySegment seg = MemorySegment.ofAddress(slot).reinterpret(code.length);
        MemorySegment old = a.allocate(ValueLayout.JAVA_INT);
        if ((int) vp.invokeExact(seg, (long) code.length, 0x40, old) == 0) throw new IllegalStateException("protect refused");
        MemorySegment.copy(code, 0, seg, ValueLayout.JAVA_BYTE, 0, code.length);
        int back = (int) vp.invokeExact(seg, (long) code.length, old.get(ValueLayout.JAVA_INT, 0), a.allocate(ValueLayout.JAVA_INT));
        System.out.println("CHECK wrote " + mode + " at nvoglv64+0x" + Long.toHexString(slot - m.address()));
        System.out.flush();
        long end = System.nanoTime() + 20_000_000_000L;
        while (System.nanoTime() < end) {
            glClear(GL_COLOR_BUFFER_BIT);
            glfwSwapBuffers(w);
            glfwPollEvents();
        }
        System.out.println("CHECK slot done");
    }
}
