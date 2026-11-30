// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
import static org.lwjgl.glfw.GLFW.*;
import static org.lwjgl.opengl.GL11.*;

import org.lwjgl.glfw.GLFWCursorPosCallback;
import org.lwjgl.glfw.GLFWErrorCallback;
import org.lwjgl.glfw.GLFWKeyCallback;
import org.lwjgl.opengl.GL;
import org.lwjgl.system.MemoryUtil;

// The real client's LWJGL under the guard: callbacks (libffi closures: lwjgl.dll asks for executable
// memory), a GL context (opengl32 + the GPU driver, which compiles its own code), frames drawn through
// LWJGL's generic JNI invokers.
public final class LwjglCheck {
    public static void main(String[] args) throws Exception {
        GLFWErrorCallback err = GLFWErrorCallback.createPrint(System.err);
        glfwSetErrorCallback(err);
        if (!glfwInit()) throw new IllegalStateException("glfwInit failed");
        glfwWindowHint(GLFW_VISIBLE, GLFW_FALSE);
        long w = glfwCreateWindow(320, 240, "lwjgl-check", MemoryUtil.NULL, MemoryUtil.NULL);
        if (w == 0) throw new IllegalStateException("no window");
        GLFWKeyCallback key = GLFWKeyCallback.create((win, k, sc, action, mods) -> { });
        GLFWCursorPosCallback pos = GLFWCursorPosCallback.create((win, x, y) -> { });
        glfwSetKeyCallback(w, key);
        glfwSetCursorPosCallback(w, pos);
        glfwMakeContextCurrent(w);
        GL.createCapabilities();
        System.out.println("CHECK gl " + glGetString(GL_VENDOR) + " | " + glGetString(GL_RENDERER));
        long end = System.nanoTime() + Long.parseLong(System.getenv().getOrDefault("CHECK_SECONDS", "4")) * 1_000_000_000L;
        int frames = 0;
        while (System.nanoTime() < end) {
            glClearColor((frames % 60) / 60f, 0.2f, 0.3f, 1f);
            glClear(GL_COLOR_BUFFER_BIT);
            glfwSwapBuffers(w);
            glfwPollEvents();
            frames++;
        }
        // More closures while running, as the game makes them.
        for (int i = 0; i < 200; i++) GLFWCursorPosCallback.create((win, x, y) -> { }).free();
        key.free();
        pos.free();
        glfwDestroyWindow(w);
        glfwTerminate();
        err.free();
        System.out.println("CHECK done frames=" + frames);
    }
}
