# Проверки на настоящей видеокарте

В CI нет видеокарты, а часть поведения стража видна только с настоящим драйвером. Драйвер NVIDIA,
например, сам пишет код в свой образ (`nvoglv64.dll`). Эти три программы запускаются вручную, на машине
с GPU и установленным клиентом (берутся его LWJGL 3.4.1 и натив).

| программа | что делает | что должно быть |
|---|---|---|
| `LwjglCheck` | окно GLFW, GL-контекст, кадры через LWJGL, замыкания libffi; длительность — `CHECK_SECONDS` (по умолчанию 4 с) | выход 0, `CHECK done frames=…`, без `closed` |
| `LwjglBridge` | `VirtualAlloc(RWX)` через обобщённый JNI-вызов LWJGL (`JNI.invokePPPP`): первый кадр над kernelbase — `lwjgl.dll` | закрытие 215 (`foreign_code`) |
| `LwjglSlot` | GL-контекст, затем запись в слот, который `nvoglv64.dll` резервирует под свои thunk'и; страница снимается с защиты мимо суда (`MEBET_TEST_UNJUDGED_IMAGE_PROTECT`, только тестовая сборка) | `SLOT_MODE=thunk` — выход 0; `ret`, `peb` — 228 (`image_patched`) |

```sh
L="$APPDATA/PolitCubes/updates/modern/libraries/org/lwjgl"
CP="$L/lwjgl/3.4.1/lwjgl-3.4.1.jar;$L/lwjgl-glfw/3.4.1/lwjgl-glfw-3.4.1.jar;$L/lwjgl-opengl/3.4.1/lwjgl-opengl-3.4.1.jar"
N="$APPDATA/PolitCubes/updates/modern/natives/mustdie/x86-64"
javac -cp "$CP" -d classes tests/gpu/*.java

# сессия 40 с: на NVIDIA до 0.29.0 закрывалась через секунды с 228
CHECK_SECONDS=40 MEBET_TEST_NO_UI=1 MebetGuard.exe -Djava.library.path="$N" -cp "$CP;classes" LwjglCheck

# слот драйвера: RVA шаблона — из файла драйвера (66 90 и 14 × CC); 8e6320 — последний у драйвера 2026-11
SLOT_RVA=8e6320 SLOT_MODE=ret MEBET_TEST_UNJUDGED_IMAGE_PROTECT=1 MEBET_TEST_NO_UI=1 \
  MebetGuard.exe --enable-native-access=ALL-UNNAMED -Djava.library.path="$N" -cp "$CP;classes" LwjglSlot
```

Опции `-D…` сверх тех, что разрешает профиль, страж отвергает (208), поэтому длительность и режимы
передаются через переменные окружения.
