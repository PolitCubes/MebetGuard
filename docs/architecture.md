# Архитектура

Физически: один exe (обёртка), одна библиотека (агент), один процесс. «Модуль» — блок
кода со своей зоной ответственности и своим уровнем в [`config/modules.json`](../config/modules.json).

## Порядок запуска (Windows)

| Шаг | Где | Что |
|---|---|---|
| 0 | `src/windows/exe/main.cpp` (`run_launcher_stage`) | процесс, который запустил лаунчер, — только первая стадия: игру он запускает своим дочерним процессом (та же строка, `MEBET_GAME_STAGE=1`), приостановленной, в job с `KILL_ON_JOB_CLOSE`, оставляет себе хэндл `SYNCHRONIZE \| QUERY_LIMITED`, ждёт и отдаёт её код выхода; всё ниже — в процессе игры |
| 1 | `src/windows/exe/main.cpp`, `src/windows/shared/hardening.cpp` | порядок поиска DLL, отключение точек расширения, очистка окружения — до загрузки любой DLL; exe импортирует только `kernel32`, `user32` — отложенно |
| 2 | `exe/main.cpp`, `shared/pe_hash.cpp` | агент проверяется по вшитому хэшу (не меняется от подписи) и грузится по полному пути через тот же открытый дескриптор |
| 3 | `agent/entry.cpp` → `window/splash.cpp` | заставка в своём потоке |
| 4 | `trust/signatures.cpp`, `trust/engine.cpp` | прогрев wintrust/crypt32 до хуков, движок доверия |
| 5 | `hooks/nt_hooks.cpp` | хуки ntdll одной транзакцией Detours: шесть из ТЗ и их Ex-варианты (`NtCreateSectionEx`, `NtMapViewOfSectionEx`, `NtUnmapViewOfSectionEx`, `NtAllocateVirtualMemoryEx`), где система их экспортирует, — та же логика за каждой дверью |
| 6 | `system/environment.cpp` | дев-режим (всегда), ВМ |
| 7 | `scan/scans.cpp` (`startup_check`) | всё, что загрузилось раньше агента: модули, исполняемая память, потоки |
| 8 | `launch/launch.cpp` | `jli.dll` через шлюз, `JLI_InitArgProcessing(false, true)`, `JLI_CmdToArgs`, проверка файлов и аргументов |
| 9 | `process/dacl.cpp`, `core/guard.cpp` | DACL процесса и потоков, рабочий поток |
| 10 | `launch/launch.cpp` (`run_jvm`) | `JLI_Launch` со своим `-agentpath` |
| 11 | `src/common/jvm_guard.cpp` | `Agent_OnLoad`: JVMTI `ThreadStart`, `VMInit` (таблица JNI), `ClassFileLoadHook`, `VMDeath` |

## Модули → код

| Модуль (`modules.json`) | Код |
|---|---|
| `env_hardening`, `extension_point_disable` | `shared/hardening.cpp` |
| `jvm_launch` | `launch/launch.cpp` |
| `jvm_options` | `src/common/jvm_args.cpp` (сверка со списком `config/jvm_options.json`), `launch/launch.cpp` и `src/posix/agent/entry.cpp` (`check_agent_args`) |
| `startup_self_check` | `scan/scans.cpp` (`startup_check`), `entry.cpp` (`check_jvm_library`) |
| `proxy_dll` | `launch/launch.cpp` (`check_files`) |
| `java_files` | `launch/java_files.cpp` (не-PE файлы `JAVA_HOME` по `config/java/*.txt`, с путём); общий код хэша и удержания — `launch/listed_files.cpp` |
| `client_files` | `launch/client_files.cpp` (jar classpath и моды по `config/client/*.txt` перед `JLI_Launch`, новый мод в `mods/` — раз в секунду) |
| `module_trust` | `hooks/load_gate.cpp` (решение в потоке загрузки), `trust/*` (правила) |
| `foreign_threads` | `scan/scans.cpp` (`on_thread_attach`, `thread_sweep`) |
| `hidden_images` | `scan/scans.cpp` (`memory_sweep`) |
| `foreign_exec_memory` | `hooks/exec_guard.cpp` (учёт), `scan/scans.cpp` (обход и быстрый взгляд раз в секунду), `core/foreign_stop.cpp` (остановка найденного кода) |
| `image_integrity` | `scan/image_integrity.cpp` |
| `jvm_agents`, `jvm_classes` | `src/common/jvm_guard.cpp`, `hooks/load_gate.cpp` (`instrument`/`jdwp`/`attach`) |
| `hook_self_check` | `hooks/hook_check.cpp` (канарейка + байты входа) |
| `virtual_machine`, `dev_mode`, `kernel_state`, `driver_names`, `wine`, `debugger`, `time_check`, `extension_points` | `system/environment.cpp` |
| `input_source`, `window_identity` | `window/game_window.cpp` |
| `process_dacl` | `process/dacl.cpp` |
| `foreign_handles` | `scan/handles.cpp` (раз в 5 с и один раз до `JLI_Launch`; без исключения для родителя — `exe/main.cpp`) |
| `splash` | `window/splash.cpp` |
| `linux_wsl`, `posix_preload` | `src/posix/agent/entry.cpp` |

## Горячий путь

У каждого хука быстрый путь — одна проверка, без стека, блокировок и выделения памяти:
`NtCreateSection` — не `SEC_IMAGE`; `NtAllocateVirtualMemory` / `NtProtectVirtualMemory` —
не запрошено исполнение; `NtFreeVirtualMemory` / `NtUnmapViewOfSection` — адреса нет в
таблицах (поиск без блокировок, `core/range_set.hpp`). Медленный путь (загрузка модуля,
исполняемая память) берёт до нескольких кадров стека над системными DLL. Все выделения
агента идут в собственную кучу (`core/private_heap.cpp`), чтобы хук на выделении памяти
не трогал кучу процесса, которую держит вызывающий.

## Закрытие

Обнаружение само процесс не завершает: хук отказывает и вызывает `guard::request_close`.
Рабочий поток прячет окна игры, отдаёт причину первой стадии обёртки (pipe `MEBET_REASON_PIPE`),
отправляет отчёт (до 3 с) и завершает процесс кодом причины (`core/guard.cpp`). Окно причины
показывает первая стадия, когда игры уже нет (`exe/main.cpp`, `show_game_reason`): игра не работает
за окном, пока игрок его читает. Без первой стадии (запуск вручную) окно показывает сам процесс, не
дольше `close_window_max_ms`. До запуска JVM то же делает главный поток.

Отклонённый модуль, найденный уже загруженным при обходе, при закрытии сразу делается неисполняемым
(`stop::hidden_image`), как скрытый образ: его код дальше не идёт, пока идёт закрытие.
Исключение одно — сторож потоков (`core/watchdog.cpp`): когда потоки стража остановлены или
закрытие не выполнено вовремя, полагаться не на кого, и он завершает процесс сам — из своего
потока или из любого хука.

У окна причины есть срок (`close_window_max_ms`, по умолчанию 60 с): игра скрыта, но её потоки
работают за окном, а проверки стража на это время стоят. Окно показывается в своём потоке, и
если его никто не закрыл, закрытие идёт дальше и процесс завершается с тем же кодом причины — на
любом пути, в том числе до запуска рабочего потока. Сторож потоков страхует это закрытие: если
рабочий поток заморожен, убит или застрял (до закрытия или посреди него), он завершает процесс
сам — ничего не выделяя и не беря замков перед завершением — и отправляет отчёт закрытия, если
тот ещё не ушёл.

## Списки

Всё разрешённое — в `config/` и вшивается генератором `tools/gen_config.py`:
`publishers.json` (CN + O + класс корня), `roots.json` + `roots/*.pem`, `denylist.json`,
`hashes/*.txt` (нативы по SHA-256, `tools/snap_hashes.py`). Правило Microsoft и правило
WHQL-драйвера видеокарты — в коде (`trust/engine.cpp`).

Правило Microsoft привязано к месту (`microsoft_place`):

- Windows, Program Files (из HKLM), `ProgramData\Microsoft`, `%LOCALAPPDATA%\Microsoft\OneDrive`
  профиля (путь профиля — из `ProfileList` HKLM по SID);
- C-рантайм VC++ в `JAVA_HOME\bin`.

На время проверки и создания секции шлюз держит файл открытым с запретом записи (`ReOpenFile`): между
проверкой и секцией байты файла не подменить. Файл, который кто-то держит открытым на запись, не
загружается (`open_for_write`).

Подпись BellSoft (группа `java` в `publishers.json`) действует только в папке Java игры — по заданному
пути или по пути, который даёт файловая система (junction): в другом месте правило `java_elsewhere`.

В другом месте подпись Microsoft ничего не даёт (`microsoft_elsewhere`), файл судится остальными
правилами. Движки, исполняющие переданный им код (скрипты, .NET), отклоняются по имени в load gate
(`code_host_module`, правило `code_host`) поверх любого вердикта.
