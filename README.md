<p align="center"><img src="assets/logo.svg" alt="Mebet Anticheat" width="260"></p>

# Mebet Anticheat (MebetGuard)

Нативный страж клиента PolitCubes. Заменяет GravitGuard: **один exe-обёртка** запускает
JVM вместо `javaw.exe`, **одна библиотека-агент** работает внутри процесса игры. Всё в
одном процессе. Код — наш, открытый, под GNU AGPL-3.0-only.

| Платформа | Файлы | Папка в лаунчере (`LauncherGuard`) |
|---|---|---|
| Windows x64 | `MebetGuard.exe` + `MebetGuard.dll` | `x86-64-mustdie` |
| Windows x86 | `MebetGuard.exe` + `MebetGuard.dll` | `x86-mustdie` |
| Windows ARM64 | `MebetGuard.exe` + `MebetGuard.dll` | `arm64-mustdie` |
| Linux x64 / ARM64 | `MebetGuard` + `libMebetGuard.so` | `x86-64-linux` / `arm64-linux` |
| macOS x64 / ARM64 | `MebetGuard` + `libMebetGuard.dylib` | `x86-64-macosx` / `arm64-macosx` |

Сборки — во вкладке Actions: артефакты `bin-<os>-<arch>-prod` (release) и `-dev` (devtest, только для
тестов); у macOS отдельная сборка на каждую архитектуру, не universal. Подписанных релизов пока нет: условие
первого релиза — собранный список разрешённого и закрытый чеклист `[скан]` (см. ниже).

## Что проверяет страж

Главный принцип: **неизвестное — закрыть клиент и отправить отчёт**. Разрешённое
собирается заранее и вшивается в сборку (`config/`); с диска во время игры ничего не
читается, сервера решений нет.

**До запуска игры (Windows)**
- закалка окружения: чистятся `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`,
  `JAVA_OPTIONS`, `JAVA_OPTS`, `_JAVA_OPTS`, `CLASSPATH` и переменные загрузчика Vulkan,
  безопасный порядок поиска DLL, отключены точки расширения (AppInit_DLLs, глобальные хуки);
- exe импортирует только `kernel32`; агент проверяется по вшитому хэшу перед загрузкой;
- дев-режим Windows (тестовая подпись, режим отладки, выключенная проверка кода, отладка
  ядра) — закрыть всегда, в любой сборке;
- виртуальная машина — закрыть (CPUID / `SystemHypervisorDetailInformation` на ARM64,
  SMBIOS, драйверы гостя); хост с изоляцией ядра, WSL2 и Docker пропускается;
- посторонние файлы рядом с exe, DLL с системными именами рядом с exe, в папке Java и
  natives, чужие `-agentpath` / `-agentlib` / `-javaagent` / `-Xrun` — закрыть;
- опции JVM — только из вшитого списка (`config/jvm_options.json`: опции профилей и лаунчера); любая
  другая опция до главного класса (`-Xbootclasspath/a`, `-Djava.system.class.loader`, `--patch-module`, …) —
  закрыть (Windows, Linux, macOS);
- файлы игры: каждый jar в classpath и каждый мод в `<gameDir>/mods` — только из списка файлов клиента
  по SHA-256 (`config/client/<профиль>.txt`, `tools/snap_client.py`); посторонний мод, подменённая
  библиотека, папка классов в classpath — закрыть; проверенные файлы остаются открытыми без права записи
  до конца игры, новый мод в `mods/` во время игры — закрыть; ресурспаки и шейдерпаки (`resourcepacks/`,
  `shaderpacks/`) — тоже только из списка, пак-папка — закрыть (X-ray без кода) (Windows);
- файлы самой Java клиента, кроме DLL и EXE (их судит шлюз загрузки): `lib/modules` со всеми классами JDK,
  архивы CDS, `jvm.cfg`, `conf/**` — только из снимка этой Java (`config/java/<ос>-<арх>.txt`,
  `tools/snap_java.py`), каждый на своём месте; изменённый или лишний файл — закрыть (Windows);
- всё, что попало в процесс раньше агента: модули, исполняемая память, потоки.

**Во время игры (Windows)**
- каждая DLL проверяется один раз, в момент загрузки, в потоке, который её грузит
  (хук `NtCreateSection`): компонент Windows, наша Java (подпись BellSoft — только в папке Java игры), натив игры по SHA-256,
  доверенный издатель (CN + O + класс корня), WHQL-драйвер видеокарты — иначе отказ в
  загрузке и закрытие; подпись Microsoft действует только в Windows, Program Files,
  `ProgramData\Microsoft`, OneDrive (и C-рантайм в `JAVA_HOME\bin`); движки чужого кода —
  JScript/VBScript/scriptlet, .NET — отклоняются при любой подписи;
- исполняемая память вне образов (ручной маппинг, шелл-код): учёт выделений и обход регионов; кто просит,
  судится по всему стеку — модуль ОС или экспорт-мост (LWJGL `JNI.invoke*`, libffi, JNA), вызванные прямо из
  Java, просят за Java, а не за себя; найденный
  чужой код сразу делается неисполняемым, а поток, вошедший в него, останавливается — ручной образ не
  успевает выполнить ни одной своей инструкции, пока идёт закрытие;
  между обходами раз в секунду идёт быстрый взгляд, который запускает обход сразу при находке;
- код внутри доверенных образов: изменённые страницы сверяются с файлом (с релокациями);
  разрешены только хуки стража и переходы или указатели в разрешённый код (оверлеи);
- потоки, стартующие вне разрешённого кода (поток останавливается до своей первой инструкции); образы,
  отображённые мимо загрузчика; код, который сгенерировала JVM (кэш кода, RWX), не годится ни как старт потока,
  ни как адрес нативного метода (`RegisterNatives` отказывает), ни как цель перехода в образе;
- JVMTI-окружение во время игры (`GetEnv` из нативного кода или из Java через FFM) не выдаётся, переопределение
  загруженного класса и подмена таблицы JNI — закрыть;
- внешнее подключение к JVM (JVMTI `ThreadStart`), агенты `instrument`/`jdwp`/`attach`; JVM стартует с
  `-XX:+DisableAttachMechanism` и (Java 21+) `-XX:-EnableDynamicAgentLoading` от самого стража, что бы ни было
  в профиле (Windows, Linux, macOS);
- отладчик, снятие хуков стража, вторая копия ntdll (её системные вызовы мимо хуков); Wine/Proton — закрыть;
- чужие хэндлы на процесс игры с правом читать или писать память, создавать потоки, дублировать её хэндлы,
  клонировать её память или менять её DACL, и на потоки игры с правом сменить контекст или поставить APC (то,
  что остаётся от внешнего чита администратора мимо DACL); держатель судится по подписи своего exe, службы —
  так же, как все; хосты кода (PowerShell, rundll32, java, отладчики) не годятся при любой подписи; исключения для
  родителя игры нет — игра запускается дочерним процессом первой стадии стража, которая держит на неё только
  `SYNCHRONIZE | QUERY_LIMITED`, а лаунчер — хэндл только на эту стадию; проверяется и до запуска JVM;
- DACL процесса и потоков: процесс игры и её главный поток создаются первой стадией сразу с DACL (без окна с DACL
  по умолчанию, даже пока игра приостановлена), остальные потоки получают его при старте; чужие программы
  пользователя не читают память игры и не
  создают в ней потоки; Диспетчер задач и OBS (захват игры) работают;
- инжектированный ввод (`SendInput`, автокликеры) отбрасывается и считается; клавиши и клики, присланные
  окну (`PostMessage`/`SendMessage` фоновых кликеров), отбрасываются, когда реальное состояние клавиши или
  кнопки с ними не согласно, вместе с `WM_CHAR`, который игра из них сделала.

**Linux / macOS** (базовый уровень, ТЗ §11): своя обёртка с `JLI_Launch` и своим
`-agentpath`, `PR_SET_DUMPABLE 0` / `PT_DENY_ATTACH`, хэш своих файлов, Linux-клиент в
WSL2 — закрыть; `LD_PRELOAD` / `LD_AUDIT` / `DYLD_INSERT_LIBRARIES` и посторонние библиотеки до старта — закрыть
(предзагрузка из системных папок — отчёт).

Полная карта модулей и уровней — [`config/modules.json`](config/modules.json),
причины и коды выхода — [`config/exit_codes.json`](config/exit_codes.json).

## Что страж отправляет

Два анонимных канала в GlitchTip, оба включены по умолчанию и выключаются отдельно
(лаунчер передаёт `-Dmebet.errors=false` / `-Dmebet.reports=false`). Решения стража от
этих переключателей не зависят.

- **Ошибки стража** — сбои самого стража.
- **Отчёты стража** — причина закрытия и «карточка» файла (имя, обезличенный путь,
  размер, SHA-256, VERSIONINFO, подписи), инвентарь сторонних модулей. Нужны, чтобы
  доводить список разрешённого и денилист.

Не отправляются: ник, аккаунт, UUID игрока, имя компьютера и пользователя, MAC, HWID,
серийники SMBIOS, заголовки окон, список процессов, содержимое файлов (только хэши).
Пути обезличены (`%USERPROFILE%`, `%APPDATA%`, `%GAME%`, `%JAVA%` …). На диск страж
ничего не пишет. Подробно — [`docs/reports.md`](docs/reports.md).

## Подключение к лаунчеру

`LaunchServer/config/LauncherGuard/Config.json` (модуль `LauncherGuard_lmodule`):

```json
{
  "files": {
    "x86-64-mustdie": ["MebetGuard.exe", "MebetGuard.dll"],
    "x86-mustdie":    ["MebetGuard.exe", "MebetGuard.dll"],
    "arm64-mustdie":  ["MebetGuard.exe", "MebetGuard.dll"],
    "x86-64-linux":   ["MebetGuard", "libMebetGuard.so"],
    "arm64-linux":    ["MebetGuard", "libMebetGuard.so"]
  },
  "exeFile": {
    "x86-64-mustdie": "MebetGuard.exe", "x86-mustdie": "MebetGuard.exe", "arm64-mustdie": "MebetGuard.exe",
    "x86-64-linux": "MebetGuard", "arm64-linux": "MebetGuard"
  },
  "renameExeFile": true,
  "useClasspathProperty": true,
  "protectLauncher": false,
  "nativeAgent": {}
}
```

`nativeAgent` пустой: свой `-agentpath` добавляет сама обёртка (ТЗ §4). Остальное —
[`docs/launcher-integration.md`](docs/launcher-integration.md).

## Сборка

Нужны CMake ≥ 3.18, Python 3 и JDK (для `jni.h` / `jvmti.h`). JDK — той же разрядности, что сборка:
на x86 в заголовках 64-битного JDK `JNICALL` пуст, и свои `Agent_OnLoad`/JNI-колбэки выходят
`__cdecl` там, где 32-битная JVM зовёт `__stdcall`.

```sh
# Windows (Visual Studio 2022): -A x64 | Win32 | ARM64 (для Win32 — 32-битный JDK)
cmake -S . -B build -A x64 -DMEBET_JAVA_HOME="C:/path/to/jdk"
cmake --build build --config Release

# Linux / macOS
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DMEBET_JAVA_HOME=/path/to/jdk
cmake --build build
```

`-DMEBET_BUILD_KIND=test` — тестовая сборка для стенда (без модулей ВМ и WSL), `devtest` — она
же без проверки дев-режима Windows (так CI гоняет e2e на дев-режимных раннерах GitHub). Обе не
подписываются и игрокам не раздаются; в `release` и `test` дев-режим проверяется всегда. CI
собирает `release` (prod) и `devtest` (dev); `test` собирается вручную для стенда.

Списки разрешённого правятся только в `config/` и требуют пересборки и переподписи:
`publishers.json` — доверенные издатели, `roots.json` + `roots/` — закреплённые корни,
`denylist.json` — денилист, `hashes/*.txt` — нативы игры (`tools/snap_hashes.py`),
`jvm_options.json` — опции JVM (новая опция в профиле лаунчера без строки здесь закроет клиент с 208),
`client/*.txt` — jar и моды клиента (`tools/snap_client.py` по папке `updates/<профиль>` LaunchServer;
обновление клиента без нового снимка закроет его с 230), `java/*.txt` — файлы Java клиента
(`tools/snap_java.py` по каждой Java, которую раздаёт LaunchServer; новая Java без снимка закроет клиент с 231).

Что и в какой версии появилось — [`CHANGELOG.md`](CHANGELOG.md): каждая защита приходит отдельным
pull request и поднимает minor-версию; версия стража есть в каждом отчёте (`guard_version`).

## Code signing policy

Цель — бесплатная подпись SignPath Foundation: «Free code signing provided by
[SignPath.io](https://signpath.io), certificate by
[SignPath Foundation](https://signpath.org)». Подписываются только `MebetGuard.exe` и
`MebetGuard.dll`, собранные в CI из тега этого репозитория. Каждый релиз одобряется
вручную.

- Авторы и ревьюеры: команда [mebet](https://github.com/orgs/PolitCubes/teams/mebet).
  Изменения от остальных попадают в `master` только через pull request с одобрением команды.
- Одобряющие подпись: команда [mebet](https://github.com/orgs/PolitCubes/teams/mebet).
- Политика конфиденциальности: что страж отправляет и как это выключить —
  [`docs/reports.md`](docs/reports.md); отдельная страница на сайте — до первого подписанного релиза.

## Лицензия

GNU Affero General Public License v3.0 only (`AGPL-3.0-only`) — [`LICENSE`](LICENSE).
Кто распространяет страж, в том числе изменённый, обязан дать получателям его исходный код
под той же лицензией; исходники каждой сборки — этот репозиторий. Сторонний код и данные —
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
