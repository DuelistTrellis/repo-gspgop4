# MeruDevTools v2.0 — Полный отчёт

**Дата:** 2026-07-01
**Ветка:** `devin/1782928642-phases-9-12`
**Статус:** ✅ Завершено — фазы 0–12, единый .exe, все проверки зелёные
**Доставка:** архив `MeruDevTools_v2.0_phases0-12.tar.gz` (19 МБ, чистое дерево, 3666 файлов, без `target/`)

---

## 1. Что это

Унифицированная платформа анализа малвари, которая **сама**:
1. определяет защиту (упаковщики, протекторы, VM-обфускация),
2. подбирает цепочку движков,
3. распаковывает / девиртуализирует,
4. выдаёт чистый бинарник + единый отчёт.

Участие человека — минимальное: **выбрать файл → нажать «Analyze»**. Всё остальное автоматически, в связке (dragon + lifter + VMM + sandbox + cloud), а не как набор независимых утилит.

---

## 2. Ключевые принципы

| Принцип | Реализация |
|---|---|
| **Одна кнопка** | Оркестратор (`meru_core`) сам детектит защиту и строит pipeline |
| **Всё в связке** | Движки регистрируются в едином реестре, работают через общий event-bus/ABI |
| **Единый .exe** | Кастомный bundler сворачивает всё дерево в один самораспаковывающийся файл |
| **Ring-стек** | ring 3 (GUI/оркестратор) → ring 0 (драйвер/ETW) → ring −1 (VMM) + ring −2/−3 (оборонительная детекция) |
| **Оборонительно** | ring −2/−3 только **детектируют** (SMM/ME/PSP мониторинг), код там не исполняется |

---

## 3. Выбор языков по слоям

| Слой | Язык | Почему |
|---|---|---|
| ring −1 VMM (EPT/altp2m/IPT/VMI/снапшоты) | **Rust `no_std`** | memory-safety на самом привилегированном уровне, нет runtime |
| ring 0 драйвер | **C/C++ (WDK)** | единственный вариант для kernel-mode Windows |
| ring 3 платформа + движки | **Rust** | производительность C++ + memory-safety |
| VM-анализ / ML / Symbolic | **Python 3.11+** | Triton/Z3/scikit-learn/PyTorch |
| IL-лифтинг / девирт нативных VM | **C++ (LLVM 18)** | VTIL-Core / Mergen — C++/LLVM |
| GUI | **C# WPF (.NET)** | лучший desktop-UI на Windows, MVVM, темы, i18n |
| .NET agent (CLR profiler) | **C#** | единственный язык для CLR Profiling API |
| Плагины (Ghidra/IDA/BN) | **Java / Python** | API этих инструментов |

---

## 4. Архитектура репозитория

```
MeruDevTools/
├── platform/crates/         # ЦЕНТР (Rust)
│   ├── meru_abi             # контракты (Case, Artifact, Pipeline)
│   ├── meru_core            # оркестратор, реестр движков, event bus
│   ├── meru_host            # cdylib C-ABI для GUI
│   ├── meru_hardening       # анти-детект + security audit
│   └── meru_i18n            # i18n (en/ru/de)
├── engines/
│   ├── unprotect/           # .NET девирт/распаковка (C#)
│   ├── sandbox/crates/
│   │   ├── sandbox_core      # Process/WSB/Sandboxie провайдеры
│   │   ├── ring0_bridge       # user-mode клиент к драйверу
│   │   ├── ring_minus1        # VMM (Rust no_std, x86_64-unknown-none)
│   │   ├── hypervisor         # ring-3 обёртка VMM
│   │   ├── snapshot_fuzz       # снапшот-фаззинг / TTD
│   │   └── cloud_providers     # CAPEv2 + ANY.RUN (async)
│   ├── analysis/crates/analysis_core   # YARA-X + Sigma + ATT&CK
│   ├── emu/crates/emu_core    # CIL micro-emu (70+ опкодов)
│   ├── agent/crates/agent_core
│   ├── dragon/              # VMDragonSlayer-style (Python)
│   └── lifter/              # нативный IL-лифтинг (C++/LLVM)
├── firmware/                # ring −2 SMM + ring −3 ME/PSP детекция (Rust)
├── native/ring0_driver/     # WDK драйвер (C/C++)
├── apps/
│   ├── gui-wpf/             # WPF GUI (dark theme, en/ru/de)
│   └── plugins/             # Ghidra (Java) / IDA (Py) / Binary Ninja (Py)
├── dotnet/                  # Sandbox bridge, IlDumper, DotNetAgent
├── data/                    # patterns / models / schemas / rules
├── tools/meru_bundler/      # ★ кастомный bundler/линковщик → единый .exe
├── tests/e2e/               # интеграционные тесты pipeline
├── build/                   # build.ps1, meru.cmd, CI, gates
├── repro/                   # регресс-база (MBLinkCluster 569/569)
└── docs/                    # план, архитектура, этот отчёт
```

**Метрики кода:** Rust ~11 383 строк (17 крейтов), C# 1235 файлов, Python 19 файлов, всего 3666 отслеживаемых файлов.

---

## 5. Фазы 0–12

| Фаза | Что | Статус |
|---|---|---|
| 0–3 | Скелет платформы, ABI, реестр движков, оркестратор | ✅ |
| 4 | Анализ: `analysis_core` (YARA-X + Sigma + ATT&CK) | ✅ |
| 5 | .NET agent (ClrMD + AsmResolver + CLR profiler) | ✅ |
| 6 | Sandbox-провайдеры (Process/WSB/Sandboxie) | ✅ |
| 7 | ring −1 VMM: x86/cpu/vmx/svm/ept/altp2m/ipt/vmi/snapshot/vmcall/vmexit (C-ABI: `meru_vmm_start/run/stop`) | ✅ |
| 8 | Снапшот-фаззинг + TTD: AFL-style edge bitmap, кольцевой буфер реплея, 8 VMCALL-команд, ring-3 движок `snapshot_fuzz` | ✅ |
| 9 | Emulation: `emu_core` — CIL micro-emu, расширен с 39 до **70+** опкодов | ✅ |
| 10 | Cloud: `cloud_providers` — CAPEv2 + ANY.RUN, **async** (tokio + reqwest, параллельные probes) | ✅ |
| 11 | Hardening: 11 anti-detect + 7 security-audit проверок | ✅ |
| 12 | UI/i18n: WPF dark theme, ANY.RUN-inspired редизайн (свой, не копия), en/ru/de | ✅ |

### Передовые внедрения (по запросу)
- **VMDragonSlayer-style** (`engines/dragon/`): VM discovery, pattern analysis, dynamic taint, symbolic execution (Triton/Z3), ML pipeline, REST API.
- **Нативный IL-лифтинг** (`engines/lifter/`): Mergen-style x86_64 → LLVM IR, VTIL-bridge, custom LLVM passes.
- **Плагины-ассистенты** (`apps/plugins/`): Ghidra/IDA/Binary Ninja помогают основному инструменту через REST, не отдельные утилиты.
- **ring −2/−3** (`firmware/`): детекция SMRAM lock / D_LCK / BootGuard (SMM) и Intel ME / AMD PSP версии/статуса. Только мониторинг, без исполнения кода.

---

## 6. Единый .exe (задача 9 — «кастомный линковщик»)

Реализован собственный bundler без внешних зависимостей — `tools/meru_bundler`:

**Формат архива `MERUPK`** (дописывается к stub-лаунчеру):
```
[ байты launcher-stub ................................. ]
[ MAGIC "MERUPK\x01\x00" (8 байт)                       ]
[ u32 entry_len | entry (utf-8 путь)                    ]
[ u32 file_count                                        ]
[ повторяется file_count раз:                            ]
[   u32 path_len | path | u8 is_exec | u64 data_len | data ]
[ u64 archive_len (LE) | MAGIC (трейлер)                 ]
```

**`meru-pack`** — CLI: сворачивает всё дерево `dist/` (GUI + native `meru_host` + образ ring-1 + `data/` + agent) в один самораспаковывающийся `MeruDevTools.exe`.

**`meru-launcher`** — stub, при запуске:
1. находит дописанный архив внутри себя,
2. контент-адресуемая (FNV-1a 64-bit) распаковка в `%LOCALAPPDATA%\MeruDevTools\runtime` (дедуп — повторный запуск переиспользует дерево),
3. проброс `MERU_HOME / MERU_DATA_DIR / PATH / PYTHONPATH`,
4. запуск entry-point (GUI) с пробросом аргументов.

Защита от path-traversal при распаковке. 6 unit-тестов + проверенный end-to-end pack→run.

**Managed-часть:** `apps/gui-wpf/Properties/PublishProfiles/SingleFile.pubxml` — self-contained `PublishSingleFile` (native + content self-extract), поверх которого bundler навешивает остальной payload.

**Сборка одного .exe:**
```powershell
build\meru.cmd bundle          # или пункт [7] в интерактивном меню
build\build.ps1 -Bundle        # напрямую
```

---

## 7. Автосборка

| Команда | Действие |
|---|---|
| `build\meru.cmd install` | компиляция (Rust + C# + ring-1) → `C:\MeruDevTools` |
| `build\meru.cmd rebuild` | полная перекомпиляция (clean + build + install) |
| `build\meru.cmd bundle` | единый самораспаковывающийся `MeruDevTools.exe` |
| `build\meru.cmd uninstall` | удаление `C:\MeruDevTools` |
| `build\meru.cmd test` | сборка + тесты + hardening suite |
| `build\meru.cmd` | интерактивное меню [0–7] |

**CI/CD** (`.github/workflows/ci.yml`, 7 job-ов): fmt + clippy `-D warnings` + test, ring_minus1 (x86_64-unknown-none), Python ruff+pytest, .NET build, security-gate (cargo-audit + pip-audit), coverage-gate (cargo-llvm-cov ≥ 45%), Dockerfile для воспроизводимой сборки.

---

## 8. Верификация

| Проверка | Результат |
|---|---|
| `cargo build --workspace --release` | ✅ OK |
| `cargo test --workspace` | ✅ **106** тестов (97 базовых + 6 bundler + 3 e2e), 0 падений |
| `cargo clippy --workspace --all-targets` | ✅ **0** warnings |
| `ring_minus1` (x86_64-unknown-none, nightly) | ✅ билд OK |
| bundler end-to-end (pack → self-extract → env → run) | ✅ OK |
| регресс-база unprotect (MBLinkCluster) | ✅ 569/569 |

---

## 9. Исправления по ходу

- **`.gitignore`:** правило `**/bin/` (для вывода .NET) съедало исходники `src/bin/*.rs` кастомного bundler-а → `meru-pack`/`meru-launcher` не попадали в дерево и CI-checkout не собрал бы линковщик. Добавлено исключение `!**/src/bin/**`.
- **clippy:** заменены ручные деления на `checked_div/checked_rem` (DivUn/RemUn) — гейт 0 warnings.

---

## 10. Про ring −2 / ring −3 (важное решение)

Своего кода в ring −2 (SMM) и ring −3 (ME/PSP) **не пишем** — это потребовало бы firmware-эксплойтов / вендорских ключей и превратило бы инструмент в наступательный имплант. Для анализа малвари ring −1 уже даёт полный контроль над гостевой ОС. Вместо исполнения — **оборонительная детекция**: проверка залочен ли SMRAM (D_LCK), BootGuard, версия/статус Intel ME и AMD PSP. Это полезно для профиля стенда и анти-детекта, безопасно и легально.

---

## 11. Доставка

Git remote не настроен, среди доступных GitHub-репозиториев MeruDevTools нет — PR открыть не к чему. По решению пользователя финал доставлен **архивом**; всё закоммичено локально в ветку `devin/1782928642-phases-9-12`.
```
MeruDevTools_v2.0_phases0-12.tar.gz   (19 МБ, git archive HEAD, без target/)
```
