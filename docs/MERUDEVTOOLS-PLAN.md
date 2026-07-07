# MeruDevTools — ЕДИНЫЙ мастер-план (платформа исследования защищённого ПО)

Разработчик: **meru_ii**.
Версия: 5.1 · **Единственный источник правды** (объединяет все прежние доки).
v5.1: §18.2 разнос дерева (`apps/`, `dotnet/`, `engines/analysis/`), переименование
MeruDedvTools → **MeruDevTools**, расширенный каталог заимствований (§6.x). Фазы 0 и 1 — ✅ сделано (WPF-GUI `apps/gui-wpf`).
Назначение: исполняется в новой Windows-сессии. Содержит: ре-архитектуру, доменную модель,
структуру репозитория, каталог заимствований, GUI, низкоуровневый дизайн (решения D/R), дорожную
карту с фазами, тест-матрицы, лицензии, требования среды.

> **Граница (неизменно):** только анализ и распаковка/девиртуализация защищённого кода для
> исследования. **Без обхода лицензий/аутентификации и без подмены лицензированного железа.**

---

## Оглавление
1. [Идея и смена центра](#1-идея-и-смена-центра)
2. [Зафиксированные решения](#2-зафиксированные-решения)
3. [Доменная модель Meru Core](#3-доменная-модель-meru-core)
4. [Архитектура и языки](#4-архитектура-и-языки)
5. [Структура репозитория](#5-структура-репозитория)
6. [Каталог заимствований (borrow-and-improve)](#6-каталог-заимствований)
7. [GUI (WPF, двухрежимный)](#7-gui)
8. [Модель данных и ABI](#8-модель-данных-и-abi)
9. [Низкоуровневый дизайн + решения](#9-низкоуровневый-дизайн--решения)
10. [Передовые технологии («на годы вперёд»)](#10-передовые-технологии)
11. [Дорожная карта (фазы, DoD, риск, оценка)](#11-дорожная-карта)
12. [Тест-матрицы](#12-тест-матрицы)
13. [Лицензии и безопасность](#13-лицензии-и-безопасность)
14. [Требования среды](#14-требования-среды)
15. [Что делаю здесь vs в Windows-сессии](#15-что-делаю-здесь-vs-в-windows-сессии)
16. [Definition of Done](#16-definition-of-done)
17. [Приложения](#17-приложения)

---

## 1. Идея и смена центра

**Было:** MeruDevTools = деобфускатор/девиртуализатор; его ядро — центр приложения.

**Стало:** MeruDevTools = **платформа исследования защищённого ПО**. В центре — новое
**ядро-платформа Meru Core**, оркестрирующее сменные движки. Текущий девиртуализатор **уходит
глубже** и становится одним из движков — **Unprotect** («снятие защиты»).

```
                 ┌────────────────────────────────────────────┐
                 │        GUI (WPF, Simple / Expert)          │
                 └───────────────────▲──────────────────────────┘
                                     │ C-ABI (meru_host) + события
          ┌──────────────────────────┴───────────────────────────┐
          │        MERU CORE  (ЦЕНТР платформы)                   │
          │  Case · Pipeline(граф) · реестр движков · Artifact-   │
          │  Store(sha256) · EventBus · планировщик · отчёты      │
          └───┬───────────────┬───────────────┬───────────────┬───┘
   ┌──────────▼───┐ ┌─────────▼────┐ ┌────────▼─────┐ ┌───────▼──────┐
   │ Unprotect    │ │ Sandbox      │ │ Analysis     │ │ Emulation    │
   │ (старое ядро)│ │ ring 3/0/-1  │ │ YARA/Sigma/  │ │ Unicorn/     │
   │ devirt/dec.  │ │ провайдеры   │ │ ATT&CK/IPT   │ │ Qiling/IL    │
   └──────────────┘ └──────────────┘ └──────────────┘ └──────────────┘
```

> **R1. Meru Core = оркестратор + доменная модель (case/артефакты/пайплайн), не GUI и не движок.**
> Движки — сменные плагины; GUI — тонкий клиент; логика работает и headless (CLI/CI/сервер).
> Старый девиртуализатор больше не «диктует» архитектуру.

---

## 2. Зафиксированные решения
1. Центр = **Meru Core** (case · pipeline · реестр движков · ArtifactStore · EventBus · отчёты).
2. Движки-плагины: **Unprotect** (старое ядро), **Sandbox** (ring 3/0/-1), **Analysis**, **Emulation**.
3. Структура — **core-centric Вариант B** (разделение: наш код / `third_party` / `ported` / `patches`).
4. Заимствование в 3 режима: **PORT / LINK / VENDOR-FORK**; у каждого — слой улучшений.
5. GUI — **WPF, двухрежимный**: Simple (мастер+плитки) / Expert (IDE + node-graph пайплайн).
6. Миграция: девиртуализатор → `engines/unprotect/` без потери функций; baseline **MBLink 569/569**
   остаётся регресс-тестом.
7. Языки: **ring-1 Rust** · ring-0 C/C++ WDK · платформа/движки Rust · GUI/agent C#.

---

## 3. Доменная модель Meru Core
- **Case (Дело)** — цель (образец), конфиг, все артефакты, отчёт, история.
- **Artifact** — типизированный объект (`MappedImage/ManagedAssembly/IlMethod/OptableBlob/
  MemoryRegion/Trace/Report/Decompiled`) с метаданными (VA, sha256, движок-источник).
- **Pipeline** — направленный граф стадий: `identify → sandbox-run → capture → unprotect(devirt) →
  decompile → analyze → report`. Каждая стадия — вызов движка.
- **Engine** — плагин за trait/интерфейсом: `identify()/run()/capabilities()`.
- **EventBus** — единый поток событий в GUI (таймлайн/прогресс/находки).
- **ArtifactStore** — контентно-адресуемое хранилище (по sha256), индекс по case.

> **R3. ArtifactStore адресуется по sha256** → дедуп дампов, воспроизводимость, diff между прогонами.
> **R4. Pipeline — данные (декларативный граф в конфиге case), а не код** → «одна кнопка» = дефолт-
> пайплайн; эксперт собирает свой граф без перекомпиляции.

---

## 4. Архитектура и языки
- **ring -1** — **Rust** (`no_std`) VMM: VT-x/AMD-V, EPT/NPT, altp2m/VMFUNC, IPT, VMI, снапшоты.
- **ring 0** — **C/C++ + WDK** (осн.), опц. Rust `windows-drivers-rs`: minifilter, callbacks, ETW-TI,
  изоляция, загрузчик VMM.
- **ring 3 / платформа / движки** — **Rust** (`meru_core`, `sandbox_core`, `analysis`, `emu`),
  экспорт в GUI через `meru_host` (cdylib, C-ABI).
- **GUI / .NET-agent / облако** — **C#** (WPF GUI, CLR-profiler agent, REST-клиенты).
- **Принцип:** порт-и-улучшаем, не изобретаем.

---

## 5. Структура репозитория (core-centric, Вариант B)
```
MeruDevTools/
├─ MeruDevTools.slnx
├─ Cargo.toml                       # rust workspace
├─ apps/
│  └─ gui/                          # WPF: Simple / Expert
├─ platform/                        # ЦЕНТР
│  └─ crates/
│     ├─ meru_abi/                  # общие типы (Case, Artifact, Event, Pipeline) — serde
│     ├─ meru_core/                 # оркестратор: pipeline, реестр движков, artifact store, event bus
│     └─ meru_host/                 # cdylib (C-ABI) — единственная точка входа для GUI
├─ engines/
│  ├─ unprotect/                    # СТАРОЕ ЯДРО (devirt / il-opt / decompile)
│  ├─ sandbox/
│  │  └─ crates/{sandbox_core, ring0_bridge, ring_minus1, ipt_decode, vmi}
│  ├─ analysis/                     # yara-x, sigs(CAPE/Sigma), attack-map
│  └─ emu/                          # Unicorn/Qiling (отдельный процесс-воркер)
├─ native/
│  └─ ring0_driver/                 # C/C++ WDK
├─ dotnet/
│  ├─ Sandbox/                      # P/Invoke мост к meru_host
│  └─ DotNetAgent/                  # CLR profiler + ClrMD дампер
├─ third_party/                     # апстрим как есть (git submodules) — НЕ трогаем
├─ ported/                          # наши форки «взял-и-улучшил» (наш код, происхождение указано)
├─ patches/                         # патч-сеты к third_party/*
├─ rules/                           # YARA/Sigma (vendor-fork + наши)
├─ build/                           # build.ps1, target-specs, CI
├─ dist/                            # единый выход
├─ docs/
└─ NOTICE / THIRD_PARTY.md
```

> **R5. GUI зовёт ТОЛЬКО `meru_host`.** Не знает про движки. CLI/сервер добавляются поверх того же Core.
> Миграция: текущий код → `engines/unprotect/` без потери функций (регресс 569/569 зелёный).

---

## 6. Каталог заимствований

Режимы: 🔗 **LINK** (зависимость, улучшаем сверху) · 🔀 **PORT** (переписываем/улучшаем в нашем
стеке, в `ported/`) · 📦 **VENDOR-FORK** (submodule + патчи, тянем апстрим).

> **B0.** Режим — сознательный выбор на источник. **B1.** У каждого заимствования есть «слой
> улучшений» (форк/обёртка/патч), чтобы «улучшаем то, что берём» имело место в дереве.

### Изоляция / ring 0
| Источник | Лиц. | Что берём | Режим | Улучшение |
|----------|------|-----------|-------|-----------|
| Sandboxie (open) | GPLv3 | COW-редирект ФС/реестра, боксинг | 🔀 | современный FltMgr, Rust-мост, политики из GUI, ETW-TI |
| CAPEv2 monitor | откр. | набор API-трасс, формат | 🔀 | перенос в наш ring0/ETW-TI, нормализация в `BehaviorTrace` |

### Гипервизор / VMI / трасса
| Источник | Лиц. | Что берём | Режим | Улучшение |
|----------|------|-----------|-------|-----------|
| DRAKVUF | LGPLv3 | altp2m-хуки, IPT-интеграция, инъекции | 🔀 | Rust в нашем VMM, без Xen (свой hyperjack), memory-safety |
| LibVMI | LGPLv3 | walk page tables, EPROCESS/PEB, offsets | 🔀 | Rust + кэш offsets по PDB/билду, авто-детект ОС |
| Rust VT-x примеры | MIT/Apache | каркас VMXON/VMCS/EPT | 🔀 | продакшн-стелс, AMD-ветка, altp2m/IPT, снапшоты |
| libipt / libxdc | BSD | декодер Intel PT | 🔗 | наш конвейер ToPA→декод→CFG, корреляция с VMI |

### .NET
| Источник | Лиц. | Что берём | Режим | Улучшение |
|----------|------|-----------|-------|-----------|
| ClrMD | MIT | доступ к CLR/доменам/модулям | 🔗 | managed-дампер: реконструкция PE, починка метаданных |
| ExtremeDumper/MegaDumper | откр. | идеи managed-дампа | 🔀(идеи) | на ClrMD (легит. MS-API), в pipeline |
| CLR Profiling API | сист. | точки JIT/module | 🔀(агент) | захват IL в `JITCompilationStarted`, attach, стелс под ring-1 |
| dnlib/de4dot | MIT/GPL | модель IL/метаданных | 🔗(dnlib) | у нас есть devirt; очистка по трассам IPT |

### Детект / правила / аналитика
| Источник | Лиц. | Что берём | Режим | Улучшение |
|----------|------|-----------|-------|-----------|
| yara-x | BSD | движок YARA (Rust) | 🔗 | скан дампов/памяти, свои правила, в отчёт |
| ANY.RUN YARA | откр. | правила | 📦 | submodule + наши дополнения |
| CAPE/Cuckoo signatures | откр. | поведенческие сигнатуры | 🔀 | движок сигнатур на Rust, маппинг ATT&CK |
| Sigma | откр. | правила по трассам | 📦 | конвертер Sigma→наш матчер |
| Detect It Easy | MIT | детект упаковщиков | 🔗/🔀 | предклассификация → выбор стратегии дампа |

### Эмуляция / окружение / удалённое
| Источник | Лиц. | Что берём | Режим | Улучшение |
|----------|------|-----------|-------|-----------|
| Unicorn | GPLv2 | эмуляция CPU | 🔗 | обёртка `emu`, «микро-режим» (отдельный процесс) |
| Qiling | GPLv2 | OS-level эмуляция | 🔗(опц.) | опциональный бэкенд |
| FakeNet-NG/INetSim | откр. | фейковый интернет | 🔀(идеи) | net-sim, PCAP, TLS-интерсепт |
| MinHook/Detours | MIT/BSD | user-хуки (агент) | 🔗 | только agent-режим |
| CAPEv2 REST / ANY.RUN | откр. | облачный анализ | 🔗(API) | провайдеры `Cape`/`AnyRun` + предупреждение о приватности |

> **B2.** Все лицензии — в `NOTICE`/`THIRD_PARTY.md`. **B3.** GPL-компоненты (Unicorn/Qiling,
> и там, где влияет — Sandboxie) держим за процессной/портовой границей ради лицензионной чистоты.

### 6.x Доп. источники (v5.1) — девирт/деобфускация .NET и нативных VM

Добавлены по запросу как доработка движков `unprotect` / `emu` / `analysis`. Каждый — со своим
слоем улучшений (B1); лицензии сверяются при интеграции и заносятся в `THIRD_PARTY.md`.

| Источник | Лиц. | Что берём | Режим | Куда (движок/фаза) | Улучшение |
|----------|------|-----------|-------|--------------------|-----------|
| [AsmResolver](https://github.com/Washi1337/AsmResolver) | MIT | чтение/запись PE·метаданных·IL (альтернатива/дополнение dnlib) | 🔗 LINK | `unprotect` / Ф3 | реконструкция сборок и починка метаданных после дампа/девирта |
| [OldRod](https://github.com/Washi1337/OldRod) (KoiVM devirt) | GPLv3 (проверить) | девиртуализация KoiVM (на AsmResolver+Echo) | 🔀 PORT → `ported/oldrod_koivm/` | `unprotect` / Ф3 | KoiVM рядом с Eaziriz/NecroBit; общий IR, очистка по трассам |
| [de4dotEx](https://github.com/GDATAAdvancedAnalytics/de4dotEx) | GPLv3 | расширенный de4dot (новые протекторы) | 📦 VENDOR-FORK / 🔀 | `unprotect` (у нас уже de4dot) / Ф3 | подтянуть новые обработчики в наш de4dot-слой |
| [VTIL-Core](https://github.com/vtil-project/VTIL-Core) | BSD-3 (проверить) | оптимизирующий IR для девирта нативных VM | 🔗/🔀 | `unprotect`(нативн.)/`emu` / Ф7·Ф9 | VTIL как IR: lift → оптимизация → девирт VM-протекторов |
| [VMDragonSlayer](https://github.com/poppopjmp/VMDragonSlayer) | проверить | БД паттернов VM-хендлеров, symbolic/taint, ML-классификация | 🔀 PORT (идеи/алгоритмы) | `analysis`+`unprotect` / Ф7·Ф9 | классификация хендлеров нативных VM, корреляция с IPT-трассой |
| C# emulation-unpackers (общий класс) | разн. | эмуляц. распаковка managed-протекторов | 🔀 (идеи) → `emu` | `emu`+`unprotect` / Ф9 | dnlib/AsmResolver-IL-эмулятор для «ленивой» расшифровки |
| [UnConfuserEx](https://github.com/Zypherion-Technologies/UnConfuserEx) ⚠ | проверить | распаковка/деобфускация ConfuserEx | 🔀 PORT **после аудита** | `unprotect` / Ф3 | поддержка ConfuserEx; **см. предупреждение ниже** |

> **⚠ Безопасность источника (UnConfuserEx).** Репозиторий `Zypherion-Technologies/UnConfuserEx`
> помечен на OffSeq Radar как потенциально вредоносный/поддельный
> (https://radar.offseq.com/threat/github-zypherion-technologiesunconfuserex-a-confus-1e0fad64c7fc2b1d).
> Поэтому: **не подключаем как зависимость и не запускаем бинарники**; берём только идеи/алгоритмы
> распаковки ConfuserEx после ручного аудита исходников (предпочтительно опираясь на оригинальный
> UnconfuserEx / ConfuserEx-деобфускаторы с чистой историей). Это соответствует границе §13.

> **B4 (v5.1).** Приоритет доработки по критическому пути Ф0→Ф3: сперва **AsmResolver** (LINK, база
> для managed-реконструкции), затем **OldRod/KoiVM** и **de4dotEx** в `unprotect`; **VTIL-Core** и
> **VMDragonSlayer** — для нативных VM на Ф7/Ф9; managed-эмуляция — на `emu`/Ф9.

---

## 7. GUI

**Стек: WPF** (докинг, темы, графы, MVVM). **Двухрежимный, переключение на лету** (сохранение на case):

```
┌───────────────────────────────────────────────────────────────┐
│  [Открыть]  [▶ Пайплайн]  Режим: ( Simple | ◉ Expert )  Тема▼   │
├───────────────────────────────────────────────────────────────┤
│  Simple  →  Мастер (шаги: файл→изоляция→запуск) + плитки        │
│  Expert  →  Дерево case/артефактов | вкладки-документы          │
│             [IL][Декомпиляция][Hex][Таймлайн][IPT-граф][ATT&CK] │
│             + панель node-graph пайплайна | Инспектор           │
│                          Лог / События (низ)                   │
└───────────────────────────────────────────────────────────────┘
```
- **Simple = мастер + дашборд-плитки** (вердикт/дампы/отчёт) — быстрый прогон дефолт-пайплайна.
- **Expert = IDE + node-graph** — полный контроль, кастомные пайплайны, детальный анализ.

> **R7. Один Meru Core под обоими режимами — отличается только представление.** Simple прячет
> панели и запускает дефолт-пайплайн; логика не дублируется.

---

## 8. Модель данных и ABI

### 8.1 C-ABI (`meru_host`)
```c
const char* meru_version(void);
char*       meru_caps_json(void);                    // HostCaps: VT-x/EPT/IPT/altp2m/AMD/…
char*       meru_engines_json(void);                 // список движков + capabilities
char*       meru_open_case_json(const char* cfg);    // Case
char*       meru_run_pipeline_json(const char* req); // RunResult (case_id + pipeline)
void        meru_free(char* ptr);
int         meru_subscribe(void(*cb)(const char*,void*), void* user);  // live events
void        meru_unsubscribe(int id);
```

### 8.2 Типы (`meru_abi`, serde)
`Case{id,target_path,config,artifacts[],report,history}` ·
`Artifact{kind,path,va,size,sha256,engine,module?}` ·
`Pipeline{stages:[Stage{engine,op,params}]}` ·
`RunRequest{case_id,pipeline?,features:{ipt,altp2m,dotnet_il,snapshot_fuzz,ttd,net_sim},
timeout_secs,block_network,provider?}` ·
`RunResult{stages_run[],artifacts[],trace:BehaviorTrace,report:AnalysisReport,log,error?}` ·
`BehaviorTrace{files_written[],registry_keys[],processes_spawned[],network_endpoints[],
loaded_modules[],api_calls[],syscalls[],yara_hits[]}` ·
`AnalysisReport{verdict,attack_techniques[],yara_hits[],sigma_hits[],score}` ·
`Event{ts_tsc,cpu,kind,ring,data}`.

### 8.3 Каналы
- Управление: JSON через C-ABI (крупно/редко).
- Горячие события: lock-free SPSC ring buffer (shared page) ring-1→ring-0→ring-3; бинарный
  `EventRecord{ts_tsc,cpu,kind,len,payload}`; ring 3 калибрует TSC→реальное время.
- ring0: IOCTL `0x800 START · 0x801 STOP · 0x802 PULL_EVENTS · 0x803 SET_POLICY · 0x804 PROTECT_PROC`.
- ring-1: VMCALL `PING,DUMP_PAGE,SET_EPT_HOOK,SWITCH_EPTP,IPT_START/STOP,GET_REGS,LIST_MODULES,
  SNAPSHOT,RESTORE`.
- .NET-agent: named pipe (IL/metadata) — только в agent-режиме.

---

## 9. Низкоуровневый дизайн + решения

Формат: **Решение · Почему гениально · Отвергнуто · Риск/митигация.**

**Принципы**
- **D01. Всё за стабильным C-ABI+JSON, слои — плагины.** Меняем реализацию уровня без перекомпиляции
  остального; будущее железо = новый провайдер. Отвергнуто: прямые C#→драйвер вызовы.
- **D02. Агентless по умолчанию (ring -1), агент — опция.** Максимум стелса. Отвергнуто: обязательный
  in-guest агент (палится/снимается).
- **D03. «Захват, а не взлом».** Берём то, что CLR/распаковщик уже расшифровал. Отвергнуто:
  статический крэк расшифровки (хрупко).
- **D04. Rust там, где память опасна (ring-1, ring-3); C/C++ только где обязателен WDK.**

**ring 3 / Core**
- **D07. Единый trait движка/провайдера + реестр + авто-выбор «сильнейший доступный».**
  Порядок: Hypervisor>KernelMonitor>WindowsSandbox>SandboxiePlus>Process; удалённые/эмулятор — явно.
- **D08. `meru_caps_json` — единый источник о железе.** GUI дизейблит недоступное, Core выбирает
  быстрый путь (altp2m) или фолбэк.
- **D09. Оркестратор — конечный автомат с идемпотентным teardown.** Любой сбой → откат снапшота +
  очистка. Риск: зависший гость → watchdog + форс-restore.
- **D10. Дамп → devirt автоматически по типу артефакта.**
- **D11. В C#: нативные строки освобождаются в finally; события — через `Channels`** (нет утечек/фризов).

**.NET agent**
- **D13. Захват IL в `JITCompilationStarted`** — момент, где NecroBit уже расшифровал тело.
  Отвергнуто: дамп с диска (шифр), патч расшифровщика. Риск: детект `COR_PROFILER` → attach-режим
  под ring-1 (env скрыт) или чистый VMI-дамп без агента.
- **D14. ClrMD как легитимный managed-дампер.**

**ring 0**
- **D15. Только документированные Kernel Callbacks + ETW-TI; без SSDT/inline-хуков.** Переживает
  PatchGuard/HVCI, future-proof. Отвергнуто: SSDT hooking (убивается PatchGuard).
- **D16. Изоляция редиректом (COW), а не запретом.** Малварь «думает», что писала на хост; хост чист;
  поведение видно. Отвергнуто: тупой deny (палит песочницу).
- **D17. Драйвер — «якорь» ring-1: аллоцирует VMXON/VMCS и грузит VMM.**

**ring -1**
- **D18. Hyperjack работающей ОС** (VMXON→VMLAUNCH текущего состояния как гостя) — основной режим;
  отдельный чистый гость — режим «clean-guest» для одноразовости. Риск: многоядерность/сон → обработка
  INIT/SIPI, аккуратные CR/MSR.
- **D19. Минимум VM-exit: CPUID, спец-MSR, EPT-violation, VMCALL, XSETBV.** Overhead ≈ шум; RDTSC не
  перехватываем массово, а сглаживаем смещением TSC. Отвергнуто: перехват всего (тормоз/палево).
- **D20. Авто-дамп по W^X-переходу** (страница «писали→стала исполняемой» = сигнатура распаковки/JIT)
  → авто-ловля OEP/расшифрованного кода.
- **D21. `trait CpuVirt` (Intel VT-x/EPT ↔ AMD-V/NPT)** под одним VMM-ядром: один код анализа, две HAL.
- **D23. Offsets из PDB (символы MS) с кэшем по билду; фолбэк — паттерн-скан.** Переносимо между
  версиями Windows. Отвергнуто: захардкоженные offsets.
- **D24. Стелс-хук через altp2m/VMFUNC split-view (exec≠read), а не int3/патч.** Self-check малвари
  видит оригинал; на исполнении — наш обработчик. Фолбэк без VMFUNC: обычные EPT-хуки (медленнее).
- **D25. Snapshot-fuzzing поверх VMM** для вскрытия «ленивой» расшифровки методов (coverage из IPT).

**Аналитика/сеть**
- **D22. IPT как основной трейсер** (~5% overhead, невидим) вместо single-step (палево, 100× тормоз).
- **D27. yara-x вместо legacy libyara** (быстрее/безопаснее/живой). **D28. LLM/ML строго офлайн, ассист.**
- **D29. Сеть off по умолчанию.** **D30. Фейковый интернет вместо реального** (видим C2 без вреда).
- **D31. Стелс — сквозное свойство:** каждое наблюдаемое малварью значение нормализуется
  (CPUID hv-bit off, TSC-сглаживание, скрытие своих EPT-страниц, артефакт-скрабинг).

**Сборка/лицензии**
- **D32. Один `build.ps1` → один `dist/`** (закрывает «сборку по разным папкам»).
- **D33. Бинарные крейты (ring-1) вне host-workspace** — `cargo build` хоста остаётся зелёным.
- **D34. `NOTICE`/`THIRD_PARTY.md`** с лицензиями и режимом заимствования.

---

## 10. Передовые технологии («на годы вперёд»)
- **ring -1:** EPT + **altp2m/VMFUNC/#VE** (стелс-хуки без VM-exit), **MBEC**, **VT-d/IOMMU**,
  ветка **AMD-V/NPT**, задел под **TDX/SEV-SNP, CET, HLAT**.
- **Intel PT (IPT)** — точный control-flow, декод `libipt`; фолбэк AMD BranchTrace/LBR.
- **.NET:** CLR Profiler (`JITCompilationStarted`), ETW CLR, ClrMD managed-дамп.
- **Snapshot-fuzzing (Nyx-стиль) + Time-Travel Debug** — вскрытие условной расшифровки, реплей.
- **Эмуляция** (Unicorn/Qiling + наш dnlib-IL-emu), симуляция сети (FakeNet/INetSim-стиль).
- **Отчёты:** yara-x + Sigma + MITRE ATT&CK, экспорт MISP/STIX; опц. офлайн ML/LLM-ассист.

---

## 11. Дорожная карта

Легенда: 🟢/🟡/🔴 риск · и.д. = идеальные инженеро-дни · ⛏ соберу здесь (Linux) · 🪟 Windows · 🖥 VT-x.
Прогресс: **✅ = сделано** (зачёркнуто). После каждой фазы соответствующая строка зачёркивается.

| Ф | Название | Риск | Оценка | Среда | Ключевой DoD |
|---|----------|------|--------|-------|--------------|
| ✅ ~~0~~ | ~~Реструктуризация + фундамент (`meru_abi/core/host` + Process-движок, перенос `unprotect`, C# мост, caps)~~ **СДЕЛАНО** (v5.1: +§18.2 разнос дерева apps/·dotnet/·engines/analysis, rename→MeruDevTools) | 🟢 | 5–7 | ⛏ | ✅ `meru_host` C-ABI + дефолт-пайплайн echo→exit 0; **unprotect 569/569 зелёный**; 17 cargo + 6 dotnet тестов; один `build.ps1`→`dist/` |
| ✅ ~~1~~ | ~~GUI-каркас WPF (Simple/Expert)~~ **СДЕЛАНО** (`apps/gui-wpf`, net10.0-windows, тема dark) | 🟢 | 6–9 | 🪟 | ✅ оба режима поверх `meru_host` C-ABI: Simple = target→дефолт-пайплайн→отчёт/артефакты/лог; Expert = caps/движки/провайдеры + редактор стадий + live-события; собран+запущен, 569/569 держится |
| ✅ ~~2~~ | ~~Готовые провайдеры (WSB/Sandboxie)~~ **СДЕЛАНО** (`engines/sandbox/crates/sandbox_core::providers`) | 🟢 | 5–8 | 🪟 | ✅ движки `windows_sandbox` (one-shot `.wsb`: маппинг in-RO/out-RW, done.marker, сбор артефактов «снаружи») и `sandboxie` (`Start.exe /box /wait`, exit-code+вывод); само-детект бэкенда (`available` серый если не установлен), зарегистрированы в `meru_host` и видны в GUI Expert; auto-select D07; 21 cargo + 6 dotnet тестов, 569/569 держится. Реальный прогон образца — на стенде §15 |
| ✅ ~~3~~ | ~~.NET-agent (CLR profiler + ClrMD)~~ **СДЕЛАНО** (`dotnet/IlDumper` + Rust-движок `dotnet_agent`) | 🟢 | 6–10 | 🪟 | ✅ ClrMD snapshot-attach к живому .NET-процессу → чтение *in-memory* образа каждого managed-модуля (тело, расшифрованное NecroBit) → реконструкция загружаемой сборки через **AsmResolver** (`.dll`) + сырой дамп (`.bin`) + `manifest.json`; Rust-движок `dotnet_agent` гоняет дампер по pid, кладёт сборки/образы в артефакт-стор (`ManagedAssembly`/`MemoryRegion`) для `unprotect`; само-детект (`available` серый без `MERU_ILDUMPER`/сборки), зарегистрирован в `meru_host` и виден в GUI Expert; **9 cargo + 3 IlDumper + 6 dotnet** тестов (self-snapshot гоняет весь ClrMD→AsmResolver путь), 569/569 держится. Реальный прогон по NecroBit-цели — на стенде §15 |
| ✅ ~~4~~ | ~~Аналитика/отчёты (yara-x/Sigma/ATT&CK)~~ **СДЕЛАНО** (Rust-движок `analysis_core`, заменяет заглушку Phase 0) | 🟢 | 5–8 | ⛏/🪟 | ✅ три прохода в единый вердикт: **YARA-X** (реальный крейт `yara-x` 1.19) сканит цель + все артефакты бандл-правилами (+`MERU_YARA_RULES`); **Sigma-подмножество** (bundled YAML, движок условий `and/or/all of them/any of them`) матчит `BehaviorTrace`; **ATT&CK** — техники с матчнутых правил агрегируются в отчёт; взвешенный score → тир-вердикт (clean/suspicious/malicious), пишется `report.json` (`ArtifactKind::Report`); зарегистрирован в `meru_host`, виден в GUI Expert (caps yara/sigma/attack). Проверено end-to-end через C-ABI на защищённом .NET Reactor таргете (YARA сработала: `dotnet_managed_assembly`). **7 cargo (analysis_core) + агрегатно зелёные**, 569/569 держится |
| ✅ ~~5~~ | ~~build + редизайн README/docs~~ **СДЕЛАНО** | 🟢 | 4–6 | ⛏ | ✅ одна команда `build/build.ps1 [-Test] [-Baseline …]` → `dist/` (native host+header, C#-мост, unprotect, gui, agent); исправлена гонка сборки `bake`/`nbbake.exe` (сериализация `-m:1 -p:UseSharedCompilation=false`); README переписан под всю платформу (статус Ф0–5, таблица движков identify/process/windows_sandbox/sandboxie/dotnet_agent/analysis/unprotect, кредиты AsmResolver/ClrMD/YARA-X, dev=meru_ii); `-Test` зелёный, **569/569 держится** |
| ✅ ~~6~~ | ~~ring0-драйвер (порт Sandboxie/CAPE)~~ **СДЕЛАНО (исходник+проект)** (`native/ring0_driver` — WDM-драйвер `MeruKmon` + Rust user-mode мост `engines/sandbox/crates/ring0_bridge` + движок `kernel_monitor`) | 🔴 | 10–15 | 🪟 WDK | ✅ WDK-драйвер `MeruKmon`: control-device `\\.\MeruKmon`, IOCTL `0x800 START/0x801 STOP/0x802 PULL_EVENTS/0x803 SET_POLICY/0x804 PROTECT_PROC`, callbacks `PsSetCreateProcessNotifyRoutineEx`(+ISOLATE-deny дочерних)/`PsSetCreateThreadNotifyRoutine`/`PsSetLoadImageNotifyRoutine`, FltMgr-minifilter (create/write/set-info), защита анализатора через `ObRegisterCallbacks` (срезает `PROCESS_TERMINATE/VM_WRITE/CREATE_THREAD/…`), фикс-размер event-ring (overflow-счётчик) → drain по PULL; `.inf` + `README` (build EWDK/VS, test-sign, `sc create/start`). Rust-мост `ring0_bridge` (byte-for-byte зеркало `meru_ioctl.h`, kernel32-FFI `CreateFileW/DeviceIoControl`, само-детект `available`), движок `kernel_monitor` (ring 0) сворачивает события в `BehaviorTrace` для `analysis`, зарегистрирован в `meru_host` → **8-й движок в GUI Expert** (серый без загруженного драйвера). **3 ring0_bridge + 6 sandbox_core cargo**, весь workspace `--release` зелёный, **569/569 держится**. Сборка/подпись/загрузка драйвера — на WDK-стенде §15 |
| 7 | ring-1 Rust VMM (EPT/altp2m/IPT/VMI/снапшоты) | 🔴 | 25–35 | 🪟🖥 | гость под VMM, IPT-трасса, стелс-дамп, анти-ВМ не палит |
| 8 | Снапшот-фаззинг/TTD | 🔴 | 10–15 | 🪟🖥 | вскрытие «ленивой» расшифровки, реплей |
| 9 | Эмуляция (`emu`) | 🟡 | 5–8 | ⛏/🪟 | фрагмент без исполнения на железе |
| 10 | Облако (Cape/AnyRun) | 🟢 | 3–5 | ⛏/🪟 | ещё провайдер в GUI |
| 11 | Тесты/харднинг/релиз | 🟡 | 6–10 | все | smoke на провайдерах, анти-детект, безопасность |
| 12 | **UI-редизайн GUI + i18n** (текущий `apps/gui-wpf` — функциональный каркас Ф1) | 🟡 | 6–10 | 🪟 | красивый/удобный/интуитивный WPF (темы, иконки, node-graph), **вдохновение ANY.RUN** (свой дизайн, не копия), **переключение языков ru/de/en** (ResourceDictionary/локализация на лету) |

**Итог ~90–130 и.д.** Критический путь к пользе: **Ф0→Ф1→Ф2→Ф3** (платформа + песочница на готовом
+ захват IL уже вскрывают NecroBit из GUI, до своего гипервизора).

---

## 12. Тест-матрицы
| Провайдер | Сборка | Тест | Ключевой тест |
|-----------|--------|------|---------------|
| Process | ⛏/🪟 | сейчас | echo→0, таймаут |
| WindowsSandbox | 🪟 | Win Pro | одноразовый прогон, артефакты снаружи |
| SandboxiePlus | 🪟 | Win+Sandboxie | запись не на хост |
| DotNetProfiler | 🪟 | Win+CLR | захват IL NecroBit |
| KernelMonitor | 🪟 WDK | dev-стенд | трассы, изоляция |
| Hypervisor | 🪟 WDK+nightly | 🖥 VT-x | дамп страницы, стелс |
| Cape/AnyRun | ⛏/🪟 | сервер/облако | отчёт по REST |

Регресс движка `unprotect`: **MBLink 569/569 VERIFIED** — не должен падать после переноса.

---

## 13. Лицензии и безопасность
Sandboxie **GPLv3**, Unicorn/Qiling **GPLv2**, DRAKVUF/LibVMI **LGPL**, yara-x/libipt **BSD**,
ClrMD/dnlib/DIE **MIT/permissive**. GPL — за процессной/портовой границей. Всё — в `NOTICE`.
Безопасность: сеть off по умолчанию, одноразовость гостя, артефакт-скрабинг, изоляция GPL-эмуляции.
**Граница:** без обхода лицензий/аутентификации/подмены железа.

---

## 14. Требования среды
Windows 10/11 Pro/Enterprise (WSB, Hyper-V) · WDK + VS + MSVC · Rust stable+nightly · .NET 10 SDK ·
железо Intel VT-x/EPT (желательно IPT+VMFUNC) или AMD-V/NPT · тест-подпись (dev) / EV+аттестация MS
(релиз) · учесть HVCI/Secure Boot.

---

## 15. Что делаю здесь vs в Windows-сессии
- ⛏ **Здесь (Linux):** дерево репозитория, перенос `unprotect` (сохранить 569/569),
  `meru_abi/meru_core/meru_host` (+Process-движок), C# мост, каркас `build`, черновой README.
  Соберу Rust-часть и C#-мост.
- 🪟 **Windows:** WPF-GUI, WSB/Sandboxie, DotNetAgent, ring0-драйвер, ring-1 VMM — код пишу здесь,
  сборка/подпись/тест там. Git нет → инициализировать репо (submodules для `third_party/`) или архив.

---

## 16. Definition of Done
1. Один GUI (Simple/Expert): выбор уровня/провайдера, безопасный прогон опасного/защищённого образца.
2. Авто-захват рантайм-артефактов (IL через CLR-profiler, дампы через VMI/IPT/W^X) → `unprotect` →
   девиртуализованный/распакованный выход + отчёт с ATT&CK.
3. Хост не заражён (одноразовость); стелс ring-1 подтверждён пробами.
4. Единый билд; новый README/docs.
5. Без обхода лицензий/аутентификации; лицензии учтены. Baseline 569/569 зелёный.

---

## 17. Приложения

### A. Дерево авто-выбора провайдера
```
есть VT-x/EPT (или AMD-V/NPT)? ── да → максимум стелс/IL из памяти? ── да → Hypervisor
        │                                    └ нет → нужен managed IL? ── да → DotNetProfiler
        нет                                                             └ нет → KernelMonitor
        └ есть Windows Sandbox? ── да → WindowsSandbox
                └ есть Sandboxie? ── да → SandboxiePlus
                        └ иначе → Process (+ предупреждение о слабой изоляции)
```

### B. VM-exit → действие
| VM-exit | Действие |
|---------|----------|
| CPUID | маскировка hypervisor-bit/брендов |
| RDMSR/WRMSR (RTIT/APIC) | эмуляция/фильтр |
| EPT-violation | стелс-хук / W^X авто-дамп |
| VMCALL | наш hypercall-протокол |
| XSETBV | пропустить с валидацией |

### C. Порядок портов «взял-и-улучшил»
1. ring0-изоляция (Sandboxie) → `ported/sandboxie_isolation/`
2. VMI-алгоритмы (DRAKVUF/LibVMI) → `ported/vmi_algorithms/`
3. Монитор API (CAPE) → `ported/cape_monitor/`
4. Поведенческие сигнатуры (CAPE/Cuckoo) → `engines/analysis/sigs/`

---

## 18. Безопасная миграция (НИЧЕГО не терять)

Реструктуризация не должна потерять функциональность. Правило: **переносим, не переписываем;
проверяем до и после; каждый шаг обратим.**

### 18.1 Протокол миграции
1. **git init + первый коммит ДО любых перемещений** (репозитория сейчас нет). Это точка отката и
   полная история — потеря кода становится невозможной.
2. **Зафиксировать baseline ДО переноса:** собрать текущий solution и прогнать MBLink → зафиксировать
   **569/569 VERIFIED** и текущий вывод сборки как эталон.
3. **Переносить только через `git mv`** (сохраняет историю), маленькими шагами, по одному модулю.
4. **После каждого шага — собрать и прогнать тесты.** Красный тест = откат шага, разбор, повтор.
5. **Пути/ссылки чинить сразу:** в `.slnx`/`.csproj`/`.props`/`Cargo.toml`/скриптах (`build.ps1`,
   `run-*.ps1/sh`) обновить относительные пути после каждого переноса.
6. **Ничего не удалять**, пока новая структура не собралась и не прошла тесты; старое — в git-истории.

### 18.2 Полная опись текущих модулей → назначение (карта переноса)
Все **27 модулей** учтены; функциональность сохраняется 1:1 (только новое расположение/ссылки).

| Текущий `Modules/*` | Роль | Назначение в новой структуре |
|---------------------|------|------------------------------|
| Core | ядро/утилиты | `engines/unprotect/Core` |
| Vm, Vmanalyzer, Vmtrace, VMAttack | девирт/трасса VM | `engines/unprotect/*` |
| De4dot, De4dot.Blocks, De4dot.AssemblyData, De4dot.Mdecrypt | деобфускация | `engines/unprotect/de4dot/*` |
| NecroBitStudio, Eaz, Venturi, StringDecryptor | распаковка/анти-протекторы | `engines/unprotect/*` |
| AsmRenamer, Csstruct, Bake, costura-extract | пост-обработка/утилиты | `engines/unprotect/*` |
| Die | детект упаковщиков | `engines/analysis/die` (или `unprotect`, уточним) |
| Jit (jithook), Agent (nrs-agent) | JIT-хук/агент | `dotnet/DotNetAgent` (кандидаты на объединение с CLR-profiler) |
| Cli, Cli-x64 | CLI | `apps/cli` (тонкий клиент над Meru Core) |
| Gui | текущий GUI | `apps/gui` (переезд/редизайн на WPF, Simple/Expert) |
| Sandbox (C#) | заготовка песочницы | `dotnet/Sandbox` (мост к `meru_host`) |
| *.props (MeruDevToolsCommon, De4dotEngine) | общие сборочные свойства | корень/`build/` (обновить пути) |

Rust `Sandbox/crates/{sandbox_abi,sandbox_core}` → `engines/sandbox/crates/*` (+ платформенные
`platform/crates/{meru_abi,meru_core,meru_host}`).

### 18.3 Вне области (граница) — НЕ трогаем и НЕ подключаем к платформе
`Modules/PduPatcher`, `Modules/FakePDU`, `PduPatcher_src`, `FakePDU_src` (и любой LoginBypass) —
остаются как есть, **не переносятся в платформу и не подключаются к песочнице/GUI**. Это соответствует
согласованной границе (без обхода лицензий/аутентификации/железа).

### 18.4 Прочие каталоги
`Libs`, `Images`, `Output`, `compiled`, `bin`, `nuget-packages`, `DecompiledSource`, `vm-analysis`,
`Application.json`, `NuGet.Config` — учесть в новой структуре (артефакты/ресурсы/зависимости);
результаты сборки свести в единый `dist/`.

### 18.5 Критерий успеха миграции
Новая структура **собирается одной командой**, все тесты зелёные, **MBLink 569/569 сохранён**,
GUI/CLI работают как раньше. Только после этого структура считается принятой.
