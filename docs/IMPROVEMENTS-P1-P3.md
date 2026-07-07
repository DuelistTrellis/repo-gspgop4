# MeruDevTools — доработки P1 + P3

Реализованы по запросу: **P1** (кросс-платформенный статический слой + штатный
`meru-scan` CLI) и **P3** (снижение ложных срабатываний dragon + расширение
сигнатур; доводка one-click Windows-установки). Всё, кроме динамического
исполнения (Windows-only), проверено на этой Linux-VM.

---

## P1 — кросс-платформенный статический слой

### Новый крейт `engines/analysis/crates/static_triage`
Работает везде, где собирается workspace (Linux/macOS/Windows, CI), **без внешних
утилит**:

- **`pe`** — разбор PE/PE32+ с проверкой границ: секции + Shannon-энтропия по
  каждой, таблица импортов, .NET-метаданные (`is_dotnet` + имена потоков
  `#~ #Strings #US #GUID #Blob`). Некорректный вход не паникует, а возвращает
  `None`/пусто — небезопасный образец не уронит анализ.
- **`protector`** — эвристики пакера/протектора/обфускатора, **привязанные к
  структуре**: имена секций (`.vmp*`, `.themida`, `.enigma`, `.aspack`, UPX0+UPX1
  вместе, `.ndata`…), измеренная энтропия секций, форма таблицы импортов,
  .NET-маркеры. Каждый вывод несёт список **причин** и уверенность 0–1. Если
  структурных признаков нет — вердикт `None` (никаких догадок «VMProtect» по
  случайным `push/call`).
- **`container`** — распознавание обёрток: NSIS, Inno Setup, 7z/RAR SFX,
  Costura.Fody; перечисление вложенных Costura-ресурсов.
- **`entropy`** — Shannon (0–8 бит/байт).

Регистрируется как стадия **`triage`**, оркестратор вставляет её в pipeline;
результат кладётся артефактом-JSON и в `case.config` (`triage.kind`,
`triage.protection`, `triage.container`, …).

### Штатный CLI `tools/meru_scan` → бинарь `meru-scan`
Headless-двойник «одной кнопки». Гоняет реальный оркестратор со **статическим**
pipeline `identify → triage → analysis` (файл не исполняется):

```
meru-scan [--json] [--recursive|-r] <file-or-dir> [more...]
```

- один файл → подробный отчёт (тип, вердикт, протектор+причины, контейнер, секции,
  импорты, .NET-потоки, sha256);
- папка/много файлов → сводная таблица (FILE / KIND / PROTECTION / CONTAINER / SCORE);
- `--json` → машинный формат.

В сборку добавлен: `build.ps1` кладёт `meru-scan` в `dist/cli/`.

---

## P3 — точность dragon + сигнатуры + установка

### Устранены ложные срабатывания dragon `PatternEngine`
Раньше короткие сигнатуры (`68????????E8` = push imm32; call, `9C60` = pushfd;
pushad) давали «VMPROTECT_3 (0.85)» на любом крупном бинаре. Теперь:

- введена **специфичность** сигнатуры = число полностью фиксированных байт маски;
  вердикт может выставить только **специфичная** сигнатура (≥ 4 фикс. байт);
- короткие generic-фрагменты могут лишь **подтверждать** специфичный хит, но не
  задают вердикт сами; при наличии только generic-совпадений результат помечается
  `inconclusive`, а уверенность жёстко ограничена (≤ 0.30);
- добавлено поле `evidence` — какие именно паттерны сработали (прозрачность).

Проверка на реальных образцах: раньше все три → «VMPROTECT_3 0.85»; теперь →
`UNKNOWN, inconclusive, conf 0.30` (это шум, а не протектор).

Специфичные сигнатуры продолжают работать: маркер Oreans (Themida, 6 байт),
VMProtect-3 VM-enter context-save `9C 50..57 9C` (10 байт) → уверенный вердикт.

### Расширенный, структурный набор сигнатур
`static_triage` несёт реальные, надёжные признаки протекторов/пакеров/установщиков/
обфускаторов (секции + строки-маркеры): VMProtect, Themida/WinLicense, Enigma,
Obsidium, ASPack/ASProtect, MPRESS, Petite, NsPack, PECompact, UPX, NSIS, Inno,
InstallShield, Costura/Fody, ILMerge, ConfuserEx, .NET Reactor, Eazfuscator,
Dotfuscator, SmartAssembly, Babel, Agile.NET/CliSecure.

### One-click Windows-установка
`build.ps1` теперь собирает и раскладывает `meru-scan` (dist/cli). Полная сборка
всё так же: `build\meru.cmd install|rebuild`. **Динамическое исполнение
(process/ring-0/ring-1/WPF/agent) проверяется только на Windows-стенде** — на
Linux эти стадии мягко пропускаются.

---

## Верификация (эта VM)

- `cargo build --workspace --release` — OK
- `cargo test --workspace` — **121 тест** (было 106; +15 static_triage) — 0 падений
- `cargo clippy --workspace --all-targets` — 0 warnings
- `pytest tests/python` — 6 passed (+4 новых на specificity-гейт), 1 skip
- `ring_minus1` (x86_64-unknown-none, nightly) — билд OK
- `meru-scan` прогнан на MBTools-portable.exe, вложенном MBTools.exe, ZenZefi_Coding.exe

### Результаты прогона `meru-scan`

| Файл | kind | protection | container |
|---|---|---|---|
| MBTools-portable.exe | native PE | **Nullsoft NSIS (Installer) 97%** | Nsis |
| MBTools.exe (внутри) | managed .NET | **Costura.Fody (Bundler) 90%** + obfuscated .NET | — |
| ZenZefi_Coding.exe | managed .NET | **Costura.Fody 90%** + obfuscated .NET (.text энтропия 7.94) | — |

dragon на тех же файлах: `UNKNOWN / inconclusive / 0.30` (корректно — раньше был
ложный VMPROTECT_3 0.85).
