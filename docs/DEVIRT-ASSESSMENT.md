# Оценка снятия защиты/виртуализации (прогон через `--auto`)

Прогнаны защищённые приложения через единое ядро (`meru-dev_tools.CLI.exe --auto`),
выходы оценены нативным DIE + структурно. Эталон — присланный `MBLinkCluster_devirt.exe`
(полностью очищенный devirt-вывод).

## Сводка

| Бинарь | DIE до обработки | DIE после | Маршрут | Итог |
|--------|------------------|-----------|---------|------|
| `MBTools.exe` | `.NET Reactor(6.X)[Control Flow, Anti-tamper, Anti-ILDASM]` | `.NET Reactor` (голый маркер) | DIE upgrade → Reactor/NecroBit pipeline | `MBTools_Slayed.exe` |
| `ZenZefi_Coding.exe` | `.NET Reactor(6.X)[Control Flow, Anti-tamper, Anti-ILDASM]` | `.NET Reactor` (голый маркер) | DIE upgrade → Reactor/NecroBit pipeline | `ZenZefi_Slayed.exe` |
| `MBLinkCluster_devirt.exe` (эталон) | — | **протектор не определяется** | (devirt + полный clean) | чисто |

## Что снято (по логу пайплайна)

**MBTools.exe:** 25 методов раскручены (control flow), 452 уравнения разрешены, anti-tamper
removed, anti-debugger removed, нативный init/anti-tamper-стаб нейтрализован (1919 cctor
call-sites), 14 metadata-токенов деобфусцированы, **4013 вызовов к obfuscator-типам удалены**,
SuppressIldasm (Anti-ILDASM) removed, leftover stub-тип удалён, 5 orphaned-ресурсов NecroBit
удалены, символы переименованы (1225 generic-имён), 340 методов заинлайнены.

**ZenZefi:** 96 уравнений, anti-tamper/anti-debug removed, нативный стаб нейтрализован
(619 call-sites), 14 токенов, **1272 вызова к obfuscator-типам удалены**, Anti-ILDASM removed,
338 методов заинлайнены.

**Ключевой признак эффективности:** DIE-квалификаторы `[Control Flow, Anti-tamper,
Anti-ILDASM]` после обработки **исчезают** — то есть control-flow-флэттенинг, anti-tamper и
anti-ILDASM реально сняты. Остаётся только голый маркер `Protector: .NET Reactor` (сигнатура
загрузчика/характеристик PE), не активная защита.

## Остаточная виртуализация / ограничения (честно)

1. **NecroBit per-method декрипт не завершился на MBTools/ZenZefi** — стадии «decrypting
   methods / fixing proxied calls / decrypting resources» падают с
   `Non-negative number required (Parameter 'capacity')` после варнинга
   `Couldn't load assembly using reflection`. Это **статический** путь NETReactorSlayer:
   он рефлексией грузит сборку, чтобы вызвать дешифраторы методов; на этих целях рефлексия-
   загрузка не проходит, и тела методов остаются зашифрованными.
   - Это **не регрессия от интеграции DIE** — ошибки в Reactor-стадиях, не в детекторе.
   - **Правильный путь для NecroBit здесь — динамический JIT-дамп** (блок GUI
     «JIT NecroBit Decrypt» / «NecroBit Studio» → `vmtrace`/`jithook`), который выполняет
     бинарь и снимает уже расшифрованные JIT-ом тела. Именно так и получен чистый эталон
     `MBLinkCluster_devirt.exe` (devirt + dump), у которого DIE протектор не находит.

2. **`MBLinkCluster_devirt.exe`** (эталон): протектор не определяется — VM снята. Наш
   детектор показывает 1 остаточный «виртуализованный метод» — это, вероятно, ложное
   срабатывание эвристики VM-диспетчера на оставшемся switch-паттерне, а не активная VM
   (DIE и отсутствие VM-ресурса это подтверждают).

## Вывод

- Маршрутизация ядра работает: DIE поднимает вердикт из Unknown → `.NET Reactor` и уводит в
  правильный пайплайн.
- Статический `--auto` снимает структурную защиту (control flow, anti-tamper, anti-debug,
  anti-ILDASM, прокси-вызовы, мусорные типы/ресурсы, переименование, инлайнинг).
- Полное снятие NecroBit (расшифровка тел методов) на MBTools/ZenZefi требует динамического
  JIT-дамп-пути (NecroBit Studio), как и в эталоне; статическая рефлексия-расшифровка на этих
  целях не проходит — это известное ограничение перенесённого NETReactorSlayer, а не дефект
  интеграции.
