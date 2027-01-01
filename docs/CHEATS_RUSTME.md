# Читы под RASTMI / RustMe: исследование для детекта

> Цель документа — **обнаружение**, а не использование. Прямые ссылки на
> скачивание читов намеренно не приводятся. Источники перечислены в конце.

## 1. Контекст

RustMe (РАСТМИ) — перенос Rust в Minecraft средствами плагинов, игра только
через официальный лаунчер (Windows 10/11 x64). У проекта есть собственный
клиентский античит «Астрея» и серверный «Осирис», плюс бан по HWID.
Поэтому читы эволюционировали в три эпохи — след каждого типа на ПК разный.

По правилам проекта (п. 3.1) запрещены не только чит-клиенты, но и:
спуферы HWID/IP, макросы, ресурспаки с преимуществом (нет рук, прозрачная
вода и т.п.). Наказуемы хранение и использование; удаление чита наказуемо,
только если файл удалён не более чем за 30 дней до проверки. Чистка ПК
перед проверкой (`.minecraft`, корзина, загрузки, prefetch, shellbag,
recent) — отдельное жёсткое нарушение.

## 2. Семейства читов

### Эпоха 1. Обычный клиент / Forge 1.12.2 (2023–2024, «лики» приватных читов)

| Клиент | Что умеет | Следы на ПК |
|---|---|---|
| **Meriada Beta** | Aimbot, ESP (позиция/HP/броня), Wallhack, CameraClip, NoFall, ItemESP, MobESP | Папка `Meriada` в корне диска C, версия `1.12.2` в versions, архив `Meriada_beta_leak_full.zip`, JVM-аргумент `-noverify` в профиле лаунчера |
| **Shaiba** | Форк/кряк Meriada | Имя shaiba в JAR/папках/архивах |
| **Hex Client** | HvHHelper, CameraClip, NoSlowDown, Wallhack, ESP, Antibot, Aimbot | JAR в папке `mods` обычного клиента |
| **Nemezida (Crack)** | Стандартный набор PvP-чита (обычный клиент, не лаунчер) | JAR/папки с именем Nemezida |
| **LegendLine, BigPack** | Бесплатные сборки для обычного клиента | Имена файлов; ⚠️ BigPack в обсуждениях подозревали в стиллерах — **не запускать найденные образцы** |

### Эпоха 2. Лаунчер RustMe — DLL-инжекторы (2023–2026)

Лаунчер запрещает лишние моды, поэтому софт инжектится DLL'кой в уже
запущенную игру (часто через OGL-хуки, чтобы не цепляться за проверки):

| Софт | Что известно | Следы на ПК |
|---|---|---|
| **Blasted** | Платная подписка именно под лаунчер RustMe (2023) | Loader/DLL с именем Blasted, папки подписки |
| **Akcel (Akcel RML)** | Loader.exe от администратора + DLL; OGL-хуки; в форках вырезан Timer (рассинхрон/детекты), переделан Aim | `Loader.exe` + соседняя `.dll`, имя Akcel в папке/архиве, следы запуска |
| **Aethelis** | Форк Akcel с другим инжектом; GUI на Right Shift: Combat / Visuals / Movement & Misc / HUD & Themes / Configs | Папка Aethelis, пара Loader.exe+.dll |
| **Lonsdal, Free Casual и др. RML-сборки** | Бесплатные external/loader-читы под RustMe Launcher (2026) | Имена в папках/Downloads, Loader+DLL |
| **Старые «ВХ на лаунчере» DLL** | ESP одним инжектом | `.dll` с именами вида *esp*/*wallhack*/*rustme* в Downloads/Desktop, инжекторы в истории |

### Эпоха 3. Современный Fabric (2026)

| Клиент | Что умеет | Следы на ПК |
|---|---|---|
| **JNI XZ Client** (Fabric) | AimAssist, TriggerBot, NameTags, NoOverlay/NoRender, AutoSprint, FullBright, HUD/темы | JAR/DLL клиента; инжект через Extreme Injector или Process Hacker — следы этих инструментов |

### Сопутствующий софт (важен для скоринга)

- **Спуферы HWID**: Nemezida Spoofer и аналоги (меняют серийники/инфо о ПК,
  запускаются **до** лаунчера, чтобы обойти бан по железу). Отдельные
  утилиты вида HardDiskSerialNumberChanger.
- **Инжекторы**: Extreme Injector; Process Hacker (сам по себе легитимный
  админ-инструмент — вес низкий, контекст важен).
- **Макросы/автокликеры**: по правилам запрещены; но G Hub / Synapse и
  подобное ставят легитимные игроки — только контекст-флаг.
- **Resourcepacks с преимуществом**: прозрачная вода, отсутствие рук и т.п.
  Автоматически не детектится надёжно — перечисляем паки в отчёт для глаз стаффа.

## 3. Матрица функций (что искать в именах файлов/конфигов)

- **Combat:** aimbot, aimassist, triggerbot, noslowdown, antibot, hvh
- **Visuals:** esp, wallhack, itemesp, mobesp, nametags, fullbright, norender, chams
- **Movement:** cameraclip, nofall, timer (чит-модуль), autosprint, speed, fly
- **Misc:** spoofer, hwid, macro, autoclicker, injector, loader

⚠️ Одиночные слова вида `esp`/`timer` в случайных файлах — частые ложные
позитивы. Поэтому в сигнатурах вес даётся связке «имя чита + тип файла»
или известной паре Loader+DLL, а generic-имена — низкий вес.

## 4. Аналоги на рынке скриншара

- **RustCheatCheck (RCC)** — существующая система проверки ПК для
  Rust-проектов: проверка файлов, макрос-чек, поиск доп. программ,
  база проверенных игроков, отчёт модератору, веб-панель для стаффа.
  Prover делает то же ядро локально и открыто: сигнатуры лежат в репозитории
  в виде JSON и обновляются без перевыпуска программы.
- У самого RustMe — «Астрея» (клиентский контроль + HWID) и «Осирис»
  (серверные проверки). Prover не заменяет их и не аффилирован с RustMe:
  это ручной инструмент стаффа для добровольных проверок, в т.ч. на
  клон-проектах без доступа к серверу.

## 5. Источники (исследование, без ссылок на скачивание)

- Правила RustMe, п. 3.1 — запреты, проверка, чистка ПК, правило 30 дней: https://rustme.net/help/rules
- Описание Meriada Beta для RustME (функции): https://magame.ru/meriada-klient-na-rastmi-mainkraft-besplatno-2024.html
- Описание Meriada Beta (CRACK), упоминание Shaiba/Hex: https://ezyhack.ru/load/chity_dlja_minecraft/chit-meriada-beta-crack-na-minecraft-rustme/4-1-0-3128
- Описание Hex Client (JAR в mods, функции): https://ezyhack.ru/load/chity_dlja_minecraft/hex-client/4-1-0-3127
- Обсуждение читов RustMe: Blasted под лаунчер, Nemezida/LegendLine/BigPack для обычного клиента, DLL-ВХ и HWID-баны: https://yougame.biz/threads/296772/
- Обсуждение Akcel (Loader.exe, OGL-хуки, вырезанный Timer): https://yougame.biz/threads/381008/
- Описание Aethelis (форк Akcel, категории, Loader+DLL): https://mastermods.ru/chit-aethelis-dlja-rustme-minecraft/
- Описание JNI XZ Client Fabric для RustMe (Extreme Injector/Process Hacker): https://mastermods.ru/chit-jni-xz-client-dlja-rustme-fabric-26-1-2/
- Nemezida Spoofer (запуск до лаунчера, подмена HWID): https://nemezida.cc/spoofer
- «Астрея» и лаунчер RustMe: https://hackmd.io/@8zolNx22R3-Ahh4YkzxbgQ/rkgKj4Cvs
- RustCheatCheck (функции системы проверки): https://wiki.skyplugins.ru/documentations/server-owners/service/rcc.html
