# StayPut

Standalone Rust `cdylib`-плагин (v1, headless) для `freaky-larp` / LarpCity:
сохранение и восстановление точной позиции и ориентации игрока/транспорта в JSON.

- Не зависит от `GotTwoApples` и `Menyoo DX12`.
- Не ставит DX12 Present hook (v1 не конфликтует с оверлеями и `vkd3d-proton`).
- Установка: положить `StayPut.dll` в `~/.local/share/larp/plugins/StayPut.dll`.
- Данные: `<папка_плагина>/StayPut/` (`config.json`, `quicksave.json`, `slots/slot_01.json`..`slot_10.json`, `StayPut.log`).

## Хоткеи по умолчанию

| Клавиша | Действие |
|---|---|
| `F5` | Quick Save в `quicksave.json` |
| `F4` | Quick Load из `quicksave.json` |
| `Shift+F5` | Переключение подробности лога (minimal/verbose) |

Хоткеи срабатывают по edge-trigger только когда окно игры на переднем плане.
Лог пишется в `<папка_плагина>/StayPut/StayPut.log`.

## Сборка

Windows (MSVC toolchain):

```powershell
cargo test
cargo build --release --target x86_64-pc-windows-msvc
```

macOS/Linux (кросс-компиляция MSVC через `cargo-xwin`):

```bash
cargo test
cargo xwin build --release --target x86_64-pc-windows-msvc
```

Готовый файл: `target/x86_64-pc-windows-msvc/release/StayPut.dll`.
