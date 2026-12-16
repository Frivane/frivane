# Инструменты сборки на 10 декабря 2026 года

Для этой ветки выбран набор Visual Studio 2022. Он установлен только внутри
тестовой Windows 11 ARM64 после согласия владельца с лицензиями Microsoft;
обе архитектуры собраны им без предупреждений.

| Инструмент | Версия | Назначение |
|---|---|---|
| Build Tools for Visual Studio 2022 | 17.14.46, сборка 17.14.37930.15 | MSBuild и компиляторы MSVC v143 для x64 и ARM64 |
| Windows SDK | 10.0.26100.6584 | Заголовки пользовательского режима, библиотеки, SignTool |
| Windows Driver Kit | 10.0.26100.6584 | Заголовки ядра, NDIS, библиотеки, InfVerif и Inf2Cat |
| Windows Driver Kit Build Tools | Компонент установленного VS 2022 | Интеграция WindowsKernelModeDriver10.0 с MSBuild |

Версия Build Tools сверена с [историей выпусков Microsoft](https://learn.microsoft.com/en-us/visualstudio/releases/2022/release-history).
Пара SDK/WDK 26100.6584 указана как поддерживаемая для VS 2022 в
[таблице WDK](https://learn.microsoft.com/en-us/windows-hardware/drivers/other-wdk-downloads).
Страница загрузки WDK ведёт на более новый SDK; пара 6584 берётся отдельной
ссылкой из этой таблицы. У всех трёх загрузчиков проверена подпись Microsoft.

Минимальный список явных компонентов установщика Build Tools:

- `Microsoft.VisualStudio.Workload.VCTools`, только обязательные зависимости;
- `Microsoft.VisualStudio.Component.VC.Tools.x86.x64`;
- `Microsoft.VisualStudio.Component.VC.Tools.ARM64`;
- `Component.Microsoft.Windows.DriverKit.BuildTools`.

MSBuild входит в обязательные зависимости нагрузки. Идентификаторы сверены
с [каталогом компонентов Build Tools](https://learn.microsoft.com/en-us/visualstudio/install/workload-component-id-vs-build-tools?view=vs-2022).
Не следует включать все рекомендуемые компоненты: CMake, ATL и MFC этому
C-минипорту не нужны. В проекте сейчас `Driver_SpectreMitigation=false`;
Spectre-библиотеки не входят в этот минимальный набор. Включение защиты
потребует отдельного добавления соответствующих библиотек обоих процессоров.

SDK и WDK ставятся отдельно. Каталог заголовков обычно называется
`10.0.26100.0`; последний номер каталога не доказывает версию установленного
обновления. Номера сборки SDK и WDK должны совпасть. ARM64-хост поддерживается
начиная с WDK 26100.1. Эти условия описаны в
[инструкции Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk).

Build Tools, SDK и WDK этого состава вместе заняли в госте около 6 ГБ диска.
Нужно дополнительно место под обе сборки и дамп ядра; сценарий отказывает,
если перед сборкой на C: меньше 15 ГиБ.

`InfVerif.dll` в WDK 26100 есть только для x64 и ARM64, поэтому
`build-driver.ps1` запускает 64-битный MSBuild. Каталог делает сам сценарий
после подписи `.sys`: встроенный в MSBuild шаг Inf2Cat отключён.

Перед сборкой исполнить:

```powershell
.\tests\Get-DriverToolchain.ps1 > C:\driver-toolchain.json
```

Сценарий ничего не устанавливает. Он проверяет VS 17.14, компоненты,
заголовки, обе NDIS-библиотеки, инструменты каталогов и подписи, сведения
установленных SDK/WDK и свободное место.

Rust-проба использует закреплённые `windows-sys 0.61.2`, `windows-link 0.2.1`
и существующий Rust toolchain проекта. Её проверяют и собирают отдельно
на разрешённом хосте; `Invoke-GuestAcceptance.ps1` принимает готовый EXE
через `-Probe`. Для линковки MSVC-цели нужны разрешённые Windows SDK/CRT
или сборка в подготовленном Windows-окружении. Одна проверка типов не
создаёт запускаемый EXE.
