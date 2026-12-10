; EZP — хуки NSIS-установщика (подключаются tauri-bundler'ом ДО определения
; MUI_ICON/MUI_WELCOMEFINISHPAGE_BITMAP и до MUI_PAGE_*, см. шаблон installer.nsi:
; {{installer_hooks}} идёт следом за !include MUI2.nsh).
; Всё, что можно переопределить через хуки (не ломая совместимость с tauri-bundler):

; Не дублировать иконку в шапке: картинка шапки занимает всю правую часть.
!define MUI_HEADERIMAGE_RIGHT

; Фон страниц в духе Adwaita light (если Modern UI define не знает — игнорирует
; без ошибки; остальные цвета/шрифты по-прежнему задаёт тема Windows).
!define MUI_BGCOLOR "F6F5F4"

; Текст/брендинг окон и кнопки тема Windows не перекрашивает — это предел NSIS.
