//! Native Windows front-end for CrissCrossFS.
//!
//! Implemented directly on Win32 (User32 + Comctl32) through the `windows`
//! crate: no cross-platform toolkit is involved.  The window lists the XFS
//! volumes found on the machine (plus image files picked by the user), lets the
//! user pick a free drive letter and mount/unmount, and keeps running in the
//! notification area when the window is closed.

// Win32 common-control structures are populated field-by-field before FFI calls.
#![allow(clippy::field_reassign_with_default)]

mod autostart;
mod dialogs;
mod icon;
mod settings;

use std::{ffi::c_void, mem::size_of, thread};

use windows::{
    core::{w, PCWSTR, PWSTR},
    Win32::{
        Foundation::{
            GetLastError,
            COLORREF,
            ERROR_ALREADY_EXISTS,
            HANDLE,
            HINSTANCE,
            HWND,
            LPARAM,
            LRESULT,
            POINT,
            WPARAM,
        },
        Graphics::Gdi::{
            CreateFontW,
            CreateSolidBrush,
            DeleteObject,
            CLEARTYPE_QUALITY,
            DEFAULT_CHARSET,
            DEFAULT_PITCH,
            FW_NORMAL,
            HBRUSH,
            HFONT,
        },
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemInformation::GetLocalTime,
            SystemServices::SS_ICON,
            Threading::CreateMutexW,
        },
        UI::{
            Controls::{
                InitCommonControlsEx,
                BST_CHECKED,
                EM_SCROLLCARET,
                EM_SETSEL,
                ICC_LISTVIEW_CLASSES,
                INITCOMMONCONTROLSEX,
                LVCFMT_LEFT,
                LVCF_FMT,
                LVCF_TEXT,
                LVCF_WIDTH,
                LVCOLUMNW,
                LVIF_TEXT,
                LVITEMW,
                LVM_DELETEALLITEMS,
                LVM_INSERTCOLUMNW,
                LVM_INSERTITEMW,
                LVM_SETEXTENDEDLISTVIEWSTYLE,
                LVM_SETITEMTEXTW,
                LVN_ITEMCHANGED,
                LVS_EX_FULLROWSELECT,
                LVS_REPORT,
                LVS_SINGLESEL,
                NMHDR,
                NM_DBLCLK,
                WC_LISTVIEWW,
            },
            HiDpi::{
                GetDpiForSystem,
                GetDpiForWindow,
                SetProcessDpiAwarenessContext,
                DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
            },
            Input::KeyboardAndMouse::{EnableWindow, SetFocus},
            Shell::{
                ShellExecuteW,
                Shell_NotifyIconW,
                NIF_ICON,
                NIF_MESSAGE,
                NIF_TIP,
                NIM_ADD,
                NIM_DELETE,
                NOTIFYICONDATAW,
            },
            WindowsAndMessaging::{
                AppendMenuW,
                CreateMenu,
                CreatePopupMenu,
                CreateWindowExW,
                DefWindowProcW,
                DestroyIcon,
                DestroyMenu,
                DestroyWindow,
                DispatchMessageW,
                FindWindowW,
                GetClientRect,
                GetCursorPos,
                GetMessageW,
                GetWindowLongPtrW,
                LoadCursorW,
                MessageBoxW,
                MoveWindow,
                PostMessageW,
                PostQuitMessage,
                RegisterClassW,
                SendMessageW,
                SetForegroundWindow,
                SetWindowLongPtrW,
                SetWindowTextW,
                ShowWindow,
                TrackPopupMenu,
                TranslateMessage,
                BM_SETCHECK,
                BS_AUTOCHECKBOX,
                CBS_DROPDOWNLIST,
                CB_ADDSTRING,
                CB_FINDSTRINGEXACT,
                CB_GETCURSEL,
                CB_GETLBTEXT,
                CB_RESETCONTENT,
                CB_SETCURSEL,
                CS_HREDRAW,
                CS_VREDRAW,
                CW_USEDEFAULT,
                ES_AUTOVSCROLL,
                ES_MULTILINE,
                ES_READONLY,
                GWLP_USERDATA,
                HICON,
                HMENU,
                IDC_ARROW,
                MB_ICONERROR,
                MB_ICONINFORMATION,
                MB_OK,
                MF_POPUP,
                MF_SEPARATOR,
                MF_STRING,
                SIZE_MINIMIZED,
                STM_SETICON,
                SW_HIDE,
                SW_SHOW,
                SW_SHOWNORMAL,
                TPM_BOTTOMALIGN,
                TPM_LEFTALIGN,
                TPM_RIGHTBUTTON,
                WINDOW_EX_STYLE,
                WINDOW_STYLE,
                WM_APP,
                WM_CLOSE,
                WM_COMMAND,
                WM_CONTEXTMENU,
                WM_DESTROY,
                WM_LBUTTONDBLCLK,
                WM_NOTIFY,
                WM_NULL,
                WM_RBUTTONUP,
                WM_SETFONT,
                WM_SIZE,
                WNDCLASSW,
                WS_BORDER,
                WS_CHILD,
                WS_OVERLAPPEDWINDOW,
                WS_TABSTOP,
                WS_VISIBLE,
                WS_VSCROLL,
            },
        },
    },
};

use crate::{
    disk::XfsDiskInfo,
    error::Result,
    factory,
    mount::{MountOptions, MountSource},
    source::{open_source, source_key},
    winfsp_mount::{self, MountHandle},
};

const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_SCAN_DONE: u32 = WM_APP + 2;
const TRAY_ICON_ID: u32 = 1;

const IDC_HINT: i32 = 1001;
const IDC_LIST: i32 = 1002;
const IDC_LABEL: i32 = 1003;
const IDC_DRIVE: i32 = 1004;
const IDC_RW: i32 = 1005;
const IDC_MOUNT: i32 = 1006;
const IDC_UNMOUNT: i32 = 1007;
const IDC_OPEN: i32 = 1008;
const IDC_RESCAN: i32 = 1009;
const IDC_BROWSE: i32 = 1010;
const IDC_STATUS: i32 = 1011;
const IDC_WARN: i32 = 1012;
const IDC_LOGS: i32 = 1013;
const IDC_CI: i32 = 1014;
const IDC_DETAILS: i32 = 1015;
const IDC_AUTOSTART: i32 = 1016;
const IDC_SAVE_LOGS: i32 = 1017;
const IDC_LOG_EDIT: i32 = 2001;

/// Number of log lines kept in memory (and shown by the log window).
const MAX_LOG_ENTRIES: usize = 500;

const IDM_SHOW: usize = 4001;
const IDM_UNMOUNT_ALL: usize = 4002;
const IDM_EXIT: usize = 4003;
const IDM_SETTINGS: usize = 4004;
const IDM_FILE_HISTORY: usize = 4005;
const IDM_FILE_CONFIG: usize = 4006;
const IDM_HELP_ABOUT: usize = 4007;

/// Launch the GUI.  Blocks until the last window is destroyed.
pub fn run(debug: bool) -> Result<()> {
    unsafe { run_inner(debug) }.map_err(|e| crate::XfsWinfspError::WinFspError(e.to_string()))
}

/// Report a fatal startup error.  Used by the windowless binary, which has no
/// console to print to.
pub fn report_fatal(message: &str) {
    unsafe {
        let text = wide(message);
        let caption = wide("CrissCrossFS");
        MessageBoxW(
            HWND(std::ptr::null_mut()),
            PCWSTR(text.as_ptr()),
            PCWSTR(caption.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

unsafe fn run_inner(debug: bool) -> windows::core::Result<()> {
    let init = INITCOMMONCONTROLSEX {
        dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_LISTVIEW_CLASSES,
    };
    let _ = InitCommonControlsEx(&init);

    // One GUI per session: two instances would show two tray icons and could
    // mount the same image twice. A second launch just reveals the first.
    let _instance = match CreateMutexW(None, true, w!("Local\\CrissCrossFS-GUI")) {
        Ok(mutex) => {
            if GetLastError() == ERROR_ALREADY_EXISTS {
                if let Ok(existing) = FindWindowW(w!("XfsMountMainWindow"), PCWSTR::null()) {
                    if !existing.0.is_null() {
                        let _ = ShowWindow(existing, SW_SHOW);
                        let _ = SetForegroundWindow(existing);
                    }
                }
                return Ok(());
            }
            mutex
        }
        Err(_) => HANDLE::default(),
    };

    // Own the scaling ourselves: the layout below multiplies every metric by
    // the window DPI instead of relying on bitmap stretching.
    let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    let system_dpi = GetDpiForSystem().max(96) as i32;

    let module = GetModuleHandleW(None)?;
    let hinstance = HINSTANCE(module.0);
    let icon = icon::app_icon();
    let bg_brush = CreateSolidBrush(COLORREF(0x00F0_F0F0));

    let class_name = w!("XfsMountMainWindow");
    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(wndproc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: icon,
        hCursor: LoadCursorW(None, IDC_ARROW)?,
        hbrBackground: bg_brush,
        lpszMenuName: PCWSTR::null(),
        lpszClassName: class_name,
    };
    if RegisterClassW(&wc) == 0 {
        return Err(windows::core::Error::from_win32());
    }

    let log_class_name = w!("XfsMountLogWindow");
    let log_wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(log_wndproc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: icon,
        hCursor: LoadCursorW(None, IDC_ARROW)?,
        hbrBackground: bg_brush,
        lpszMenuName: PCWSTR::null(),
        lpszClassName: log_class_name,
    };
    if RegisterClassW(&log_wc) == 0 {
        return Err(windows::core::Error::from_win32());
    }

    let menu = build_menu()?;
    let hwnd = CreateWindowExW(
        WINDOW_EX_STYLE(0),
        class_name,
        w!("CrissCrossFS"),
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        820 * system_dpi / 96,
        560 * system_dpi / 96,
        HWND(std::ptr::null_mut()),
        menu,
        hinstance,
        None,
    )?;

    let settings = match settings::Settings::config_path() {
        Some(path) => settings::Settings::load_from(&path),
        None => settings::Settings::default(),
    };
    let app = Box::new(App::new(hwnd, hinstance, icon, bg_brush, debug, settings));
    let app_ptr = Box::into_raw(app);
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);

    let app = &mut *app_ptr;
    app.build_children()?;
    app.install_tray();
    app.log_entry(LogLevel::Info, "CrissCrossFS GUI started.");
    app.layout();
    app.restore_recent_images();
    app.start_scan();

    let _ = ShowWindow(hwnd, SW_SHOW);
    let _ = SetFocus(hwnd);

    let mut msg = windows::Win32::UI::WindowsAndMessaging::MSG::default();
    while GetMessageW(&mut msg, HWND(std::ptr::null_mut()), 0, 0).as_bool() {
        let _ = TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    // The window procedure posted WM_QUIT from WM_DESTROY; reclaim the state.
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
    drop(Box::from_raw(app_ptr));

    Ok(())
}

/// Menu bar: File (mount history, configuration, exit) and Help (about).
unsafe fn build_menu() -> windows::core::Result<HMENU> {
    let file = CreatePopupMenu()?;
    let _ = AppendMenuW(file, MF_STRING, IDM_FILE_HISTORY, w!("Mount history..."));
    let _ = AppendMenuW(file, MF_STRING, IDM_FILE_CONFIG, w!("Configuration"));
    let _ = AppendMenuW(file, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(file, MF_STRING, IDM_EXIT, w!("Exit"));

    let help = CreatePopupMenu()?;
    let _ = AppendMenuW(help, MF_STRING, IDM_HELP_ABOUT, w!("About CrissCrossFS"));

    let menu = CreateMenu()?;
    let _ = AppendMenuW(menu, MF_POPUP, file.0 as usize, w!("File"));
    let _ = AppendMenuW(menu, MF_POPUP, help.0 as usize, w!("Help"));
    Ok(menu)
}

unsafe fn create_ui_font(dpi: i32) -> HFONT {
    CreateFontW(
        -13 * dpi / 96,
        0,
        0,
        0,
        FW_NORMAL.0 as i32,
        0,
        0,
        0,
        DEFAULT_CHARSET.0 as u32,
        0,
        0,
        CLEARTYPE_QUALITY.0 as u32,
        DEFAULT_PITCH.0 as u32,
        w!("Segoe UI"),
    )
}

struct ActiveMount {
    key: String,
    mount_point: String,
    handle: Option<MountHandle>,
    /// The volume was not cleanly unmounted when it was opened.
    unclean: bool,
}

/// One row of the volume list.
#[derive(Clone)]
struct Entry {
    source: MountSource,
    detail: String,
    label: String,
    size: u64,
    /// Multi-line summary shown in the details pane.
    details: String,
}

/// Severity of a line in the GUI activity log.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO ",
            Self::Warn => "WARN ",
            Self::Error => "ERROR",
        }
    }
}

/// One line in the GUI activity log, shown by the log window.
struct LogEntry {
    time: String,
    level: LogLevel,
    message: String,
}

struct App {
    hwnd: HWND,
    hinstance: HINSTANCE,
    icon: HICON,
    font: HFONT,
    bg_brush: HBRUSH,
    debug: bool,

    hint: HWND,
    list: HWND,
    label: HWND,
    combo: HWND,
    rw_check: HWND,
    ci_check: HWND,
    details: HWND,
    autostart_check: HWND,
    btn_mount: HWND,
    btn_unmount: HWND,
    btn_open: HWND,
    btn_rescan: HWND,
    btn_browse: HWND,
    btn_logs: HWND,
    btn_save_logs: HWND,
    status: HWND,
    warn_icon: HWND,

    entries: Vec<Entry>,
    mounts: Vec<ActiveMount>,
    scanning: bool,
    tray_added: bool,
    /// Persistent user preferences (mount mode, lookup options, images).
    settings: settings::Settings,
    /// Whether the Run-key autostart entry is currently present.
    autostart: bool,
    exiting: bool,

    /// Message behind the warning icon, if the last action needs attention.
    warning: Option<String>,
    /// GUI activity log shown by the log window.
    log: Vec<LogEntry>,
    log_window: HWND,
    log_edit: HWND,
}

impl App {
    fn new(
        hwnd: HWND,
        hinstance: HINSTANCE,
        icon: HICON,
        bg_brush: HBRUSH,
        debug: bool,
        settings: settings::Settings,
    ) -> Self {
        Self {
            hwnd,
            hinstance,
            icon,
            font: HFONT::default(),
            bg_brush,
            debug,
            hint: HWND::default(),
            list: HWND::default(),
            label: HWND::default(),
            combo: HWND::default(),
            rw_check: HWND::default(),
            ci_check: HWND::default(),
            details: HWND::default(),
            autostart_check: HWND::default(),
            btn_mount: HWND::default(),
            btn_unmount: HWND::default(),
            btn_open: HWND::default(),
            btn_rescan: HWND::default(),
            btn_browse: HWND::default(),
            btn_logs: HWND::default(),
            btn_save_logs: HWND::default(),
            status: HWND::default(),
            warn_icon: HWND::default(),
            entries: Vec::new(),
            mounts: Vec::new(),
            scanning: false,
            tray_added: false,
            settings,
            autostart: autostart::is_enabled(),
            exiting: false,
            warning: None,
            log: Vec::new(),
            log_window: HWND::default(),
            log_edit: HWND::default(),
        }
    }

    // ---------------------------------------------------------------- layout

    unsafe fn build_children(&mut self) -> windows::core::Result<()> {
        let dpi = self.dpi();
        self.font = create_ui_font(dpi);
        let scale = |value: i32| value * dpi / 96;

        self.hint = self.make_child(
            w!("STATIC"),
            w!(
                "Detected XFS volumes. Select one to see its details, pick a free drive letter, \
                 then Mount. Closing this window keeps CrissCrossFS in the notification area."
            ),
            base(0),
            IDC_HINT,
        )?;

        self.list = self.make_child(
            WC_LISTVIEWW,
            PCWSTR::null(),
            base(LVS_REPORT | LVS_SINGLESEL) | WS_BORDER | WS_TABSTOP,
            IDC_LIST,
        )?;

        for (index, (title, width)) in [
            ("Source", 300),
            ("Label", 140),
            ("Size", 90),
            ("Status", 180),
        ]
        .iter()
        .enumerate()
        {
            let mut text = wide(title);
            let mut column = LVCOLUMNW::default();
            column.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
            column.fmt = LVCFMT_LEFT;
            column.cx = scale(*width);
            column.pszText = PWSTR(text.as_mut_ptr());
            SendMessageW(
                self.list,
                LVM_INSERTCOLUMNW,
                WPARAM(index),
                LPARAM(&column as *const _ as isize),
            );
        }
        SendMessageW(
            self.list,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            WPARAM(LVS_EX_FULLROWSELECT as usize),
            LPARAM(LVS_EX_FULLROWSELECT as isize),
        );

        self.label = self.make_child(w!("STATIC"), w!("Mount point:"), base(0), IDC_LABEL)?;
        self.combo = self.make_child(
            w!("COMBOBOX"),
            PCWSTR::null(),
            base(CBS_DROPDOWNLIST as u32) | WS_VSCROLL | WS_TABSTOP,
            IDC_DRIVE,
        )?;
        self.rw_check = self.make_child(
            w!("BUTTON"),
            w!("Read-write (image files)"),
            base(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
            IDC_RW,
        )?;
        self.ci_check = self.make_child(
            w!("BUTTON"),
            w!("Case-insensitive lookup"),
            base(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
            IDC_CI,
        )?;
        self.details = self.make_child(
            w!("EDIT"),
            w!("Select a volume to see its details."),
            base(ES_MULTILINE as u32 | ES_READONLY as u32) | WS_BORDER,
            IDC_DETAILS,
        )?;
        self.autostart_check = self.make_child(
            w!("BUTTON"),
            w!("Start with Windows"),
            base(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
            IDC_AUTOSTART,
        )?;
        for (control, checked) in [
            (self.rw_check, self.settings.read_write),
            (self.ci_check, self.settings.case_insensitive),
            (self.autostart_check, self.autostart),
        ] {
            if checked {
                SendMessageW(
                    control,
                    BM_SETCHECK,
                    WPARAM(BST_CHECKED.0 as usize),
                    LPARAM(0),
                );
            }
        }

        self.btn_mount = self.make_button(w!("Mount"), IDC_MOUNT)?;
        self.btn_unmount = self.make_button(w!("Unmount"), IDC_UNMOUNT)?;
        self.btn_open = self.make_button(w!("Open in Explorer"), IDC_OPEN)?;
        self.btn_rescan = self.make_button(w!("Rescan"), IDC_RESCAN)?;
        self.btn_browse = self.make_button(w!("Mount image..."), IDC_BROWSE)?;
        self.btn_logs = self.make_button(w!("Logs"), IDC_LOGS)?;
        self.btn_save_logs = self.make_button(w!("Save logs..."), IDC_SAVE_LOGS)?;

        self.warn_icon =
            self.make_child(w!("STATIC"), PCWSTR::null(), base(SS_ICON.0), IDC_WARN)?;
        SendMessageW(
            self.warn_icon,
            STM_SETICON,
            WPARAM(icon::warning_icon().0 as usize),
            LPARAM(0),
        );
        let _ = ShowWindow(self.warn_icon, SW_HIDE);

        self.status = self.make_child(w!("STATIC"), w!("Ready."), base(0), IDC_STATUS)?;

        Ok(())
    }

    unsafe fn make_child(
        &self,
        class: PCWSTR,
        text: PCWSTR,
        style: WINDOW_STYLE,
        id: i32,
    ) -> windows::core::Result<HWND> {
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            text,
            WS_CHILD | WS_VISIBLE | style,
            0,
            0,
            10,
            10,
            self.hwnd,
            windows::Win32::UI::WindowsAndMessaging::HMENU(id as isize as *mut c_void),
            self.hinstance,
            None,
        )?;
        SendMessageW(hwnd, WM_SETFONT, WPARAM(self.font.0 as usize), LPARAM(1));
        Ok(hwnd)
    }

    unsafe fn make_button(&self, text: PCWSTR, id: i32) -> windows::core::Result<HWND> {
        self.make_child(w!("BUTTON"), text, WS_TABSTOP, id)
    }

    unsafe fn layout(&self) {
        let mut rect = windows::Win32::Foundation::RECT::default();
        if GetClientRect(self.hwnd, &mut rect).is_err() {
            return;
        }
        let dpi = self.dpi();
        let scale = |value: i32| value * dpi / 96;

        let width = rect.right.max(scale(420));
        let height = rect.bottom.max(scale(360));

        let margin = scale(12);
        let content = width - margin * 2;

        move_to(self.hint, margin, scale(8), content, scale(32));
        move_to(
            self.list,
            margin,
            scale(44),
            content,
            height - scale(44) - scale(156) - scale(96),
        );
        move_to(
            self.details,
            margin,
            height - scale(156) - scale(88),
            content,
            scale(80),
        );

        let row_y = height - scale(144);
        move_to(self.label, margin, row_y, scale(90), scale(18));
        move_to(self.combo, margin, row_y + scale(20), scale(90), scale(200));
        move_to(
            self.rw_check,
            margin + scale(104),
            row_y + scale(22),
            scale(210),
            scale(22),
        );
        move_to(
            self.ci_check,
            margin + scale(320),
            row_y + scale(22),
            scale(200),
            scale(22),
        );
        move_to(
            self.autostart_check,
            margin + scale(530),
            row_y + scale(22),
            scale(200),
            scale(22),
        );

        let button_y = height - scale(96);
        move_to(self.btn_mount, margin, button_y, scale(110), scale(30));
        move_to(
            self.btn_unmount,
            margin + scale(118),
            button_y,
            scale(110),
            scale(30),
        );
        move_to(
            self.btn_open,
            margin + scale(236),
            button_y,
            scale(130),
            scale(30),
        );
        move_to(
            self.btn_rescan,
            margin + scale(374),
            button_y,
            scale(90),
            scale(30),
        );
        move_to(
            self.btn_browse,
            margin + scale(472),
            button_y,
            scale(130),
            scale(30),
        );
        move_to(
            self.btn_logs,
            margin + scale(610),
            button_y,
            scale(80),
            scale(30),
        );
        move_to(
            self.btn_save_logs,
            margin + scale(698),
            button_y,
            scale(96),
            scale(30),
        );

        move_to(
            self.warn_icon,
            margin,
            height - scale(54),
            scale(16),
            scale(16),
        );
        move_to(
            self.status,
            margin + scale(24),
            height - scale(52),
            content - scale(24),
            scale(40),
        );
    }

    // ----------------------------------------------------------------- state

    fn dpi(&self) -> i32 {
        unsafe { GetDpiForWindow(self.hwnd).max(96) as i32 }
    }

    unsafe fn set_status(&self, text: &str) {
        let wide_text = wide(text);
        let _ = SetWindowTextW(self.status, PCWSTR(wide_text.as_ptr()));
    }

    unsafe fn show_error(&self, title: &str, message: &str) {
        let text = wide(message);
        let caption = wide(title);
        MessageBoxW(
            self.hwnd,
            PCWSTR(text.as_ptr()),
            PCWSTR(caption.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }

    // ------------------------------------------------------------------- log

    fn timestamp() -> String {
        let time = unsafe { GetLocalTime() };
        format!("{:02}:{:02}:{:02}", time.wHour, time.wMinute, time.wSecond)
    }

    /// Append one line to the GUI activity log.
    fn log_entry(&mut self, level: LogLevel, message: impl Into<String>) {
        if self.log.len() >= MAX_LOG_ENTRIES {
            self.log.remove(0);
        }
        self.log.push(LogEntry {
            time: Self::timestamp(),
            level,
            message: message.into(),
        });
        unsafe { self.refresh_log_view() };
    }

    /// Record a warning and light the warning icon next to the status line.
    fn warn_user(&mut self, message: impl Into<String>) {
        let message = message.into();
        self.log_entry(LogLevel::Warn, message.clone());
        self.set_warning(message);
    }

    /// Light the warning icon without adding a log line (the caller already
    /// logged the details at its own severity).
    fn set_warning(&mut self, message: impl Into<String>) {
        self.warning = Some(message.into());
        self.update_warning_icon();
    }

    fn clear_warning(&mut self) {
        self.warning = None;
        self.update_warning_icon();
    }

    fn update_warning_icon(&self) {
        unsafe {
            let command = if self.warning.is_some() {
                SW_SHOW
            } else {
                SW_HIDE
            };
            let _ = ShowWindow(self.warn_icon, command);
        }
    }

    /// Create the log window on first use; returns `false` if Win32 refuses.
    unsafe fn ensure_log_window(&mut self) -> bool {
        if !self.log_window.0.is_null() {
            return true;
        }
        let dpi = self.dpi();
        let Ok(window) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("XfsMountLogWindow"),
            w!("CrissCrossFS logs"),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            700 * dpi / 96,
            420 * dpi / 96,
            HWND(std::ptr::null_mut()),
            windows::Win32::UI::WindowsAndMessaging::HMENU(std::ptr::null_mut()),
            self.hinstance,
            None,
        ) else {
            return false;
        };
        let app_ptr: *mut App = self;
        SetWindowLongPtrW(window, GWLP_USERDATA, app_ptr as isize);

        let edit_style = WINDOW_STYLE(
            WS_CHILD.0
                | WS_VISIBLE.0
                | WS_BORDER.0
                | WS_VSCROLL.0
                | WS_TABSTOP.0
                | ES_MULTILINE as u32
                | ES_READONLY as u32
                | ES_AUTOVSCROLL as u32,
        );
        let Ok(edit) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("EDIT"),
            w!(""),
            edit_style,
            0,
            0,
            10,
            10,
            window,
            windows::Win32::UI::WindowsAndMessaging::HMENU(IDC_LOG_EDIT as isize as *mut c_void),
            self.hinstance,
            None,
        ) else {
            let _ = DestroyWindow(window);
            return false;
        };
        SendMessageW(edit, WM_SETFONT, WPARAM(self.font.0 as usize), LPARAM(1));

        self.log_window = window;
        self.log_edit = edit;
        self.layout_log_window();
        let _ = ShowWindow(window, SW_SHOW);
        let _ = SetForegroundWindow(window);
        true
    }

    unsafe fn layout_log_window(&self) {
        if self.log_window.0.is_null() || self.log_edit.0.is_null() {
            return;
        }
        let mut rect = windows::Win32::Foundation::RECT::default();
        if GetClientRect(self.log_window, &mut rect).is_err() {
            return;
        }
        if rect.right <= 0 || rect.bottom <= 0 {
            return;
        }
        let margin = 8 * self.dpi() / 96;
        move_to(
            self.log_edit,
            margin,
            margin,
            rect.right - margin * 2,
            rect.bottom - margin * 2,
        );
    }

    /// Replace the log text and scroll to the newest line.
    unsafe fn refresh_log_view(&self) {
        if self.log_edit.0.is_null() {
            return;
        }
        let wide_text = wide(&format_log(&self.log));
        let _ = SetWindowTextW(self.log_edit, PCWSTR(wide_text.as_ptr()));
        let end = wide_text.len().saturating_sub(1);
        SendMessageW(self.log_edit, EM_SETSEL, WPARAM(end), LPARAM(end as isize));
        SendMessageW(self.log_edit, EM_SCROLLCARET, WPARAM(0), LPARAM(0));
    }

    /// Export the in-memory activity log through the common Save dialog.
    unsafe fn save_logs(&mut self) {
        let Some(path) = dialogs::save_log_file(self.hwnd, "crisscrossfs.log") else {
            return;
        };
        let text = format_log(&self.log);
        match std::fs::write(&path, text) {
            Ok(()) => {
                self.log_entry(
                    LogLevel::Info,
                    format!("Activity log saved to {}.", path.display()),
                );
                self.set_status("Activity log saved.");
            }
            Err(error) => {
                self.log_entry(
                    LogLevel::Error,
                    format!("Could not save the activity log: {error}"),
                );
                self.set_status("Could not save the activity log.");
            }
        }
    }

    unsafe fn show_logs(&mut self) {
        if self.log_window.0.is_null() {
            if !self.ensure_log_window() {
                self.set_status("Could not open the log window.");
                return;
            }
        } else {
            let _ = ShowWindow(self.log_window, SW_SHOW);
            let _ = SetForegroundWindow(self.log_window);
        }
        self.refresh_log_view();
    }

    unsafe fn selected_index(&self) -> Option<usize> {
        let index = SendMessageW(
            self.list,
            windows::Win32::UI::Controls::LVM_GETNEXTITEM,
            WPARAM(usize::MAX),
            LPARAM(2), // LVNI_SELECTED
        )
        .0;
        (index >= 0).then_some(index as usize)
    }

    unsafe fn selected_drive(&self) -> Option<String> {
        let index = SendMessageW(self.combo, CB_GETCURSEL, WPARAM(0), LPARAM(0)).0;
        if index < 0 {
            return None;
        }
        let mut buffer = [0u16; 32];
        let len = SendMessageW(
            self.combo,
            CB_GETLBTEXT,
            WPARAM(index as usize),
            LPARAM(buffer.as_mut_ptr() as isize),
        )
        .0;
        if len <= 0 {
            None
        } else {
            Some(String::from_utf16_lossy(&buffer[..len as usize]))
        }
    }

    unsafe fn refresh_drives(&self) {
        SendMessageW(self.combo, CB_RESETCONTENT, WPARAM(0), LPARAM(0));
        let mask = windows::Win32::Storage::FileSystem::GetLogicalDrives();
        for bit in 0..26u32 {
            if mask & (1 << bit) != 0 {
                continue; // letter already in use
            }
            let letter = (b'A' + bit as u8) as char;
            let mut text = wide(&format!("{letter}:"));
            SendMessageW(
                self.combo,
                CB_ADDSTRING,
                WPARAM(0),
                LPARAM(text.as_mut_ptr() as isize),
            );
        }
        // Restore the last successful mount point when it is still free.
        let mut text = wide(&self.settings.last_drive);
        let selected = SendMessageW(
            self.combo,
            CB_FINDSTRINGEXACT,
            WPARAM(usize::MAX),
            LPARAM(text.as_mut_ptr() as isize),
        )
        .0;
        SendMessageW(
            self.combo,
            CB_SETCURSEL,
            WPARAM(if selected <= 0 { 0 } else { selected as usize }),
            LPARAM(0),
        );
    }

    unsafe fn populate_list(&self) {
        SendMessageW(self.list, LVM_DELETEALLITEMS, WPARAM(0), LPARAM(0));
        for (index, entry) in self.entries.iter().enumerate() {
            let status = match self
                .mounts
                .iter()
                .find(|m| m.key == source_key(&entry.source))
            {
                Some(mount) if mount.unclean => {
                    format!("Mounted at {} \u{26A0}", mount.mount_point)
                }
                Some(mount) => format!("Mounted at {}", mount.mount_point),
                None => String::new(),
            };
            let columns = [
                entry.detail.clone(),
                entry.label.clone(),
                crate::volume_info::format_size(entry.size),
                status,
            ];
            for (sub, text) in columns.iter().enumerate() {
                let mut buffer = wide(text);
                let mut item = LVITEMW::default();
                item.mask = LVIF_TEXT;
                item.iItem = index as i32;
                item.iSubItem = sub as i32;
                item.pszText = PWSTR(buffer.as_mut_ptr());
                let message = if sub == 0 {
                    LVM_INSERTITEMW
                } else {
                    LVM_SETITEMTEXTW
                };
                SendMessageW(
                    self.list,
                    message,
                    WPARAM(if sub == 0 { 0 } else { index }),
                    LPARAM(&item as *const _ as isize),
                );
            }
        }
        self.update_details();
    }

    /// Show the selected row's summary in the details pane.
    unsafe fn update_details(&self) {
        let text = self
            .selected_index()
            .and_then(|index| self.entries.get(index))
            .map_or("Select a volume to see its details.", |entry| {
                entry.details.as_str()
            });
        // EDIT controls only break lines on CRLF.
        let wide_text = wide(&text.replace('\n', "\r\n"));
        let _ = SetWindowTextW(self.details, PCWSTR(wide_text.as_ptr()));
    }

    // ------------------------------------------------------------------ scan

    unsafe fn start_scan(&mut self) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        let _ = EnableWindow(self.btn_rescan, false);
        self.set_status("Scanning for XFS volumes...");

        let hwnd = self.hwnd.0 as isize;
        let spawned = thread::Builder::new()
            .name("xfs-gui-scan".to_string())
            .spawn(move || {
                let found = crate::disk::scan_for_xfs_disks();
                let payload = Box::into_raw(Box::new(found)) as isize;
                let hwnd = HWND(hwnd as *mut c_void);
                unsafe {
                    let _ = PostMessageW(hwnd, WM_APP_SCAN_DONE, WPARAM(0), LPARAM(payload));
                }
            });
        if spawned.is_err() {
            self.scanning = false;
            let _ = EnableWindow(self.btn_rescan, true);
            self.set_status("Could not start the volume scan.");
        }
    }

    unsafe fn on_scan_done(&mut self, lparam: LPARAM) {
        let found = *Box::from_raw(lparam.0 as *mut Vec<XfsDiskInfo>);
        self.scanning = false;
        let _ = EnableWindow(self.btn_rescan, true);

        // Keep images the user picked manually; refresh the hardware rows.
        let images: Vec<Entry> = self
            .entries
            .iter()
            .filter(|entry| matches!(entry.source, MountSource::ImageFile(_)))
            .cloned()
            .collect();
        self.entries.clear();

        for info in &found {
            if let Some(source) = source_from_disk_path(&info.disk_path) {
                let detail = describe_source(&source);
                self.entries.push(Entry {
                    source,
                    detail,
                    label: info.label.clone(),
                    size: info.size,
                    details: format!(
                        "Block {} · UUID: {}\nWritable mount: physical volumes are read-only.",
                        crate::volume_info::format_size(u64::from(info.block_size)),
                        info.uuid,
                    ),
                });
            }
        }
        self.entries.extend(images);

        self.populate_list();
        self.refresh_drives();

        let count = self.entries.len();
        self.log_entry(
            LogLevel::Info,
            format!(
                "Volume scan finished: {count} XFS volume{} found.",
                if count == 1 { "" } else { "s" }
            ),
        );
        self.set_status(&format!(
            "Found {count} XFS volume{}.",
            if count == 1 { "" } else { "s" }
        ));
    }

    // ----------------------------------------------------------------- mount

    unsafe fn mount_selected(&mut self) {
        let Some(index) = self.selected_index() else {
            self.set_status("Select a volume in the list first.");
            return;
        };
        let Some(entry) = self.entries.get(index).cloned() else {
            return;
        };
        // One mount per source: a second mount of the same image would give
        // two writers (or two views) of the same filesystem.
        if self
            .mounts
            .iter()
            .any(|mount| mount.key == source_key(&entry.source))
        {
            self.set_status("That volume is already mounted; unmount it first.");
            return;
        }
        let Some(drive) = self.selected_drive() else {
            self.set_status("No free drive letter is available.");
            return;
        };

        self.mount_entry(&entry, &drive);
    }

    unsafe fn mount_entry(&mut self, entry: &Entry, drive: &str) {
        let read_only = !self.settings.read_write;
        if !read_only && !matches!(entry.source, MountSource::ImageFile(_)) {
            self.set_status("Read-write mounting is only supported for image files.");
            return;
        }

        self.set_status(&format!("Mounting {} at {drive}...", entry.detail));
        self.log_entry(
            LogLevel::Info,
            format!(
                "Mounting {} at {drive} ({}).",
                entry.detail,
                if read_only { "read-only" } else { "read-write" }
            ),
        );

        let result = (|| -> Result<(MountHandle, bool)> {
            let options = MountOptions {
                source: entry.source.clone(),
                mount_point: drive.to_string(),
                read_only,
                debug: self.debug,
                case_insensitive_lookup: self.settings.case_insensitive,
                dispatcher_threads: self.settings.dispatcher_threads,
                io_workers: self.settings.io_workers,
                ..Default::default()
            };
            options.validate()?;
            let device = open_source(&options.source, options.read_only)?;
            let fs = factory::detect_and_create(device, options.read_only)?;
            fs.set_case_insensitive_lookup(options.case_insensitive_lookup);
            // Read the recovery state before the filesystem is handed to the
            // mount thread.
            let unclean = fs.unclean_unmount();
            let handle = winfsp_mount::start_mount_with_config(
                &options.mount_point,
                fs,
                options.debug,
                winfsp_mount::DispatcherConfig {
                    thread_count: options.dispatcher_threads,
                    io_workers: options.io_workers,
                },
            )?;
            Ok((handle, unclean))
        })();

        match result {
            Ok((handle, unclean)) => {
                self.mounts.push(ActiveMount {
                    key: source_key(&entry.source),
                    mount_point: drive.to_string(),
                    handle: Some(handle),
                    unclean,
                });
                self.settings.last_drive = drive.to_string();
                self.settings
                    .remember_mount(format!("{drive}  <-  {}", entry.detail));
                self.persist_settings();
                self.refresh_drives();
                self.populate_list();

                let label = if entry.label.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", entry.label)
                };
                self.log_entry(
                    LogLevel::Info,
                    format!("Mounted {}{label} at {drive}.", entry.detail),
                );

                if unclean {
                    let reason = if read_only {
                        "the volume was not cleanly unmounted and its log still needs replay; \
                         recent changes are not visible (mount read-write to replay them)"
                    } else {
                        "the volume was not cleanly unmounted; its log was replayed"
                    };
                    self.set_status(&format!(
                        "Mounted {} at {drive} with warnings (unclean unmount).",
                        entry.detail
                    ));
                    self.warn_user(format!("{}: {reason}", entry.detail));
                } else {
                    self.clear_warning();
                    self.set_status(&format!("Mounted {}{label} at {drive}.", entry.detail));
                }
            }
            Err(error) => {
                let message = format!("Mount failed: {error}");
                self.set_status(&message);
                self.log_entry(LogLevel::Error, format!("{} ({})", message, entry.detail));
                self.set_warning(message.clone());
                self.show_error("CrissCrossFS", &format!("Mount failed:\n\n{error}"));
            }
        }
    }

    /// Stop one mount, logging the outcome.  Returns an error message when the
    /// volume could not be closed cleanly.
    fn stop_mount(&mut self, handle: Option<MountHandle>, mount_point: &str) -> Option<String> {
        let handle = handle?;
        match handle.stop() {
            Ok(()) => {
                self.log_entry(LogLevel::Info, format!("Unmounted {mount_point}."));
                None
            }
            Err(error) => {
                let message = format!(
                    "{mount_point} was not closed cleanly; the filesystem is left dirty: {error}"
                );
                self.log_entry(LogLevel::Error, message.clone());
                Some(message)
            }
        }
    }

    unsafe fn unmount_selected(&mut self) {
        let Some(index) = self.selected_index() else {
            self.set_status("Select a mounted volume first.");
            return;
        };
        let Some(entry) = self.entries.get(index) else {
            return;
        };
        let key = source_key(&entry.source);
        if !self.unmount_key(&key) {
            self.set_status("That volume is not mounted.");
        }
    }

    unsafe fn unmount_key(&mut self, key: &str) -> bool {
        let Some(position) = self.mounts.iter().position(|mount| mount.key == key) else {
            return false;
        };
        let mut mount = self.mounts.remove(position);
        let mount_point = mount.mount_point.clone();
        let failure = self.stop_mount(mount.handle.take(), &mount_point);
        self.refresh_drives();
        self.populate_list();
        match failure {
            Some(message) => {
                self.set_status("Unmounted, but the volume was not closed cleanly.");
                self.warn_user(message);
            }
            None => {
                self.clear_warning();
                self.set_status(&format!("Unmounted {mount_point}."));
            }
        }
        true
    }

    unsafe fn unmount_all(&mut self) {
        if self.mounts.is_empty() {
            self.set_status("Nothing is mounted.");
            return;
        }
        let count = self.mounts.len();
        let mut failures = Vec::new();
        let drained = std::mem::take(&mut self.mounts);
        for mut mount in drained {
            let mount_point = mount.mount_point.clone();
            let handle = mount.handle.take();
            failures.extend(self.stop_mount(handle, &mount_point));
        }
        self.refresh_drives();
        self.populate_list();
        if failures.is_empty() {
            self.clear_warning();
            self.set_status(&format!(
                "Unmounted {count} volume{}.",
                if count == 1 { "" } else { "s" }
            ));
        } else {
            self.set_status(&format!(
                "Unmounted {count} volume(s); {} could not be closed cleanly.",
                failures.len()
            ));
            self.warn_user(format!(
                "{} of {count} unmounted volume(s) were left dirty: {}",
                failures.len(),
                failures.join(" | ")
            ));
        }
    }

    unsafe fn open_selected(&mut self) {
        let Some(index) = self.selected_index() else {
            self.set_status("Select a mounted volume first.");
            return;
        };
        let Some(entry) = self.entries.get(index) else {
            return;
        };
        let key = source_key(&entry.source);
        let Some(mount) = self.mounts.iter().find(|mount| mount.key == key) else {
            self.set_status("That volume is not mounted.");
            return;
        };
        let path = wide(&format!("{}\\", mount.mount_point.trim_end_matches('\\')));
        ShellExecuteW(
            HWND(std::ptr::null_mut()),
            w!("open"),
            PCWSTR(path.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }

    unsafe fn browse_image(&mut self) {
        let Some(path) = dialogs::pick_xfs_image(self.hwnd) else {
            return;
        };
        let entry = Self::image_entry(&path);
        let detail = entry.detail.clone();
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|existing| source_key(&existing.source) == source_key(&entry.source))
        {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
        self.settings.remember_image(&path);
        self.persist_settings();
        self.populate_list();
        self.log_entry(LogLevel::Info, format!("Selected image {detail}."));
        self.set_status(&format!(
            "Selected image {detail}. Choose a drive and click Mount."
        ));
    }

    /// Build a list row for an image file, summarizing its XFS superblock.
    fn image_entry(path: &std::path::Path) -> Entry {
        let source = MountSource::ImageFile(path.to_path_buf());
        let detail = path.display().to_string();
        let file_size = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
        match crate::volume_info::VolumeSummary::from_image(path) {
            Ok(summary) => Entry {
                source,
                detail,
                label: summary.label.clone().unwrap_or_default(),
                size: summary.total_bytes,
                details: summary.describe(),
            },
            Err(error) => Entry {
                source,
                detail,
                label: String::new(),
                size: file_size,
                details: format!("Could not read an XFS superblock: {error:?}"),
            },
        }
    }

    /// Re-add images from earlier runs so the user does not have to browse
    /// for them again. Entries whose file disappeared are pruned.
    unsafe fn restore_recent_images(&mut self) {
        let images = self.settings.recent_images.clone();
        let mut kept = Vec::with_capacity(images.len());
        for image in images {
            let path = std::path::PathBuf::from(&image);
            if !path.is_file() {
                continue;
            }
            kept.push(image);
            let entry = Self::image_entry(&path);
            if !self
                .entries
                .iter()
                .any(|existing| source_key(&existing.source) == source_key(&entry.source))
            {
                self.entries.push(entry);
            }
        }
        if kept.len() != self.settings.recent_images.len() {
            self.settings.recent_images = kept;
            self.persist_settings();
        }
        self.populate_list();
    }

    /// Write the current settings, logging (not failing) on error.
    fn persist_settings(&mut self) {
        let Some(path) = settings::Settings::config_path() else {
            return;
        };
        if let Err(error) = self.settings.save_to(&path) {
            self.log_entry(
                LogLevel::Warn,
                format!("Could not save settings to {}: {error}", path.display()),
            );
        }
    }

    // ------------------------------------------------------------------ tray

    unsafe fn install_tray(&mut self) {
        let mut data = NOTIFYICONDATAW::default();
        data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = self.hwnd;
        data.uID = TRAY_ICON_ID;
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = WM_APP_TRAY;
        data.hIcon = self.icon;
        fill_wide(&mut data.szTip, "CrissCrossFS");
        self.tray_added = Shell_NotifyIconW(NIM_ADD, &data).as_bool();
    }

    unsafe fn remove_tray(&mut self) {
        if !self.tray_added {
            return;
        }
        let mut data = NOTIFYICONDATAW::default();
        data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = self.hwnd;
        data.uID = TRAY_ICON_ID;
        let _ = Shell_NotifyIconW(NIM_DELETE, &data);
        self.tray_added = false;
    }

    unsafe fn on_tray(&mut self, lparam: LPARAM) {
        match (lparam.0 as u32) & 0xFFFF {
            WM_RBUTTONUP | WM_CONTEXTMENU => self.show_tray_menu(),
            WM_LBUTTONDBLCLK => self.show_window(),
            _ => {}
        }
    }

    unsafe fn show_tray_menu(&mut self) {
        let Ok(menu) = CreatePopupMenu() else {
            return;
        };
        let _ = AppendMenuW(menu, MF_STRING, IDM_SHOW, w!("Show CrissCrossFS"));
        let _ = AppendMenuW(menu, MF_STRING, IDM_UNMOUNT_ALL, w!("Unmount all"));
        let _ = AppendMenuW(menu, MF_STRING, IDM_SETTINGS, w!("Open settings folder"));
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(menu, MF_STRING, IDM_EXIT, w!("Exit"));

        let mut point = POINT::default();
        let _ = GetCursorPos(&mut point);
        let _ = SetForegroundWindow(self.hwnd);
        let _ = TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
            point.x,
            point.y,
            0,
            self.hwnd,
            None,
        );
        let _ = PostMessageW(self.hwnd, WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(menu);
    }

    /// About box.
    unsafe fn show_about(&self) {
        let text = format!(
            "CrissCrossFS {}\r\nXFS filesystem driver for Windows\r\n\r\n\
             Built on WinFsp.\r\nLicensed under GPL-3.0-only.\r\n\
             https://github.com/ggielly/crisscrosfs",
            env!("CARGO_PKG_VERSION")
        );
        let text = wide(&text);
        let caption = wide("About CrissCrossFS");
        MessageBoxW(
            self.hwnd,
            PCWSTR(text.as_ptr()),
            PCWSTR(caption.as_ptr()),
            MB_OK | MB_ICONINFORMATION,
        );
    }

    /// Previous successful mounts, most recent first.
    unsafe fn show_mount_history(&self) {
        let text = if self.settings.mount_history.is_empty() {
            "No volume has been mounted yet.".to_string()
        } else {
            self.settings.mount_history.join("\r\n")
        };
        let text = wide(&text);
        let caption = wide("Mount history");
        MessageBoxW(
            self.hwnd,
            PCWSTR(text.as_ptr()),
            PCWSTR(caption.as_ptr()),
            MB_OK | MB_ICONINFORMATION,
        );
    }

    /// Open the persisted settings file in the default editor.
    unsafe fn open_configuration(&mut self) {
        self.persist_settings();
        let Some(path) = settings::Settings::config_path() else {
            return;
        };
        let path = wide(&path.display().to_string());
        ShellExecuteW(
            HWND(std::ptr::null_mut()),
            w!("open"),
            PCWSTR(path.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }

    unsafe fn show_window(&mut self) {
        let _ = ShowWindow(self.hwnd, SW_SHOW);
        let _ = SetForegroundWindow(self.hwnd);
        let _ = SetFocus(self.hwnd);
    }

    // -------------------------------------------------------------- messages

    unsafe fn on_command(&mut self, wparam: WPARAM) {
        let id = wparam.0 & 0xFFFF;
        let code = ((wparam.0 >> 16) & 0xFFFF) as u32;

        match id {
            _ if id == IDC_MOUNT as usize => {
                if code == 0 {
                    self.mount_selected();
                }
            }
            _ if id == IDC_UNMOUNT as usize => {
                if code == 0 {
                    self.unmount_selected();
                }
            }
            _ if id == IDC_OPEN as usize => {
                if code == 0 {
                    self.open_selected();
                }
            }
            _ if id == IDC_RESCAN as usize => {
                if code == 0 {
                    self.start_scan();
                }
            }
            _ if id == IDC_BROWSE as usize => {
                if code == 0 {
                    self.browse_image();
                }
            }
            _ if id == IDC_LOGS as usize => {
                if code == 0 {
                    self.show_logs();
                }
            }
            _ if id == IDC_SAVE_LOGS as usize => {
                if code == 0 {
                    self.save_logs();
                }
            }
            _ if id == IDC_RW as usize => {
                if code == 0 {
                    self.settings.read_write = !self.settings.read_write;
                    self.persist_settings();
                    self.log_entry(
                        LogLevel::Info,
                        if self.settings.read_write {
                            "Read-write mode enabled for image files (experimental)."
                        } else {
                            "Read-write mode disabled."
                        },
                    );
                }
            }
            _ if id == IDC_CI as usize => {
                if code == 0 {
                    self.settings.case_insensitive = !self.settings.case_insensitive;
                    self.persist_settings();
                    self.log_entry(
                        LogLevel::Info,
                        if self.settings.case_insensitive {
                            "Case-insensitive lookup enabled."
                        } else {
                            "Case-insensitive lookup disabled."
                        },
                    );
                }
            }
            _ if id == IDC_AUTOSTART as usize => {
                if code == 0 {
                    let enabled = !self.autostart;
                    if autostart::set_enabled(enabled) {
                        self.autostart = enabled;
                        self.log_entry(
                            LogLevel::Info,
                            if enabled {
                                "CrissCrossFS will start with Windows."
                            } else {
                                "CrissCrossFS will no longer start with Windows."
                            },
                        );
                    } else {
                        // The checkbox already toggled itself: restore it.
                        SendMessageW(
                            self.autostart_check,
                            BM_SETCHECK,
                            WPARAM(usize::from(self.autostart)),
                            LPARAM(0),
                        );
                        self.warn_user(
                            "Could not update the Windows autostart entry (HKCU Run key).",
                        );
                    }
                }
            }
            IDM_SHOW => self.show_window(),
            IDM_FILE_HISTORY => self.show_mount_history(),
            IDM_FILE_CONFIG => self.open_configuration(),
            IDM_HELP_ABOUT => self.show_about(),
            IDM_SETTINGS => {
                if let Some(path) = settings::Settings::config_path() {
                    if let Some(folder) = path.parent() {
                        let _ = std::fs::create_dir_all(folder);
                        let folder = wide(&folder.display().to_string());
                        ShellExecuteW(
                            HWND(std::ptr::null_mut()),
                            w!("open"),
                            PCWSTR(folder.as_ptr()),
                            PCWSTR::null(),
                            PCWSTR::null(),
                            SW_SHOWNORMAL,
                        );
                    }
                }
            }
            IDM_UNMOUNT_ALL => {
                self.unmount_all();
                self.show_window();
            }
            IDM_EXIT => {
                self.exiting = true;
                let _ = DestroyWindow(self.hwnd);
            }
            _ => {}
        }
    }

    unsafe fn on_notify(&mut self, lparam: LPARAM) {
        if lparam.0 == 0 {
            return;
        }
        let header = &*(lparam.0 as *const NMHDR);
        if header.idFrom == IDC_LIST as usize {
            if header.code == NM_DBLCLK {
                // Double-clicking a mounted row opens it instead of trying to
                // mount it a second time.
                let mounted = self
                    .selected_index()
                    .and_then(|index| self.entries.get(index))
                    .is_some_and(|entry| {
                        let key = source_key(&entry.source);
                        self.mounts.iter().any(|mount| mount.key == key)
                    });
                if mounted {
                    self.open_selected();
                } else {
                    self.mount_selected();
                }
            } else if header.code == LVN_ITEMCHANGED {
                self.update_details();
            }
        }
    }

    unsafe fn on_destroy(&mut self) {
        self.persist_settings();
        self.remove_tray();
        if !self.log_window.0.is_null() {
            let _ = DestroyWindow(self.log_window);
        }
        for mut mount in self.mounts.drain(..) {
            let _ = mount.handle.take().map(|handle| handle.stop());
        }
        PostQuitMessage(0);
    }

    unsafe fn handle(&mut self, msg: u32, wparam: WPARAM, lparam: LPARAM) -> Option<LRESULT> {
        match msg {
            WM_SIZE => {
                if wparam.0 as u32 == SIZE_MINIMIZED {
                    let _ = ShowWindow(self.hwnd, SW_HIDE);
                } else {
                    self.layout();
                }
                Some(LRESULT(0))
            }
            WM_CLOSE => {
                if self.exiting {
                    None
                } else {
                    let _ = ShowWindow(self.hwnd, SW_HIDE);
                    Some(LRESULT(0))
                }
            }
            WM_COMMAND => {
                self.on_command(wparam);
                Some(LRESULT(0))
            }
            WM_NOTIFY => {
                self.on_notify(lparam);
                Some(LRESULT(0))
            }
            WM_APP_TRAY => {
                self.on_tray(lparam);
                Some(LRESULT(0))
            }
            WM_APP_SCAN_DONE => {
                self.on_scan_done(lparam);
                Some(LRESULT(0))
            }
            WM_DESTROY => {
                self.on_destroy();
                Some(LRESULT(0))
            }
            _ => None,
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        unsafe {
            self.remove_tray();
            if !self.log_window.0.is_null() {
                let _ = DestroyWindow(self.log_window);
            }
            for mut mount in self.mounts.drain(..) {
                let _ = mount.handle.take().map(|handle| handle.stop());
            }
            let _ = DestroyIcon(self.icon);
            let _ = DeleteObject(windows::Win32::Graphics::Gdi::HGDIOBJ(self.font.0));
            let _ = DeleteObject(windows::Win32::Graphics::Gdi::HGDIOBJ(self.bg_brush.0));
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let pointer = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App;
    if !pointer.is_null() {
        let app = &mut *pointer;
        if let Some(result) = app.handle(msg, wparam, lparam) {
            return result;
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

/// Window procedure for the log window: it only resizes its edit control and
/// forgets itself when the user closes it.
unsafe extern "system" fn log_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let pointer = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App;
    if !pointer.is_null() {
        let app = &mut *pointer;
        match msg {
            WM_SIZE => {
                app.layout_log_window();
                return LRESULT(0);
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                return LRESULT(0);
            }
            WM_DESTROY => {
                if app.log_window == hwnd {
                    app.log_window = HWND::default();
                    app.log_edit = HWND::default();
                }
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                return LRESULT(0);
            }
            _ => {}
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

// ------------------------------------------------------------------- helpers

fn base(bits: u32) -> WINDOW_STYLE {
    WINDOW_STYLE(bits)
}

unsafe fn move_to(hwnd: HWND, x: i32, y: i32, width: i32, height: i32) {
    let _ = MoveWindow(hwnd, x, y, width, height, true);
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn fill_wide(destination: &mut [u16], text: &str) {
    let encoded: Vec<u16> = text.encode_utf16().collect();
    let count = encoded.len().min(destination.len().saturating_sub(1));
    destination[..count].copy_from_slice(&encoded[..count]);
    if count < destination.len() {
        destination[count] = 0;
    }
}

/// Render the activity log as the text shown and written by "Save logs".
fn format_log(entries: &[LogEntry]) -> String {
    let mut text = String::new();
    for entry in entries {
        text.push_str(&entry.time);
        text.push(' ');
        text.push_str(entry.level.label());
        text.push(' ');
        text.push_str(&entry.message);
        text.push_str("\r\n");
    }
    text
}

fn source_from_disk_path(path: &str) -> Option<MountSource> {
    if let Some(number) = path.strip_prefix(r"\\.\PhysicalDrive") {
        return number.parse().ok().map(MountSource::DiskNumber);
    }
    if let Some(rest) = path.strip_prefix(r"\\.\") {
        let upper = rest.to_ascii_uppercase();
        if upper.len() == 2 && upper.ends_with(':') {
            let letter = upper.chars().next()?;
            if letter.is_ascii_alphabetic() {
                return Some(MountSource::Partition(letter));
            }
        }
        return Some(MountSource::DiskPath(path.to_string()));
    }
    None
}

fn describe_source(source: &MountSource) -> String {
    match source {
        MountSource::DiskNumber(number) => format!("Physical disk {number}"),
        MountSource::Partition(letter) => format!("Partition {letter}:"),
        MountSource::DiskPath(path) => path.clone(),
        MountSource::ImageFile(path) => path.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Option<std::path::PathBuf> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("test-images")
            .join("xfs-16M.img");
        path.is_file().then_some(path)
    }

    #[test]
    fn image_entries_carry_the_superblock_summary() {
        let Some(path) = fixture() else {
            return;
        };
        let entry = App::image_entry(&path);
        assert_eq!(
            source_key(&entry.source),
            source_key(&MountSource::ImageFile(path.clone()))
        );
        assert!(entry.details.contains("XFS v5"), "{}", entry.details);
        assert!(
            entry.details.contains("Writable mount") || entry.details.contains("writable mount")
        );
        assert!(entry.size > 0);
        assert_eq!(entry.size % 4096, 0);
    }

    #[test]
    fn log_export_keeps_severity_and_crlf_lines() {
        let entries = vec![
            LogEntry {
                time: "10:00:00".to_string(),
                level: LogLevel::Info,
                message: "mounted".to_string(),
            },
            LogEntry {
                time: "10:00:01".to_string(),
                level: LogLevel::Error,
                message: "failed".to_string(),
            },
        ];
        assert_eq!(
            format_log(&entries),
            "10:00:00 INFO  mounted\r\n10:00:01 ERROR failed\r\n"
        );
        assert_eq!(format_log(&[]), "");
    }

    #[test]
    fn unreadable_images_still_get_a_row_with_the_error() {
        let entry = App::image_entry(std::path::Path::new(r"C:\does\not\exist.img"));
        assert!(entry
            .details
            .starts_with("Could not read an XFS superblock"));
        assert_eq!(entry.size, 0);
        assert!(entry.label.is_empty());
    }
}
