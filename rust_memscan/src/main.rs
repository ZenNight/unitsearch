//! RAWSearcher MemScan v1.0 — Avaliador amplo e somente leitura de memória RAM (Windows).
//!
//! Zero crates externas: usa exclusivamente `std` + FFI nativo (`kernel32` / `psapi`).
//! Nunca altera memória, nunca suspende threads e nunca contorna ACLs do sistema.

#![cfg_attr(not(windows), allow(dead_code, unused_imports))]

use std::collections::HashSet;
use std::env;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

#[derive(Clone, Copy)]
struct MemSignature {
    target: &'static str,
    domain: &'static str,
    needle: &'static [u8], // ASCII lowercase
    confidence: &'static str,
    weight: u32,
    freefire_only: bool,
    tag: &'static str,
}

/// Assinaturas de alta especificidade (evita termos curtos que causam falso positivo em RAM).
const SIGNATURES: &[MemSignature] = &[
    // Emuladores Android
    MemSignature { target: "BlueStacks", domain: "emulador", needle: b"bstkdrv_nxt", confidence: "alta", weight: 10, freefire_only: false, tag: "bluestacks_drv" },
    MemSignature { target: "BlueStacks", domain: "emulador", needle: b"bluestacks_nxt\\hd-player.exe", confidence: "definitiva", weight: 12, freefire_only: false, tag: "bluestacks_exe" },
    MemSignature { target: "BlueStacks", domain: "emulador", needle: b"bluestack systems, inc", confidence: "alta", weight: 9, freefire_only: false, tag: "bluestacks_pub" },
    MemSignature { target: "MSI App Player", domain: "emulador", needle: b"bluestacks_msi5", confidence: "definitiva", weight: 12, freefire_only: false, tag: "msi_path" },
    MemSignature { target: "MSI App Player", domain: "emulador", needle: b"bluestacks_msi2", confidence: "definitiva", weight: 12, freefire_only: false, tag: "msi2_path" },
    MemSignature { target: "SmartGaGa (ProjectTitan)", domain: "emulador", needle: b"projecttitan.exe", confidence: "definitiva", weight: 12, freefire_only: false, tag: "smartgaga_exe" },
    MemSignature { target: "SmartGaGa (ProjectTitan)", domain: "emulador", needle: b"titanrenderwindowclass", confidence: "definitiva", weight: 12, freefire_only: false, tag: "smartgaga_wnd" },
    MemSignature { target: "LDPlayer", domain: "emulador", needle: b"ld9boxheadless.exe", confidence: "definitiva", weight: 12, freefire_only: false, tag: "ld9_exe" },
    MemSignature { target: "LDPlayer", domain: "emulador", needle: b"ldvboxheadless.exe", confidence: "definitiva", weight: 12, freefire_only: false, tag: "ld_exe" },
    MemSignature { target: "LDPlayer", domain: "emulador", needle: b"ldplayermainframe", confidence: "definitiva", weight: 12, freefire_only: false, tag: "ld_wnd" },
    MemSignature { target: "NoxPlayer", domain: "emulador", needle: b"noxvmhandle.exe", confidence: "definitiva", weight: 12, freefire_only: false, tag: "nox_exe" },
    MemSignature { target: "MEmu Play", domain: "emulador", needle: b"memuheadless.exe", confidence: "definitiva", weight: 12, freefire_only: false, tag: "memu_exe" },
    MemSignature { target: "GameLoop (Tencent)", domain: "emulador", needle: b"txgameassistant\\ui\\androidemulator", confidence: "definitiva", weight: 12, freefire_only: false, tag: "gameloop_path" },
    MemSignature { target: "MuMu Player (NetEase)", domain: "emulador", needle: b"mumuvmmheadless.exe", confidence: "definitiva", weight: 12, freefire_only: false, tag: "mumu_exe" },
    // Cheats / Injetores / Instrumentação
    MemSignature { target: "Cheat Engine", domain: "cheat_injetor", needle: b"cheatengine-x86_64", confidence: "definitiva", weight: 14, freefire_only: false, tag: "ce_bin" },
    MemSignature { target: "Cheat Engine", domain: "cheat_injetor", needle: b"speedhack-x86_64.dll", confidence: "definitiva", weight: 14, freefire_only: false, tag: "ce_speedhack" },
    MemSignature { target: "Cheat Engine", domain: "cheat_injetor", needle: b"vehdebug-x86_64.dll", confidence: "definitiva", weight: 14, freefire_only: false, tag: "ce_veh" },
    MemSignature { target: "Cheat Engine", domain: "cheat_injetor", needle: b"\\\\.\\cedriver", confidence: "definitiva", weight: 15, freefire_only: false, tag: "ce_drv" },
    MemSignature { target: "Injetores de DLL (Extreme / Xenos / GH / ManualMap)", domain: "cheat_injetor", needle: b"extreme injector v3", confidence: "definitiva", weight: 14, freefire_only: false, tag: "extreme_inj" },
    MemSignature { target: "Injetores de DLL (Extreme / Xenos / GH / ManualMap)", domain: "cheat_injetor", needle: b"blackbonedrv10", confidence: "definitiva", weight: 15, freefire_only: false, tag: "blackbone" },
    MemSignature { target: "Injetores de DLL (Extreme / Xenos / GH / ManualMap)", domain: "cheat_injetor", needle: b"gh injector", confidence: "alta", weight: 12, freefire_only: false, tag: "gh_inj" },
    MemSignature { target: "Injetores de DLL (Extreme / Xenos / GH / ManualMap)", domain: "cheat_injetor", needle: b"kdmapper.exe", confidence: "definitiva", weight: 15, freefire_only: false, tag: "kdmapper" },
    MemSignature { target: "Frida (Instrumentação Dinâmica)", domain: "cheat_injetor", needle: b"frida-agent-64.dll", confidence: "definitiva", weight: 14, freefire_only: false, tag: "frida_agent" },
    MemSignature { target: "Frida (Instrumentação Dinâmica)", domain: "cheat_injetor", needle: b"frida-gadget.dll", confidence: "definitiva", weight: 14, freefire_only: false, tag: "frida_gadget" },
    MemSignature { target: "Driver Interception (Injeção de Teclado/Mouse em Kernel)", domain: "macro_input", needle: b"\\\\.\\interception00", confidence: "definitiva", weight: 15, freefire_only: false, tag: "interception_dev" },
    MemSignature { target: "Driver Interception (Injeção de Teclado/Mouse em Kernel)", domain: "macro_input", needle: b"interception.dll", confidence: "alta", weight: 11, freefire_only: false, tag: "interception_dll" },
    MemSignature { target: "AutoHotkey / AutoIt", domain: "macro_input", needle: b"autohotkey64.exe", confidence: "alta", weight: 9, freefire_only: false, tag: "ahk64" },
    // Perfil Free Fire / Battle Royale
    MemSignature { target: "BSTweaker (BlueStacks Tweaker / Root / Spoof)", domain: "bypass_freefire", needle: b"bluestackstweaker", confidence: "definitiva", weight: 12, freefire_only: true, tag: "bstweaker" },
    MemSignature { target: "Painel / Xit / Mod Menu (Free Fire / BR)", domain: "cheat_injetor", needle: b"ffh4x", confidence: "definitiva", weight: 14, freefire_only: true, tag: "ffh4x" },
    MemSignature { target: "Painel / Xit / Mod Menu (Free Fire / BR)", domain: "cheat_injetor", needle: b"aimbot_freefire", confidence: "definitiva", weight: 14, freefire_only: true, tag: "aim_ff" },
    MemSignature { target: "Painel / Xit / Mod Menu (Free Fire / BR)", domain: "cheat_injetor", needle: b"hs_pescoco", confidence: "alta", weight: 12, freefire_only: true, tag: "hs_pescoco" },
    MemSignature { target: "Bypass de Emulador (Free Fire / Battle Royale)", domain: "bypass_freefire", needle: b"bypass_emulador", confidence: "alta", weight: 12, freefire_only: true, tag: "bypass_emu" },
    MemSignature { target: "Artefato Free Fire / Battle Royale (APK / OBB / Libs)", domain: "bypass_freefire", needle: b"com.dts.freefireth", confidence: "alta", weight: 9, freefire_only: true, tag: "ff_pkg" },
    MemSignature { target: "Artefato Free Fire / Battle Royale (APK / OBB / Libs)", domain: "bypass_freefire", needle: b"com.dts.freefiremax", confidence: "alta", weight: 9, freefire_only: true, tag: "ffmax_pkg" },
    MemSignature { target: "Artefato Free Fire / Battle Royale (APK / OBB / Libs)", domain: "bypass_freefire", needle: b"libanogs.so", confidence: "alta", weight: 9, freefire_only: true, tag: "libanogs" },
    // Anti-forense residente em memória
    MemSignature { target: "Comandos Anti-Forense", domain: "anti_forense", needle: b"fsutil usn deletejournal", confidence: "alta", weight: 12, freefire_only: false, tag: "usn_del_mem" },
    MemSignature { target: "Comandos Anti-Forense", domain: "anti_forense", needle: b"vssadmin delete shadows", confidence: "alta", weight: 12, freefire_only: false, tag: "vss_del_mem" },
];

/// Processos que contêm texto arbitrário do usuário (abas, chats, editores, terminais)
/// ou JIT legítimo — ignorados na busca genérica de strings/RWX para evitar falsos positivos
/// (a menos que sejam alvo explícito via `--pid`).
const TEXT_AND_JIT_SKIP: &[&str] = &[
    "chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe", "brave.exe",
    "opera.exe", "vivaldi.exe", "chromium.exe", "waterfox.exe", "librewolf.exe",
    "code.exe", "cursor.exe", "windsurf.exe", "antigravity.exe", "antigravity ide.exe",
    "agy.exe", "devenv.exe", "zed.exe", "sublime_text.exe", "notepad++.exe",
    "idea64.exe", "pycharm64.exe", "webstorm64.exe", "rider64.exe", "studio64.exe",
    "claude.exe", "codex.exe", "chatgpt.exe", "copilot.exe",
    "onedrive.exe", "googledrivefs.exe", "dropbox.exe", "searchindexer.exe",
    "searchprotocolhost.exe", "everything.exe", "discord.exe", "slack.exe", "teams.exe", "ms-teams.exe",
    "spotify.exe", "whatsapp.exe", "telegram.exe", "notion.exe", "obsidian.exe",
    "windowsterminal.exe", "openconsole.exe", "conhost.exe", "powershell.exe",
    "pwsh.exe", "cmd.exe", "wt.exe", "notepad.exe", "explorer.exe", "searchhost.exe",
    "python.exe", "pythonw.exe", "py.exe", "node.exe", "deno.exe", "bun.exe",
    "java.exe", "javaw.exe", "dotnet.exe", "msbuild.exe", "servicehub.host.dotnet.x64.exe",
    "language_server_windows_x64.exe", "codegraph-server-win32-x64.exe",
    "rawsearcher.exe", "rawsearcher_memscan.exe", "unitsearch.exe", "unitsearch_memscan.exe", "bdagent.exe", "vsserv.exe",
    "msmpeng.exe", "securityhealthservice.exe", "dwm.exe", "csrss.exe",
    "runtimebroker.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
    "textinputhost.exe", "widgets.exe", "widgetservice.exe", "phoneexperiencehost.exe",
    "smartscreen.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe", "dllhost.exe",
    "svchost.exe", "wmiprvse.exe", "lsass.exe", "services.exe", "smss.exe",
    "registry", "memory compression", "system", "idle",
    "nvidia share.exe", "nvidia overlay.exe", "nvcontainer.exe", "steamwebhelper.exe",
    "epicwebhelper.exe", "lghub_system_tray.exe", "lghub_agent.exe", "lghub.exe",
    "anydesk.exe", "obs64.exe", "rust-analyzer.exe", "cargo.exe", "rustc.exe",
];

/// Processos de emuladores (recebem prioridade máxima para análise RWX e PE oculto).
const EMULATOR_PROCS: &[&str] = &[
    "hd-player.exe", "bluestacks.exe", "msiappplayer.exe", "projecttitan.exe",
    "smartgaga.exe", "dnplayer.exe", "ldplayer.exe", "ld9boxheadless.exe",
    "ldvboxheadless.exe", "nox.exe", "noxvmhandle.exe", "memu.exe",
    "memuheadless.exe", "aow_exe.exe", "androidemulator.exe",
    "androidemulatoren.exe", "androidemulatorex.exe", "mumuplayer.exe",
    "mumuvmmheadless.exe", "nemuheadless.exe", "qemu-system-x86_64.exe",
    "crosvm.exe", "wsaclient.exe",
];

struct Config {
    profile: String,
    target_pid: Option<u32>,
    exclude_pids: HashSet<u32>,
    max_bytes_per_proc: usize,
    max_bytes_total: u64,
    top_n: usize,
    progress: bool,
}

#[derive(Default)]
struct SysRamInfo {
    memory_load_pct: u32,
    total_phys: u64,
    avail_phys: u64,
    used_phys: u64,
    total_pagefile: u64,
    avail_pagefile: u64,
    commit_total: u64,
    commit_limit: u64,
    system_cache: u64,
    kernel_total: u64,
    kernel_paged: u64,
    kernel_nonpaged: u64,
    handle_count: u32,
    process_count: u32,
    thread_count: u32,
}

struct ProcRamEntry {
    pid: u32,
    name: String,
    exe: String,
    working_set: u64,
    private_bytes: u64,
    rwx_regions: u32,
    unbacked_pe: u32,
    scanned_bytes: u64,
    accessible: bool,
}

struct MemFinding {
    target: String,
    domain: String,
    category: String,
    confidence: String,
    weight: u32,
    pid: u32,
    process_name: String,
    exe: String,
    address: u64,
    region_size: usize,
    encoding: String,
    detail: String,
    dedup_key: String,
}

// ---------------------------------------------------------------------------
// Busca rápida em buffer (100% pura, testada em #[cfg(test)])
// ---------------------------------------------------------------------------

#[inline]
fn find_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    let nlen = needle_lower.len();
    if nlen == 0 || haystack.len() < nlen {
        return None;
    }
    let first = needle_lower[0];
    let first_upper = first.to_ascii_uppercase();
    let end = haystack.len() - nlen;
    let mut i = 0;
    while i <= end {
        let b = haystack[i];
        if b == first || b == first_upper {
            let mut matched = true;
            let mut j = 1;
            while j < nlen {
                if haystack[i + j].to_ascii_lowercase() != needle_lower[j] {
                    matched = false;
                    break;
                }
                j += 1;
            }
            if matched {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

#[inline]
fn find_utf16le_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    let nlen = needle_lower.len();
    let byte_need = nlen * 2;
    if nlen == 0 || haystack.len() < byte_need {
        return None;
    }
    let first = needle_lower[0];
    let first_upper = first.to_ascii_uppercase();
    let end = haystack.len() - byte_need;
    let mut i = 0;
    while i <= end {
        let b = haystack[i];
        if (b == first || b == first_upper) && haystack[i + 1] == 0 {
            let mut matched = true;
            let mut j = 1;
            while j < nlen {
                let off = i + j * 2;
                if haystack[off + 1] != 0 || haystack[off].to_ascii_lowercase() != needle_lower[j] {
                    matched = false;
                    break;
                }
                j += 1;
            }
            if matched {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Detecta cabeçalho PE válido (`MZ` + `e_lfanew` -> `PE\0\0`) no início de um buffer.
fn has_valid_pe_header(buf: &[u8]) -> bool {
    if buf.len() < 0x44 || buf[0] != b'M' || buf[1] != b'Z' {
        return false;
    }
    let lfanew = u32::from_le_bytes([buf[0x3C], buf[0x3D], buf[0x3E], buf[0x3F]]) as usize;
    if lfanew < 0x40 || lfanew + 24 > buf.len() {
        return false;
    }
    &buf[lfanew..lfanew + 4] == b"PE\0\0"
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn emit_progress(enabled: bool, done: usize, total: usize, proc_name: &str, mb_total: f64) {
    if !enabled {
        return;
    }
    let line = format!(
        "{{\"type\":\"progress\",\"done\":{},\"total\":{},\"process\":\"{}\",\"scanned_mb\":{:.1}}}\n",
        done, total, escape_json(proc_name), mb_total
    );
    let _ = io::stderr().write_all(line.as_bytes());
    let _ = io::stderr().flush();
}

// ---------------------------------------------------------------------------
// FFI Win32 nativo (Windows x86/x64)
// ---------------------------------------------------------------------------
#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    pub type Handle = *mut c_void;
    pub const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

    pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    pub const PROCESS_VM_READ: u32 = 0x0010;

    pub const MEM_COMMIT: u32 = 0x1000;
    pub const MEM_PRIVATE: u32 = 0x0002_0000;
    pub const PAGE_NOACCESS: u32 = 0x01;
    pub const PAGE_GUARD: u32 = 0x100;
    pub const PAGE_EXECUTE: u32 = 0x10;
    pub const PAGE_EXECUTE_READ: u32 = 0x20;
    pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
    pub const PAGE_READONLY: u32 = 0x02;
    pub const PAGE_READWRITE: u32 = 0x04;
    pub const PAGE_WRITECOPY: u32 = 0x08;

    #[repr(C)]
    pub struct MemoryStatusEx {
        pub dw_length: u32,
        pub dw_memory_load: u32,
        pub ull_total_phys: u64,
        pub ull_avail_phys: u64,
        pub ull_total_page_file: u64,
        pub ull_avail_page_file: u64,
        pub ull_total_virtual: u64,
        pub ull_avail_virtual: u64,
        pub ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    pub struct PerformanceInformation {
        pub cb: u32,
        pub commit_total: usize,
        pub commit_limit: usize,
        pub commit_peak: usize,
        pub physical_total: usize,
        pub physical_available: usize,
        pub system_cache: usize,
        pub kernel_total: usize,
        pub kernel_paged: usize,
        pub kernel_nonpaged: usize,
        pub page_size: usize,
        pub handle_count: u32,
        pub process_count: u32,
        pub thread_count: u32,
    }

    #[repr(C)]
    pub struct ProcessMemoryCountersEx {
        pub cb: u32,
        pub page_fault_count: u32,
        pub peak_working_set_size: usize,
        pub working_set_size: usize,
        pub quota_peak_paged_pool_usage: usize,
        pub quota_paged_pool_usage: usize,
        pub quota_peak_non_paged_pool_usage: usize,
        pub quota_non_paged_pool_usage: usize,
        pub pagefile_usage: usize,
        pub peak_pagefile_usage: usize,
        pub private_usage: usize,
    }

    #[repr(C)]
    pub struct MemoryBasicInformation {
        pub base_address: usize,
        pub allocation_base: usize,
        pub allocation_protect: u32,
        #[cfg(target_pointer_width = "64")]
        pub partition_id: u16,
        pub region_size: usize,
        pub state: u32,
        pub protect: u32,
        pub type_: u32,
    }

    #[repr(C)]
    pub struct ProcessEntry32W {
        pub dw_size: u32,
        pub cnt_usage: u32,
        pub th32_process_id: u32,
        pub th32_default_heap_id: usize,
        pub th32_module_id: u32,
        pub cnt_threads: u32,
        pub th32_parent_process_id: u32,
        pub pc_pri_class_base: i32,
        pub dw_flags: u32,
        pub sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetCurrentProcessId() -> u32;
        pub fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        pub fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> Handle;
        pub fn Process32FirstW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        pub fn Process32NextW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        pub fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> Handle;
        pub fn CloseHandle(h_object: Handle) -> i32;
        pub fn QueryFullProcessImageNameW(h_process: Handle, dw_flags: u32, lp_exe_name: *mut u16, lpdw_size: *mut u32) -> i32;
        pub fn VirtualQueryEx(h_process: Handle, lp_address: *const c_void, lp_buffer: *mut MemoryBasicInformation, dw_length: usize) -> usize;
        pub fn ReadProcessMemory(h_process: Handle, lp_base_address: *const c_void, lp_buffer: *mut c_void, n_size: usize, lp_number_of_bytes_read: *mut usize) -> i32;
    }

    #[link(name = "psapi")]
    extern "system" {
        pub fn GetPerformanceInfo(p_info: *mut PerformanceInformation, cb: u32) -> i32;
        pub fn GetProcessMemoryInfo(h_process: Handle, ppsmem_counters: *mut ProcessMemoryCountersEx, cb: u32) -> i32;
    }

    pub struct SafeHandle(pub Handle);
    impl Drop for SafeHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    pub fn current_pid() -> u32 {
        unsafe { GetCurrentProcessId() }
    }

    pub fn get_system_ram() -> SysRamInfo {
        let mut out = SysRamInfo::default();
        unsafe {
            let mut ms: MemoryStatusEx = zeroed();
            ms.dw_length = size_of::<MemoryStatusEx>() as u32;
            if GlobalMemoryStatusEx(&mut ms) != 0 {
                out.memory_load_pct = ms.dw_memory_load;
                out.total_phys = ms.ull_total_phys;
                out.avail_phys = ms.ull_avail_phys;
                out.used_phys = ms.ull_total_phys.saturating_sub(ms.ull_avail_phys);
                out.total_pagefile = ms.ull_total_page_file;
                out.avail_pagefile = ms.ull_avail_page_file;
            }
            let mut pi: PerformanceInformation = zeroed();
            pi.cb = size_of::<PerformanceInformation>() as u32;
            if GetPerformanceInfo(&mut pi, pi.cb) != 0 {
                let ps = pi.page_size as u64;
                out.commit_total = (pi.commit_total as u64).saturating_mul(ps);
                out.commit_limit = (pi.commit_limit as u64).saturating_mul(ps);
                out.system_cache = (pi.system_cache as u64).saturating_mul(ps);
                out.kernel_total = (pi.kernel_total as u64).saturating_mul(ps);
                out.kernel_paged = (pi.kernel_paged as u64).saturating_mul(ps);
                out.kernel_nonpaged = (pi.kernel_nonpaged as u64).saturating_mul(ps);
                out.handle_count = pi.handle_count;
                out.process_count = pi.process_count;
                out.thread_count = pi.thread_count;
            }
        }
        out
    }

    pub fn list_processes() -> Vec<(u32, String)> {
        let mut list = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap == INVALID_HANDLE_VALUE {
                return list;
            }
            let _guard = SafeHandle(snap);
            let mut pe: ProcessEntry32W = zeroed();
            pe.dw_size = size_of::<ProcessEntry32W>() as u32;
            if Process32FirstW(snap, &mut pe) == 0 {
                return list;
            }
            loop {
                let end = pe.sz_exe_file.iter().position(|&c| c == 0).unwrap_or(pe.sz_exe_file.len());
                let name = String::from_utf16_lossy(&pe.sz_exe_file[..end]);
                list.push((pe.th32_process_id, name));
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        list
    }

    fn query_exe_path(h: Handle) -> String {
        let mut buf = [0u16; 1024];
        let mut sz = buf.len() as u32;
        unsafe {
            if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut sz) != 0 && sz > 0 {
                return String::from_utf16_lossy(&buf[..sz as usize]);
            }
        }
        String::new()
    }

    fn query_mem_counters(h: Handle) -> (u64, u64) {
        unsafe {
            let mut pmc: ProcessMemoryCountersEx = zeroed();
            pmc.cb = size_of::<ProcessMemoryCountersEx>() as u32;
            if GetProcessMemoryInfo(h, &mut pmc, pmc.cb) != 0 {
                return (pmc.working_set_size as u64, pmc.private_usage as u64);
            }
        }
        (0, 0)
    }

    fn is_readable_protect(protect: u32) -> bool {
        if (protect & PAGE_GUARD) != 0 || (protect & PAGE_NOACCESS) != 0 {
            return false;
        }
        let base = protect & 0xFF;
        matches!(
            base,
            PAGE_READONLY
                | PAGE_READWRITE
                | PAGE_WRITECOPY
                | PAGE_EXECUTE_READ
                | PAGE_EXECUTE_READWRITE
                | PAGE_EXECUTE_WRITECOPY
        )
    }

    fn is_exec_protect(protect: u32) -> bool {
        let base = protect & 0xFF;
        matches!(
            base,
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        )
    }

    pub fn scan_single_process(
        pid: u32,
        name: &str,
        cfg: &Config,
        active_sigs: &[MemSignature],
        global_bytes: &AtomicU64,
        budget_hit: &AtomicBool,
        explicit_target: bool,
    ) -> (ProcRamEntry, Vec<MemFinding>, u64) {
        let low_name = name.to_ascii_lowercase();
        let is_emulator = EMULATOR_PROCS.contains(&low_name.as_str());
        let skip_text_jit = !explicit_target && TEXT_AND_JIT_SKIP.contains(&low_name.as_str());

        let mut entry = ProcRamEntry {
            pid,
            name: name.to_string(),
            exe: String::new(),
            working_set: 0,
            private_bytes: 0,
            rwx_regions: 0,
            unbacked_pe: 0,
            scanned_bytes: 0,
            accessible: false,
        };
        let mut findings = Vec::new();
        let mut regions_checked: u64 = 0;

        if pid <= 4 || cfg.exclude_pids.contains(&pid) {
            return (entry, findings, 0);
        }

        let h_raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if h_raw.is_null() {
            // Fallback limitado apenas para contadores de RAM e caminho
            let h_lim = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !h_lim.is_null() {
                let _g = SafeHandle(h_lim);
                entry.exe = query_exe_path(h_lim);
                let (ws, priv_b) = query_mem_counters(h_lim);
                entry.working_set = ws;
                entry.private_bytes = priv_b;
            }
            return (entry, findings, 0);
        }
        let _guard = SafeHandle(h_raw);
        entry.accessible = true;
        entry.exe = query_exe_path(h_raw);
        let (ws, priv_b) = query_mem_counters(h_raw);
        entry.working_set = ws;
        entry.private_bytes = priv_b;

        let skip_ext_lsp = !explicit_target && {
            let exl = entry.exe.to_ascii_lowercase();
            exl.contains("\\.vscode\\extensions\\")
                || exl.contains("\\.cursor\\extensions\\")
                || exl.contains("\\.windsurf\\extensions\\")
                || exl.contains("\\.antigravity-ide\\extensions\\")
        };
        if skip_text_jit || skip_ext_lsp {
            return (entry, findings, 0);
        }

        // Emuladores recebem limite dobrado automaticamente para não perder payloads grandes
        let proc_limit = if explicit_target {
            cfg.max_bytes_per_proc.max(1024 * 1024 * 1024)
        } else if is_emulator {
            cfg.max_bytes_per_proc.saturating_mul(2)
        } else {
            cfg.max_bytes_per_proc
        };

        let chunk_size: usize = 1024 * 1024; // 1 MB
        let overlap: usize = 128;
        let mut buf = vec![0u8; chunk_size + overlap];
        let mut seen_tags: HashSet<&'static str> = HashSet::new();
        let mut addr: usize = 0;
        let max_addr: usize = if size_of::<usize>() == 8 { 0x0000_7FFF_FFFF_0000 } else { 0x7FFF_0000 };
        let mut proc_read: usize = 0;
        let mut rwx_total_bytes: u64 = 0;
        let mut reported_pe = 0u32;

        while addr < max_addr && proc_read < proc_limit {
            if !explicit_target && global_bytes.load(Ordering::Relaxed) >= cfg.max_bytes_total {
                budget_hit.store(true, Ordering::Relaxed);
                break;
            }
            let mut mbi: MemoryBasicInformation = unsafe { zeroed() };
            let q = unsafe {
                VirtualQueryEx(h_raw, addr as *const c_void, &mut mbi, size_of::<MemoryBasicInformation>())
            };
            if q == 0 || mbi.region_size == 0 {
                break;
            }
            let next_addr = match mbi.base_address.checked_add(mbi.region_size) {
                Some(n) if n > addr => n,
                _ => break,
            };
            addr = next_addr;

            if mbi.state != MEM_COMMIT || !is_readable_protect(mbi.protect) {
                continue;
            }
            regions_checked += 1;

            let is_private = mbi.type_ == MEM_PRIVATE;
            let is_exec = is_exec_protect(mbi.protect);
            let is_rwx = (mbi.protect & 0xFF) == PAGE_EXECUTE_READWRITE;

            if is_private && is_rwx && mbi.region_size >= 4096 {
                entry.rwx_regions = entry.rwx_regions.saturating_add(1);
                rwx_total_bytes = rwx_total_bytes.saturating_add(mbi.region_size as u64);
            }

            // Foca leitura em regiões MEM_PRIVATE (heap, stack, payloads injetados, shellcode, configs)
            // ou se for alvo explícito/emulador inclui regiões executáveis mapeadas.
            if !is_private && !explicit_target {
                continue;
            }
            // Pula regiões gigantes de VRAM/framebuffer (> 64 MB) que não sejam RWX em scan global
            if mbi.region_size > 64 * 1024 * 1024 && !is_rwx && !explicit_target {
                continue;
            }

            let mut offset: usize = 0;
            let mut carry_len: usize = 0;
            while offset < mbi.region_size && proc_read < proc_limit {
                if !explicit_target && global_bytes.load(Ordering::Relaxed) >= cfg.max_bytes_total {
                    budget_hit.store(true, Ordering::Relaxed);
                    break;
                }
                let to_read = (mbi.region_size - offset).min(chunk_size).min(proc_limit - proc_read);
                let mut actually_read: usize = 0;
                let ok = unsafe {
                    ReadProcessMemory(
                        h_raw,
                        (mbi.base_address + offset) as *const c_void,
                        buf.as_mut_ptr().add(carry_len) as *mut c_void,
                        to_read,
                        &mut actually_read,
                    )
                };
                if ok == 0 || actually_read == 0 {
                    break;
                }
                proc_read += actually_read;
                global_bytes.fetch_add(actually_read as u64, Ordering::Relaxed);

                let slice = &buf[..carry_len + actually_read];

                // 1. Detecção de PE manual-mapped / reflective DLL em MEM_PRIVATE executável
                if offset == 0 && is_private && is_exec && mbi.region_size >= 4096 && reported_pe < 3 {
                    let head = &buf[carry_len..carry_len + actually_read.min(4096)];
                    if has_valid_pe_header(head) {
                        entry.unbacked_pe = entry.unbacked_pe.saturating_add(1);
                        reported_pe += 1;
                        let target_lbl = if is_emulator {
                            "Injeção de DLL em Emulador (PE Oculto em RAM)".to_string()
                        } else {
                            "Binário PE Oculto em Memória (Manual-Map)".to_string()
                        };
                        findings.push(MemFinding {
                            target: target_lbl,
                            domain: "cheat_injetor".to_string(),
                            category: "mem_pe_oculto".to_string(),
                            confidence: if is_emulator || is_rwx { "alta".to_string() } else { "media".to_string() },
                            weight: if is_emulator { 14 } else if is_rwx { 10 } else { 7 },
                            pid,
                            process_name: name.to_string(),
                            exe: entry.exe.clone(),
                            address: mbi.base_address as u64,
                            region_size: mbi.region_size,
                            encoding: "pe_header".to_string(),
                            detail: format!(
                                "Cabeçalho MZ/PE válido em memória MEM_PRIVATE executável (prot=0x{:X}, {} KB) em {} (PID {}) @ 0x{:X}",
                                mbi.protect, mbi.region_size / 1024, name, pid, mbi.base_address
                            ),
                            dedup_key: format!("mem_pe:{}:0x{:x}", low_name, mbi.base_address),
                        });
                    }
                }

                // 2. Busca de assinaturas ASCII e UTF-16LE case-insensitive
                for sig in active_sigs {
                    if seen_tags.contains(sig.tag) {
                        continue;
                    }
                    if let Some(pos) = find_ascii_ci(slice, sig.needle) {
                        seen_tags.insert(sig.tag);
                        let hit_addr = (mbi.base_address + offset).saturating_sub(carry_len) + pos;
                        let kw = String::from_utf8_lossy(sig.needle);
                        findings.push(MemFinding {
                            target: sig.target.to_string(),
                            domain: sig.domain.to_string(),
                            category: "mem_assinatura_ascii".to_string(),
                            confidence: sig.confidence.to_string(),
                            weight: sig.weight,
                            pid,
                            process_name: name.to_string(),
                            exe: entry.exe.clone(),
                            address: hit_addr as u64,
                            region_size: mbi.region_size,
                            encoding: "ascii".to_string(),
                            detail: format!(
                                "Assinatura '{}' (ASCII) encontrada na RAM de {} (PID {}) @ 0x{:X}",
                                kw, name, pid, hit_addr
                            ),
                            dedup_key: format!("mem_sig:{}:{}:{}", sig.tag, pid, low_name),
                        });
                    } else if let Some(pos) = find_utf16le_ci(slice, sig.needle) {
                        seen_tags.insert(sig.tag);
                        let hit_addr = (mbi.base_address + offset).saturating_sub(carry_len) + pos;
                        let kw = String::from_utf8_lossy(sig.needle);
                        findings.push(MemFinding {
                            target: sig.target.to_string(),
                            domain: sig.domain.to_string(),
                            category: "mem_assinatura_utf16".to_string(),
                            confidence: sig.confidence.to_string(),
                            weight: sig.weight,
                            pid,
                            process_name: name.to_string(),
                            exe: entry.exe.clone(),
                            address: hit_addr as u64,
                            region_size: mbi.region_size,
                            encoding: "utf16le".to_string(),
                            detail: format!(
                                "Assinatura '{}' (UTF-16LE) encontrada na RAM de {} (PID {}) @ 0x{:X}",
                                kw, name, pid, hit_addr
                            ),
                            dedup_key: format!("mem_sig:{}:{}:{}", sig.tag, pid, low_name),
                        });
                    }
                }

                // Mantém sobreposição de 128 bytes para assinaturas na fronteira do chunk
                let total_valid = carry_len + actually_read;
                if total_valid > overlap {
                    buf.copy_within(total_valid - overlap..total_valid, 0);
                    carry_len = overlap;
                } else {
                    carry_len = total_valid;
                }
                offset += actually_read;
            }
        }

        entry.scanned_bytes = proc_read as u64;

        // Alerta de múltiplas regiões RWX privadas em processos de emulador (ou alvo explícito)
        if (is_emulator || explicit_target) && entry.rwx_regions >= 6 && rwx_total_bytes >= 512 * 1024 {
            findings.push(MemFinding {
                target: if is_emulator {
                    format!("Memória RWX em Emulador ({})", name)
                } else {
                    format!("Memória RWX Privada ({})", name)
                },
                domain: "contextual".to_string(),
                category: "mem_rwx_privada".to_string(),
                confidence: "info".to_string(),
                weight: 3,
                pid,
                process_name: name.to_string(),
                exe: entry.exe.clone(),
                address: 0,
                region_size: rwx_total_bytes as usize,
                encoding: "rwx".to_string(),
                detail: format!(
                    "{} (PID {}) possui {} regiões MEM_PRIVATE RWX ({:.1} MB) — pode ser JIT do emulador ou shellcode/hook injetado",
                    name, pid, entry.rwx_regions, rwx_total_bytes as f64 / (1024.0 * 1024.0)
                ),
                dedup_key: format!("mem_rwx:{}:{}", low_name, pid),
            });
        }

        (entry, findings, regions_checked)
    }
}

fn parse_args() -> Result<Config, i32> {
    let mut cfg = Config {
        profile: "freefire".to_string(),
        target_pid: None,
        exclude_pids: HashSet::new(),
        max_bytes_per_proc: 128 * 1024 * 1024,
        max_bytes_total: 1536 * 1024 * 1024,
        top_n: 25,
        progress: false,
    };
    let mut args = env::args().skip(1);
    let mut custom_proc = false;
    let mut custom_total = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--version" | "-V" => {
                println!("rawsearcher_memscan 1.0.0");
                return Err(0);
            }
            "--help" | "-h" => {
                println!(
                    "rawsearcher_memscan 1.0.0 — Scanner de memória RAM em Rust (somente leitura)\n\
                     Uso: rawsearcher_memscan [--profile freefire|generico] [--deep] [--pid PID] \
                     [--exclude-pid PID] [--max-mb-proc N] [--max-mb-total N] [--top N] [--progress]"
                );
                return Err(0);
            }
            "--profile" => {
                if let Some(v) = args.next() {
                    cfg.profile = v.to_ascii_lowercase();
                }
            }
            "--deep" => {
                if !custom_proc {
                    cfg.max_bytes_per_proc = 512 * 1024 * 1024;
                }
                if !custom_total {
                    cfg.max_bytes_total = 4096 * 1024 * 1024;
                }
            }
            "--pid" => {
                if let Some(v) = args.next() {
                    cfg.target_pid = v.parse::<u32>().ok();
                }
            }
            "--exclude-pid" => {
                if let Some(v) = args.next() {
                    if let Ok(p) = v.parse::<u32>() {
                        cfg.exclude_pids.insert(p);
                    }
                }
            }
            "--max-mb-proc" => {
                if let Some(v) = args.next() {
                    if let Ok(mb) = v.parse::<usize>() {
                        cfg.max_bytes_per_proc = mb.max(1).saturating_mul(1024 * 1024);
                        custom_proc = true;
                    }
                }
            }
            "--max-mb-total" => {
                if let Some(v) = args.next() {
                    if let Ok(mb) = v.parse::<u64>() {
                        cfg.max_bytes_total = mb.max(16).saturating_mul(1024 * 1024);
                        custom_total = true;
                    }
                }
            }
            "--top" => {
                if let Some(v) = args.next() {
                    if let Ok(n) = v.parse::<usize>() {
                        cfg.top_n = n.clamp(1, 200);
                    }
                }
            }
            "--progress" => cfg.progress = true,
            _ => {}
        }
    }
    Ok(cfg)
}

#[cfg(windows)]
fn main() {
    let mut cfg = match parse_args() {
        Ok(c) => c,
        Err(code) => std::process::exit(code),
    };
    cfg.exclude_pids.insert(win::current_pid());

    let started = Instant::now();
    let ram = win::get_system_ram();
    let mut procs = win::list_processes();
    let explicit_target = cfg.target_pid.is_some();

    if let Some(tpid) = cfg.target_pid {
        procs.retain(|(p, _)| *p == tpid);
        cfg.exclude_pids.remove(&tpid);
    }

    // Prioriza processos de emulador antes de atingir o orçamento global de RAM
    procs.sort_by_key(|(_, nm)| {
        let low = nm.to_ascii_lowercase();
        if EMULATOR_PROCS.contains(&low.as_str()) { 0u8 } else { 1u8 }
    });

    let active_sigs: Vec<MemSignature> = SIGNATURES
        .iter()
        .copied()
        .filter(|s| cfg.profile == "freefire" || !s.freefire_only)
        .collect();

    let total_procs = procs.len();
    let next_idx = AtomicUsize::new(0);
    let done_count = AtomicUsize::new(0);
    let global_bytes = AtomicU64::new(0);
    let total_regions = AtomicU64::new(0);
    let access_denied = AtomicUsize::new(0);
    let budget_hit = AtomicBool::new(false);

    let all_entries: Mutex<Vec<ProcRamEntry>> = Mutex::new(Vec::with_capacity(total_procs));
    let all_findings: Mutex<Vec<MemFinding>> = Mutex::new(Vec::new());

    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 8))
        .unwrap_or(4)
        .min(total_procs.max(1));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= total_procs {
                    break;
                }
                let (pid, ref name) = procs[idx];
                let (entry, finds, regs) = win::scan_single_process(
                    pid,
                    name,
                    &cfg,
                    &active_sigs,
                    &global_bytes,
                    &budget_hit,
                    explicit_target,
                );
                if !entry.accessible && pid > 4 && !cfg.exclude_pids.contains(&pid) {
                    access_denied.fetch_add(1, Ordering::Relaxed);
                }
                total_regions.fetch_add(regs, Ordering::Relaxed);
                {
                    let mut g = all_entries.lock().unwrap();
                    g.push(entry);
                }
                if !finds.is_empty() {
                    let mut gf = all_findings.lock().unwrap();
                    gf.extend(finds);
                }
                let d = done_count.fetch_add(1, Ordering::Relaxed) + 1;
                if cfg.progress && (d % 15 == 0 || d == total_procs) {
                    let mb = global_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
                    emit_progress(true, d, total_procs, name, mb);
                }
            });
        }
    });

    let mut entries = all_entries.into_inner().unwrap();
    let findings = all_findings.into_inner().unwrap();
    let scanned_procs = entries.iter().filter(|e| e.scanned_bytes > 0).count();
    let total_rwx: u64 = entries.iter().map(|e| e.rwx_regions as u64).sum();
    let total_unbacked_pe: u64 = entries.iter().map(|e| e.unbacked_pe as u64).sum();

    entries.sort_by(|a, b| b.working_set.cmp(&a.working_set));
    entries.truncate(cfg.top_n);

    let dur_ms = started.elapsed().as_millis();
    let bytes_read = global_bytes.load(Ordering::Relaxed);

    // Emite JSON limpo e determinístico em stdout (zero dependências externas)
    let mut out = String::with_capacity(16384);
    out.push('{');
    out.push_str("\"engine\":\"rawsearcher_memscan_rust\",\"version\":\"1.0.0\",");
    out.push_str(&format!("\"profile\":\"{}\",", escape_json(&cfg.profile)));
    out.push_str(&format!("\"duration_ms\":{},", dur_ms));
    out.push_str(&format!("\"workers\":{},", workers));
    out.push_str("\"system_ram\":{");
    out.push_str(&format!("\"memory_load_pct\":{},", ram.memory_load_pct));
    out.push_str(&format!("\"total_phys_bytes\":{},", ram.total_phys));
    out.push_str(&format!("\"used_phys_bytes\":{},", ram.used_phys));
    out.push_str(&format!("\"avail_phys_bytes\":{},", ram.avail_phys));
    out.push_str(&format!("\"total_pagefile_bytes\":{},", ram.total_pagefile));
    out.push_str(&format!("\"avail_pagefile_bytes\":{},", ram.avail_pagefile));
    out.push_str(&format!("\"commit_total_bytes\":{},", ram.commit_total));
    out.push_str(&format!("\"commit_limit_bytes\":{},", ram.commit_limit));
    out.push_str(&format!("\"system_cache_bytes\":{},", ram.system_cache));
    out.push_str(&format!("\"kernel_total_bytes\":{},", ram.kernel_total));
    out.push_str(&format!("\"kernel_paged_bytes\":{},", ram.kernel_paged));
    out.push_str(&format!("\"kernel_nonpaged_bytes\":{},", ram.kernel_nonpaged));
    out.push_str(&format!("\"handle_count\":{},", ram.handle_count));
    out.push_str(&format!("\"process_count\":{},", ram.process_count));
    out.push_str(&format!("\"thread_count\":{}", ram.thread_count));
    out.push_str("},");

    out.push_str("\"stats\":{");
    out.push_str(&format!("\"processes_total\":{},", total_procs));
    out.push_str(&format!("\"processes_scanned\":{},", scanned_procs));
    out.push_str(&format!("\"processes_access_denied\":{},", access_denied.load(Ordering::Relaxed)));
    out.push_str(&format!("\"regions_checked\":{},", total_regions.load(Ordering::Relaxed)));
    out.push_str(&format!("\"bytes_read\":{},", bytes_read));
    out.push_str(&format!("\"scanned_mb\":{:.2},", bytes_read as f64 / (1024.0 * 1024.0)));
    out.push_str(&format!("\"budget_reached\":{},", if budget_hit.load(Ordering::Relaxed) { "true" } else { "false" }));
    out.push_str(&format!("\"total_rwx_regions\":{},", total_rwx));
    out.push_str(&format!("\"total_unbacked_pe\":{}", total_unbacked_pe));
    out.push_str("},");

    out.push_str("\"top_processes\":[");
    for (i, e) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"pid\":{},\"name\":\"{}\",\"exe\":\"{}\",\"working_set_bytes\":{},\"private_bytes\":{},\"rwx_regions\":{},\"unbacked_pe\":{},\"scanned_bytes\":{},\"accessible\":{}}}",
            e.pid,
            escape_json(&e.name),
            escape_json(&e.exe),
            e.working_set,
            e.private_bytes,
            e.rwx_regions,
            e.unbacked_pe,
            e.scanned_bytes,
            if e.accessible { "true" } else { "false" }
        ));
    }
    out.push_str("],");

    out.push_str("\"findings\":[");
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"target\":\"{}\",\"domain\":\"{}\",\"category\":\"{}\",\"confidence\":\"{}\",\"weight\":{},\"pid\":{},\"process_name\":\"{}\",\"exe\":\"{}\",\"address\":\"0x{:X}\",\"region_size\":{},\"encoding\":\"{}\",\"detail\":\"{}\",\"dedup_key\":\"{}\"}}",
            escape_json(&f.target),
            escape_json(&f.domain),
            escape_json(&f.category),
            escape_json(&f.confidence),
            f.weight,
            f.pid,
            escape_json(&f.process_name),
            escape_json(&f.exe),
            f.address,
            f.region_size,
            escape_json(&f.encoding),
            escape_json(&f.detail),
            escape_json(&f.dedup_key)
        ));
    }
    out.push_str("]}");

    println!("{}", out);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("rawsearcher_memscan foi feito exclusivamente para Windows.");
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_ci_finds_mixed_case() {
        let hay = b"hello C:\\Program Files\\BlueStacks_nxt\\HD-Player.exe world";
        assert!(find_ascii_ci(hay, b"bluestacks_nxt\\hd-player.exe").is_some());
        assert!(find_ascii_ci(hay, b"projecttitan.exe").is_none());
    }

    #[test]
    fn utf16le_ci_finds_wide_string() {
        let wide: Vec<u8> = "Injected FFH4X Loader"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert!(find_utf16le_ci(&wide, b"ffh4x").is_some());
        assert!(find_utf16le_ci(&wide, b"kdmapper").is_none());
    }

    #[test]
    fn detects_valid_pe_header_and_rejects_junk() {
        let mut pe = vec![0u8; 0x100];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert!(has_valid_pe_header(&pe));

        let mut bad = pe.clone();
        bad[0x80] = b'X';
        assert!(!has_valid_pe_header(&bad));
        assert!(!has_valid_pe_header(b"MZshort"));
    }

    #[test]
    fn json_escaping_handles_control_and_quotes() {
        let escaped = escape_json("C:\\Temp\\\"a\"\nb\t\x01");
        assert_eq!(escaped, "C:\\\\Temp\\\\\\\"a\\\"\\nb\\t\\u0001");
    }
}
