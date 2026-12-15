//! 纯用户态 Win32 内存与进程后端实现（基于 `windows-sys`）。
//!
//! 严禁使用内核驱动、DLL/代码注入或 `VirtualProtectEx`。

#[cfg(windows)]
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::backend::MemoryBackend;
use crate::model::{MemoryRegion, ModuleInfo, RawProcessInfo};

#[cfg(windows)]
use crate::safety;

/// 默认的纯用户态 Windows 后端。
#[derive(Debug, Default)]
pub struct WinMemoryBackend;

impl WinMemoryBackend {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::OsString;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        CloseHandle, BOOL, FALSE, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, STILL_ACTIVE, TRUE,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };
    use windows_sys::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION};
    use windows_sys::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_UNKNOWN;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, IsWow64Process2, OpenProcess, QueryFullProcessImageNameW,
        PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_OPERATION,
        PROCESS_VM_READ, PROCESS_VM_WRITE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetForegroundWindow, GetWindowTextLengthW, GetWindowTextW,
        GetWindowThreadProcessId, IsWindowVisible,
    };

    struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        fn open(access: u32, pid: u32) -> Result<Self, String> {
            // SAFETY: 纯用户态标准 OpenProcess 调用，返回空句柄时立即报错，Drop 时关闭句柄。
            let h = unsafe { OpenProcess(access, FALSE, pid) };
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                let err = std::io::Error::last_os_error();
                return Err(format!("无法打开进程 PID {pid}：{err}"));
            }
            Ok(Self(h))
        }

        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: 句柄归 OwnedHandle 独占管理。
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn utf16_slice_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        OsString::from_wide(&buf[..len])
            .to_string_lossy()
            .into_owned()
    }

    fn query_exe_path_by_handle(handle: HANDLE) -> Option<String> {
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        // SAFETY: buf 有效且 size 传入缓冲区字符长度。
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
        if ok != 0 && size > 0 {
            Some(
                OsString::from_wide(&buf[..size as usize])
                    .to_string_lossy()
                    .into_owned(),
            )
        } else {
            None
        }
    }

    fn query_arch_bits_by_handle(handle: HANDLE) -> u8 {
        let mut process_machine: u16 = 0;
        let mut native_machine: u16 = 0;
        // SAFETY: 两个输出指针有效。
        let ok = unsafe { IsWow64Process2(handle, &mut process_machine, &mut native_machine) };
        if ok != 0 {
            if process_machine != IMAGE_FILE_MACHINE_UNKNOWN {
                32
            } else {
                64
            }
        } else if cfg!(target_pointer_width = "64") {
            64
        } else {
            32
        }
    }

    /// 底层纵深防御：每次打开 VM 读写句柄前，按 PID 再查一次进程名并过一遍黑名单。
    fn verify_pid_not_blacklisted(pid: u32) -> Result<(), String> {
        let h = OwnedHandle::open(PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
        if let Some(exe_path) = query_exe_path_by_handle(h.raw()) {
            let name = exe_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&exe_path)
                .to_string();
            safety::check_process_name(&name).into_result()?;
            if let Some(parent) = safety::exe_parent_dir(Some(&exe_path)) {
                let entries = list_dir_entries_impl(parent);
                safety::check_anticheat_companions(&name, Some(&exe_path), &entries, &[])
                    .into_result()?;
            }
        }
        Ok(())
    }

    struct EnumCtx {
        foreground_pid: u32,
        windows: HashMap<u32, String>,
    }

    unsafe extern "system" fn enum_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if IsWindowVisible(hwnd) == 0 {
            return TRUE;
        }
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return TRUE;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return TRUE;
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let written = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if written <= 0 {
            return TRUE;
        }
        let title = OsString::from_wide(&buf[..written as usize])
            .to_string_lossy()
            .trim()
            .to_string();
        if title.is_empty() {
            return TRUE;
        }
        let ctx = &mut *(lparam as *mut EnumCtx);
        ctx.windows
            .entry(pid)
            .and_modify(|existing| {
                if title.len() > existing.len() {
                    *existing = title.clone();
                }
            })
            .or_insert(title);
        TRUE
    }

    pub fn list_window_processes_impl() -> Result<Vec<RawProcessInfo>, String> {
        // SAFETY: 标准用户态窗口枚举。
        let fg_hwnd = unsafe { GetForegroundWindow() };
        let mut fg_pid: u32 = 0;
        if !fg_hwnd.is_null() {
            // SAFETY: fg_hwnd 来自 GetForegroundWindow。
            unsafe {
                GetWindowThreadProcessId(fg_hwnd, &mut fg_pid);
            }
        }
        let mut ctx = EnumCtx {
            foreground_pid: fg_pid,
            windows: HashMap::new(),
        };
        // SAFETY: 传入栈上 ctx 指针，EnumWindows 同步执行完毕后返回。
        unsafe {
            EnumWindows(
                Some(enum_windows_proc),
                (&mut ctx as *mut EnumCtx) as LPARAM,
            );
        }

        let mut list = Vec::new();
        for (pid, window_title) in ctx.windows {
            let Ok(h) = OwnedHandle::open(PROCESS_QUERY_LIMITED_INFORMATION, pid) else {
                continue;
            };
            let exe_path = query_exe_path_by_handle(h.raw());
            let Some(ref path_str) = exe_path else {
                continue;
            };
            let process_name = path_str
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(path_str)
                .to_string();
            let arch_bits = query_arch_bits_by_handle(h.raw());
            list.push(RawProcessInfo {
                pid,
                process_name,
                exe_path,
                window_title,
                arch_bits,
                is_foreground: pid == ctx.foreground_pid,
            });
        }
        list.sort_by(|a, b| {
            b.is_foreground
                .cmp(&a.is_foreground)
                .then_with(|| {
                    a.process_name
                        .to_ascii_lowercase()
                        .cmp(&b.process_name.to_ascii_lowercase())
                })
                .then_with(|| a.pid.cmp(&b.pid))
        });
        Ok(list)
    }

    pub fn is_process_alive_impl(pid: u32) -> bool {
        let Ok(h) = OwnedHandle::open(PROCESS_QUERY_LIMITED_INFORMATION, pid) else {
            return false;
        };
        let mut code: u32 = 0;
        // SAFETY: 句柄有效且输出指针有效。
        let ok = unsafe { GetExitCodeProcess(h.raw(), &mut code) };
        ok != 0 && code == STILL_ACTIVE as u32
    }

    pub fn is_32bit_impl(pid: u32) -> Result<bool, String> {
        let h = OwnedHandle::open(PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
        Ok(query_arch_bits_by_handle(h.raw()) == 32)
    }

    pub fn list_modules_impl(pid: u32) -> Result<Vec<ModuleInfo>, String> {
        // 先检查进程名和所在目录是否命中黑名单，再创建模块快照
        verify_pid_not_blacklisted(pid)?;
        // SAFETY: CreateToolhelp32Snapshot 为标准用户态快照接口。
        let snap =
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            let err = std::io::Error::last_os_error();
            return Err(format!("无法枚举进程 PID {pid} 的模块列表：{err}"));
        }
        let _guard = OwnedHandle(snap);

        let mut modules = Vec::new();
        // SAFETY: MODULEENTRY32W 为纯 POD 结构体，设置 dwSize 后调用 Module32FirstW。
        unsafe {
            let mut entry: MODULEENTRY32W = zeroed();
            entry.dwSize = size_of::<MODULEENTRY32W>() as u32;
            if Module32FirstW(snap, &mut entry) != 0 {
                loop {
                    let name = utf16_slice_to_string(&entry.szModule);
                    let path = utf16_slice_to_string(&entry.szExePath);
                    modules.push(ModuleInfo {
                        name,
                        path: if path.is_empty() { None } else { Some(path) },
                        base_address: entry.modBaseAddr as usize as u64,
                        size: entry.modBaseSize as usize,
                    });
                    if Module32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
        }
        Ok(modules)
    }

    pub fn list_dir_entries_impl(dir: &Path) -> Vec<String> {
        let Ok(rd) = fs::read_dir(dir) else {
            return Vec::new();
        };
        rd.filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .take(512)
            .collect()
    }

    fn query_region_with_handle(handle: HANDLE, address: u64) -> Result<MemoryRegion, String> {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        // SAFETY: VirtualQueryEx 只读查询目标页元数据。
        let ret = unsafe {
            VirtualQueryEx(
                handle,
                address as usize as *const _,
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if ret == 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("VirtualQueryEx(0x{address:X}) 失败：{err}"));
        }
        Ok(MemoryRegion {
            base_address: mbi.BaseAddress as usize as u64,
            region_size: mbi.RegionSize,
            state: mbi.State,
            protect: mbi.Protect,
            mem_type: mbi.Type,
        })
    }

    pub fn query_region_impl(pid: u32, address: u64) -> Result<MemoryRegion, String> {
        verify_pid_not_blacklisted(pid)?;
        let h = OwnedHandle::open(PROCESS_QUERY_INFORMATION, pid)?;
        query_region_with_handle(h.raw(), address)
    }

    pub fn enumerate_regions_impl(pid: u32) -> Result<Vec<MemoryRegion>, String> {
        verify_pid_not_blacklisted(pid)?;
        let h = OwnedHandle::open(PROCESS_QUERY_INFORMATION, pid)?;
        let max_user_addr: u64 = if query_arch_bits_by_handle(h.raw()) == 32 {
            0x7FFF_0000
        } else {
            0x0000_7FFF_FFFF_0000
        };
        let mut addr: u64 = 0x1_0000;
        let mut regions = Vec::new();
        while addr < max_user_addr {
            let Ok(region) = query_region_with_handle(h.raw(), addr) else {
                break;
            };
            if region.region_size == 0 {
                break;
            }
            if safety::is_scannable_private_rw_region(&region) {
                regions.push(region);
            }
            match region.base_address.checked_add(region.region_size as u64) {
                Some(next) if next > addr => addr = next,
                _ => break,
            }
        }
        Ok(regions)
    }

    pub fn read_memory_impl(pid: u32, address: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        verify_pid_not_blacklisted(pid)?;
        let h = OwnedHandle::open(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, pid)?;
        let mut buf = vec![0u8; len];
        let mut read_bytes: usize = 0;
        // SAFETY: buf 已分配 len 字节，read_bytes 为有效输出指针。
        let ok = unsafe {
            ReadProcessMemory(
                h.raw(),
                address as usize as *const _,
                buf.as_mut_ptr() as *mut _,
                len,
                &mut read_bytes,
            )
        };
        if ok == 0 || read_bytes != len {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "读取内存 0x{address:X}（{len} 字节）失败（实际读取 {read_bytes} 字节）：{err}"
            ));
        }
        Ok(buf)
    }

    pub fn write_memory_impl(pid: u32, address: u64, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() {
            return Err("写入字节不能为空".to_string());
        }
        verify_pid_not_blacklisted(pid)?;
        let h = OwnedHandle::open(
            PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION,
            pid,
        )?;
        // 写入前在底层再做一次 VirtualQueryEx 可写数据页校验，绝不对可执行页调用 VirtualProtectEx 或写入
        let region = query_region_with_handle(h.raw(), address)?;
        safety::validate_writable_data_region(&region, address, bytes.len())?;

        let mut written: usize = 0;
        // SAFETY: bytes 有效，目标页已经验证为 PAGE_READWRITE / PAGE_WRITECOPY。
        let ok = unsafe {
            WriteProcessMemory(
                h.raw(),
                address as usize as *mut _,
                bytes.as_ptr() as *const _,
                bytes.len(),
                &mut written,
            )
        };
        if ok == 0 || written != bytes.len() {
            let err = std::io::Error::last_os_error();
            let _ = null_mut::<u8>();
            return Err(format!(
                "写入内存 0x{address:X}（{} 字节）失败（实际写入 {written} 字节）：{err}",
                bytes.len()
            ));
        }
        Ok(())
    }
}

impl MemoryBackend for WinMemoryBackend {
    fn list_window_processes(&self) -> Result<Vec<RawProcessInfo>, String> {
        #[cfg(windows)]
        {
            imp::list_window_processes_impl()
        }
        #[cfg(not(windows))]
        {
            Ok(Vec::new())
        }
    }

    fn is_process_alive(&self, pid: u32) -> bool {
        #[cfg(windows)]
        {
            imp::is_process_alive_impl(pid)
        }
        #[cfg(not(windows))]
        {
            let _ = pid;
            false
        }
    }

    fn is_32bit(&self, pid: u32) -> Result<bool, String> {
        #[cfg(windows)]
        {
            imp::is_32bit_impl(pid)
        }
        #[cfg(not(windows))]
        {
            let _ = pid;
            Ok(false)
        }
    }

    fn list_modules(&self, pid: u32) -> Result<Vec<ModuleInfo>, String> {
        #[cfg(windows)]
        {
            imp::list_modules_impl(pid)
        }
        #[cfg(not(windows))]
        {
            let _ = pid;
            Ok(Vec::new())
        }
    }

    fn list_dir_entries(&self, dir: &Path) -> Vec<String> {
        let Ok(rd) = fs::read_dir(dir) else {
            return Vec::new();
        };
        rd.filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .take(512)
            .collect()
    }

    fn query_region(&self, pid: u32, address: u64) -> Result<MemoryRegion, String> {
        #[cfg(windows)]
        {
            imp::query_region_impl(pid, address)
        }
        #[cfg(not(windows))]
        {
            let _ = (pid, address);
            Err("当前平台不支持 Win32 内存查询".to_string())
        }
    }

    fn enumerate_regions(&self, pid: u32) -> Result<Vec<MemoryRegion>, String> {
        #[cfg(windows)]
        {
            imp::enumerate_regions_impl(pid)
        }
        #[cfg(not(windows))]
        {
            let _ = pid;
            Ok(Vec::new())
        }
    }

    fn read_memory(&self, pid: u32, address: u64, len: usize) -> Result<Vec<u8>, String> {
        #[cfg(windows)]
        {
            imp::read_memory_impl(pid, address, len)
        }
        #[cfg(not(windows))]
        {
            let _ = (pid, address, len);
            Err("当前平台不支持 Win32 内存读取".to_string())
        }
    }

    fn write_memory(&self, pid: u32, address: u64, bytes: &[u8]) -> Result<(), String> {
        #[cfg(windows)]
        {
            imp::write_memory_impl(pid, address, bytes)
        }
        #[cfg(not(windows))]
        {
            let _ = (pid, address, bytes);
            Err("当前平台不支持 Win32 内存写入".to_string())
        }
    }
}
