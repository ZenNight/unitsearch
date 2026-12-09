"""Bindings Win32 via ctypes (zero dependências externas e independentes de idioma).

Todas as funções definem explicitamente argtypes/restype para compatibilidade
estrita com Python 64-bit e 32-bit no Windows 10/11.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
from typing import Any, Iterator, Optional

IS_WINDOWS = os.name == "nt"

if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    version_dll = ctypes.WinDLL("version", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)

    try:
        dnsapi = ctypes.WinDLL("dnsapi", use_last_error=True)
    except OSError:
        dnsapi = None

    ULONG_PTR = ctypes.c_size_t
    SIZE_T = ctypes.c_size_t
    HANDLE = wintypes.HANDLE
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    # Constantes
    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    LIST_MODULES_ALL = 0x03

    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    FILE_SHARE_DELETE = 0x00000004
    OPEN_EXISTING = 3
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000

    FSCTL_QUERY_USN_JOURNAL = 0x000900F4
    FSCTL_READ_USN_JOURNAL = 0x000900BB

    SC_MANAGER_ENUMERATE_SERVICE = 0x0004
    SERVICE_WIN32 = 0x00000030
    SERVICE_DRIVER = 0x0000000B
    SERVICE_STATE_ALL = 0x00000003
    SC_ENUM_PROCESS_INFO = 0

    AF_INET = 2
    AF_INET6 = 23
    TCP_TABLE_OWNER_PID_LISTENER = 3
    TCP_TABLE_OWNER_PID_ALL = 5
    MIB_TCP_STATE_LISTEN = 2

    COMPRESSION_FORMAT_XPRESS_HUFF = 0x0004

    DRIVE_UNKNOWN = 0
    DRIVE_NO_ROOT_DIR = 1
    DRIVE_REMOVABLE = 2
    DRIVE_FIXED = 3
    DRIVE_REMOTE = 4
    DRIVE_CDROM = 5
    DRIVE_RAMDISK = 6

    # Structs
    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ULONG_PTR),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class PROCESS_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("Reserved1", ctypes.c_void_p),
            ("PebBaseAddress", ctypes.c_void_p),
            ("Reserved2", ctypes.c_void_p * 2),
            ("UniqueProcessId", ULONG_PTR),
            ("Reserved3", ctypes.c_void_p),
        ]

    class UNICODE_STRING(ctypes.Structure):
        _fields_ = [
            ("Length", wintypes.USHORT),
            ("MaximumLength", wintypes.USHORT),
            ("Buffer", ctypes.c_void_p),
        ]

    class WIN32_FIND_DATAW(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("dwReserved0", wintypes.DWORD),
            ("dwReserved1", wintypes.DWORD),
            ("cFileName", wintypes.WCHAR * 260),
            ("cAlternateFileName", wintypes.WCHAR * 14),
        ]

    class SERVICE_STATUS_PROCESS(ctypes.Structure):
        _fields_ = [
            ("dwServiceType", wintypes.DWORD),
            ("dwCurrentState", wintypes.DWORD),
            ("dwControlsAccepted", wintypes.DWORD),
            ("dwWin32ExitCode", wintypes.DWORD),
            ("dwServiceSpecificExitCode", wintypes.DWORD),
            ("dwCheckPoint", wintypes.DWORD),
            ("dwWaitHint", wintypes.DWORD),
            ("dwProcessId", wintypes.DWORD),
            ("dwServiceFlags", wintypes.DWORD),
        ]

    class ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
        _fields_ = [
            ("lpServiceName", wintypes.LPWSTR),
            ("lpDisplayName", wintypes.LPWSTR),
            ("ServiceStatusProcess", SERVICE_STATUS_PROCESS),
        ]

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", HANDLE),
            ("pgKnownSubject", ctypes.POINTER(GUID)),
        ]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", HANDLE),
            ("pwszURLReference", wintypes.LPCWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    class DNS_CACHE_ENTRY(ctypes.Structure):
        pass

    DNS_CACHE_ENTRY._fields_ = [
        ("pNext", ctypes.POINTER(DNS_CACHE_ENTRY)),
        ("pszName", wintypes.LPWSTR),
        ("wType", wintypes.WORD),
        ("wDataLength", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
    ]

    class USN_JOURNAL_DATA_V0(ctypes.Structure):
        _fields_ = [
            ("UsnJournalID", ctypes.c_uint64),
            ("FirstUsn", ctypes.c_int64),
            ("NextUsn", ctypes.c_int64),
            ("LowestValidUsn", ctypes.c_int64),
            ("MaxUsn", ctypes.c_int64),
            ("MaximumSize", ctypes.c_uint64),
            ("AllocationDelta", ctypes.c_uint64),
        ]

    class READ_USN_JOURNAL_DATA_V0(ctypes.Structure):
        _fields_ = [
            ("StartUsn", ctypes.c_int64),
            ("ReasonMask", wintypes.DWORD),
            ("ReturnOnlyOnClose", wintypes.DWORD),
            ("Timeout", ctypes.c_uint64),
            ("BytesToWaitFor", ctypes.c_uint64),
            ("UsnJournalID", ctypes.c_uint64),
        ]

    class SOCKET_ADDRESS(ctypes.Structure):
        _fields_ = [
            ("lpSockaddr", ctypes.c_void_p),
            ("iSockaddrLength", ctypes.c_int),
        ]

    class IP_ADAPTER_ADDRESSES_HEADER(ctypes.Structure):
        _fields_ = [
            ("Length", wintypes.ULONG),
            ("IfIndex", wintypes.DWORD),
            ("Next", ctypes.c_void_p),
            ("AdapterName", ctypes.c_char_p),
            ("FirstUnicastAddress", ctypes.c_void_p),
            ("FirstAnycastAddress", ctypes.c_void_p),
            ("FirstMulticastAddress", ctypes.c_void_p),
            ("FirstDnsServerAddress", ctypes.c_void_p),
            ("DnsSuffix", wintypes.LPWSTR),
            ("Description", wintypes.LPWSTR),
            ("FriendlyName", wintypes.LPWSTR),
            ("PhysicalAddress", ctypes.c_ubyte * 8),
            ("PhysicalAddressLength", wintypes.DWORD),
            ("Flags", wintypes.DWORD),
            ("Mtu", wintypes.DWORD),
            ("IfType", wintypes.DWORD),
            ("OperStatus", ctypes.c_int),
        ]

    # Protótipos (argtypes / restype)
    shell32.IsUserAnAdmin.argtypes = []
    shell32.IsUserAnAdmin.restype = wintypes.BOOL

    shell32.ShellExecuteW.argtypes = [
        wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
        wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_int,
    ]
    shell32.ShellExecuteW.restype = wintypes.HINSTANCE

    kernel32.GetTickCount64.argtypes = []
    kernel32.GetTickCount64.restype = ctypes.c_uint64

    kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetDriveTypeW.restype = wintypes.UINT

    kernel32.GetVolumeInformationW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD,
    ]
    kernel32.GetVolumeInformationW.restype = wintypes.BOOL

    kernel32.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    kernel32.QueryDosDeviceW.restype = wintypes.DWORD

    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = HANDLE

    kernel32.Process32FirstW.argtypes = [HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL

    kernel32.Process32NextW.argtypes = [HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL

    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = HANDLE

    kernel32.CloseHandle.argtypes = [HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    kernel32.QueryFullProcessImageNameW.argtypes = [
        HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

    kernel32.ReadProcessMemory.argtypes = [
        HANDLE, ctypes.c_void_p, ctypes.c_void_p, SIZE_T, ctypes.POINTER(SIZE_T),
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL

    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, HANDLE,
    ]
    kernel32.CreateFileW.restype = HANDLE

    kernel32.DeviceIoControl.argtypes = [
        HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
    ]
    kernel32.DeviceIoControl.restype = wintypes.BOOL

    kernel32.FindFirstFileW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(WIN32_FIND_DATAW)]
    kernel32.FindFirstFileW.restype = HANDLE

    kernel32.FindNextFileW.argtypes = [HANDLE, ctypes.POINTER(WIN32_FIND_DATAW)]
    kernel32.FindNextFileW.restype = wintypes.BOOL

    kernel32.FindClose.argtypes = [HANDLE]
    kernel32.FindClose.restype = wintypes.BOOL

    kernel32.GetConsoleProcessList.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
    kernel32.GetConsoleProcessList.restype = wintypes.DWORD

    kernel32.GetStdHandle.argtypes = [wintypes.DWORD]
    kernel32.GetStdHandle.restype = HANDLE

    kernel32.GetConsoleMode.argtypes = [HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetConsoleMode.restype = wintypes.BOOL

    kernel32.SetConsoleMode.argtypes = [HANDLE, wintypes.DWORD]
    kernel32.SetConsoleMode.restype = wintypes.BOOL

    ntdll.NtQueryInformationProcess.argtypes = [
        HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG),
    ]
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long

    ntdll.RtlGetCompressionWorkSpaceSize.argtypes = [
        wintypes.USHORT, ctypes.POINTER(wintypes.ULONG), ctypes.POINTER(wintypes.ULONG),
    ]
    ntdll.RtlGetCompressionWorkSpaceSize.restype = ctypes.c_long

    ntdll.RtlDecompressBufferEx.argtypes = [
        wintypes.USHORT, ctypes.c_void_p, wintypes.ULONG,
        ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p,
    ]
    ntdll.RtlDecompressBufferEx.restype = ctypes.c_long

    psapi.EnumProcessModulesEx.argtypes = [
        HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD,
    ]
    psapi.EnumProcessModulesEx.restype = wintypes.BOOL

    psapi.GetModuleFileNameExW.argtypes = [HANDLE, ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
    psapi.GetModuleFileNameExW.restype = wintypes.DWORD

    psapi.EnumDeviceDrivers.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    psapi.EnumDeviceDrivers.restype = wintypes.BOOL

    psapi.GetDeviceDriverBaseNameW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
    psapi.GetDeviceDriverBaseNameW.restype = wintypes.DWORD

    psapi.GetDeviceDriverFileNameW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
    psapi.GetDeviceDriverFileNameW.restype = wintypes.DWORD

    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.restype = wintypes.BOOL

    advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenSCManagerW.restype = HANDLE
    advapi32.CloseServiceHandle.argtypes = [HANDLE]
    advapi32.CloseServiceHandle.restype = wintypes.BOOL
    advapi32.EnumServicesStatusExW.argtypes = [
        HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), wintypes.LPCWSTR,
    ]
    advapi32.EnumServicesStatusExW.restype = wintypes.BOOL

    version_dll.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    version_dll.GetFileVersionInfoSizeW.restype = wintypes.DWORD
    version_dll.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    version_dll.GetFileVersionInfoW.restype = wintypes.BOOL
    version_dll.VerQueryValueW.argtypes = [
        ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT),
    ]
    version_dll.VerQueryValueW.restype = wintypes.BOOL

    iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
        wintypes.ULONG, ctypes.c_int, wintypes.ULONG,
    ]
    iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

    iphlpapi.GetAdaptersAddresses.argtypes = [
        wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG),
    ]
    iphlpapi.GetAdaptersAddresses.restype = wintypes.ULONG

    wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.c_void_p]
    wintrust.WinVerifyTrust.restype = ctypes.c_long

    crypt32.CryptQueryObject.argtypes = [
        wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(HANDLE),
        ctypes.POINTER(HANDLE), ctypes.POINTER(ctypes.c_void_p),
    ]
    crypt32.CryptQueryObject.restype = wintypes.BOOL
    crypt32.CertEnumCertificatesInStore.argtypes = [HANDLE, ctypes.c_void_p]
    crypt32.CertEnumCertificatesInStore.restype = ctypes.c_void_p
    crypt32.CertGetNameStringW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.LPWSTR, wintypes.DWORD,
    ]
    crypt32.CertGetNameStringW.restype = wintypes.DWORD
    crypt32.CertCloseStore.argtypes = [HANDLE, wintypes.DWORD]
    crypt32.CertCloseStore.restype = wintypes.BOOL
    crypt32.CryptMsgClose.argtypes = [HANDLE]
    crypt32.CryptMsgClose.restype = wintypes.BOOL

    if dnsapi is not None:
        try:
            dnsapi.DnsGetCacheDataTable.argtypes = [ctypes.POINTER(ctypes.POINTER(DNS_CACHE_ENTRY))]
            dnsapi.DnsGetCacheDataTable.restype = wintypes.BOOL
            dnsapi.DnsFree.argtypes = [ctypes.c_void_p, ctypes.c_int]
            dnsapi.DnsFree.restype = None
        except AttributeError:
            dnsapi = None


def enable_ansi_console() -> bool:
    """Habilita sequências ANSI (VIRTUAL_TERMINAL_PROCESSING) no console Windows."""
    if not IS_WINDOWS:
        return True
    try:
        handle = kernel32.GetStdHandle(wintypes.DWORD(-11 & 0xFFFFFFFF))
        if not handle or handle == INVALID_HANDLE_VALUE:
            return False
        mode = wintypes.DWORD(0)
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def is_launched_in_own_console() -> bool:
    """Detecta se o processo foi aberto por duplo-clique (único processo no console)."""
    if not IS_WINDOWS:
        return False
    try:
        pids = (wintypes.DWORD * 4)()
        count = kernel32.GetConsoleProcessList(pids, 4)
        return count == 1
    except Exception:
        return False


def is_admin() -> bool:
    """Retorna True se o processo atual possui privilégios de Administrador."""
    if not IS_WINDOWS:
        return False
    try:
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_elevated(argv: list[str]) -> bool:
    """Solicita elevação UAC padrão do Windows via ShellExecuteW('runas')."""
    if not IS_WINDOWS:
        return False
    import subprocess
    exe = sys.executable
    if getattr(sys, "frozen", False):
        params = subprocess.list2cmdline([a for a in argv if a != "--elevar"])
    else:
        script = os.path.abspath(sys.argv[0])
        rest = [a for a in argv if a != "--elevar"]
        params = subprocess.list2cmdline([script] + rest)
    rc = shell32.ShellExecuteW(None, "runas", exe, params, os.getcwd(), 1)
    return bool(rc and rc > 32)


def get_uptime_seconds() -> float:
    """Retorna o uptime do Windows em segundos (independente de idioma)."""
    if not IS_WINDOWS:
        return 0.0
    try:
        return kernel32.GetTickCount64() / 1000.0
    except Exception:
        return 0.0


def list_drives(include_removable: bool = True) -> list[dict[str, str]]:
    """Lista volumes montados com tipo (FIXED/REMOVABLE/...) e sistema de arquivos."""
    import string
    if not IS_WINDOWS:
        return []
    type_names = {
        DRIVE_FIXED: "FIXED",
        DRIVE_REMOVABLE: "REMOVABLE",
        DRIVE_REMOTE: "REMOTE",
        DRIVE_RAMDISK: "RAMDISK",
        DRIVE_CDROM: "CDROM",
    }
    drives = []
    for letter in string.ascii_uppercase:
        root = f"{letter}:\\"
        dtype = kernel32.GetDriveTypeW(root)
        if dtype == DRIVE_FIXED or (include_removable and dtype in (DRIVE_REMOVABLE, DRIVE_RAMDISK)):
            fs_buf = ctypes.create_unicode_buffer(64)
            vol_buf = ctypes.create_unicode_buffer(128)
            ok = kernel32.GetVolumeInformationW(
                root, vol_buf, 128, None, None, None, fs_buf, 64,
            )
            if ok or os.path.exists(root):
                drives.append({
                    "root": root,
                    "letter": f"{letter}:",
                    "type": type_names.get(dtype, "OTHER"),
                    "filesystem": fs_buf.value.upper() if ok else "",
                    "label": vol_buf.value if ok else "",
                })
    return drives


def build_device_map() -> dict[str, str]:
    """Mapeia caminhos NT (\\device\\harddiskvolume3) para letras de unidade (C:)."""
    import string
    mapping: dict[str, str] = {}
    if not IS_WINDOWS:
        return mapping
    buf = ctypes.create_unicode_buffer(1024)
    for letter in string.ascii_uppercase:
        dos = f"{letter}:"
        n = kernel32.QueryDosDeviceW(dos, buf, 1024)
        if n > 0:
            target = buf.value.rstrip("\x00").lower()
            if target:
                mapping[target] = dos
    return mapping


def list_dos_devices() -> list[str]:
    """Lista nomes de dispositivos simbólicos DOS (\\\\.\\<nome>)."""
    if not IS_WINDOWS:
        return []
    size = 65536
    for _ in range(5):
        buf = ctypes.create_unicode_buffer(size)
        res = kernel32.QueryDosDeviceW(None, buf, size)
        if res > 0:
            raw = ctypes.wstring_at(buf, res)
            return [x for x in raw.split("\x00") if x]
        err = ctypes.get_last_error()
        if err == 122:  # ERROR_INSUFFICIENT_BUFFER
            size *= 2
            continue
        break
    return []


def list_named_pipes() -> list[str]:
    """Lista named pipes ativos em \\\\.\\pipe\\*."""
    if not IS_WINDOWS:
        return []
    pipes: list[str] = []
    data = WIN32_FIND_DATAW()
    h = kernel32.FindFirstFileW(r"\\.\pipe\*", ctypes.byref(data))
    if not h or h == INVALID_HANDLE_VALUE:
        return pipes
    try:
        while True:
            if data.cFileName:
                pipes.append(data.cFileName)
            if not kernel32.FindNextFileW(h, ctypes.byref(data)):
                break
    finally:
        kernel32.FindClose(h)
    return pipes


def decompress_xpress_huff(compressed: bytes, uncompressed_size: int) -> Optional[bytes]:
    """Descomprime payload MAM (XPRESS Huffman) usado em arquivos Prefetch Win10/11."""
    if not IS_WINDOWS or uncompressed_size <= 0 or uncompressed_size > 64 * 1024 * 1024:
        return None
    try:
        ws_buf_size = wintypes.ULONG(0)
        ws_frag_size = wintypes.ULONG(0)
        st = ntdll.RtlGetCompressionWorkSpaceSize(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            ctypes.byref(ws_buf_size),
            ctypes.byref(ws_frag_size),
        )
        if st != 0:
            return None
        workspace = ctypes.create_string_buffer(max(ws_buf_size.value, ws_frag_size.value, 1))
        out_buf = ctypes.create_string_buffer(uncompressed_size)
        in_buf = ctypes.create_string_buffer(compressed, len(compressed))
        final_size = wintypes.ULONG(0)
        st = ntdll.RtlDecompressBufferEx(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            out_buf,
            uncompressed_size,
            in_buf,
            len(compressed),
            ctypes.byref(final_size),
            workspace,
        )
        if st != 0:
            return None
        return out_buf.raw[: final_size.value]
    except Exception:
        return None


def _read_process_cmdline_peb(handle: Any) -> str:
    """Lê a linha de comando de um processo via PEB (mesma arquitetura 64-bit)."""
    try:
        pbi = PROCESS_BASIC_INFORMATION()
        ret_len = wintypes.ULONG(0)
        st = ntdll.NtQueryInformationProcess(
            handle, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret_len),
        )
        if st != 0 or not pbi.PebBaseAddress:
            return ""
        is_64 = ctypes.sizeof(ctypes.c_void_p) == 8
        proc_params_off = 0x20 if is_64 else 0x10
        cmdline_off = 0x70 if is_64 else 0x40

        proc_params_ptr = ctypes.c_void_p(0)
        read_bytes = SIZE_T(0)
        if not kernel32.ReadProcessMemory(
            handle,
            ctypes.c_void_p(pbi.PebBaseAddress + proc_params_off),
            ctypes.byref(proc_params_ptr),
            ctypes.sizeof(proc_params_ptr),
            ctypes.byref(read_bytes),
        ) or not proc_params_ptr.value:
            return ""

        ustr = UNICODE_STRING()
        if not kernel32.ReadProcessMemory(
            handle,
            ctypes.c_void_p(proc_params_ptr.value + cmdline_off),
            ctypes.byref(ustr),
            ctypes.sizeof(ustr),
            ctypes.byref(read_bytes),
        ):
            return ""

        length = min(int(ustr.Length), 16384)
        if length <= 0 or not ustr.Buffer:
            return ""
        raw = ctypes.create_string_buffer(length)
        if not kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(ustr.Buffer), raw, length, ctypes.byref(read_bytes),
        ):
            return ""
        return raw.raw[: read_bytes.value].decode("utf-16-le", errors="replace").rstrip("\x00")
    except Exception:
        return ""


def get_process_modules(pid: int) -> list[str]:
    """Retorna lista de caminhos de DLLs/módulos carregados por um PID."""
    if not IS_WINDOWS or pid <= 4:
        return []
    h = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return []
    try:
        max_mods = 1024
        arr_type = ctypes.c_void_p * max_mods
        arr = arr_type()
        needed = wintypes.DWORD(0)
        if not psapi.EnumProcessModulesEx(
            h, ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(needed), LIST_MODULES_ALL,
        ):
            return []
        ptr_size = ctypes.sizeof(ctypes.c_void_p)
        count = min(needed.value // ptr_size, max_mods)
        name_buf = ctypes.create_unicode_buffer(1024)
        modules: list[str] = []
        for i in range(count):
            n = psapi.GetModuleFileNameExW(h, arr[i], name_buf, 1024)
            if n > 0:
                modules.append(name_buf.value)
        return modules
    except Exception:
        return []
    finally:
        kernel32.CloseHandle(h)


def iter_processes(include_modules: bool = False) -> list[dict[str, Any]]:
    """Enumera processos em execução via Toolhelp32 + PEB (e fallback opcional psutil)."""
    if not IS_WINDOWS:
        return []

    procs: list[dict[str, Any]] = []
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return procs

    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            return procs
        path_buf = ctypes.create_unicode_buffer(1024)
        while True:
            pid = int(entry.th32ProcessID)
            ppid = int(entry.th32ParentProcessID)
            name = entry.szExeFile
            exe = ""
            cmdline = ""
            modules: list[str] = []
            access_denied = False

            if pid > 4:
                h_full = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
                if h_full:
                    try:
                        sz = wintypes.DWORD(1024)
                        if kernel32.QueryFullProcessImageNameW(h_full, 0, path_buf, ctypes.byref(sz)):
                            exe = path_buf.value
                        cmdline = _read_process_cmdline_peb(h_full)
                        if include_modules:
                            arr = (ctypes.c_void_p * 512)()
                            needed = wintypes.DWORD(0)
                            if psapi.EnumProcessModulesEx(
                                h_full, ctypes.byref(arr), ctypes.sizeof(arr),
                                ctypes.byref(needed), LIST_MODULES_ALL,
                            ):
                                ptr_sz = ctypes.sizeof(ctypes.c_void_p)
                                cnt = min(needed.value // ptr_sz, 512)
                                mbuf = ctypes.create_unicode_buffer(512)
                                for i in range(cnt):
                                    ln = psapi.GetModuleFileNameExW(h_full, arr[i], mbuf, 512)
                                    if ln > 0:
                                        modules.append(mbuf.value)
                    finally:
                        kernel32.CloseHandle(h_full)
                else:
                    h_lim = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                    if h_lim:
                        try:
                            sz = wintypes.DWORD(1024)
                            if kernel32.QueryFullProcessImageNameW(h_lim, 0, path_buf, ctypes.byref(sz)):
                                exe = path_buf.value
                        finally:
                            kernel32.CloseHandle(h_lim)
                    else:
                        access_denied = True

            procs.append({
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "exe": exe,
                "cmdline": cmdline,
                "modules": modules,
                "access_denied": access_denied,
            })

            if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(snap)
    return procs


def list_windows() -> list[dict[str, Any]]:
    """Lista janelas top-level (título, classe, PID, visível)."""
    if not IS_WINDOWS:
        return []
    results: list[dict[str, Any]] = []
    cls_buf = ctypes.create_unicode_buffer(256)

    def _cb(hwnd: Any, _lparam: Any) -> bool:
        try:
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            tlen = user32.GetWindowTextLengthW(hwnd)
            title = ""
            if 0 < tlen < 1024:
                tbuf = ctypes.create_unicode_buffer(tlen + 1)
                user32.GetWindowTextW(hwnd, tbuf, tlen + 1)
                title = tbuf.value
            clen = user32.GetClassNameW(hwnd, cls_buf, 256)
            cls_name = cls_buf.value if clen > 0 else ""
            if title or cls_name:
                results.append({
                    "pid": int(pid.value),
                    "title": title,
                    "class_name": cls_name,
                    "visible": bool(user32.IsWindowVisible(hwnd)),
                })
        except Exception:
            pass
        return True

    cb = WNDENUMPROC(_cb)
    user32.EnumWindows(cb, 0)
    return results


def list_kernel_drivers() -> list[dict[str, str]]:
    """Lista drivers carregados atualmente no kernel via EnumDeviceDrivers."""
    if not IS_WINDOWS:
        return []
    needed = wintypes.DWORD(0)
    psapi.EnumDeviceDrivers(None, 0, ctypes.byref(needed))
    if needed.value == 0:
        return []
    ptr_sz = ctypes.sizeof(ctypes.c_void_p)
    count = needed.value // ptr_sz + 32
    arr = (ctypes.c_void_p * count)()
    if not psapi.EnumDeviceDrivers(ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(needed)):
        return []
    actual = min(needed.value // ptr_sz, count)
    base_buf = ctypes.create_unicode_buffer(260)
    file_buf = ctypes.create_unicode_buffer(520)
    out: list[dict[str, str]] = []
    for i in range(actual):
        addr = arr[i]
        if not addr:
            continue
        bn = base_buf.value if psapi.GetDeviceDriverBaseNameW(addr, base_buf, 260) else ""
        fn = file_buf.value if psapi.GetDeviceDriverFileNameW(addr, file_buf, 520) else ""
        if bn or fn:
            out.append({"name": bn, "path": fn})
    return out


SERVICE_STATE_MAP = {
    1: "STOPPED",
    2: "START_PENDING",
    3: "STOP_PENDING",
    4: "RUNNING",
    5: "CONTINUE_PENDING",
    6: "PAUSE_PENDING",
    7: "PAUSED",
}


def list_services() -> list[dict[str, Any]]:
    """Enumera serviços Win32 e drivers via Service Control Manager."""
    if not IS_WINDOWS:
        return []
    scm = advapi32.OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE)
    if not scm:
        return []
    results: list[dict[str, Any]] = []
    try:
        for svc_type in (SERVICE_WIN32, SERVICE_DRIVER):
            needed = wintypes.DWORD(0)
            returned = wintypes.DWORD(0)
            resume = wintypes.DWORD(0)
            advapi32.EnumServicesStatusExW(
                scm, SC_ENUM_PROCESS_INFO, svc_type, SERVICE_STATE_ALL,
                None, 0, ctypes.byref(needed), ctypes.byref(returned),
                ctypes.byref(resume), None,
            )
            if needed.value == 0:
                continue
            buf = ctypes.create_string_buffer(needed.value + 4096)
            resume = wintypes.DWORD(0)
            ok = advapi32.EnumServicesStatusExW(
                scm, SC_ENUM_PROCESS_INFO, svc_type, SERVICE_STATE_ALL,
                buf, len(buf), ctypes.byref(needed), ctypes.byref(returned),
                ctypes.byref(resume), None,
            )
            if not ok:
                continue
            arr = ctypes.cast(buf, ctypes.POINTER(ENUM_SERVICE_STATUS_PROCESSW))
            for i in range(returned.value):
                item = arr[i]
                st_code = int(item.ServiceStatusProcess.dwCurrentState)
                results.append({
                    "name": item.lpServiceName or "",
                    "display_name": item.lpDisplayName or "",
                    "state": SERVICE_STATE_MAP.get(st_code, str(st_code)),
                    "pid": int(item.ServiceStatusProcess.dwProcessId),
                    "is_driver": svc_type == SERVICE_DRIVER,
                })
    finally:
        advapi32.CloseServiceHandle(scm)
    return results


def list_tcp_listeners() -> list[dict[str, Any]]:
    """Lista sockets TCP em estado LISTEN (IPv4 e IPv6) com PID proprietário."""
    if not IS_WINDOWS:
        return []
    listeners: list[dict[str, Any]] = []

    # IPv4: MIB_TCPROW_OWNER_PID = 6 * DWORD (24 bytes)
    sz = wintypes.DWORD(0)
    iphlpapi.GetExtendedTcpTable(None, ctypes.byref(sz), False, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
    if sz.value > 0:
        buf = ctypes.create_string_buffer(sz.value + 1024)
        sz2 = wintypes.DWORD(len(buf))
        if iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(sz2), False, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == 0:
            raw = buf.raw
            num = struct.unpack_from("<I", raw, 0)[0]
            off = 4
            for _ in range(num):
                if off + 24 > len(raw):
                    break
                state, laddr, lport, _raddr, _rport, pid = struct.unpack_from("<IIIIII", raw, off)
                off += 24
                if state == MIB_TCP_STATE_LISTEN:
                    ip = socket.inet_ntoa(struct.pack("<I", laddr))
                    port = socket.ntohs(lport & 0xFFFF)
                    listeners.append({"ip": ip, "port": port, "pid": pid, "family": "ipv4"})

    # IPv6: MIB_TCP6ROW_OWNER_PID = 16+4+4 + 16+4+4 + 4 + 4 = 56 bytes
    sz = wintypes.DWORD(0)
    iphlpapi.GetExtendedTcpTable(None, ctypes.byref(sz), False, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0)
    if sz.value > 0:
        buf = ctypes.create_string_buffer(sz.value + 1024)
        sz2 = wintypes.DWORD(len(buf))
        if iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(sz2), False, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0) == 0:
            raw = buf.raw
            num = struct.unpack_from("<I", raw, 0)[0]
            off = 4
            for _ in range(num):
                if off + 56 > len(raw):
                    break
                laddr_b = raw[off: off + 16]
                lport = struct.unpack_from("<I", raw, off + 20)[0]
                state = struct.unpack_from("<I", raw, off + 48)[0]
                pid = struct.unpack_from("<I", raw, off + 52)[0]
                off += 56
                if state == MIB_TCP_STATE_LISTEN:
                    try:
                        ip = socket.inet_ntop(socket.AF_INET6, laddr_b)
                    except OSError:
                        ip = "::"
                    port = socket.ntohs(lport & 0xFFFF)
                    listeners.append({"ip": ip, "port": port, "pid": pid, "family": "ipv6"})
    return listeners


def list_network_adapters() -> list[dict[str, str]]:
    """Lista adaptadores de rede com FriendlyName, Description e endereço MAC."""
    if not IS_WINDOWS:
        return []
    out: list[dict[str, str]] = []
    flags = 0x0010 | 0x0001 | 0x0002 | 0x0004  # skip unicast/anycast/multicast/dns
    buf_len = wintypes.ULONG(32768)
    for _ in range(4):
        buf = ctypes.create_string_buffer(buf_len.value)
        rc = iphlpapi.GetAdaptersAddresses(0, flags, None, buf, ctypes.byref(buf_len))
        if rc == 0:
            ptr = ctypes.addressof(buf)
            seen = set()
            while ptr and ptr not in seen:
                seen.add(ptr)
                hdr = IP_ADAPTER_ADDRESSES_HEADER.from_address(ptr)
                mac_len = min(int(hdr.PhysicalAddressLength), 8)
                mac = ":".join(f"{hdr.PhysicalAddress[i]:02X}" for i in range(mac_len)) if mac_len == 6 else ""
                out.append({
                    "name": hdr.FriendlyName or "",
                    "description": hdr.Description or "",
                    "mac": mac,
                    "oper_status": str(hdr.OperStatus),
                })
                ptr = hdr.Next
            break
        if rc != 111:  # ERROR_BUFFER_OVERFLOW
            break
    return out


def list_dns_cache() -> list[str]:
    """Lê nomes presentes no cache DNS local via dnsapi.DnsGetCacheDataTable."""
    if not IS_WINDOWS or dnsapi is None:
        return []
    names: list[str] = []
    head = ctypes.POINTER(DNS_CACHE_ENTRY)()
    try:
        if not dnsapi.DnsGetCacheDataTable(ctypes.byref(head)):
            return names
        cur = head
        seen = set()
        while cur:
            addr = ctypes.addressof(cur.contents)
            if addr in seen or len(names) > 10000:
                break
            seen.add(addr)
            nm = cur.contents.pszName
            if nm:
                names.append(nm)
            nxt = cur.contents.pNext
            dnsapi.DnsFree(cur, 0)
            cur = nxt
    except Exception:
        pass
    return names


VERSION_FIELDS = (
    "OriginalFilename",
    "ProductName",
    "CompanyName",
    "FileDescription",
    "FileVersion",
    "InternalName",
)


def get_file_version_info(path: str) -> dict[str, str]:
    """Extrai VS_VERSION_INFO (StringFileInfo) de um PE (.exe/.dll/.sys)."""
    if not IS_WINDOWS or not path:
        return {}
    try:
        dummy = wintypes.DWORD(0)
        size = version_dll.GetFileVersionInfoSizeW(path, ctypes.byref(dummy))
        if size == 0 or size > 4 * 1024 * 1024:
            return {}
        buf = ctypes.create_string_buffer(size)
        if not version_dll.GetFileVersionInfoW(path, 0, size, buf):
            return {}

        # Descobre pares (lang, codepage) em \VarFileInfo\Translation
        trans_ptr = ctypes.c_void_p(0)
        trans_len = wintypes.UINT(0)
        lang_pairs: list[tuple[int, int]] = []
        if version_dll.VerQueryValueW(buf, r"\VarFileInfo\Translation", ctypes.byref(trans_ptr), ctypes.byref(trans_len)):
            n_pairs = trans_len.value // 4
            if trans_ptr.value and n_pairs > 0:
                raw_t = ctypes.string_at(trans_ptr.value, n_pairs * 4)
                for i in range(min(n_pairs, 4)):
                    lang, cp = struct.unpack_from("<HH", raw_t, i * 4)
                    lang_pairs.append((lang, cp))
        # Fallbacks comuns (en-US Unicode, neutral, pt-BR)
        for fallback in ((0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0), (0x0416, 0x04B0)):
            if fallback not in lang_pairs:
                lang_pairs.append(fallback)

        info: dict[str, str] = {}
        for fld in VERSION_FIELDS:
            for lang, cp in lang_pairs:
                sub = f"\\StringFileInfo\\{lang:04x}{cp:04x}\\{fld}"
                val_ptr = ctypes.c_void_p(0)
                val_len = wintypes.UINT(0)
                if version_dll.VerQueryValueW(buf, sub, ctypes.byref(val_ptr), ctypes.byref(val_len)):
                    if val_ptr.value and val_len.value > 0:
                        text = ctypes.wstring_at(val_ptr.value).strip()
                        if text:
                            info[fld] = text
                            break
        return info
    except Exception:
        return {}


def verify_authenticode(path: str) -> dict[str, Any]:
    """Verifica assinatura Authenticode e extrai sujeito/emissor do certificado (offline)."""
    if not IS_WINDOWS or not path or not os.path.isfile(path):
        return {"status": "unavailable", "subject": "", "issuer": ""}

    # WINTRUST_ACTION_GENERIC_VERIFY_V2: {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    action_guid = GUID(
        0x00AAC56B, 0xCD44, 0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
    )
    file_info = WINTRUST_FILE_INFO()
    file_info.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
    file_info.pcwszFilePath = path

    wt_data = WINTRUST_DATA()
    wt_data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    wt_data.dwUIChoice = 2  # WTD_UI_NONE
    wt_data.fdwRevocationChecks = 0  # WTD_REVOKE_NONE (offline, rápido)
    wt_data.dwUnionChoice = 1  # WTD_CHOICE_FILE
    wt_data.pFile = ctypes.pointer(file_info)
    wt_data.dwStateAction = 1  # WTD_STATEACTION_VERIFY
    wt_data.dwProvFlags = 0x00001000  # WTD_CACHE_ONLY_URL_RETRIEVAL

    status_code = wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wt_data))
    # Libera estado
    wt_data.dwStateAction = 2  # WTD_STATEACTION_CLOSE
    wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wt_data))

    unsigned_codes = {0x800B0100 - 0x100000000, -2146762496}  # TRUST_E_NOSIGNATURE
    if status_code == 0:
        status = "valid"
    elif status_code in unsigned_codes:
        status = "unsigned"
    else:
        status = f"invalid(0x{status_code & 0xFFFFFFFF:08X})"

    subject = ""
    issuer = ""
    if status != "unsigned":
        h_store = HANDLE(0)
        h_msg = HANDLE(0)
        ok = crypt32.CryptQueryObject(
            1,  # CERT_QUERY_OBJECT_FILE
            ctypes.c_wchar_p(path),
            1 << 10,  # CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED
            1 << 1,   # CERT_QUERY_FORMAT_FLAG_BINARY
            0, None, None, None,
            ctypes.byref(h_store), ctypes.byref(h_msg), None,
        )
        if ok and h_store:
            try:
                p_cert = crypt32.CertEnumCertificatesInStore(h_store, None)
                name_buf = ctypes.create_unicode_buffer(512)
                # Percorre certificados buscando o folha (que normalmente não é CA conhecida)
                candidates: list[tuple[str, str]] = []
                while p_cert:
                    s_len = crypt32.CertGetNameStringW(p_cert, 4, 0, None, name_buf, 512)
                    subj = name_buf.value if s_len > 1 else ""
                    i_len = crypt32.CertGetNameStringW(p_cert, 4, 1, None, name_buf, 512)
                    iss = name_buf.value if i_len > 1 else ""
                    if subj:
                        candidates.append((subj, iss))
                    p_cert = crypt32.CertEnumCertificatesInStore(h_store, p_cert)
                if candidates:
                    # Prefere certificado cujo subject não contenha CA/Timestamp
                    chosen = candidates[0]
                    for s, iss in candidates:
                        low = s.lower()
                        if not any(k in low for k in ("timestamp", "root", "ca", "authority", "digicert", "sectigo", "globalsign", "verisign")):
                            chosen = (s, iss)
                            break
                    subject, issuer = chosen
            finally:
                crypt32.CertCloseStore(h_store, 0)
        if h_msg:
            crypt32.CryptMsgClose(h_msg)

    return {"status": status, "subject": subject, "issuer": issuer}


def query_usn_journal(drive_letter: str) -> Optional[dict[str, int]]:
    """Consulta metadados do NTFS USN Journal via FSCTL_QUERY_USN_JOURNAL (Admin)."""
    if not IS_WINDOWS:
        return None
    letter_clean = drive_letter.rstrip(":\\")
    vol = f"\\\\.\\{letter_clean}:"
    h = kernel32.CreateFileW(
        vol, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, None,
    )
    if not h or h == INVALID_HANDLE_VALUE:
        return None
    try:
        jdata = USN_JOURNAL_DATA_V0()
        returned = wintypes.DWORD(0)
        ok = kernel32.DeviceIoControl(
            h, FSCTL_QUERY_USN_JOURNAL, None, 0,
            ctypes.byref(jdata), ctypes.sizeof(jdata), ctypes.byref(returned), None,
        )
        if not ok:
            return None
        return {
            "journal_id": int(jdata.UsnJournalID),
            "first_usn": int(jdata.FirstUsn),
            "next_usn": int(jdata.NextUsn),
            "lowest_valid_usn": int(jdata.LowestValidUsn),
            "max_size": int(jdata.MaximumSize),
        }
    finally:
        kernel32.CloseHandle(h)


def iter_usn_records(
    drive_letter: str,
    journal_id: int,
    start_usn: int,
    reason_mask: int = 0xFFFFFFFF,
    max_records: int = 250_000,
) -> Iterator[dict[str, Any]]:
    """Itera registros USN_RECORD_V2/V3 do NTFS USN Journal (somente leitura, Admin)."""
    if not IS_WINDOWS:
        return
    letter_clean = drive_letter.rstrip(":\\")
    vol = f"\\\\.\\{letter_clean}:"
    h = kernel32.CreateFileW(
        vol, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, None,
    )
    if not h or h == INVALID_HANDLE_VALUE:
        return
    try:
        buf_size = 256 * 1024
        out_buf = ctypes.create_string_buffer(buf_size)
        read_data = READ_USN_JOURNAL_DATA_V0(
            StartUsn=start_usn,
            ReasonMask=reason_mask,
            ReturnOnlyOnClose=0,
            Timeout=0,
            BytesToWaitFor=0,
            UsnJournalID=journal_id,
        )
        yielded = 0
        while yielded < max_records:
            returned = wintypes.DWORD(0)
            ok = kernel32.DeviceIoControl(
                h, FSCTL_READ_USN_JOURNAL,
                ctypes.byref(read_data), ctypes.sizeof(read_data),
                out_buf, buf_size, ctypes.byref(returned), None,
            )
            if not ok or returned.value <= 8:
                break
            raw = out_buf.raw[: returned.value]
            next_usn = struct.unpack_from("<q", raw, 0)[0]
            offset = 8
            progressed = False
            while offset + 8 <= len(raw) and yielded < max_records:
                rec_len, major_ver, _minor_ver = struct.unpack_from("<IHH", raw, offset)
                if rec_len < 60 or offset + rec_len > len(raw):
                    break
                if major_ver == 2 and rec_len >= 60:
                    frn, pfrn, usn, ts_ft, reason, _src, _sec, attrs, fn_len, fn_off = struct.unpack_from(
                        "<QQqqIIIIHH", raw, offset + 8,
                    )
                    if offset + fn_off + fn_len <= offset + rec_len:
                        fname = raw[offset + fn_off: offset + fn_off + fn_len].decode("utf-16-le", errors="replace")
                        yield {
                            "frn": frn,
                            "parent_frn": pfrn,
                            "usn": usn,
                            "filetime": ts_ft,
                            "reason": reason,
                            "attributes": attrs,
                            "filename": fname,
                        }
                        yielded += 1
                        progressed = True
                elif major_ver == 3 and rec_len >= 76:
                    # 128-bit FRN & ParentFRN (16+16 bytes)
                    usn, ts_ft, reason, _src, _sec, attrs, fn_len, fn_off = struct.unpack_from(
                        "<qqIIIIHH", raw, offset + 40,
                    )
                    if offset + fn_off + fn_len <= offset + rec_len:
                        fname = raw[offset + fn_off: offset + fn_off + fn_len].decode("utf-16-le", errors="replace")
                        yield {
                            "frn": int.from_bytes(raw[offset + 8: offset + 24], "little"),
                            "parent_frn": int.from_bytes(raw[offset + 24: offset + 40], "little"),
                            "usn": usn,
                            "filetime": ts_ft,
                            "reason": reason,
                            "attributes": attrs,
                            "filename": fname,
                        }
                        yielded += 1
                        progressed = True
                offset += rec_len
            if next_usn <= read_data.StartUsn or not progressed:
                break
            read_data.StartUsn = next_usn
    finally:
        kernel32.CloseHandle(h)
