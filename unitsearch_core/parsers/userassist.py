"""Parser de UserAssist (ROT13 + KnownFolders GUID + struct 72 bytes Win7/10/11)."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

from ..utils import filetime_to_iso, rot13

KNOWN_FOLDER_GUIDS: dict[str, str] = {
    "{6D809377-6AF0-444B-8957-A3773F02200E}": r"%ProgramFiles%",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": r"%ProgramFiles(x86)%",
    "{905E63B6-C1BF-494E-B29C-65B732D3D21A}": r"%ProgramFiles%",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": r"%SystemRoot%",
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": r"%SystemRoot%\System32",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": r"%SystemRoot%\SysWOW64",
    "{374DE290-123F-4565-9164-39C4925E467B}": r"%USERPROFILE%\Downloads",
    "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": r"%USERPROFILE%\Desktop",
    "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}": r"%USERPROFILE%\Documents",
    "{5E6C858F-0E22-4760-9AFE-EA3317B67173}": r"%USERPROFILE%",
    "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}": r"%LOCALAPPDATA%",
    "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}": r"%APPDATA%",
    "{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}": r"%ProgramData%",
    "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": r"%APPDATA%\Microsoft\Internet Explorer\Quick Launch\User Pinned",
    "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": r"%APPDATA%\Microsoft\Windows\Start Menu\Programs",
    "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": r"%ProgramData%\Microsoft\Windows\Start Menu\Programs",
    "{C4AA340D-F20F-4863-AFEF-F87EF2E6BA25}": r"%PUBLIC%\Desktop",
    "{DE92C1C7-837F-4F69-A3BB-86E631204A23}": r"%USERPROFILE%\Music",
    "{18989B1D-99B5-455B-841C-AB7C74E4DDFC}": r"%USERPROFILE%\Videos",
}


@dataclass
class UserAssistEntry:
    decoded_name: str
    resolved_path: str
    run_count: int
    focus_count: int
    focus_time_ms: int
    last_run_utc: Optional[str]


def resolve_known_folder(decoded: str) -> str:
    if not decoded.startswith("{"):
        return decoded
    upper = decoded.upper()
    for guid, alias in KNOWN_FOLDER_GUIDS.items():
        if upper.startswith(guid):
            return alias + decoded[len(guid):]
    return decoded


def parse_userassist_value(encoded_name: str, data: bytes) -> Optional[UserAssistEntry]:
    """Decodifica um valor da chave UserAssist\\{GUID}\\Count."""
    if not encoded_name:
        return None
    decoded = rot13(encoded_name).strip()
    if not decoded or decoded.startswith("UEME_CTLSESSION"):
        return None
    resolved = resolve_known_folder(decoded)

    run_count = 0
    focus_count = 0
    focus_time_ms = 0
    last_run_utc = None

    if isinstance(data, (bytes, bytearray)):
        if len(data) >= 72:
            # Windows 7 / 8 / 10 / 11 (72 bytes)
            run_count = struct.unpack_from("<I", data, 4)[0]
            focus_count = struct.unpack_from("<I", data, 8)[0]
            focus_time_ms = struct.unpack_from("<I", data, 12)[0]
            ft = struct.unpack_from("<Q", data, 60)[0]
            last_run_utc = filetime_to_iso(ft)
        elif len(data) >= 16:
            # XP legado (16 bytes)
            raw_rc = struct.unpack_from("<I", data, 4)[0]
            run_count = max(0, raw_rc - 5)
            ft = struct.unpack_from("<Q", data, 8)[0]
            last_run_utc = filetime_to_iso(ft)

    return UserAssistEntry(
        decoded_name=decoded,
        resolved_path=resolved,
        run_count=run_count,
        focus_count=focus_count,
        focus_time_ms=focus_time_ms,
        last_run_utc=last_run_utc,
    )
