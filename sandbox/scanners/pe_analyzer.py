import logging
logger = logging.getLogger("pe_analyzer")

SUSPICIOUS_IMPORTS = {
    "VirtualAlloc","VirtualAllocEx","VirtualProtect",
    "WriteProcessMemory","ReadProcessMemory",
    "CreateRemoteThread","NtCreateThread",
    "SetWindowsHookEx","GetAsyncKeyState",
    "IsDebuggerPresent","CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "RegSetValueEx","RegCreateKeyEx",
    "WinExec","ShellExecuteA","ShellExecuteW",
    "URLDownloadToFile","InternetOpenUrl",
    "WSAConnect","WSASend","recv","send",
}

PACKER_SECTIONS = {".upx0",".upx1",".themida",".aspack",".adata",
                   ".nsp0",".nsp1","UPX0","UPX1"}


class PEAnalyzer:
    def __init__(self, path: str):
        self.path = path

    def analyze(self) -> dict:
        try:
            import pefile
        except ImportError:
            return {"error": "pefile non installé"}
        try:
            pe = pefile.PE(self.path, fast_load=False)
        except Exception as e:
            return {"error": f"Pas un PE valide: {e}"}

        result = {
            "is_dll": pe.is_dll(), "is_exe": pe.is_exe(),
            "packed": False, "suspicious": False, "self_delete": False,
            "imports": [], "exports": [], "sections": [],
            "suspicious_imports": [], "packer_sections": [],
            "compile_time": "", "subsystem": "",
        }

        try:
            import datetime
            result["compile_time"] = str(datetime.datetime.utcfromtimestamp(
                pe.FILE_HEADER.TimeDateStamp))
        except Exception: pass

        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode(errors="replace")
            result["sections"].append({"name": name,
                "virtual_size": s.Misc_VirtualSize, "raw_size": s.SizeOfRawData})
            if name.lower() in PACKER_SECTIONS:
                result["packer_sections"].append(name)
                result["packed"] = True

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode(errors="replace")
                for imp in entry.imports:
                    if imp.name:
                        fn = imp.name.decode(errors="replace")
                        result["imports"].append(f"{dll}!{fn}")
                        if fn in SUSPICIOUS_IMPORTS:
                            result["suspicious_imports"].append(fn)
                        if fn in ("DeleteFileA","DeleteFileW","MoveFileExA"):
                            result["self_delete"] = True

        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    result["exports"].append(exp.name.decode(errors="replace"))

        try:
            m = {0:"UNKNOWN",1:"NATIVE",2:"WINDOWS_GUI",3:"WINDOWS_CUI"}
            result["subsystem"] = m.get(pe.OPTIONAL_HEADER.Subsystem,
                                        str(pe.OPTIONAL_HEADER.Subsystem))
        except Exception: pass

        if len(result["suspicious_imports"]) >= 3:
            result["suspicious"] = True

        result["imports"] = result["imports"][:50]
        result["exports"] = result["exports"][:30]
        return result