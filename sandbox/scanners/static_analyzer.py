import math

SUSPICIOUS_STRINGS = [
    b"http://", b"https://", b"ftp://",
    b"WSAStartup", b"InternetOpen", b"URLDownloadToFile",
    b"WinHttpOpen", b"HttpSendRequest",
    b"HKEY_CURRENT_USER", b"HKEY_LOCAL_MACHINE",
    b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    b"RegSetValueEx", b"RegCreateKey",
    b"schtasks", b"at.exe",
    b"CreateProcess", b"ShellExecute", b"WinExec",
    b"VirtualAlloc", b"VirtualProtect", b"WriteProcessMemory",
    b"CreateRemoteThread", b"LoadLibrary", b"GetProcAddress",
    b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent",
    b"NtQueryInformationProcess",
    b"CryptEncrypt", b"CryptDecrypt",
    b"cmd.exe", b"powershell", b"wscript",
    b"/bin/sh", b"/bin/bash",
    b"keylog", b"screenshot", b"password", b"passwd",
    b"socket", b"connect", b"bind", b"recv", b"send",
    b"DeleteFile", b"MoveFile",
    b"invoice", b"payment", b"urgent",
]

PACKER_SECTIONS = [".upx0", ".upx1", ".themida", ".aspack", ".adata"]


class StaticAnalyzer:
    def __init__(self, path: str):
        self.path = path

    def analyze(self) -> dict:
        with open(self.path, "rb") as f:
            data = f.read()
        return {
            "entropy":             round(self._entropy(data), 4),
            "suspicious_strings":  self._find_strings(data),
            "suspicious_sections": self._find_sections(data),
            "printable_ratio":     round(self._printable(data), 4),
            "null_byte_ratio":     round(data.count(b"\x00") / max(len(data), 1), 4),
            "size_bytes":          len(data),
        }

    def _entropy(self, data: bytes) -> float:
        if not data: return 0.0
        freq = [0] * 256
        for b in data: freq[b] += 1
        n = len(data)
        return -sum((c/n)*math.log2(c/n) for c in freq if c > 0)

    def _find_strings(self, data: bytes) -> list:
        found = []
        dl = data.lower()
        for s in SUSPICIOUS_STRINGS:
            if s.lower() in dl:
                found.append(s.decode(errors="replace"))
        return found[:25]

    def _find_sections(self, data: bytes) -> list:
        return [s for s in PACKER_SECTIONS if s.encode() in data]

    def _printable(self, data: bytes) -> float:
        if not data: return 0.0
        return sum(1 for b in data if 0x20 <= b < 0x7F) / len(data)