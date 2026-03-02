import logging, re
logger = logging.getLogger("pdf_analyzer")

DANGEROUS = [b"/JavaScript",b"/JS",b"/AA",b"/OpenAction",
             b"/Launch",b"/EmbeddedFile",b"/XFA",b"/URI",
             b"eval(",b"unescape("]

class PDFAnalyzer:
    def __init__(self, path: str):
        self.path = path

    def analyze(self) -> dict:
        result = {"javascript": False, "auto_action": False,
                  "embedded_file": False, "suspicious": False,
                  "xfa": False, "page_count": 0, "keywords_found": []}
        try:
            with open(self.path, "rb") as f:
                data = f.read()
        except Exception as e:
            return {"error": str(e)}

        result["page_count"] = len(re.findall(rb"/Page\b", data))
        dl = data.lower()
        for kw in DANGEROUS:
            if kw.lower() in dl:
                result["keywords_found"].append(kw.decode(errors="replace"))
                if kw in (b"/JavaScript", b"/JS"):
                    result["javascript"] = True; result["suspicious"] = True
                elif kw in (b"/AA", b"/OpenAction"):
                    result["auto_action"] = True; result["suspicious"] = True
                elif kw == b"/EmbeddedFile":
                    result["embedded_file"] = True
                elif kw == b"/XFA":
                    result["xfa"] = True

        result["object_streams"] = len(re.findall(rb"/ObjStm", data))
        if result["object_streams"] > 10:
            result["suspicious"] = True
        return result