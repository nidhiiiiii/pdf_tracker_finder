import argparse
import json
import re
import sys
from datetime import datetime
 
try:
    from pypdf import PdfReader
    from pypdf.generic import IndirectObject
except ImportError:
    sys.stderr.write("Missing dependency. Install with: pip install pypdf\n")
    sys.exit(2)
 
 
# --- Severity levels --------------------------------------------------------
HIGH, MED, LOW, INFO = "HIGH", "MEDIUM", "LOW", "INFO"
 
SEV_ORDER = {HIGH: 3, MED: 2, LOW: 1, INFO: 0}
 
# Keys that, when present in the raw object stream, indicate active behavior.
ACTIVE_KEYS = {
    "/JavaScript": (HIGH, "Embedded JavaScript"),
    "/JS": (HIGH, "JavaScript action"),
    "/OpenAction": (MED, "Auto-run action on document open"),
    "/AA": (MED, "Additional (triggered) actions"),
    "/Launch": (HIGH, "Launch action (can run external programs)"),
    "/EmbeddedFile": (MED, "Embedded file / attachment"),
    "/EmbeddedFiles": (MED, "Embedded file name tree"),
    "/RichMedia": (MED, "Rich media / Flash content"),
    "/Movie": (LOW, "Movie annotation"),
    "/Sound": (LOW, "Sound annotation"),
    "/SubmitForm": (HIGH, "Form submission to remote endpoint"),
    "/ImportData": (MED, "External data import action"),
    "/GoToR": (MED, "Remote go-to action (opens external file)"),
    "/URI": (LOW, "URI / external link action"),
    "/XFA": (LOW, "XFA form (dynamic, scriptable)"),
}
 
URL_RE = re.compile(rb"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
 
# Domains/patterns commonly associated with tracking or beacons.
TRACKER_HINTS = [
    "doubleclick", "google-analytics", "googletagmanager", "facebook.com/tr",
    "/track", "/pixel", "/beacon", "/collect", "analytics", "mixpanel",
    "segment.io", "hotjar", "1x1", "open.gif", "utm_", "mailtrack",
    "did-open", "read-receipt", "logusage",
]
 
SUSPICIOUS_META_KEYS = ["/Creator", "/Producer", "/Author", "/Subject",
                        "/Keywords", "/Title"]
 
 
def _resolve(obj):
    """Dereference indirect objects safely."""
    try:
        if isinstance(obj, IndirectObject):
            return obj.get_object()
    except Exception:
        return obj
    return obj
 
 
class Finding:
    def __init__(self, severity, category, detail):
        self.severity = severity
        self.category = category
        self.detail = detail
 
    def as_dict(self):
        return {"severity": self.severity, "category": self.category,
                "detail": self.detail}
 
 
def scan_pdf(path):
    findings = []
    raw = b""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as e:
        return None, [Finding(HIGH, "file", f"Cannot read file: {e}")]
 
    # 1) Raw-byte keyword sweep — catches objects pypdf may not surface.
    seen_keys = {}
    for key, (sev, label) in ACTIVE_KEYS.items():
        kb = key.encode()
        count = raw.count(kb)
        if count:
            seen_keys[key] = count
            findings.append(
                Finding(sev, "active-content",
                        f"{label}: '{key}' appears {count}x in object stream"))
 
    # 2) URL / remote-call extraction.
    urls = sorted({u.decode("latin-1", "replace") for u in URL_RE.findall(raw)})
    for u in urls:
        low = u.lower()
        if any(h in low for h in TRACKER_HINTS):
            findings.append(
                Finding(HIGH, "tracker",
                        f"Possible tracking/beacon URL: {u[:200]}"))
        else:
            findings.append(
                Finding(LOW, "remote-call",
                        f"External URL referenced: {u[:200]}"))
 
    # 3) Structured inspection via pypdf.
    meta = {}
    page_count = None
    encrypted = False
    try:
        reader = PdfReader(path)
        encrypted = reader.is_encrypted
        if encrypted:
            findings.append(Finding(INFO, "encryption",
                                    "Document is encrypted"))
            try:
                reader.decrypt("")  # try empty password
            except Exception:
                pass
 
        try:
            page_count = len(reader.pages)
        except Exception:
            page_count = None
 
        # Catalog-level checks
        root = _resolve(reader.trailer["/Root"]) if "/Root" in reader.trailer else {}
        if isinstance(root, dict):
            if "/OpenAction" in root:
                findings.append(Finding(MED, "active-content",
                                        "Catalog defines an /OpenAction (runs on open)"))
            if "/AA" in root:
                findings.append(Finding(MED, "active-content",
                                        "Catalog defines additional actions (/AA)"))
            names = _resolve(root.get("/Names"))
            if isinstance(names, dict) and "/JavaScript" in names:
                findings.append(Finding(HIGH, "active-content",
                                        "Document-level JavaScript name tree present"))
            if isinstance(names, dict) and "/EmbeddedFiles" in names:
                findings.append(Finding(MED, "embedded-file",
                                        "Embedded file name tree present"))
 
        # Per-page annotation actions
        try:
            for i, page in enumerate(reader.pages):
                annots = _resolve(page.get("/Annots"))
                if not annots:
                    continue
                for a in annots:
                    a = _resolve(a)
                    if not isinstance(a, dict):
                        continue
                    action = _resolve(a.get("/A"))
                    if isinstance(action, dict):
                        stype = action.get("/S")
                        if stype == "/JavaScript":
                            findings.append(Finding(HIGH, "active-content",
                                f"JavaScript action on page {i+1} annotation"))
                        elif stype == "/Launch":
                            findings.append(Finding(HIGH, "active-content",
                                f"Launch action on page {i+1} annotation"))
                        elif stype == "/SubmitForm":
                            findings.append(Finding(HIGH, "remote-call",
                                f"Form-submit action on page {i+1}"))
                        elif stype in ("/URI", "/GoToR"):
                            uri = action.get("/URI") or action.get("/F")
                            findings.append(Finding(LOW, "remote-call",
                                f"Remote action ({stype}) on page {i+1}: {str(uri)[:150]}"))
        except Exception:
            pass
 
        # Metadata
        if reader.metadata:
            for k, v in reader.metadata.items():
                meta[str(k)] = str(v)
            # Leaky / suspicious metadata heuristics
            prod = (meta.get("/Producer", "") + " " + meta.get("/Creator", "")).lower()
            for flag in ["acroforms", "itext", "ghostscript", "wkhtmltopdf",
                         "headless", "phantom", "puppeteer"]:
                if flag in prod:
                    findings.append(Finding(LOW, "metadata",
                        f"Generator hint in metadata: '{flag}'"))
            # Local file paths leaked in metadata
            for k in SUSPICIOUS_META_KEYS:
                val = meta.get(k, "")
                if re.search(r"[A-Za-z]:\\|/Users/|/home/|\\\\", val):
                    findings.append(Finding(MED, "metadata",
                        f"Local filesystem path leaked in {k}: {val[:150]}"))
            # Date sanity
            for dk in ("/CreationDate", "/ModDate"):
                if dk in meta:
                    meta[dk] = meta[dk]
    except Exception as e:
        findings.append(Finding(MED, "parse",
                                f"pypdf could not fully parse file: {e}"))
 
    summary = {
        "file": path,
        "page_count": page_count,
        "encrypted": encrypted,
        "size_bytes": len(raw),
        "url_count": len(urls),
        "metadata": meta,
    }
    return summary, findings
 
 
def verdict(findings):
    if not findings:
        return "CLEAN"
    top = max(SEV_ORDER[f.severity] for f in findings)
    if top >= SEV_ORDER[HIGH]:
        return "SUSPICIOUS"
    if top >= SEV_ORDER[MED]:
        return "REVIEW"
    return "LOW-RISK"
 
 
def print_report(summary, findings, quiet=False):
    C = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[96m",
         "INFO": "\033[90m", "R": "\033[0m", "B": "\033[1m"}
    isatty = sys.stdout.isatty()
    def col(s, c): return f"{C[c]}{s}{C['R']}" if isatty else s
 
    v = verdict(findings)
    print("=" * 64)
    print(col(f"PDF SECURITY AUDIT — {summary['file']}", "B"))
    print("=" * 64)
    print(f"Pages: {summary['page_count']}   Size: {summary['size_bytes']:,} B   "
          f"Encrypted: {summary['encrypted']}   URLs: {summary['url_count']}")
    badge = {"CLEAN": "INFO", "LOW-RISK": "LOW",
             "REVIEW": "MEDIUM", "SUSPICIOUS": "HIGH"}[v]
    print("Verdict: " + col(v, badge))
    print("-" * 64)
 
    if not findings:
        print(col("No suspicious indicators found.", "LOW"))
    else:
        for sev in (HIGH, MED, LOW, INFO):
            group = [f for f in findings if f.severity == sev]
            for f in group:
                print(f"[{col(f.severity, sev)}] ({f.category}) {f.detail}")
 
    if not quiet and summary["metadata"]:
        print("-" * 64)
        print(col("Metadata:", "B"))
        for k, val in summary["metadata"].items():
            print(f"  {k}: {val[:200]}")
    print()
 
 
def main():
    ap = argparse.ArgumentParser(description="PDF security audit tool")
    ap.add_argument("files", nargs="+", help="PDF file(s) to scan")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--quiet", action="store_true",
                    help="Suppress full metadata dump in text mode")
    args = ap.parse_args()
 
    all_reports = []
    any_findings = False
    had_error = False
 
    for path in args.files:
        summary, findings = scan_pdf(path)
        if summary is None:
            had_error = True
            summary = {"file": path}
        if findings:
            any_findings = any_findings or any(
                f.severity in (HIGH, MED, LOW) for f in findings)
        report = {
            "summary": summary,
            "verdict": verdict(findings),
            "findings": [f.as_dict() for f in findings],
            "scanned_at": datetime.now().isoformat(timespec="seconds"),
        }
        all_reports.append(report)
        if not args.json:
            print_report(summary, findings, quiet=args.quiet)
 
    if args.json:
        print(json.dumps(all_reports if len(all_reports) > 1 else all_reports[0],
                         indent=2))
 
    if had_error:
        sys.exit(2)
    sys.exit(1 if any_findings else 0)
 
 
if __name__ == "__main__":
    main()
