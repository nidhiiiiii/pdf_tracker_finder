# PDF Trackers Finder

Ever get a PDF from someone and wonder what's actually hiding inside it? This little script peeks under the hood before you open it — looking for tracking pixels, sneaky JavaScript, remote URLs, and other stuff that probably shouldn't be in a "just read this document" file.

It's a command-line tool. No fancy UI, no account to create. Point it at a PDF, get a report back.

## What it checks for

The scanner looks at a few different layers:

- **Active content** — JavaScript, auto-run actions on open, launch actions, embedded files, form submissions to remote servers, that kind of thing
- **Tracking & beacons** — URLs that smell like analytics, pixels, read receipts, mail tracking, etc.
- **Remote calls** — any external URLs referenced in the file
- **Metadata leaks** — local file paths accidentally left in Creator/Author fields, generator hints, encryption status

Each finding gets a severity: `HIGH`, `MEDIUM`, `LOW`, or `INFO`. At the end you get an overall verdict:

| Verdict | Meaning |
|---------|---------|
| `CLEAN` | Nothing flagged |
| `LOW-RISK` | Minor stuff, probably fine |
| `REVIEW` | Worth a closer look |
| `SUSPICIOUS` | At least one high-severity hit — proceed with caution |

## Setup

You'll need Python 3. A virtual environment keeps things tidy:

```bash
python3 -m venv myenv
source myenv/bin/activate   # on Windows: myenv\Scripts\activate
pip install pypdf
```

That's the only dependency.

## Usage

Pass the path to one or more PDFs:

```bash
python main.py /path/to/document.pdf
```

Scan multiple files at once:

```bash
python main.py invoice.pdf contract.pdf ~/Downloads/weird-attachment.pdf
```

If the path has spaces, wrap it in quotes:

```bash
python main.py "/Users/you/Downloads/My Report.pdf"
```

### Flags

- `--json` — machine-readable output instead of the colored terminal report
- `--quiet` — skip the full metadata dump in text mode

```bash
python main.py --json report.pdf
python main.py --quiet report.pdf
```

## What the output looks like

In normal mode you'll see something like:

```
================================================================
PDF SECURITY AUDIT — report.pdf
================================================================
Pages: 12   Size: 245,891 B   Encrypted: False   URLs: 3
Verdict: REVIEW
----------------------------------------------------------------
[MEDIUM] (active-content) Auto-run action on document open: '/OpenAction' appears 1x in object stream
[LOW] (remote-call) External URL referenced: https://example.com/logo.png
```

With `--json`, you get structured data you can pipe into other tools or save to a file:

```bash
python main.py --json report.pdf > audit.json
```

## Exit codes

Handy if you're scripting this:

- `0` — clean, nothing concerning found
- `1` — findings present (doesn't necessarily mean malware — just that something was flagged)
- `2` — couldn't read the file (missing, permissions, etc.)

## A few honest caveats

This is a **heuristic scanner**, not antivirus. A clean verdict doesn't guarantee a PDF is safe, and a suspicious one doesn't always mean it's malicious — some legitimate PDFs use forms, links, or embedded assets.

It works best as a quick sanity check: "Should I actually open this random attachment?"

## License

Use it however you want. If it saves you from one sketchy PDF, it did its job.
