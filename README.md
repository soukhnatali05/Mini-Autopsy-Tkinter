# mini-autopsy

![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Python](https://img.shields.io/badge/Python-3.9%2B-blue.svg)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20WSL-lightgrey.svg)

A tiny, readable **digital-forensics triage tool** for raw / split disk images — with a
point-and-click desktop app and a self-contained interactive HTML report.

Built for the CS 4065 Digital Forensics project (NIST "Hacking Case"), `mini-autopsy`
reuses [The Sleuth Kit](https://www.sleuthkit.org/) (via `pytsk3`) and
[`regipy`](https://github.com/mkorman90/regipy) — the same libraries the big suites are
built on — to pull a handful of high-value artifacts straight from an image and turn them
into an **HTML + JSON report** backed by a **chain-of-custody log**. Everything it reports
is independently **cross-validated against Autopsy**.

<p align="center">
  <img src="docs/desktop-app.png" alt="mini-autopsy desktop app" width="820">
</p>

---

## Contents

- [Why it exists](#why-it-exists)
- [Features](#features)
- [Screenshots](#screenshots)
- [Key findings (NIST Hacking Case)](#key-findings-nist-hacking-case)
- [Data source types](#data-source-types)
- [What it extracts](#what-it-extracts)
- [Dependencies](#dependencies)
- [Install](#install)
- [Usage](#usage)
- [Project structure](#project-structure)
- [Output](#output)
- [Limitations](#limitations)
- [Cross-validation](#cross-validation)
- [Tech stack](#tech-stack)
- [Authors](#authors)
- [License](#license)

---

## Why it exists

Full forensic suites are powerful but heavy, and their output is hard to share. `mini-autopsy`
is the opposite: one `pip install`, a double-click, and you get a **single HTML file** you can
open in any browser or hand to a reviewer. It is deliberately **not** a re-implementation of
Autopsy — it targets the specific artifacts an investigation actually relies on, so every
number it prints can be checked against a full suite.

## Features

- **Desktop app (Tkinter)** — an Autopsy-style *data-source-type* picker, module check-boxes,
  a live progress bar and log, and the report opens automatically when the run finishes.
- **Five focused modules** — registry, identity, recycle bin, deleted-file count, and
  signature carving (see the table below).
- **Self-contained HTML report** — a dashboard with metric cards and a chart, a category
  sidebar, searchable / paginated tables (a category with thousands of rows stays usable),
  and a recovered-image gallery.
- **Chain of custody built in** — the image and every extracted artifact are MD5 + SHA-256
  hashed and timestamped into `chain_of_custody.json`.
- **Works on split raw images** — point it at `NAME.001` and the siblings (`.002 … .008`)
  are auto-detected; no conversion needed.
- **Machine-readable output** — `findings.json` alongside the HTML, for scripting or grading.

---

## Screenshots

Example images from a real run on the NIST Hacking Case.

**Desktop app**

<p align="center">
  <img src="docs/desktop-app.png" alt="Desktop app" width="820">
</p>

**Data-source-type picker**

<p align="center">
  <img src="docs/data-source-picker.png" alt="Data-source-type picker" width="820">
</p>

**Report dashboard**

<p align="center">
  <img src="docs/report-dashboard.png" alt="Report dashboard" width="820">
</p>

**Searchable, paginated tables**

<p align="center">
  <img src="docs/searchable-tables.png" alt="Searchable, paginated tables" width="820">
</p>

**Recovered-image gallery**

<p align="center">
  <img src="docs/image-gallery.png" alt="Recovered-image gallery" width="820">
</p>

**Identity module** — the owner-to-alias link

<p align="center">
  <img src="docs/identity-module.png" alt="Identity module output" width="820">
</p>

**Registry module** — installed programs with hacking tools flagged

<p align="center">
  <img src="docs/registry-module.png" alt="Registry module output" width="820">
</p>

**Chain-of-custody log**

<p align="center">
  <img src="docs/chain-of-custody.png" alt="Chain-of-custody log" width="820">
</p>

---

## Key findings (NIST Hacking Case)

Running `mini-autopsy` against the NIST image surfaced the following (all cross-validated against
Autopsy):

- **Owner & identity** — registered owner **Greg Schardt**, who used the alias **"Mr. Evil"** and
  held administrator rights (from the Look@LAN `irunin.ini`).
- **System** — **Windows XP**, computer name **N-1A9ODN6ZXK4LQ**, workgroup **EVIL**.
- **Accounts** — **5** user accounts (SAM); the only active user is **Mr. Evil**.
- **Network** — **2** network cards; host IP **192.168.1.111**, MAC **00:10:A4:93:3E:09** (Xircom).
- **Hacking tools** — installed sniffing / cracking tools flagged: **Ethereal, WinPcap, Network
  Stumbler, Cain & Abel, 123WASP, Look@LAN**.
- **Deleted data** — **4** tool installers recovered from the Recycle Bin; **365** files reported
  deleted by the file system.
- **Integrity** — image **MD5 = `aee4fcd9301c03b3b054623ca261959a`**, matching the acquisition hash.

## Data source types

Like Autopsy's *Select Data Source Type*, you choose what you are feeding it:

| Type | Input | What runs |
|---|---|---|
| **Disk Image or VM File** | raw `dd` / split image | all modules |
| **Logical Files** | a folder on disk | file listing + image gallery |
| **Unallocated Space Image File** | a raw blob | signature carving only |

## What it extracts

| Module | What it reports |
|---|---|
| `registry` | OS name & install date, registered owner, computer name, time zone, user accounts (SAM), installed programs (+ hacking-tool flags), network cards, USB storage history |
| `identity` | The Look@LAN `irunin.ini` link between the machine owner, their alias and admin rights, plus the IP/MAC and the NIC vendor from the MAC OUI |
| `recycle` | Recycle Bin contents and the `INFO2` index (original names, count of deleted executables) |
| `deleted` | Count of files the filesystem still reports as deleted (mirrors Autopsy's *Deleted Files → File System*) |
| `carve` | Signature-based JPEG/PNG carving (bounded; opt-in) |

Every module also appends a timestamped, hashed entry to `chain_of_custody.json`.

---

## Dependencies

| Package | Why it's needed |
|---|---|
| **Python 3.9+** | runtime |
| [`pytsk3`](https://github.com/py4n6/pytsk) | The Sleuth Kit bindings — raw/split image and file-system access |
| [`regipy`](https://github.com/mkorman90/regipy) | Windows registry hive parsing |
| [`jinja2`](https://palletsprojects.com/p/jinja/) | renders the HTML report |
| `Pillow` *(optional)* | only for the `carve` module (image validation + thumbnails) |
| `tkinter` | the desktop GUI — ships with standard CPython, no install needed |

The three required packages are pinned in [`requirements.txt`](requirements.txt).

## Install

```bash
python3 -m venv venv && source venv/bin/activate      # optional
pip install -r requirements.txt
```

`pytsk3` and `regipy` install most cleanly on Linux / WSL. If you only have a split raw image
(e.g. `SCHARDT.001 … SCHARDT.008`), no conversion is needed — point the tool at the first part.

## Usage

### Desktop app (point-and-click)

```bash
python -m mini_autopsy gui
```

On Windows you can also just **double-click `launch-gui.bat`**.

Opens a small window: pick the image, tick the modules, press **Run analysis**, watch the live
progress/log, and the HTML report opens automatically when it finishes.

### Command line

```bash
# run all modules on a split raw image (pass the first part)
python -m mini_autopsy analyze --image /path/SCHARDT.001 --out ./report --modules all

# pick specific modules, and skip the slow full-image hash while testing
python -m mini_autopsy analyze --image /path/SCHARDT.001 --modules registry,deleted --no-hash-image

# include the (slower) carver explicitly
python -m mini_autopsy analyze --image /path/SCHARDT.001 --modules registry,identity,recycle,deleted,carve
```

`--image` accepts a single raw `dd`, the **first split part** (`NAME.001`, siblings
auto-detected), or a glob.

## Project structure

```
mini-autopsy/
├── mini_autopsy/            # the Python package
│   ├── __main__.py          # entry point: python -m mini_autopsy ...
│   ├── cli.py               # command-line interface
│   ├── gui.py               # Tkinter desktop app
│   ├── core.py              # analysis orchestration
│   ├── image.py             # raw / split image access (pytsk3)
│   ├── sources.py           # data-source types (disk image / logical / unallocated)
│   ├── custody.py           # chain-of-custody log + hashing
│   ├── report.py            # HTML / JSON report rendering (jinja2)
│   └── modules/             # the analysis modules
│       ├── registry.py
│       ├── identity.py
│       ├── recycle.py
│       ├── deleted.py
│       └── carve.py
├── sample_output/           # an example generated report (report.html + json)
├── docs/                    # README screenshots
├── launch-gui.bat           # Windows double-click launcher
├── requirements.txt
├── LICENSE
└── README.md
```

A ready-made example report lives in [`sample_output/`](sample_output) — open `report.html` to
see what the tool produces without running it.

## Output

```
report/
  report.html            # styled, self-contained HTML report
  findings.json          # machine-readable findings
  chain_of_custody.json  # timestamped actions + MD5/SHA-256 hashes
  hives/                 # extracted SOFTWARE / SYSTEM / SAM
  carved/                # carved images (if the carve module ran)
```

## Limitations

- **A triage tool, not a full suite** — it targets the specific artifacts this investigation
  relied on, not every possible artifact an examiner might want.
- **Windows-focused** — the registry, SAM and Recycle Bin parsing assume a Windows (NTFS / FAT)
  image.
- **Dead-box only** — it analyses a static disk image; there is no live-memory or network
  analysis.
- **Install friction on Windows** — `pytsk3` and `regipy` build most reliably on Linux / WSL.
- **Carving is basic** — signature-based and bounded (opt-in); it recovers common image types
  from unallocated space but is not a full file-carver and may miss fragmented files.
- **Not court-grade** — intended for learning, triage and cross-validation against established
  suites, not as a sole forensic authority.

## Cross-validation

`mini-autopsy` is meant to be checked against a full suite. On the NIST Hacking Case, each
module's numbers were reconciled against **Autopsy** — the OS and registered owner, computer
name, user-account count, network cards, Recycle-Bin executables, and the filesystem-deleted
count all matched. Because the tool reads the raw image independently via The Sleuth Kit, that
agreement is strong evidence the findings are reproducible. Any difference (e.g. the
installed-programs count, which measures a different source) is documented in the project report.

## Tech stack

`Python` · `pytsk3` (The Sleuth Kit) · `regipy` · `Tkinter` (desktop app) · `Jinja2` (report) ·
`Pillow` (carving / thumbnails). No external services; everything runs locally and offline.

## Authors

- **Natali Soukh** — [@soukhnatali05](https://github.com/soukhnatali05)
- **Zainab Taha** — [@zainabthaa](https://github.com/zainabthaa)

## License

[MIT](LICENSE) — a permissive teaching / experimental project. Use, modify and share freely;
just keep the copyright notice.
