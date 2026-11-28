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
  <img src="docs/desktop-app.png" alt="mini-autopsy desktop app" width="85%">
</p>

---

## Contents

- [Why it exists](#why-it-exists)
- [Features](#features)
- [Screenshots](#screenshots)
- [Data source types](#data-source-types)
- [What it extracts](#what-it-extracts)
- [Install](#install)
- [Usage](#usage)
- [Output](#output)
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

### Desktop app & data-source picker
Pick the image, choose the data-source type, tick the modules, and press **Run analysis**.

<p align="center">
  <img src="docs/data-source-picker.png" alt="Data-source-type picker" width="48%">
  &nbsp;
  <img src="docs/chain-of-custody.png" alt="Chain-of-custody log" width="48%">
</p>

### Interactive HTML report
A dashboard overview, then searchable/paginated tables and a recovered-image gallery.

<p align="center">
  <img src="docs/report-dashboard.png" alt="Report dashboard" width="48%">
  &nbsp;
  <img src="docs/searchable-tables.png" alt="Searchable, paginated tables" width="48%">
</p>

<p align="center">
  <img src="docs/image-gallery.png" alt="Recovered-image gallery" width="70%">
</p>

### Example module output
Each module renders its own page — e.g. the **identity** module surfaces the owner-to-alias
link, and the **registry** module flags known hacking tools among installed programs.

<p align="center">
  <img src="docs/identity-module.png" alt="Identity module output" width="48%">
  &nbsp;
  <img src="docs/registry-module.png" alt="Registry module output" width="48%">
</p>

---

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

## Output

```
report/
  report.html            # styled, self-contained HTML report
  findings.json          # machine-readable findings
  chain_of_custody.json  # timestamped actions + MD5/SHA-256 hashes
  hives/                 # extracted SOFTWARE / SYSTEM / SAM
  carved/                # carved images (if the carve module ran)
```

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
