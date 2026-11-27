# mini-autopsy

A tiny, readable **triage tool** for raw / split disk images, built for the
CS 4065 Digital Forensics project (NIST Hacking Case, "Mr. Evil"). It reuses
[The Sleuth Kit](https://www.sleuthkit.org/) (via `pytsk3`) and
[`regipy`](https://github.com/mkorman90/regipy) to pull a handful of
high-value artifacts from an image and render an **HTML + JSON report** with a
**chain-of-custody log**.

It is deliberately **not** a re-implementation of Autopsy — it targets the
specific artifacts the investigation relied on, so each module's output can be
**cross-validated against Autopsy**.

The report is a self-contained single-page app: a **dashboard** (counts + a
chart), a **sidebar** of categories, **searchable / paginated tables** (so a
category with thousands of rows stays usable), and a **recovered-image
gallery**.

### Data source types

Like Autopsy's "Select Data Source Type", you can analyze:

| Type | Input | What runs |
|---|---|---|
| **Disk Image or VM File** | raw `dd` / split image | all modules |
| **Logical Files** | a folder on disk | file listing + image gallery |
| **Unallocated Space Image File** | a raw blob | signature carving only |

## What it extracts

| Module | What it reports |
|---|---|
| `registry` | OS name & install date, registered owner, computer name, time zone, user accounts (SAM), installed programs (+ hacking-tool flags), network cards, USB storage history |
| `identity` | The Look@LAN `irunin.ini` that ties **Greg Schardt → "Mr Evil" → administrator**, plus the machine IP/MAC and the NIC vendor from the MAC OUI |
| `recycle` | Recycle Bin contents and the `INFO2` index (original names, count of deleted executables) |
| `deleted` | Count of files the filesystem still reports as deleted (mirrors Autopsy's *Deleted Files → File System*) |
| `carve` | Signature-based JPEG/PNG carving (bounded; opt-in) |

Every module also appends to `chain_of_custody.json`, and the image and every
extracted artifact are MD5 + SHA-256 hashed.

## Install

```bash
python3 -m venv venv && source venv/bin/activate      # optional
pip install -r requirements.txt
```

`pytsk3` and `regipy` install most cleanly on Linux / WSL. If you only have a
split raw image (e.g. `SCHARDT.001 … SCHARDT.008`), no conversion is needed —
point the tool at the first part.

## Usage

### Desktop app (point-and-click)

```bash
python -m mini_autopsy gui
```

Opens a small window: pick the image, tick the modules, press **Run analysis**,
watch the live progress/log, and the HTML report opens automatically when it
finishes.

### Command line

```bash
# run the default modules on a split raw image (pass the first part)
python -m mini_autopsy analyze --image /path/SCHARDT.001 --out ./report --modules all

# pick specific modules, and skip the slow full-image hash while testing
python -m mini_autopsy analyze --image /path/SCHARDT.001 --modules registry,deleted --no-hash-image

# include the (slower) carver explicitly
python -m mini_autopsy analyze --image /path/SCHARDT.001 --modules registry,identity,recycle,deleted,carve
```

`--image` accepts a single raw `dd`, the **first split part** (`NAME.001`,
siblings auto-detected), or a glob.

## Output

```
report/
  report.html            # styled HTML report
  findings.json          # machine-readable findings
  chain_of_custody.json  # timestamped actions + hashes
  hives/                 # extracted SOFTWARE/SYSTEM/SAM
  carved/                # carved images (if the carve module ran)
```

## Cross-validation

`mini-autopsy` is meant to be checked against a full suite. For the NIST case,
each module's numbers were reconciled against Autopsy (e.g. account count,
Recycle-Bin executables, filesystem-deleted count), with discrepancies
explained in the project report.

## Authors

- Natali Soukh ([@soukhnatali05](https://github.com/soukhnatali05))
- Zainab Taha ([@zainabthaa](https://github.com/zainabthaa))

Built for CS 4065 Digital Forensics (NIST Hacking Case).

## License

MIT — teaching project.
