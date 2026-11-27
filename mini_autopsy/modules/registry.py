"""Registry module: OS identity, time zone, user accounts, installed
software, USB storage history and network cards — parsed with regipy from
the SOFTWARE / SYSTEM / SAM hives extracted out of the image.
"""
import os
import datetime
from regipy.registry import RegistryHive

NAME = "registry"
TITLE = "Registry — OS, accounts, software, USB & network"

HIVE_PATHS = {
    "software": "/WINDOWS/system32/config/software",
    "system": "/WINDOWS/system32/config/system",
    "sam": "/WINDOWS/system32/config/SAM",
}


def _values(hive, key_path):
    out = {}
    try:
        key = hive.get_key(key_path)
        for v in key.iter_values():
            out[v.name] = v.value
    except Exception:
        pass
    return out


def _subkeys(hive, key_path):
    try:
        return list(hive.get_key(key_path).iter_subkeys())
    except Exception:
        return []


def _epoch_to_utc(value):
    try:
        return datetime.datetime.utcfromtimestamp(int(value)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return str(value)


def run(image, custody, workdir):
    findings = []
    tables = []
    stats = {}
    hives = {}
    for name, path in HIVE_PATHS.items():
        if not image.exists(path):
            continue
        out_path = os.path.join(workdir, "hives", name + ".hive")
        data = image.extract(path, out_path)
        custody.hash_bytes("hive:" + name, data)
        try:
            hives[name] = RegistryHive(out_path)
        except Exception:
            pass

    # ---- OS identity (SOFTWARE\Microsoft\Windows NT\CurrentVersion) ----
    if "software" in hives:
        cv = _values(hives["software"], "\\Microsoft\\Windows NT\\CurrentVersion")
        if cv:
            findings.append({"label": "Operating system", "value": cv.get("ProductName", "?"),
                             "detail": "Build " + str(cv.get("CurrentBuildNumber", "?"))})
            if "InstallDate" in cv:
                findings.append({"label": "OS install date", "value": _epoch_to_utc(cv["InstallDate"]),
                                 "detail": "InstallDate = %s (epoch)" % cv["InstallDate"]})
            if "RegisteredOwner" in cv:
                findings.append({"label": "Registered owner", "value": cv["RegisteredOwner"],
                                 "detail": "RegisteredOrganization = %s" % cv.get("RegisteredOrganization", "N/A")})

    # ---- Computer name + time zone (SYSTEM) ----
    if "system" in hives:
        cn = _values(hives["system"], "\\ControlSet001\\Control\\ComputerName\\ComputerName")
        if cn.get("ComputerName"):
            findings.append({"label": "Computer name", "value": cn["ComputerName"], "detail": ""})
        tz = _values(hives["system"], "\\ControlSet001\\Control\\TimeZoneInformation")
        if tz:
            bias = tz.get("Bias")
            std = tz.get("StandardName", "")
            gmt = ""
            try:
                gmt = " (GMT%+d)" % (-int(bias) // 60)
            except Exception:
                pass
            findings.append({"label": "Time zone", "value": (str(std) + gmt).strip(),
                             "detail": "Bias = %s minutes" % bias})

    # ---- User accounts (SAM\...\Users\Names) ----
    if "sam" in hives:
        names = [k.name for k in _subkeys(hives["sam"], "\\SAM\\Domains\\Account\\Users\\Names")]
        if names:
            stats["accounts"] = len(names)
            findings.append({"label": "User accounts", "value": str(len(names)),
                             "detail": "SAM\\Domains\\Account\\Users\\Names"})
            tables.append({"name": "User accounts (%d)" % len(names),
                           "columns": ["Account name"], "rows": [[n] for n in names]})

    # ---- Installed software (SOFTWARE\...\Uninstall) ----
    if "software" in hives:
        progs = []
        for sk in _subkeys(hives["software"], "\\Microsoft\\Windows\\CurrentVersion\\Uninstall"):
            vals = {v.name: v.value for v in sk.iter_values()}
            dn = vals.get("DisplayName")
            if dn:
                progs.append(dn)
        progs = sorted(set(progs))
        stats["installed_programs"] = len(progs)
        # flag likely hacking / security tools
        KEYWORDS = ("ethereal", "stumbler", "winpcap", "cain", "anonymizer", "look@lan",
                    "123", "password", "sniff", "cute", "nmap", "wireshark")
        flagged = [p for p in progs if any(k in p.lower() for k in KEYWORDS)]
        stats["hacking_tools"] = len(flagged)
        findings.append({"label": "Installed programs", "value": str(len(progs)),
                         "detail": "from the SOFTWARE\\...\\Uninstall key"})
        if flagged:
            findings.append({"label": "Security / hacking tools flagged", "value": str(len(flagged)),
                             "detail": "; ".join(flagged)})
        tables.append({"name": "Installed programs (%d)" % len(progs),
                       "columns": ["Program", "Flagged?"],
                       "rows": [[p, ("HACKING TOOL" if p in flagged else "")] for p in progs]})

    # ---- Network cards (SOFTWARE\...\NetworkCards) ----
    if "software" in hives:
        nics = []
        for sk in _subkeys(hives["software"], "\\Microsoft\\Windows NT\\CurrentVersion\\NetworkCards"):
            d = {v.name: v.value for v in sk.iter_values()}.get("Description")
            if d:
                nics.append(d)
        if nics:
            stats["network_cards"] = len(nics)
            findings.append({"label": "Network cards (%d)" % len(nics), "value": "; ".join(nics), "detail": ""})

    # ---- USB storage devices (SYSTEM\...\USBSTOR) ----
    if "system" in hives:
        usb = [k.name for k in _subkeys(hives["system"], "\\ControlSet001\\Enum\\USBSTOR")]
        if usb:
            stats["usb_devices"] = len(usb)
            findings.append({"label": "USB storage devices", "value": str(len(usb)),
                             "detail": "SYSTEM\\ControlSet001\\Enum\\USBSTOR"})
            tables.append({"name": "USB storage devices (%d)" % len(usb),
                           "columns": ["Device"], "rows": [[u] for u in usb]})

    return {"module": NAME, "title": TITLE, "findings": findings, "tables": tables, "stats": stats}
