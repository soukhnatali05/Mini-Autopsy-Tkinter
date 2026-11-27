"""Identity module: the Look@LAN install config (irunin.ini) ties the real
name "Greg Schardt" to the alias "Mr Evil" and to the administrator account,
and records the machine's IP and MAC. This is the single strongest
identity artifact in the case.
"""
import re

NAME = "identity"
TITLE = "Suspect identity — Look@LAN irunin.ini"

INI_PATH = "/Program Files/Look@LAN/irunin.ini"

# interesting Look@LAN variables -> human label
FIELDS = {
    "USERNAME": "Registered user name",
    "LANUSER": "Windows/LAN user",
    "ISUSERNTADMIN": "Is administrator",
    "LANIP": "IP address",
    "LANNIC": "MAC address",
    "LANMAC": "MAC address",
    "COMPUTER": "Computer name",
    "LANWORKGROUP": "Workgroup",
}

# IEEE OUI prefixes we recognise (first 3 MAC octets, hex -> vendor)
OUI = {"0010a4": "Xircom"}


def run(image, custody, workdir):
    findings = []
    stats = {}
    if not image.exists(INI_PATH):
        return {"module": NAME, "title": TITLE,
                "findings": [{"label": "irunin.ini", "value": "not found", "detail": INI_PATH}],
                "stats": stats}

    data = image.read_file(INI_PATH)
    custody.hash_bytes("file:irunin.ini", data)
    text = data.decode("latin-1", "ignore")

    parsed = {}
    for m in re.finditer(r"%([A-Z0-9_]+)%\s*=\s*([^\r\n]*)", text):
        parsed[m.group(1)] = m.group(2).strip()

    for key, label in FIELDS.items():
        if key in parsed and parsed[key]:
            findings.append({"label": label, "value": parsed[key], "detail": "%%%s%%" % key})

    # the headline correlation
    user = parsed.get("USERNAME")
    lanuser = parsed.get("LANUSER")
    if user and lanuser:
        findings.insert(0, {
            "label": "IDENTITY PROOF",
            "value": '%s  ==  %s' % (user, lanuser),
            "detail": "one config file carries both the real name and the alias"
            + (" + administrator" if str(parsed.get("ISUSERNTADMIN", "")).upper() == "TRUE" else ""),
        })
        stats["identity_linked"] = True

    # MAC -> vendor (supports Q15). Handle MACs with or without separators.
    mac = parsed.get("LANNIC") or parsed.get("LANMAC")
    if mac:
        mac_hex = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
        oui_hex = mac_hex[:6]
        vendor = OUI.get(oui_hex)
        if vendor:
            disp = ":".join(oui_hex[i:i + 2] for i in range(0, 6, 2)).upper()
            findings.append({"label": "NIC vendor (from MAC OUI)", "value": vendor,
                             "detail": "OUI %s is registered to %s" % (disp, vendor)})

    return {"module": NAME, "title": TITLE, "findings": findings, "stats": stats}
