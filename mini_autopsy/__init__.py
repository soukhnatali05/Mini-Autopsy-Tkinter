"""mini-autopsy — a tiny triage tool for raw/split disk images.

Built for the CS 4065 NIST Hacking Case project (Elevation 1). It reuses
pytsk3 (Sleuth Kit) and regipy to pull a handful of high-value artifacts from
a disk image and render an HTML + JSON report, with a chain-of-custody log.

It is NOT a re-implementation of Autopsy; it targets the specific artifacts
the investigation actually relied on, so its output can be cross-validated
against Autopsy module-by-module.
"""
__version__ = "1.0.0"
