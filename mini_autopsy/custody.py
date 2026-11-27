"""Chain of custody: hash the image and every artifact the tool touches,
and append a timestamped record of each action to chain_of_custody.json.
"""
import os
import json
import hashlib
import datetime


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


class Custody:
    def __init__(self, log_path):
        self.log_path = log_path
        self.events = []

    def log(self, action, target, **extra):
        event = {"time_utc": _now(), "action": action, "target": target}
        event.update(extra)
        self.events.append(event)
        return event

    def hash_image(self, image, progress=None):
        """Stream the raw part files (fast) and hash the concatenation, which
        equals the hash of the reconstructed dd image."""
        md5, sha = hashlib.md5(), hashlib.sha256()
        total = 0
        for part in image.parts:
            with open(part, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    md5.update(chunk)
                    sha.update(chunk)
                    total += len(chunk)
                    if progress:
                        progress(total, image.size)
        digest = {"md5": md5.hexdigest(), "sha256": sha.hexdigest(), "bytes": total}
        self.log(
            "hash-image",
            "+".join(os.path.basename(p) for p in image.parts),
            **digest,
        )
        return digest

    def hash_bytes(self, label, data):
        digest = {
            "md5": hashlib.md5(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        }
        self.log("hash-artifact", label, **digest)
        return digest

    def save(self):
        with open(self.log_path, "w", encoding="utf-8") as f:
            json.dump(self.events, f, indent=2)
        return self.log_path
