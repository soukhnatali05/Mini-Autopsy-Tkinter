"""Analysis modules. Each module exposes NAME, TITLE and
run(image, custody, workdir) -> dict with keys {module, title, findings, stats}.
"""
from . import registry, identity, recycle, deleted, carve

ALL = {
    m.NAME: m
    for m in (registry, identity, recycle, deleted, carve)
}

# default set run by "--modules all": the fast ones that map to the case findings
DEFAULT = ["registry", "identity", "recycle", "deleted"]
