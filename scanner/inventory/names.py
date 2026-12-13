"""Package-name normalisation shared by the KB builder (CI, no third-party deps) and the matcher."""
import re

_PEP503 = re.compile(r"[-_.]+")


def normalize_name(ecosystem: str, name: str) -> str:
    """Package name as the knowledge base stores it: PyPI per PEP 503, NuGet/Packagist case-folded, others as is."""
    base = (ecosystem or "").split(":")[0]
    if base == "PyPI":
        return _PEP503.sub("-", name).lower()
    if base in ("NuGet", "Packagist"):
        return name.lower()
    return name


_UBU_REL = re.compile(r"[0-9]{2}\.[0-9]{2}", re.ASCII)


def canonical_ecosystem(eco: str) -> str:
    """One spelling per ecosystem on both sides (KB builder and matcher). OSV names Ubuntu LTS releases
    ``Ubuntu:22.04:LTS``; the canonical form is ``Ubuntu:22.04``. Ubuntu Pro / ESM records
    (``Ubuntu:Pro:22.04:LTS``, ``Ubuntu:Pro:FIPS:...``) keep a separate key ``Ubuntu:Pro:22.04`` because their fixed
    versions differ from the standard archive. Other ecosystems are returned unchanged."""
    if not isinstance(eco, str) or not eco.startswith("Ubuntu:"):
        return eco
    parts = eco.split(":")[1:]
    rel = next((p for p in parts if _UBU_REL.fullmatch(p)), None)
    if rel is None:
        return eco
    return f"Ubuntu:Pro:{rel}" if "Pro" in parts else f"Ubuntu:{rel}"
