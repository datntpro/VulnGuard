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
