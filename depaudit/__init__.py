"""depaudit: audit Python and npm lockfiles against the OSV vulnerability database."""

from .models import Dependency, Finding
from .parsers import parse_file
from .cvss import cvss3_base_score

__all__ = ["Dependency", "Finding", "parse_file", "cvss3_base_score"]
__version__ = "0.1.0"
