from __future__ import annotations

from pathlib import Path

from devsecops_toolkit.detect.ignore import iter_files
from devsecops_toolkit.detect.technologies.containers import detect_containers
from devsecops_toolkit.detect.technologies.dotnet import detect_dotnet
from devsecops_toolkit.detect.technologies.iac import detect_iac
from devsecops_toolkit.detect.technologies.javascript import detect_javascript
from devsecops_toolkit.detect.technologies.powerbi import detect_powerbi
from devsecops_toolkit.detect.technologies.python_tech import detect_python
from devsecops_toolkit.models import Component


def detect_components(path: str | Path) -> list[Component]:
    root = Path(path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"path not found: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"path is not a directory: {root}")

    files = list(iter_files(root))
    components: list[Component] = []
    components.extend(detect_dotnet(root, files))
    components.extend(detect_javascript(root, files))
    components.extend(detect_python(root, files))
    components.extend(detect_containers(root, files))
    components.extend(detect_iac(root, files))
    components.extend(detect_powerbi(root, files))
    return components
