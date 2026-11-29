# Contributing to DevSecOps Toolkit

By participating, you agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

Use Python 3.11 or later. Run these commands from a shell with your development environment active.

```bash
git clone https://github.com/luismpenholato/devsecops-toolkit.git
cd devsecops-toolkit
python -m pip install -e ".[dev]"
python -m pip install build
ruff check src tests
pytest -q
python -m build
```

Optional YAML structure check:

```bash
python scripts/validate_yaml_examples.py
```

## Project layout

```
src/devsecops_toolkit/
  detect/       # technology discovery
  adapters/     # scanner integrations
  policy/       # YAML policy load + evaluation
  reports/      # JSON, Markdown, HTML, and redaction
  integrations/ # DefectDojo export and sync
  cli.py        # public commands
tests/
  unit/
  integration/
examples/       # policies, sample targets, consumer pipelines
azure-pipelines/templates/
docs/
```

## Pull requests

1. Branch from `main` (direct pushes to `main` are blocked once protection is enabled).
2. Keep adapters small and register them in `adapters/registry.py`.
3. Add regression tests for detection, policy, exit codes, and redaction when relevant.
4. Do not claim a scanner was validated end-to-end unless the test invoked it.
5. Never commit real secrets; use synthetic fixtures only.

## Issues

Include OS, Python version, toolkit version, and `devsecops-toolkit doctor` output when reporting scanner problems.
