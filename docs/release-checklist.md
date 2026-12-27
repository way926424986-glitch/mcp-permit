# Release checklist

Use this checklist only after the maintainer explicitly approves publication.

## Before tagging

- [x] Maintainer confirmed the license: Apache-2.0.
- [ ] Update version consistently in `pyproject.toml`,
      `src/mcppermit/__init__.py`, changelog, and release notes.
- [ ] Review `README.md`, `README.zh-CN.md`, security boundaries, and known
      limitations against actual tests.
- [ ] Run `ruff check src tests examples`.
- [ ] Run `mypy --no-incremental`.
- [ ] Run `pytest` on supported Python versions and operating systems in CI.
- [ ] Run `python examples/run_demo.py`.
- [ ] Build wheel and sdist with `python -m build`.
- [ ] Install the wheel in a clean virtual environment and run `mcppermit
      version`, `init`, `check`, and the demo.
- [ ] Inspect wheel/sdist contents for keys, databases, caches, build output, and
      other local files.
- [ ] Confirm the project name (`mcp-permit`) and version are still available
      on the intended registry.
- [ ] Review dependency licenses and security advisories.

## Repository publication

- [ ] Create an independent repository; do not publish from a parent
      application repository that ignores `outputs/`.
- [ ] Confirm repository owner, default branch, description, topics, and
      license display.
- [ ] Enable private vulnerability reporting.
- [ ] Protect the default branch and require CI checks.
- [ ] Confirm GitHub Actions permissions are read-only by default.
- [ ] Tag only the reviewed commit and verify generated artifacts.

## PyPI publication

- [ ] Prefer PyPI Trusted Publishing instead of a long-lived API token.
- [ ] Configure a protected GitHub environment for the publisher job.
- [ ] Publish sdist and wheel from reviewed CI artifacts.
- [ ] Verify the project page, version, files, hashes, and clean install.
- [ ] Create a GitHub Release from the same tag and attach verified artifacts.

No push, tag, Release, or registry publication is performed automatically by
the repository test workflow.
