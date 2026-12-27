## Summary

Describe the problem and the focused change.

## Validation

- [ ] `ruff check src tests examples`
- [ ] `mypy --no-incremental`
- [ ] `python -m pytest`
- [ ] `python examples/run_demo.py` when behavior or packaging changed

## Checklist

- [ ] Tests cover changed behavior, including a regression test for a bug.
- [ ] Documentation and limitations remain accurate.
- [ ] No keys, private databases, private credentials, or personal data are included.
- [ ] Fail-closed, approval replay, concurrency, and audit effects were reviewed.
