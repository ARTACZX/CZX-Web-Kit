# Contributing

Thanks for considering a contribution to CZX Web Kit.

## Before opening a pull request

1. Open an issue for significant changes so the approach can be discussed.
2. Keep checks low-impact and suitable for systems with explicit authorization.
3. Add or update unit tests for behavior changes.
4. Update the README and changelog when user-facing behavior changes.
5. Never include credentials, API keys, private customer data, or real target scan reports.

## Local checks

```bash
python -m compileall -q .
python -m unittest discover -s tests -t . -v
bash -n install_termux.sh
```

## Pull request checklist

- [ ] Tests pass locally.
- [ ] Documentation is updated.
- [ ] No secrets or personal data are included.
- [ ] Changes remain within authorized, low-impact assessment use.
