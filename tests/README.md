# SDK Python tests

Package-local pytest path: `plugin-zone/cloy-sdk-python/tests/` (see `pyproject.toml`).

Hub / integration suites for platform coverage remain under:

`CLOY/cloy-backend-tests/tests/`

```bash
cd plugin-zone/cloy-sdk-python
python -m pytest tests/ -q

# Platform hub (from CLOY root), when hub suites exist:
cd ../../cloy-backend-tests
python -m pytest tests/ -q -k sdk
```
