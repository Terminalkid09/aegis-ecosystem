# Delta security review 2027-01-01

Targeted verification for the 2027-01-01 delta review in
`docs/SECURITY_REVIEW_KRAKEN_5.0.md` §11.

Command run from `services/kraken` with the project Python environment:

```bash
python -m pytest tests/unit/test_dynamic_assessment.py \
  tests/unit/test_native_detonation.py tests/unit/test_file_analysis.py \
  tests/unit/test_detonation_cape.py tests/unit/test_cape_adapter.py \
  -q --no-cov
python -m ruff check app/services/native_detonation.py \
  app/services/dynamic_assessment.py app/services/detonation.py \
  tests/unit/test_native_detonation.py \
  tests/unit/test_dynamic_assessment.py
```

Result (2027-01-01): **72 passed**, 13 warnings, 29.20 s; ruff
`All checks passed!`; `git diff --check` exit 0.

SK-30 native runtime timeout hardening:

```bash
python -m pytest tests/unit/test_qemu_vm_runtime.py \
  tests/unit/test_native_detonation.py -q --no-cov
python -m ruff check app/services/qemu_vm_runtime.py \
  app/services/native_detonation.py tests/unit/test_qemu_vm_runtime.py \
  tests/unit/test_native_detonation.py
```

Result: **36 passed**, 13 warnings, 9.95 s; ruff `All checks passed!`.

This is local unit/contract evidence. It does not replace a real managed-VM
isolation run, the 7-day soak, or an independent security review.
