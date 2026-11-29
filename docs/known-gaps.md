# Known gaps

Smaller known bugs and gaps found in the code. The ones that matter most for reading the
results are listed under "Honest limitations" in the [README](../README.md#honest-limitations).

- In local mode the hook re-sends `bt_first_<flag>` on every ban; harmless, but the trait means
  nothing in that mode.
- `hook --jail` is accepted and ignored.
