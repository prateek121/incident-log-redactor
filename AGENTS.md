# Contributor guide

Create a separate incident-log copy for manual review. Use a fresh destination path for every run.

Run `python3 -m unittest discover -v` from the repository root. The README’s first command exercises the public CLI with synthetic data and exits 0. Preserve the documented exit codes and output formats when changing the CLI. Use synthetic fixtures in tests.
