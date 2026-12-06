# Incident Log Redactor

Create a separate incident-log copy for manual review. Use a fresh destination path for every run.

## Use in CI or automation

From the repository root, run the bundled example:

```sh
python3 tool.py examples/incident.log.txt review.log
```

Contents of the review copy:

```text
2028-02-28T10:14:00Z sample request id=17
Authorization: Bearer [REDACTED]
path=/api/status?api_key="[REDACTED]"&verbose=1
```

## Usage details

Create a local review copy of an incident log with common credentials masked. The command streams UTF-8 text one line at a time, preserves line endings and refuses to overwrite an existing destination. Requires Python 3.9+.

    python3 tool.py examples/incident.log.txt review.log

For example, `Authorization: Bearer sample-value` becomes `Authorization: Bearer [REDACTED]`. Coverage includes Basic and Bearer authorization headers, common password, token and key assignments, and selected GitHub and Slack token prefixes.

Treat the result as sensitive until a person reviews it. Encoded credentials, multiline values, uncommon keys, personal data and unrecognized token formats can pass through. The result is a text excerpt for review and may no longer parse in the original format. Use a private output directory and keep the original for evidence. Exit 0 indicates the copy completed, and exit 2 indicates an input or output error.

Run the tests with `python3 -m unittest -v`.
