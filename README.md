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

## Prepare a support ticket from a log and a HAR

A support engineer may need the scale of a login issue without receiving the full capture or the incident log. Run this example in Bash from the repository root with Python 3.9+. It uses synthetic data and a fresh private directory for the review copy.

```bash
review_dir=$(mktemp -d) || exit 2
python3 tool.py examples/support-ticket.log.txt "$review_dir/review.log" --har-summary examples/har-counts.json
```

The ticket draft contains only counts and a review flag. Two of the four log lines changed. A line counts once regardless of the number of replacements. A line that did not change may still contain sensitive information.

```json
{
  "har": {"authorization": 1, "cookies": 1, "entries": 2, "fragment": 1, "query": 1, "request_body": 1, "response_body": 1},
  "human_review_required": true,
  "log": {"lines": 4, "lines_changed": 2}
}
```

**Review the draft before sharing.** The local copy in `$review_dir/review.log` deliberately retains `local-only-manual-review`. That text must stay out of the ticket. Keep the copy and both original files private. Nothing is uploaded. Follow your retention policy for removing local copies.

### Use a local browser capture

Clone both repositories into a new directory and run this Bash pipeline. [HAR Privacy Summary](https://github.com/prateek121/har-privacy-summary#combine-browser-and-incident-counts) reads the capture locally. Only its JSON counts pass through the pipe.

```bash
git clone https://github.com/prateek121/har-privacy-summary.git
git clone https://github.com/prateek121/incident-log-redactor.git
cd incident-log-redactor
set -o pipefail
review_dir=$(mktemp -d) || exit 2
python3 ../har-privacy-summary/tool.py --include-fragments ../har-privacy-summary/examples/support-ticket.har |
  python3 tool.py examples/support-ticket.log.txt "$review_dir/review.log" --har-summary -
```

To use your own files, replace the two synthetic input paths. Supply the JSON from `--include-fragments` to `--har-summary`. The plain-text HAR report and raw capture are rejected. Exit 0 means the local copy and draft were generated. Missing or malformed counts, an unreadable log or an existing destination produce exit 2 without a draft. Counts cannot establish that a file is safe to distribute.
