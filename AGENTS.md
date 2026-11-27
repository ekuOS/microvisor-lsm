# Contribution workflow

Split changes into small, reviewable units and use `git commit -S` to sign
each commit as you complete it.

Add or update CI to cover your changes. Run the checks you can locally before
pushing your working branch. Monitor the pushed commit's CI run until it
finishes. If it fails, inspect the logs, fix the issue, push again, and verify
the new run.
