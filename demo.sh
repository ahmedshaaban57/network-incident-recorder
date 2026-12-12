#!/usr/bin/env sh
# Reproducible demo: fresh database, import the fixture, print the timeline, write the report.
set -e
cd "$(dirname "$0")"
DB=demo.db
rm -f "$DB"
SCOPE="--branch branch-north --service payments-api --since 2026-12-10T08:55:00Z --until 2026-12-10T09:10:00Z"

echo "\$ python3 -m nir --db $DB import fixtures/incident-2026-12-10/*.jsonl"
python3 -m nir --db "$DB" import fixtures/incident-2026-12-10/*.jsonl
echo
echo "\$ python3 -m nir --db $DB timeline $SCOPE"
python3 -m nir --db "$DB" timeline $SCOPE
echo
echo "\$ python3 -m nir --db $DB report $SCOPE --title 'Incident report: branch-north payments-api, 2026-12-10' --out examples/incident-report.md"
python3 -m nir --db "$DB" report $SCOPE --title "Incident report: branch-north payments-api, 2026-12-10" --out examples/incident-report.md
echo
echo "\$ python3 -m unittest discover -s tests"
python3 -m unittest discover -s tests
