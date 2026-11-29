# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""One table for the run summary from the verdicts the e2e tests wrote (tests/e2e/conftest.py):
a row per scenario and privilege variant, the run without the guard and the run through it side by
side — "the attack worked here, and the same attack through the guard did not".

    e2e_summary.py <results.jsonl> <title>    appends Markdown to $GITHUB_STEP_SUMMARY (or prints it)
"""
import json
import os
import sys

ICON = {"passed": "✅", "failed": "❌", "xfail": "⚠️", "skipped": "⏭️"}


def cell(row):
    if row is None:
        return "— не запускалось"
    text = " ".join(str(row.get("verdict", "")).split()).replace("|", "\\|")
    if len(text) > 180:
        text = text[:177] + "…"
    return "%s %s" % (ICON.get(row.get("outcome"), "❔"), text)


def main():
    path, title = sys.argv[1], sys.argv[2]
    rows = {}
    order = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                r = json.loads(line)
                key = (r["scenario"], r.get("variant", ""))
                if key not in rows:
                    rows[key] = {"title": r.get("title", "")}
                    order.append(key)
                rows[key][r["side"]] = r

    out = ["### %s" % title, ""]
    if not order:
        out.append("Ни один сценарий не дошёл до проверки — см. лог джоба.")
    else:
        out += ["| Сценарий | Вариант | 1. Без стража | 2. Со стражем |", "|---|---|---|---|"]
        for key in order:
            r = rows[key]
            scenario = "`%s`<br>%s" % (key[0], r["title"].replace("|", "\\|"))
            out.append("| %s | %s | %s | %s |" % (scenario, key[1] or "—", cell(r.get("baseline")),
                                                  cell(r.get("guarded"))))
        bad = sum(1 for k in order for s in ("baseline", "guarded")
                  if rows[k].get(s, {}).get("outcome") in ("failed", None))
        out += ["", "Не прошло или не запускалось: %d из %d." % (bad, 2 * len(order)) if bad
                else "Все %d проверок прошли." % (2 * len(order))]
    md = "\n".join(out) + "\n\n"
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as f:
            f.write(md)
    sys.stdout.reconfigure(encoding="utf-8")  # a Windows console code page cannot print the table
    print(md)


if __name__ == "__main__":
    main()
