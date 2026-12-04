#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""One page of every e2e verdict of a CI run, for the run's summary.

Every e2e job leaves the verdicts of its tests in results.jsonl (tests/e2e/conftest.py, MEBET_RESULTS),
uploaded as the artifact e2e-results-<os>-<arch>-<feature>. The e2e-report job downloads all of them
into one folder and runs

    e2e_report.py <results folder> [--jobs jobs.jsonl] [--out report.md]

jobs.jsonl: the run's jobs from the GitHub API, one {"name", "conclusion", "html_url"} per line — the
links to the logs, the Windows groups (their names are the page's sections), and the jobs that never
wrote a verdict (a build that failed, a runner that died). Without it the page still says everything,
only without links and with two sections (legit actions, attacks).

The page goes to --out, else to $GITHUB_STEP_SUMMARY, else to stdout. It is red (❌ in the title) when
any test failed or any e2e job left no verdicts.
"""
import argparse
import json
import os
import re
import sys
from collections import OrderedDict, defaultdict
from pathlib import Path

PLATFORMS = [("windows", "x64"), ("windows", "x86"), ("windows", "arm64"), ("linux", "x64"), ("linux", "arm64"),
             ("macos", "x64"), ("macos", "arm64")]
OS_NAME = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}
PATHS_NAME = OrderedDict([
    ("cyrillic", "кириллица («Игра Тест»)"),
    ("ukrainian", "украинские буквы (Ґ Є І Ї)"),
    ("latin", "немецкие и испанские буквы (Größe, ñandú)"),
    ("specials", "спецсимволы (& ( ) [ ] ! % ' # + ~), путь стража 254 символа"),
    ("beyond", "вне кодовой страницы (эмодзи, китайский, Łódź)"),
])
FAILED = ("failed", "error")
ICON = {"passed": "✅", "failed": "❌", "error": "❌", "xfail": "⚠️", "skipped": "⏭️"}
LEGIT_SECTION, ATTACK_SECTION = "Игра работает (легитимные действия)", "Атаки"
LIMIT = 950_000  # GitHub takes up to 1 MiB of summary per step
COMMENT_MARK = "<!-- mebet-e2e-report -->"  # the PR comment the e2e-report job updates in place


def num(n):
    return "{:,}".format(n).replace(",", " ")


def plural(n, one, few, many):
    """1 проверка, 2 проверки, 5 проверок."""
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def text(s, limit=220):
    s = " ".join(str(s or "").split()).replace("|", "\\|")
    return s if len(s) <= limit else s[:limit - 1] + "…"


def column(r):
    """A platform: OS and arch. The build (dev / prod) is not a column of its own: the prod build runs a
    few scenarios only (dev_mode, macOS start), and a column for them was mostly empty."""
    return (r.get("os", ""), r.get("arch", ""))


def column_name(c):
    return "%s %s" % (OS_NAME.get(c[0], c[0]), c[1])


def column_order(c):
    try:
        i = PLATFORMS.index((c[0], c[1]))
    except ValueError:
        i = len(PLATFORMS)
    return (i, c)


def is_e2e_job(name):
    return (name.startswith("windows · ") and " / " in name) or bool(re.match(r"^(linux|macos) \S+ \S+$", name))


class Jobs:
    """The run's jobs (jobs.jsonl): which job a verdict came from, its link, its Windows group."""

    def __init__(self, path):
        self.jobs = []
        if path and Path(path).exists():
            for line in Path(path).read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self.jobs.append(json.loads(line))
        self.by_name = {j["name"]: j for j in self.jobs}
        self.plain = False  # table cells without links (the PR comment: short enough to read)
        # The Windows groups in the order CI lists them ("windows · <group> / <arch> <shard>").
        self.group_order = []
        for j in self.jobs:
            m = re.match(r"^windows · (.+?) / \S+ \S+$", j["name"])
            if m and m.group(1) not in self.group_order:
                self.group_order.append(m.group(1))

    def of(self, r):
        """The job a verdict came from: MEBET_JOB is "<arch> <feature>" on Windows (the job's name ends
        with it, after its group's), the job's whole name elsewhere."""
        key = r.get("job", "")
        if not key:
            return None
        if key in self.by_name:
            return self.by_name[key]
        if r.get("os") == "windows":
            for j in self.jobs:
                if j["name"].startswith("windows · ") and j["name"].endswith(" / " + key):
                    return j
        return None

    def link(self, label, rows):
        if self.plain:
            return label
        urls = {(self.of(r) or {}).get("html_url") for r in rows} - {None}
        return "[%s](%s)" % (label, urls.pop()) if len(urls) == 1 else label


def load(folder):
    rows = []
    for f in sorted(Path(folder).rglob("*.jsonl")):
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
    return rows


def ok(r):
    return r.get("outcome") in ("passed", "xfail")


def cases(rows):
    """(platform, build, paths, scenario, privileges) -> {"baseline": row, "guarded": row}: the two sides
    of one case."""
    out = OrderedDict()
    for r in rows:
        key = (column(r), r.get("build", "dev"), r.get("paths", ""), r.get("scenario") or r.get("check"),
               r.get("privileges", ""))
        out.setdefault(key, {})[r.get("side") or "check"] = r
    return out


def guard_answer(rows):
    """How the guard stopped an attack, from the guarded verdicts: the exit codes, or a neutralization."""
    codes, neutral = set(), False
    for r in rows:
        if r.get("side") != "guarded" or not ok(r):
            continue
        m = re.search(r"код (\d+)", r.get("verdict", ""))
        if m:
            codes.add(int(m.group(1)))
        elif "нейтрализ" in r.get("verdict", "") or "пропущено" in r.get("verdict", ""):
            neutral = True
    parts = [str(c) for c in sorted(codes)] + (["нейтр."] if neutral else [])
    return " ".join(parts)


def cell(rows, kind, jobs):
    if not rows:
        return "·"
    bad = [r for r in rows if r.get("outcome") in FAILED]
    sides = cases(rows)
    missing = sum(1 for s in sides.values() if "check" not in s and len(s) < 2)
    if bad or missing:
        return jobs.link("❌ %d из %d" % (len(bad) + missing, len(rows) + missing), rows)
    skipped = [r for r in rows if r.get("outcome") == "skipped"]
    if len(skipped) == len(rows):  # only off CI: there --no-skip turns a skip into a failure
        return jobs.link("⏭️", rows)
    label = "✅"
    if kind == "attack":
        answer = guard_answer(rows)
        if answer:
            label += " " + answer
    if any(r.get("outcome") == "xfail" for r in rows):
        label += " ⚠️"
    if skipped:
        label += " ⏭️"
    return jobs.link(label, rows)


def code_legend(rows):
    """The exit codes on the page with their reasons, from the guarded verdicts ("код 210 (untrusted_module)")."""
    codes = {}
    for r in rows:
        m = re.search(r"код (\d+) \((\w+)\)", r.get("verdict", "") or "")
        if m and r.get("side") == "guarded":
            codes[int(m.group(1))] = m.group(2)
    return ", ".join("**%d** %s" % (c, codes[c]) for c in sorted(codes))


def where(r, jobs):
    s = column_name(column(r))
    if r.get("build") == "prod":
        s += " · prod-сборка"
    if r.get("paths"):
        s += " · пути: " + r["paths"]
    j = jobs.of(r)
    return s + (" — [лог](%s)" % j["html_url"] if j and j.get("html_url") else "")


def side_text(r):
    if r is None:
        return "— не запускалось"
    return "%s %s" % (ICON.get(r.get("outcome"), "❔"), text(r.get("verdict")))


def title_case(s):
    return s[:1].upper() + s[1:]


def section_of(rows):
    """A scenario's section: its Windows group (MEBET_GROUP of the job it ran in), else the group of
    the OS it ran on (Linux / macOS), else by kind (a local run)."""
    win = [r.get("group") for r in rows if r.get("os") == "windows" and r.get("group")]
    if win:
        return title_case(win[0])
    other = sorted({r.get("group") for r in rows if r.get("group")})
    if other:
        return "Только " + " и ".join(other)
    return LEGIT_SECTION if rows[0].get("kind") == "legit" else ATTACK_SECTION


def never_ran(rows, scenarios):
    """(scenario, its title, OS) for every scenario of harness.py that has no verdict on an OS it is
    for — dropped from every CI shard, or its job never ran."""
    seen = {(r.get("scenario"), r.get("os")) for r in rows if r.get("scenario") and not r.get("paths")}
    out = []
    for sc in scenarios:
        for os_ in sc["os"]:
            if sc.get("dev_mode") and os_ != "windows":
                continue  # the dev-mode check runs on Windows only
            if (sc["id"], os_) not in seen:
                out.append((sc["id"], sc.get("title", ""), os_))
    return out


def origin_line(run_url, commit, event, ref):
    """Which run and which commit the page is about, and how it was started: a comment on a pull request
    can come from a manual run of an older commit of its branch, while the PR's own checks show nothing."""
    how = {"pull_request": "pull request", "push": "push в `%s`" % ref, "schedule": "по расписанию",
           "workflow_dispatch": "вручную (workflow_dispatch) на ветке `%s`" % ref}.get(event, event)
    parts = []
    if run_url:
        parts.append("[прогон %s](%s)" % (run_url.rstrip("/").rsplit("/", 1)[-1], run_url))
    if commit:
        parts.append("коммит `%s`" % commit[:7])
    if how:
        parts.append("запуск: " + how)
    return ("**Это отчёт:** " + " · ".join(parts)) if parts else ""


def render(rows, jobs, run_url="", scenarios=None, compact=False, origin=""):
    """The page: (for the summary, whole) — or with compact, the short one for the PR comment: no links in
    the table cells, no case-by-case details (a link to the summary instead)."""
    jobs.plain = compact
    main = [r for r in rows if not r.get("paths") and r.get("scenario")]
    path_rows = [r for r in rows if r.get("paths")]
    other = [r for r in rows if not r.get("paths") and not r.get("scenario")]
    failed = [r for r in rows if r.get("outcome") in FAILED]
    all_cases = cases(rows)
    half = [(k, s) for k, s in all_cases.items() if "check" not in s and len(s) < 2]
    with_rows = {(jobs.of(r) or {}).get("name") for r in rows}
    silent = [j for j in jobs.jobs if is_e2e_job(j["name"]) and j["name"] not in with_rows]
    lost = never_ran(rows, scenarios) if scenarios else []
    bad_total = len(failed) + len(half) + len(silent) + len(lost)

    out = []
    total = len(rows)
    if not rows and not silent:
        out += ["## ❔ e2e: нет ни одного результата", "",
                "Ни один e2e-джоб не оставил вердиктов (артефакты e2e-results-*). Смотрите джобы прогона.", ""]
        page = "\n".join(out) + "\n"
        return page, page
    if bad_total:
        what = []
        if failed or half:
            n = total + len(half)
            what.append("не прошло %s из %s %s" % (num(len(failed) + len(half)), num(n),
                                                   plural(n, "проверки", "проверок", "проверок")))
        if silent:
            n = len(silent)
            what.append("%d %s не %s до тестов" % (n, plural(n, "джоб", "джоба", "джобов"), plural(n, "дошёл", "дошли", "дошли")))
        if lost:
            n = len(lost)
            what.append("%d %s нигде не %s" % (n, plural(n, "сценарий", "сценария", "сценариев"),
                                               plural(n, "запускался", "запускались", "запускались")))
        out.append("## ❌ e2e: " + ", ".join(what))
    else:
        skipped = sum(1 for r in rows if r.get("outcome") == "skipped")
        n = total - skipped
        out.append("## ✅ e2e: всё работает — %s %s, ни одна не упала%s" % (
            num(n), plural(n, "проверка", "проверки", "проверок"), " (пропущено %s — не CI)" % num(skipped) if skipped else ""))
    out.append("")
    if origin:
        out += [origin, ""]
    cols = sorted({column(r) for r in rows}, key=column_order)
    n_base = sum(1 for r in rows if r.get("side") == "baseline")
    n_guard = sum(1 for r in rows if r.get("side") == "guarded")
    scen = {r["scenario"] for r in rows if r.get("scenario")}
    out.append("Сценариев: %d · платформ: %d (%s) · без стража: %s · со стражем: %s · проверок путей: %s" % (
        len(scen), len(cols), ", ".join(column_name(c) for c in cols), num(n_base), num(n_guard),
        num(len(path_rows) + len(other))))
    out.append("")
    out.append("> Каждая атака идёт дважды: **без стража** она должна сработать — это доказывает, что тест "
               "настоящий; **со стражем** страж должен её остановить — закрыть игру с кодом причины (число в "
               "клетке, см. `config/common/exit_codes.json`) или нейтрализовать. Легитимное действие должно работать "
               "и так, и так. ✅ — обе стороны как надо во всех вариантах прав (игра и атакующий — пользователь "
               "или админ); ⚠️ — известное ограничение Windows, тест его документирует; ❌ — не прошло; · — на "
               "этой платформе не запускается." + ("" if compact else " Клетка — ссылка на лог джоба."))
    legend = code_legend(rows)
    if legend:
        out += [">", "> Коды закрытия на этой странице: " + legend + "."]
    out.append("")

    if failed or half or silent or lost:
        out += ["### ❌ Что не прошло", ""]
        if lost:
            out += ["Сценарии `tests/e2e/harness.py` без единого вердикта на своей ОС — ни в одном джобе CI "
                    "(убран из всех частей в ci.yml) или их джоб не дошёл до тестов:", ""]
            for sid, title, os_ in lost:
                out.append("- `%s` — %s: %s" % (sid, OS_NAME.get(os_, os_), text(title, 140)))
            out.append("")
        if failed or half:
            out += ["| Сценарий | Где | Права | Без стража | Со стражем |", "|---|---|---|---|---|"]
            seen = set()
            for key, s in all_cases.items():
                rs = list(s.values())
                if not any(r.get("outcome") in FAILED for r in rs) and not ("check" not in s and len(s) < 2):
                    continue
                if key in seen:
                    continue
                seen.add(key)
                r0 = rs[0]
                name = "**%s**<br>`%s`" % (text(r0.get("title"), 120), r0.get("scenario") or r0.get("check"))
                if "check" in s:
                    out.append("| %s | %s | — | — | %s |" % (name, where(r0, jobs), side_text(s["check"])))
                else:
                    out.append("| %s | %s | %s | %s | %s |" % (name, where(r0, jobs), text(r0.get("privileges")) or "—",
                                                            side_text(s.get("baseline")), side_text(s.get("guarded"))))
            out.append("")
        if silent:
            out += ["Джобы без единого вердикта (упали до тестов, отменены или не получили раннер):", ""]
            for j in silent:
                out.append("- [%s](%s) — %s" % (j["name"], j.get("html_url", ""), j.get("conclusion") or j.get("status", "")))
            out.append("")

    # The matrix: a section per Windows group, a row per scenario, a column per platform.
    by_scen = OrderedDict()
    for r in main:
        by_scen.setdefault(r["scenario"], []).append(r)
    sections = OrderedDict((title_case(g), []) for g in jobs.group_order)
    for sc, rs in by_scen.items():
        sections.setdefault(section_of(rs), []).append(sc)
    # Legit actions first ("the game works" before "the attacks are stopped"), the rest as CI orders them.
    sections = OrderedDict(sorted(sections.items(), key=lambda kv: not (kv[0] == LEGIT_SECTION or "легит" in kv[0])))
    mcols = sorted({column(r) for r in main}, key=column_order)
    for sec, scens in sections.items():
        if not scens:
            continue
        out += ["### %s" % sec, "", "| Сценарий | %s |" % " | ".join(column_name(c) for c in mcols),
                "|---|%s" % ("---|" * len(mcols))]
        for sc in scens:
            rs = by_scen[sc]
            kind = rs[0].get("kind")
            name = "**%s**<br>`%s` · _%s_" % (text(rs[0].get("title"), 140), sc, "атака" if kind == "attack" else "легит")
            cells = [cell([r for r in rs if column(r) == c], kind, jobs) for c in mcols]
            out.append("| %s | %s |" % (name, " | ".join(cells)))
        out.append("")

    if path_rows or other:
        pcols = sorted({column(r) for r in path_rows + other}, key=column_order)
        out += ["### Неудобные пути", "",
                "Страж, копия Java и папка клиента лежат в папках с такими именами, и оттуда снова идут сценарии — "
                "без стража и со стражем; плюс отдельные проверки Java и клиента вне кодовой страницы Windows. "
                "В клетке — сколько проверок прошло.", "",
                "| Папки | %s |" % " | ".join(column_name(c) for c in pcols), "|---|%s" % ("---|" * len(pcols))]
        variants = list(PATHS_NAME) + sorted({r["paths"] for r in path_rows} - set(PATHS_NAME))
        for v in variants:
            vr = [r for r in path_rows if r["paths"] == v]
            if not vr:
                continue
            cells = []
            for c in pcols:
                cr = [r for r in vr if column(r) == c]
                if not cr:
                    cells.append("·")
                    continue
                good = sum(1 for r in cr if ok(r))
                bad = sum(1 for r in cr if r.get("outcome") in FAILED)
                label = ("❌ %s из %s" % (num(bad), num(len(cr)))) if bad else ("✅ %s" % num(good))
                if len(cr) - good - bad:
                    label += " ⏭️ %s" % num(len(cr) - good - bad)
                cells.append(jobs.link(label, cr))
            out.append("| %s | %s |" % (PATHS_NAME.get(v, v), " | ".join(cells)))
        if other:
            cells = []
            for c in pcols:
                cr = [r for r in other if column(r) == c]
                good = sum(1 for r in cr if ok(r))
                cells.append("·" if not cr else ("✅ %d" % good if good == len(cr) else "❌ %d из %d" % (len(cr) - good, len(cr))))
            out.append("| прочие проверки | %s |" % " | ".join(cells))
        out.append("")

    if compact:
        if run_url:
            out += ["Каждая проверка словами («без стража → со стражем») и ссылки на логи — на странице "
                    "[Summary прогона](%s), раздел «e2e»." % run_url, ""]
        jobs.plain = False
        return "\n".join(out) + "\n"

    # Every case in words, collapsed: what the attack did without the guard, how the guard answered.
    detail = ["<details><summary><b>Все проверки по отдельности</b> — %s пар «без стража → со стражем» "
              "(без неудобных путей)</summary>" % num(sum(1 for k, s in cases(main).items())), ""]
    for sec, scens in sections.items():
        if not scens:
            continue
        detail += ["#### %s" % sec, "", "| Сценарий | Где | Права | Без стража | Со стражем |", "|---|---|---|---|---|"]
        sc_cases = cases([r for sc in scens for r in by_scen[sc]])
        for key, s in sorted(sc_cases.items(),
                             key=lambda kv: (scens.index(kv[0][3]), column_order(kv[0][0]), kv[0][1], kv[0][4])):
            r0 = next(iter(s.values()))
            detail.append("| `%s` | %s | %s | %s | %s |" % (key[3], where(r0, jobs), text(r0.get("privileges")) or "—",
                                                          side_text(s.get("baseline")), side_text(s.get("guarded"))))
        detail.append("")
    detail += ["</details>", ""]
    full = "\n".join(out + detail) + "\n"
    page = full
    if len(page.encode("utf-8")) > LIMIT:
        page = "\n".join(out + ["_Подробная таблица не поместилась в сводку (предел GitHub — 1 МБ): она в "
                                "артефакте e2e-report._", ""]) + "\n"
    return page, full


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("results", help="folder with the jobs' results.jsonl (any depth)")
    ap.add_argument("--jobs", help="jobs.jsonl: the run's jobs from the GitHub API")
    ap.add_argument("--out", help="where to write the page (default: $GITHUB_STEP_SUMMARY, else stdout)")
    ap.add_argument("--full", help="also write the whole page here, details included (for an artifact)")
    ap.add_argument("--harness", help="tests/e2e: its harness.py's scenarios — the page lists any without "
                                      "a verdict on an OS it is for")
    ap.add_argument("--comment", help="also write the short page here (for the PR comment)")
    ap.add_argument("--run-url", default="")
    ap.add_argument("--commit", default="", help="the commit the run tested (GITHUB_SHA, or the PR's head)")
    ap.add_argument("--event", default="", help="how the run was started (GITHUB_EVENT_NAME)")
    ap.add_argument("--ref", default="", help="its branch (GITHUB_REF_NAME / GITHUB_HEAD_REF)")
    a = ap.parse_args()
    rows = load(a.results)
    jobs = Jobs(a.jobs)
    scenarios = None
    if a.harness:
        sys.path.insert(0, str(Path(a.harness).resolve()))
        import harness  # noqa: E402  (tests/e2e: standard library only, on any OS)
        scenarios = [dict(id=s["id"], os=sorted(s["os"]), title=s["title"], dev_mode=s["needs_dev_mode"])
                     for s in harness.SCENARIOS]
    origin = origin_line(a.run_url, a.commit, a.event, a.ref)
    page, full = render(rows, jobs, a.run_url, scenarios, origin=origin)
    target = a.out or os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as f:
            f.write(page)
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        print(page)
    if a.full:
        Path(a.full).write_text(full, encoding="utf-8")
    if a.comment:
        Path(a.comment).write_text(COMMENT_MARK + "\n" + render(rows, jobs, a.run_url, scenarios, compact=True,
                                                                origin=origin),
                                   encoding="utf-8")
    # The log gets the headline too, and the job is as red as the page: its check mark next to the PR
    # says the same as the page's title (ci-ok stays the gate).
    sys.stdout.reconfigure(encoding="utf-8")
    headline = page.splitlines()[0]
    print(headline)
    if not headline.startswith("## ✅"):
        sys.exit(1)


if __name__ == "__main__":
    main()
