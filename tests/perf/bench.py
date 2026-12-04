#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""How much the guard costs: the same Java workloads timed without the guard and through it.

    python tests/perf/bench.py --guard <MebetGuard> --java <JAVA_HOME>
                               [--reps 2] [--warmup 1] [--measure 3] [--only a,b]
                               [--json out.json] [--markdown out.md]

The question it answers is coarse on purpose: does the guard slow the game down inside, and by how
much — more than 10 % per workload warns, more than 20 % fails (exit 1). Every benchmark runs in its
own JVM: a warm-up window (JIT), then a measured window of at least --measure seconds whose mean
round time is the result. The two modes alternate (A B B A ...) so a CPU that heats up or a noisy
neighbour hits both the same way, and each mode's value is the median over the reps. A workload
that comes out over 10 % in this quick pass is measured again with long windows (CONFIRM), and that
decides. Start-up is timed outside — the wall clock of a process that exits at once — and shown for
reference only. The report marks a difference smaller than the spread between reps as "в пределах
шума" and sums up what the guard itself spent per module (its "[Mebet] guard time" line at exit).
"""
import argparse
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXE = ".exe" if os.name == "nt" else ""

WHAT = {
    "startup": "запуск процесса до main() и выход",
    "cpu_hash": "SHA-256, 192 МБ (чистые вычисления)",
    "cpu_sort": "сортировка 2 млн long",
    "cpu_math": "мандельброт 1280×960 (double)",
    "alloc_young": "32 млн короткоживущих объектов (молодой GC)",
    "alloc_huge": "256 массивов по 8 МБ (огромные объекты, коммит кучи)",
    "threads": "4000 потоков: старт и выход",
    "class_load": "4000 классов в новых загрузчиках",
    "jni_deflate": "zip-сжатие 30 × 256 КБ (JNI)",
    "game_tick": "360 игровых тиков: физика, сетка, мусор, параллельно",
    "frame_pacing": "кадр 144 FPS: тик + отрисовка 1280×720, окно ≥ 10 с (среднее время кадра)",
    "native_alloc": "1000 нативных блоков по 1 МБ (VirtualAlloc/Free)",
    "file_mmap": "2000 отображений файла по 4 МБ",
    "ffm_downcall": "30 млн нативных вызовов через FFM",
}


def java_feature(java_home):
    try:
        text = (Path(java_home) / "release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    m = re.search(r'JAVA_VERSION="(\d+)(?:\.(\d+))?', text)
    if not m:
        return 0
    major = int(m.group(1))
    return int(m.group(2) or 0) if major == 1 else major


def run(cmd, env, timeout=600):
    t0 = time.perf_counter()
    p = subprocess.run([str(c) for c in cmd], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=timeout)
    return p.returncode, p.stdout.decode("utf-8", "replace"), time.perf_counter() - t0


def build(java_home, work):
    classes = work / "classes"
    # From scratch: a class left by a run with a newer JDK (MebetBenchFfm) breaks an older one.
    shutil.rmtree(classes, ignore_errors=True)
    classes.mkdir(parents=True, exist_ok=True)
    sources = [HERE / "MebetBench.java", HERE / "MebetBenchPayload.java"]
    javac = Path(java_home) / "bin" / ("javac" + EXE)
    # Try to compile the FFM benchmark; whether it compiles — not a parsed release-file version — decides
    # if the native-memory benchmarks run. An unreadable or odd release file used to silently drop them
    # (java_feature() -> 0 < 22), hiding a regression in exactly the hooks this measures.
    code, out, _ = run([javac, "-d", classes] + sources + [HERE / "MebetBenchFfm.java"], os.environ.copy())
    if code == 0:
        return classes, True
    code, out2, _ = run([javac, "-d", classes] + sources, os.environ.copy())
    if code != 0:
        sys.exit("javac failed:\n" + out2)
    print("::warning::MebetBenchFfm did not compile (Java feature %d, needs 22+); native-memory "
          "benchmarks (native_alloc, file_mmap, ffm_downcall) are skipped" % java_feature(java_home), flush=True)
    return classes, False


GUARD_TIME = re.compile(r"\[Mebet\] guard time: (.*)")
GUARD_ITEM = re.compile(r"(\w+)=([\d.]+)ms/(\d+)")


def guard_time(out):
    m = GUARD_TIME.search(out)
    return {k: float(ms) for k, ms, _ in GUARD_ITEM.findall(m.group(1))} if m else {}


# The verdict per workload (start-up apart — it is shown for reference only): a guarded run that is
# slower by more than WARN_PCT warns, by more than FAIL_PCT fails the job. A quick pass (short
# windows) is enough to see that nothing comes near: what goes over WARN_PCT in it is measured again
# with the long windows, and that measurement decides — so the noise of a short window never fails it.
WARN_PCT, FAIL_PCT = 10.0, 20.0
CONFIRM = dict(reps=3, warmup=3.0, measure=10.0)


def main():
    # The report is Russian; a Windows console (and the CI runner) defaults to a legacy code page.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--guard", required=True)
    ap.add_argument("--java", required=True)
    ap.add_argument("--reps", type=int, default=2)
    ap.add_argument("--warmup", type=float, default=1.0, help="warm-up window, s")
    ap.add_argument("--measure", type=float, default=3.0, help="measured window, s (at least)")
    ap.add_argument("--startup-reps", type=int, default=2)
    ap.add_argument("--only", default="")
    ap.add_argument("--work", default=str(HERE / "_work"))
    ap.add_argument("--xmx", default="1g")
    ap.add_argument("--json", default="")
    ap.add_argument("--markdown", default="")
    a = ap.parse_args()

    java_home = Path(a.java).resolve()
    java = java_home / "bin" / ("java" + EXE)
    guard = Path(a.guard).resolve()
    work = Path(a.work).resolve()
    classes, has_ffm = build(java_home, work)
    env = os.environ.copy()
    env["JAVA_HOME"] = str(java_home)
    env["MEBET_TEST_NO_UI"] = "1"
    # Reports off: a measurement must never send anything, whatever DSN the build has.
    jvm = ["-Xmx" + a.xmx, "-Dmebet.reports=false", "-Dmebet.errors=false"]
    if has_ffm:
        jvm.append("--enable-native-access=ALL-UNNAMED")
    head = {"baseline": java, "guarded": guard}

    _, out, _ = run([java] + jvm + ["-cp", classes, "MebetBench", "list"], env)
    names = re.search(r"BENCHES (.*)", out).group(1).split()
    if a.only:
        names = [n for n in names if n in set(a.only.split(","))]

    frames = {"baseline": [], "guarded": []}  # frame_pacing: the full BENCH record per run
    spent = {}  # module -> list of ms per guarded run
    failures = []

    def one(mode, args):
        # A failed or hung single run must not throw away the measurement: it is recorded as a
        # failure and the rest goes on. A benchmark left with no data on a side is dropped from the report.
        try:
            code, out, secs = run([head[mode]] + jvm + ["-cp", classes, "MebetBench"] + args, env)
        except subprocess.TimeoutExpired:
            failures.append("%s %s timed out" % (mode, " ".join(args)))
            print("::warning::%s" % failures[-1], flush=True)
            return None, None
        if code != 0:
            failures.append("%s %s failed (exit %s)" % (mode, " ".join(args), code))
            print("::warning::%s" % failures[-1], flush=True)
            return None, None
        if mode == "guarded":
            for k, v in guard_time(out).items():
                spent.setdefault(k, []).append(v)
        return out, secs

    def measure(names_now, reps, warmup, window, startup_reps=0):
        values = {n: {"baseline": [], "guarded": []} for n in (["startup"] if startup_reps else []) + names_now}
        # Start-up: the whole process, timed outside (for reference: no verdict on it).
        for i in range(startup_reps):
            for mode in (("baseline", "guarded") if i % 2 == 0 else ("guarded", "baseline")):
                _, secs = one(mode, ["startup"])
                if secs is not None:
                    values["startup"][mode].append(secs * 1000)
        # Workloads: the in-JVM mean round time over the window; the modes alternate (A B B A ...).
        for rep in range(reps):
            for name in names_now:
                for mode in (("baseline", "guarded") if rep % 2 == 0 else ("guarded", "baseline")):
                    out, _ = one(mode, [name, str(warmup), str(window)])
                    if out is None:
                        continue
                    m = re.search(r"BENCH (\{.*\})", out)
                    if not m:
                        failures.append("no BENCH line from %s %s" % (mode, name))
                        print("::warning::%s" % failures[-1], flush=True)
                        continue
                    rec = json.loads(m.group(1))
                    values[name][mode].append(rec["mean_ms"])
                    if name == "frame_pacing":
                        frames[mode].append(rec)
            print("rep %d/%d done" % (rep + 1, reps), flush=True)
        return _rows(values)

    rows = measure(names, a.reps, a.warmup, a.measure, a.startup_reps)
    # What the quick pass puts over WARN_PCT is measured again, long, and that decides.
    suspects = [r["name"] for r in rows if r["name"] != "startup" and r["overhead_pct"] > WARN_PCT]
    if suspects:
        print("confirming with %g s windows, %d reps: %s" % (CONFIRM["measure"], CONFIRM["reps"], ", ".join(suspects)),
              flush=True)
        if "frame_pacing" in suspects:
            frames = {"baseline": [], "guarded": []}
        again = {r["name"]: r for r in measure(suspects, CONFIRM["reps"], CONFIRM["warmup"], CONFIRM["measure"])}
        for i, r in enumerate(rows):
            if r["name"] in again:
                rows[i] = dict(again[r["name"]], confirmed=True)
    for r in rows:
        r["status"] = ("ref" if r["name"] == "startup" else
                       "fail" if r["overhead_pct"] > FAIL_PCT else "warn" if r["overhead_pct"] > WARN_PCT else "ok")
    mean = _mean_overhead(rows)

    md = render(rows, mean, spent, a.reps, a.warmup, a.measure, frames)
    if failures:
        md += "\nНеудачные прогоны (не вошли в замер):\n" + "\n".join("- " + f for f in failures) + "\n"
    # Files first: a console that cannot print the report must not lose the measurement.
    if a.markdown:
        Path(a.markdown).write_text(md, encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(md + "\n")
    if a.json:
        Path(a.json).write_text(json.dumps(dict(rows=rows, mean_overhead_pct=mean, guard_spent_ms=spent,
                                                 failures=failures, warn_pct=WARN_PCT, fail_pct=FAIL_PCT),
                                            ensure_ascii=False, indent=2), encoding="utf-8")
    print(md)
    for r in rows:  # on top of the run and in the PR
        if r["status"] in ("warn", "fail"):
            fail = r["status"] == "fail"
            print("::%s title=perf %s %+.1f %%::%s: с гвардом медленнее на %.1f %% (%s — %g %%)" % (
                "error" if fail else "warning", r["name"], r["overhead_pct"], r["name"], r["overhead_pct"],
                "порог провала" if fail else "порог предупреждения", FAIL_PCT if fail else WARN_PCT), flush=True)
    return 1 if any(r["status"] == "fail" for r in rows) else 0


def _mean_overhead(rows):
    """The geometric mean of guarded/baseline over the workloads (start-up apart), in %."""
    ratios = [r["guarded_ms"] / r["baseline_ms"] for r in rows if r["name"] != "startup" and r["baseline_ms"]]
    return (math.exp(sum(math.log(r) for r in ratios) / len(ratios)) - 1) * 100 if ratios else 0.0


def _rows(values, frames=None):
    """Report rows from whatever was measured; a benchmark with no data on either side is dropped."""
    rows = []
    for name, v in values.items():
        if not v["baseline"] or not v["guarded"]:
            continue
        b, g = statistics.median(v["baseline"]), statistics.median(v["guarded"])
        # ± half the larger spread between reps: a difference inside it is not a measurement.
        noise = max(_spread(v["baseline"]), _spread(v["guarded"])) / 2
        over = (g - b) / b * 100 if b else 0.0
        rows.append(dict(name=name, what=WHAT.get(name, ""), baseline_ms=b, guarded_ms=g,
                         overhead_pct=over, noise_pct=noise, within_noise=abs(over) <= noise))
    return rows


def _spread(xs):
    """Spread between reps, % of the median: how much the same thing varies run to run."""
    if len(xs) < 2:
        return 0.0
    med = statistics.median(xs)
    return (max(xs) - min(xs)) / med * 100 if med else 0.0


def render_frames(frames):
    """Frame pacing: the tail of the frame-time distribution, where stutter lives."""
    if not frames["baseline"] or not frames["guarded"]:
        return []
    med = lambda mode, key: statistics.median(r[key] for r in frames[mode])  # noqa: E731
    budget = frames["baseline"][0]["budget_ms"]
    lines = ["#### Плавность кадров (144 FPS, бюджет кадра %.2f мс)" % budget, "",
             "Время работы каждого кадра за окно (не меньше 10 с); медиана по повторам. Фризы прячутся в хвосте "
             "(p99, p99.9, максимум) и в числе кадров, не уложившихся в бюджет.", "",
             "| | p50 | p99 | p99.9 | максимум | не уложились в бюджет | кадров |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for mode, label in (("baseline", "без гварда"), ("guarded", "с гвардом")):
        lines.append("| %s | %.2f мс | %.2f мс | %.2f мс | %.2f мс | %d | %d |" % (
            label, med(mode, "p50_ms"), med(mode, "p99_ms"), med(mode, "p999_ms"), med(mode, "max_ms"),
            med(mode, "over_budget"), med(mode, "frames")))
    return lines + [""]


MARK = {"ok": "✅", "warn": "⚠️", "fail": "❌", "ref": "ℹ️"}


def render(rows, mean, spent, reps, warmup, measure, frames=None):
    over = lambda st: ", ".join("`%s`" % r["name"] for r in rows if r.get("status") == st)  # noqa: E731
    verdict = []
    if over("fail"):
        verdict.append("❌ **Медленнее больше чем на %g %%:** %s." % (FAIL_PCT, over("fail")))
    if over("warn"):
        verdict.append("⚠️ **Медленнее больше чем на %g %%:** %s." % (WARN_PCT, over("warn")))
    if not verdict:
        verdict.append("✅ **Внутри приложения ни одна нагрузка не медленнее чем на %g %%.**" % WARN_PCT)
    lines = ["### Сколько стоит страж", ""] + [v + "  " for v in verdict] + [
             "",
             ("Порог по каждой нагрузке: больше %g %% — предупреждение, больше %g %% — провал (запуск — для "
              "справки, без порога). Быстрый проход: прогрев %g с, окно замера не меньше %g с, медиана по %d "
              "повторам, режимы чередуются; что в нём вышло за %g %%, перемерено с окном %g с × %d повтора — "
              "решает этот замер. Значение — среднее время раунда в окне (с паузами GC); «шум» — разброс "
              "между повторами.") % (WARN_PCT, FAIL_PCT, warmup, measure, reps, WARN_PCT, CONFIRM["measure"],
                                     CONFIRM["reps"]), "",
             "| | нагрузка | раунд — что нагружает | без гварда | с гвардом | разница | шум |",
             "|---|---|---|---:|---:|---:|---:|"]
    for r in rows:
        diff = "%+.1f %%" % r["overhead_pct"]
        if r["within_noise"]:
            diff += " (в пределах шума)"
        if r.get("confirmed"):
            diff += " (перемерено)"
        lines.append("| %s | `%s` | %s | %.1f мс | %.1f мс | %s | ±%.1f %% |" % (
            MARK.get(r.get("status"), ""), r["name"], r["what"], r["baseline_ms"], r["guarded_ms"], diff,
            r["noise_pct"]))
    lines += ["", "В среднем по нагрузкам (без запуска): %+.1f %%." % mean, ""]
    if frames:
        lines += render_frames(frames)
    if spent:
        lines += ["<details><summary>На что тратит время сам страж (за один запуск)</summary>", "",
                  "| модуль | мс, медиана | мс, максимум |", "|---|---:|---:|"]
        for k, v in sorted(spent.items(), key=lambda kv: -statistics.median(kv[1])):
            lines.append("| `%s` | %.1f | %.1f |" % (k, statistics.median(v), max(v)))
        lines += ["", "</details>", ""]
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
