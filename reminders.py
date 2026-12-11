#!/usr/bin/env python3
"""
reminders.py — Fixes time-blindness in Claude Code.

Claude has no built-in mechanism for time-triggered actions. "Remind me
next week" only works if Claude happens to read the right file at the
right time — which it usually doesn't, especially across compaction and
session restarts. This hook makes reminders mechanical.

Two-tier architecture:
  Tier 1: Lightweight timestamp check (~1ms per prompt). If less than
          CHECK_INTERVAL minutes have elapsed since this project's last
          check, exit immediately. Cost: one stat() call.
  Tier 2: Parse the current project's reminders.md, find due reminders,
          inject them into Claude's context via
          hookSpecificOutput.additionalContext.

Reminders are scoped to the project whose session fired the hook (read
from the hook payload on stdin: transcript_path, falling back to cwd).
A reminder written in project A is handed to Claude only in project A:
Claude in project B can't act on it and must not be told to stop its
work for it. Reminders due in *other* projects go to the user alone
(systemMessage, never Claude's context) as a one-line digest, at most
once per OTHER_PROJECTS_INTERVAL. The tier 1 gate and the escalation
counter are kept per project.

Note the two output channels: systemMessage is shown to the user and is
invisible to Claude; only additionalContext reaches the model. Emitting
due reminders as systemMessage alone makes them fire forever "ignored".

Supports one-shot date reminders, daily checks, and recurring schedules
(daily/weekly). Escalation pressure increases urgency if reminders fire
repeatedly without being acted on.

Exit 0 always (this is advisory, never blocks).
"""

import glob
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta

# --- UTF-8 file I/O shim — fix for UnicodeDecodeError on non-UTF-8 OS locales (e.g. Windows cp1251) ---
import builtins as _builtins
_std_open = _builtins.open
def open(*args, **kwargs):  # noqa: A001 — intentional builtins.open override (text mode only)
    _mode = kwargs.get("mode", args[1] if len(args) > 1 else "r")
    if "b" not in _mode:
        kwargs.setdefault("encoding", "utf-8")
    return _std_open(*args, **kwargs)

# Ensure stdin can be READ (the hook payload is UTF-8 JSON and may carry
# a non-ASCII cwd) and stdout/stderr can emit non-ASCII on cp1251 consoles.
for _stream in (sys.stdin, sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

# ── Configuration ────────────────────────────────────────────────────

CHECK_INTERVAL = 60  # minutes between tier 2 checks
OTHER_PROJECTS_INTERVAL = 24 * 60  # minutes between other-project digests
TIMESTAMP_FILE = os.path.expanduser("~/.alzheimer-last-check")
# Per-project state (tier 1 timestamps, fire counts): one small file per
# project key in this directory.
STATE_DIR = os.path.expanduser("~/.alzheimer-reminders")
OTHER_PROJECTS_KEY = "_other-projects"  # never a slug: slugs have no "_"


def _state_file(default_path, key, suffix):
    """Return the state file for `key`, or `default_path` when key is None.

    key=None keeps the original single global file; a key gives that
    project its own file under STATE_DIR.
    """
    if key is None:
        return default_path
    return os.path.join(STATE_DIR, f"{key}.{suffix}")


def _write_state(path, text):
    """Write a small state file, creating its directory. Never raises."""
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
    except OSError:
        pass


# ── Tier 1: timestamp gate ───────────────────────────────────────────

def should_check(now=None, interval=None, key=None):
    """Return True if enough time has elapsed since last check.

    Reads a single timestamp file (the project's own when `key` is
    given). Cost: one stat() + one read.
    """
    if now is None:
        now = time.time()
    if interval is None:
        interval = CHECK_INTERVAL

    path = _state_file(TIMESTAMP_FILE, key, "last-check")
    if not os.path.exists(path):
        return True

    try:
        mtime = os.path.getmtime(path)
        return (now - mtime) >= (interval * 60)
    except OSError:
        return True


def touch_timestamp(key=None):
    """Update the timestamp file to now."""
    _write_state(_state_file(TIMESTAMP_FILE, key, "last-check"),
                 str(time.time()))


# ── Tier 2: reminder parsing ────────────────────────────────────────

def projects_root():
    """Directory holding Claude Code's per-project directories."""
    return os.path.normpath(os.path.expanduser("~/.claude/projects"))


def find_reminder_files():
    """Find all reminders.md files in Claude project memory directories."""
    pattern = os.path.join(projects_root(), "*", "memory", "reminders.md")
    return glob.glob(pattern)


# ── Project scoping ──────────────────────────────────────────────────

def read_hook_input():
    """Read the UserPromptSubmit payload (JSON on stdin).

    Returns {} when there is no payload (manual run from a terminal) or
    it can't be parsed — the project is then treated as unknown.
    """
    try:
        if sys.stdin is None or sys.stdin.isatty():
            return {}
        data = json.load(sys.stdin)
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _norm(path):
    """Absolute, case-normalised path for comparisons."""
    return os.path.normcase(os.path.abspath(os.path.expanduser(path)))


def current_project_dir(hook_input):
    """Return the Claude project dir of the session that fired the hook.

    Prefers transcript_path — the session's .jsonl sits inside
    <projects_root>/<slug>/ — and falls back to slugifying cwd the way
    Claude Code does (every non-alphanumeric character becomes "-").
    Returns a normalised path, or None when the project is unknown.
    """
    root = _norm(projects_root())
    transcript = hook_input.get("transcript_path")
    if isinstance(transcript, str) and transcript:
        path = _norm(transcript)
        if path.startswith(root + os.sep):
            slug = path[len(root) + 1:].split(os.sep, 1)[0]
            if slug:
                return os.path.join(root, slug)
    cwd = hook_input.get("cwd")
    if isinstance(cwd, str) and cwd:
        slug = re.sub(r"[^A-Za-z0-9]", "-", cwd)
        return os.path.join(root, os.path.normcase(slug))
    return None


def project_key(project_dir):
    """State-file key for a project dir (its slug), or None if unknown."""
    if not project_dir:
        return None
    return os.path.basename(project_dir) or None


def split_reminder_files(files, project_dir):
    """Split reminders.md paths into (this project's, other projects')."""
    if not project_dir:
        return [], list(files)
    prefix = _norm(project_dir) + os.sep
    own, others = [], []
    for path in files:
        (own if _norm(path).startswith(prefix) else others).append(path)
    return own, others


def project_label(reminder_file):
    """Name of the project a reminders.md belongs to (its slug)."""
    # <projects_root>/<slug>/memory/reminders.md
    return os.path.basename(os.path.dirname(os.path.dirname(
        os.path.abspath(reminder_file))))


def parse_date_reminders(content):
    """Parse date-based reminders from reminders.md content.

    Matches lines like:
        - 2026-04-12 — Check if issue got traction
        - 2026-05-01 — Review quarterly

    Returns list of (date_str, action_text) tuples.
    """
    reminders = []
    for line in content.splitlines():
        line = line.strip()
        if not line.startswith("- "):
            continue
        # Match: - YYYY-MM-DD — action text
        m = re.match(
            r'^-\s+(\d{4}-\d{2}-\d{2})\s*[—–-]\s*(.+)$', line
        )
        if m:
            reminders.append((m.group(1), m.group(2).strip()))
    return reminders


def parse_daily_checks(content):
    """Parse the 'Daily checks' section from reminders.md.

    Returns list of (label, instruction) tuples for items under
    '# Daily checks' or '## Daily checks'.
    """
    checks = []
    in_daily = False
    for line in content.splitlines():
        stripped = line.strip()
        # Detect daily checks header.
        if re.match(r'^#{1,3}\s+Daily checks', stripped, re.IGNORECASE):
            in_daily = True
            continue
        # A new header ends the daily section.
        if in_daily and re.match(r'^#{1,3}\s+', stripped):
            break
        if in_daily and stripped.startswith("- **"):
            # Parse: - **Label**: instruction
            m = re.match(r'^-\s+\*\*(.+?)\*\*:?\s*(.+)$', stripped)
            if m:
                checks.append((m.group(1), m.group(2).strip()))
    return checks


def parse_recurring_reminders(content):
    """Parse recurring reminders from reminders.md content.

    Matches lines like:
        - daily 09:00 — Pull memory-issue-watch report
        - weekly Mon — Review open GitHub issues

    Returns list of (frequency, schedule, action_text) tuples.
    """
    reminders = []
    for line in content.splitlines():
        line = line.strip()
        if not line.startswith("- "):
            continue
        # Match: - daily HH:MM — action
        m = re.match(
            r'^-\s+(daily)\s+(\d{2}:\d{2})\s*[—–-]\s*(.+)$', line
        )
        if m:
            reminders.append((m.group(1), m.group(2), m.group(3).strip()))
            continue
        # Match: - weekly Day — action
        m = re.match(
            r'^-\s+(weekly)\s+(\w+)\s*[—–-]\s*(.+)$', line
        )
        if m:
            reminders.append((m.group(1), m.group(2), m.group(3).strip()))
    return reminders


def check_date_reminders(reminders, today=None):
    """Check which date reminders are due.

    A reminder is due if today >= reminder_date.
    Returns list of action strings that are due.
    """
    if today is None:
        today = datetime.now().strftime("%Y-%m-%d")

    due = []
    for date_str, action in reminders:
        if today >= date_str:
            due.append(f"[Due {date_str}] {action}")
    return due


# ── Atomic reminder clearing ────────────────────────────────────────

def clear_reminder(date_prefix):
    """Remove a completed one-shot reminder from reminders.md files.

    Matches lines starting with '- {date_prefix}' and removes the
    first match. Returns (filepath, removed_line) or (None, None).

    Python handles the file mutation atomically; Claude decides
    when to call it after acting on the reminder.
    """
    pattern = f"- {date_prefix}"

    for path in find_reminder_files():
        try:
            with open(path) as f:
                lines = f.readlines()
        except OSError:
            continue

        for i, line in enumerate(lines):
            if line.strip().startswith(pattern):
                removed = lines.pop(i)
                with open(path, "w") as f:
                    f.writelines(lines)
                return (path, removed.strip())

    return (None, None)


def check_recurring_reminders(reminders, now=None):
    """Check which recurring reminders are due.

    For daily reminders: due if current time >= scheduled time and
    not already fired today (checked via last-fired state file).

    Returns list of action strings that are due.
    """
    if now is None:
        now = datetime.now()

    due = []
    state = _load_recurring_state()

    for freq, schedule, action in reminders:
        key = f"{freq}_{schedule}_{action[:30]}"

        if freq == "daily":
            try:
                hour, minute = map(int, schedule.split(":"))
            except ValueError:
                continue
            scheduled_today = now.replace(
                hour=hour, minute=minute, second=0, microsecond=0
            )
            if now >= scheduled_today:
                last_fired = state.get(key, "")
                today_str = now.strftime("%Y-%m-%d")
                if last_fired != today_str:
                    due.append(f"[Daily {schedule}] {action}")
                    state[key] = today_str

        elif freq == "weekly":
            day_names = {
                "mon": 0, "tue": 1, "wed": 2, "thu": 3,
                "fri": 4, "sat": 5, "sun": 6
            }
            target_day = day_names.get(schedule[:3].lower())
            if target_day is None:
                continue
            if now.weekday() == target_day:
                last_fired = state.get(key, "")
                today_str = now.strftime("%Y-%m-%d")
                if last_fired != today_str:
                    due.append(f"[Weekly {schedule}] {action}")
                    state[key] = today_str

    _save_recurring_state(state)
    return due


# ── Recurring state persistence ──────────────────────────────────────

RECURRING_STATE_FILE = os.path.expanduser("~/.alzheimer-recurring-state")
FIRE_COUNT_FILE = os.path.expanduser("~/.alzheimer-reminder-fire-count")


def _load_recurring_state():
    """Load recurring reminder state (last-fired dates)."""
    if not os.path.exists(RECURRING_STATE_FILE):
        return {}
    try:
        with open(RECURRING_STATE_FILE) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


def _save_recurring_state(state):
    """Save recurring reminder state."""
    try:
        with open(RECURRING_STATE_FILE, "w") as f:
            json.dump(state, f)
    except OSError:
        pass


# ── Fire count (escalation pressure) ────────────────────────────────

def _read_fire_count(key=None):
    """Read how many consecutive times reminders have fired without being cleared."""
    path = _state_file(FIRE_COUNT_FILE, key, "fire-count")
    if not os.path.exists(path):
        return 0
    try:
        with open(path) as f:
            return int(f.read().strip())
    except (ValueError, OSError):
        return 0


def _write_fire_count(count, key=None):
    """Write the fire count."""
    _write_state(_state_file(FIRE_COUNT_FILE, key, "fire-count"), str(count))


def _reset_fire_count(key=None):
    """Reset fire count to zero (reminders were acted on)."""
    _write_fire_count(0, key=key)


def escalation_prefix(fire_count):
    """Return escalation prefix based on how many times reminders were ignored.

    Pressure increases with each consecutive firing:
      1: normal
      2: gentle nudge
      3-4: warning
      5+: critical — impossible to justify ignoring
    """
    if fire_count <= 1:
        return ""
    elif fire_count == 2:
        return (
            f"NOTE: These reminders have fired {fire_count} times "
            "without being acted on. Please address them when you can.\n\n"
        )
    elif fire_count <= 4:
        return (
            f"WARNING: These reminders have been ignored {fire_count} "
            "times. Act on them before continuing with other work.\n\n"
        )
    else:
        return (
            f"CRITICAL: These reminders have been ignored {fire_count} "
            "times. STOP and address them NOW before responding to "
            "anything else.\n\n"
        )


# ── Main ─────────────────────────────────────────────────────────────

def collect_due_reminders(today=None, now=None, files=None):
    """Scan reminders.md files and collect everything that's due.

    `files` defaults to every project's reminders.md; the hook passes
    only the current project's.

    Returns list of strings describing due reminders.
    """
    if files is None:
        files = find_reminder_files()

    all_due = []

    for path in files:
        try:
            with open(path) as f:
                content = f.read()
        except OSError:
            continue

        # Date reminders.
        date_reminders = parse_date_reminders(content)
        all_due.extend(check_date_reminders(date_reminders, today=today))

        # Daily checks section.
        daily_checks = parse_daily_checks(content)
        for label, instruction in daily_checks:
            all_due.append(f"[Daily check: {label}] {instruction}")

        # Recurring reminders.
        recurring = parse_recurring_reminders(content)
        all_due.extend(check_recurring_reminders(recurring, now=now))

    return all_due


def summarize_other_projects(files, today=None):
    """Count overdue date reminders per project, for the user's digest.

    Date reminders only: recurring ones record "fired today" as a side
    effect of being checked, so peeking at another project's would
    swallow them before that project's own session could see them.

    Returns list of (project_label, count, oldest_date) tuples.
    """
    if today is None:
        today = datetime.now().strftime("%Y-%m-%d")

    summary = []
    for path in files:
        try:
            with open(path) as f:
                content = f.read()
        except OSError:
            continue
        dates = [d for d, _ in parse_date_reminders(content) if today >= d]
        if dates:
            summary.append((project_label(path), len(dates), min(dates)))
    return summary


def format_due_message(due, fire_count, files=()):
    """Build the text injected into Claude's context for due reminders."""
    prefix = escalation_prefix(fire_count)
    lines = [f"{prefix}Alzheimer reminders due:"]
    for item in due:
        lines.append(f"  • {item}")
    lines.append("")
    lines.append(
        "Act on these reminders: bring them up with the user, "
        "then remove completed one-shot reminders from reminders.md. "
        "Ignoring this will cause it to fire again with increasing urgency."
    )
    for path in files:
        lines.append(f"Reminders file: {path}")
    return "\n".join(lines)


def format_other_projects_notice(summary):
    """Build the user-only line about reminders due in other projects."""
    parts = [f"{label} — {count} (oldest {oldest})"
             for label, count, oldest in summary]
    return (
        "Alzheimer: reminders due in other projects (not shown to Claude "
        "here): " + "; ".join(parts) + ". Open that project to act on them."
    )


def build_output(hook_input, files=None):
    """Decide what this prompt's hook run should emit.

    Returns the hook's JSON output as a dict ({} = stay silent):
      hookSpecificOutput.additionalContext — the current project's due
        reminders, for Claude;
      systemMessage — short notices for the user only.
    """
    project_dir = current_project_dir(hook_input)
    key = project_key(project_dir)

    # Tier 1: timestamp gates (per project + the daily other-projects one).
    check_own = key is not None and should_check(key=key)
    check_others = should_check(interval=OTHER_PROJECTS_INTERVAL,
                                key=OTHER_PROJECTS_KEY)
    if not (check_own or check_others):
        return {}

    # Tier 2: check reminders.
    if files is None:
        files = find_reminder_files()
    own, others = split_reminder_files(files, project_dir)

    context = None
    notices = []

    if check_own:
        touch_timestamp(key=key)
        due = collect_due_reminders(files=own)
        if not due:
            # Nothing due — reset fire count (reminders were acted on).
            _reset_fire_count(key=key)
        else:
            # Due but not cleared yet — one more firing.
            fire_count = _read_fire_count(key=key) + 1
            _write_fire_count(fire_count, key=key)
            context = format_due_message(due, fire_count, own)
            notices.append(
                f"Alzheimer: {len(due)} reminder(s) due in this project "
                "— passed to Claude."
            )

    if check_others:
        touch_timestamp(key=OTHER_PROJECTS_KEY)
        summary = summarize_other_projects(others)
        if summary:
            notices.append(format_other_projects_notice(summary))

    out = {}
    if context:
        out["hookSpecificOutput"] = {
            "hookEventName": hook_input.get("hook_event_name")
                             or "UserPromptSubmit",
            "additionalContext": context,
        }
    if notices:
        out["systemMessage"] = "\n".join(notices)
    return out


def main():
    """Entry point for UserPromptSubmit hook."""
    out = build_output(read_hook_input())
    if out:
        print(json.dumps(out))
    sys.exit(0)


if __name__ == "__main__":
    main()
