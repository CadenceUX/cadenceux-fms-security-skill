#!/usr/bin/env python3
"""The account names attack tools try first, read from references/account-names.json.

fms_logcheck.py, fms_file_audit.py and fms_admin_review.py share this one list (from 1.9.0). Before it, each script had
its own, and they disagreed: a name added to one was missed by the others.

This is a module: it's imported, never run. Standard library only.
"""
import json
import os

PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "references", "account-names.json")


def load(path=PATH):
    """{name: source} for every name on the list, lower case. The blank name is ''."""
    with open(path, encoding="utf-8") as f:
        return {e["name"].strip().lower(): e.get("source", "") for e in json.load(f)["names"]}


SOURCES = load()
EASY = frozenset(SOURCES)


def is_easy(name, names=EASY):
    """True for a name on the list, whatever its case. An email address counts by the part before the @, so
    admin@example.com is admin. The blank name is on the list: callers that mean only real names leave '' out."""
    n = (name or "").strip().lower()
    return n in names or ("@" in n and n.split("@", 1)[0] in names)
