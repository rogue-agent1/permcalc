#!/usr/bin/env python3
"""permcalc - Unix file permission calculator.

Convert between octal, symbolic, and human-readable permission formats.
Explain what permissions mean and check common security issues.

Usage:
    permcalc 755                    # explain octal
    permcalc rwxr-xr-x              # explain symbolic
    permcalc explain 644             # detailed breakdown
    permcalc check /path/to/file    # check file permissions
    permcalc suggest web             # suggest perms for use case
    permcalc convert 755 --to symbolic
"""
import argparse
import os
import stat
import sys

BITS = {
    'r': 4, 'w': 2, 'x': 1,
    's': 0, 'S': 0, 't': 0, 'T': 0,
}


def octal_to_symbolic(octal: int) -> str:
    """Convert octal (e.g. 755) to symbolic (rwxr-xr-x)."""
    result = []
    for shift in [6, 3, 0]:  # owner, group, other
        digit = (octal >> shift) & 7
        result.append('r' if digit & 4 else '-')
        result.append('w' if digit & 2 else '-')
        result.append('x' if digit & 1 else '-')
    return ''.join(result)


def symbolic_to_octal(sym: str) -> int:
    """Convert symbolic (rwxr-xr-x) to octal."""
    sym = sym.lstrip('-d')  # strip file type indicator
    if len(sym) != 9:
        raise ValueError(f"Expected 9 chars, got {len(sym)}: {sym}")
    octal = 0
    for i, ch in enumerate(sym):
        if ch == '-':
            continue
        pos = 8 - i
        if ch in ('r', 'w', 'x'):
            octal |= BITS[ch] << (pos // 3 * 3)
        elif ch == 's':  # setuid/setgid with execute
            octal |= 1 << (pos // 3 * 3)
        elif ch == 't':  # sticky with execute
            octal |= 1
    # Simpler approach
    octal = 0
    for i in range(3):
        triplet = sym[i*3:(i+1)*3]
        val = 0
        if triplet[0] == 'r': val += 4
        if triplet[1] == 'w': val += 2
        if triplet[2] in ('x', 's', 't'): val += 1
        octal = octal * 8 + val
    return octal


def explain_octal(octal: int) -> dict:
    """Detailed explanation of octal permissions."""
    sym = octal_to_symbolic(octal)
    roles = ['Owner', 'Group', 'Other']
    perms = []
    for i in range(3):
        digit = (octal >> (6 - i*3)) & 7
        triplet = sym[i*3:(i+1)*3]
        abilities = []
        if digit & 4: abilities.append('read')
        if digit & 2: abilities.append('write')
        if digit & 1: abilities.append('execute')
        if not abilities: abilities.append('none')
        perms.append({'role': roles[i], 'octal': digit, 'symbolic': triplet, 'abilities': abilities})
    return {'octal': f"{octal:03o}", 'symbolic': sym, 'permissions': perms}


def cmd_explain(args):
    try:
        if args.perm.isdigit():
            octal = int(args.perm, 8)
        else:
            octal = symbolic_to_octal(args.perm)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    info = explain_octal(octal)
    print(f"  Octal:    {info['octal']}")
    print(f"  Symbolic: {info['symbolic']}")
    print()
    for p in info['permissions']:
        print(f"  {p['role']:6s} ({p['octal']}): {p['symbolic']} — {', '.join(p['abilities'])}")

    # Security notes
    print()
    notes = []
    if octal & 0o002:
        notes.append("🔴 World-writable! Anyone can modify this file")
    if octal & 0o007 == 0o007:
        notes.append("🔴 World has full access (rwx)")
    if octal & 0o111 and not args.perm.isdigit():
        notes.append("ℹ️  Executable")
    if int(info['octal'], 8) == 0o777:
        notes.append("🔴 Maximum permissions — almost never appropriate")
    if int(info['octal'], 8) == 0o000:
        notes.append("⚠️  No permissions — file is inaccessible")
    if int(info['octal'], 8) in (0o600, 0o400):
        notes.append("✅ Private — owner only (good for secrets)")
    if int(info['octal'], 8) == 0o644:
        notes.append("✅ Standard file permissions")
    if int(info['octal'], 8) == 0o755:
        notes.append("✅ Standard directory/executable permissions")

    for n in notes:
        print(f"  {n}")


def cmd_check(args):
    path = args.path
    if not os.path.exists(path):
        print(f"Error: {path} not found", file=sys.stderr)
        sys.exit(1)

    st = os.stat(path)
    mode = stat.S_IMODE(st.st_mode)
    sym = stat.filemode(st.st_mode)
    is_dir = stat.S_ISDIR(st.st_mode)

    print(f"  Path:     {path}")
    print(f"  Type:     {'directory' if is_dir else 'file'}")
    print(f"  Octal:    {mode:03o}")
    print(f"  Symbolic: {sym}")
    print(f"  Owner:    {st.st_uid}")
    print(f"  Group:    {st.st_gid}")
    print(f"  Size:     {st.st_size:,} bytes")

    # Security checks
    issues = []
    if mode & 0o002:
        issues.append("🔴 World-writable")
    if mode & 0o020 and not is_dir:
        issues.append("⚠️  Group-writable")
    if st.st_mode & stat.S_ISUID:
        issues.append("⚠️  SUID bit set")
    if st.st_mode & stat.S_ISGID:
        issues.append("⚠️  SGID bit set")
    if not is_dir and mode & 0o111:
        # Check if it's likely meant to be executable
        pass

    if issues:
        print(f"\n  Issues:")
        for i in issues:
            print(f"    {i}")
    else:
        print(f"\n  ✅ No obvious permission issues")


SUGGESTIONS = {
    "web": {"files": "644", "dirs": "755", "config": "640", "secrets": "600",
            "desc": "Web server (Apache/Nginx)"},
    "ssh": {"files": "600", "dirs": "700", "config": "600", "secrets": "600",
            "desc": "SSH keys and config"},
    "script": {"files": "755", "dirs": "755", "config": "644", "secrets": "600",
               "desc": "Shell scripts"},
    "private": {"files": "600", "dirs": "700", "config": "600", "secrets": "400",
                "desc": "Private/sensitive files"},
    "shared": {"files": "664", "dirs": "775", "config": "660", "secrets": "600",
               "desc": "Shared group files"},
}


def cmd_suggest(args):
    case = args.usecase.lower()
    if case not in SUGGESTIONS:
        print(f"  Available: {', '.join(SUGGESTIONS.keys())}")
        sys.exit(1)

    s = SUGGESTIONS[case]
    print(f"  Use case: {s['desc']}")
    print(f"  Files:    {s['files']} ({octal_to_symbolic(int(s['files'], 8))})")
    print(f"  Dirs:     {s['dirs']} ({octal_to_symbolic(int(s['dirs'], 8))})")
    print(f"  Config:   {s['config']} ({octal_to_symbolic(int(s['config'], 8))})")
    print(f"  Secrets:  {s['secrets']} ({octal_to_symbolic(int(s['secrets'], 8))})")


def main():
    parser = argparse.ArgumentParser(description="Unix permission calculator")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("explain", help="Explain permissions")
    p.add_argument("perm", help="Octal (755) or symbolic (rwxr-xr-x)")

    p = sub.add_parser("check", help="Check file permissions")
    p.add_argument("path")

    p = sub.add_parser("suggest", help="Suggest permissions for use case")
    p.add_argument("usecase", help="web, ssh, script, private, shared")

    args = parser.parse_args()
    {"explain": cmd_explain, "check": cmd_check, "suggest": cmd_suggest}[args.command](args)


if __name__ == "__main__":
    main()
