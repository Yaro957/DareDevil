#!/usr/bin/env python3
"""Rebuild skills.zip from cloned skill repos: python3 -I pack-skills.py CLONES_DIR OUT.zip
Then add your own bundle, as mine/...:         python3 -I pack-skills.py --mine BUNDLE_DIR OUT.zip
Then add picked skills from larger repos:     python3 -I pack-skills.py --add extra-skills.txt CLONES_DIR OUT.zip

Each clone is a folder named owner__repo. Nothing in the clones is run.
Every folder with a SKILL.md is packed as source/skill/..., without pictures
and fonts, which a terminal cannot show.
"""
import os, re, subprocess, sys, zipfile

SHORT = {
    "elementalsouls__claude-bughunter": "bughunter",
    "yaklang__hack-skills": "hack",
    "usestrix__strix": "strix",
    "trailofbits__skills": "trailofbits",
    "cloudflare__security-audit-skill": "cloudflare",
    "awarexone__agentic-bug-hunter": "agentic",
    "jthack__ffuf_claude_skill": "ffuf",
    "securityskills__skills": "securityskills",
    "transilienceai__communitytools": "transilience",
}
SKIP = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ttf", ".woff", ".woff2", ".mp4"}
HIDDEN = re.compile("[\u200b\u2060\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")


def main(src, out):
    total, sources, skipped, hidden = 0, [], 0, []
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        def put(name, data):
            z.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), data, zipfile.ZIP_DEFLATED, 9)

        for repo in sorted(os.listdir(src)):
            top, short = os.path.join(src, repo), SHORT.get(repo, repo.split("__")[-1].lower())
            roots = sorted(d for d, _, f in os.walk(top) if "SKILL.md" in f and ".git" not in d.split(os.sep))
            used = {}
            for r in roots:
                rel = os.path.relpath(r, top)
                name = short if rel == "." else os.path.basename(r)
                if name in used:
                    name = rel.replace(os.sep, "-")
                used[name] = r
                for d, ds, fs in os.walk(r):
                    ds[:] = sorted(x for x in ds if x != ".git" and os.path.join(d, x) not in roots)
                    for f in sorted(fs):
                        p = os.path.join(d, f)
                        if os.path.islink(p) or os.path.splitext(f)[1].lower() in SKIP:
                            skipped += 1
                            continue
                        b = open(p, "rb").read()
                        if HIDDEN.search(b.decode("utf-8", "ignore")):
                            hidden.append(os.path.relpath(p, src))
                        put(f"{short}/{name}/{os.path.relpath(p, r)}", b)
            for f in sorted(os.listdir(top)):
                if f.upper().startswith(("LICENSE", "NOTICE")):
                    put(f"{short}/{f}", open(os.path.join(top, f), "rb").read())
            lic = "yes" if any(f.upper().startswith("LICENSE") for f in os.listdir(top)) else "NONE"
            commit = subprocess.check_output(["git", "-C", top, "rev-parse", "HEAD"], text=True).strip()
            sources.append(f"{short}\thttps://github.com/{repo.replace('__', '/')}\t{commit}\t{len(roots)} skills\tlicense file: {lic}")
            total += len(roots)
        put("SOURCES.txt", "\n".join(sources) + "\n")
    print("\n".join(sources))
    print(f"{total} skills, {skipped} pictures/fonts/links left out, {os.path.getsize(out) >> 10} KB")
    print("files with invisible characters:", *hidden, sep="\n  ")


def text(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def lines(s):
    return {l.strip() for l in s.splitlines() if l.strip()}


def mine(src, out):
    """Every SKILL.md in the bundle carries copies of one long JS recon block.
    It is kept in js-recon-agent only; the others use their .bak original, but
    only when that provably loses no line."""
    keeper = lines(text(os.path.join(src, "js-recon-agent", "SKILL.md")))
    new, skills, whole = {}, 0, []
    for name in sorted(os.listdir(src)):
        top = os.path.join(src, name)
        if not os.path.isdir(top):
            continue
        for d, _, fs in os.walk(top):
            for f in sorted(fs):
                p = os.path.join(d, f)
                if os.path.islink(p) or f == ".DS_Store" or f.endswith((":Zone.Identifier", ".prejsrecon.bak")):
                    continue
                rel = os.path.relpath(p, top)
                if name == "commands":  # one file is one command
                    new[f"mine/{f[:-3]}/SKILL.md"] = open(p, "rb").read()
                    skills += 1
                    continue
                s = text(p)
                if rel == "SKILL.md":
                    skills += 1
                    bak = p + ".prejsrecon.bak"
                    if name != "js-recon-agent" and os.path.exists(bak):
                        b = text(bak)
                        if lines(b) <= lines(s) and lines(s) <= lines(b) | keeper:
                            s = b.rstrip() + "\n\nFor JavaScript recon, also read: daredevil skill mine/js-recon-agent\n"
                        else:
                            whole.append(name)
                new[f"mine/{name}/{rel}"] = s.encode()
    with zipfile.ZipFile(out) as z, zipfile.ZipFile(out + ".tmp", "w", zipfile.ZIP_DEFLATED, compresslevel=9) as w:
        for i in z.infolist():
            if not i.filename.startswith("mine/"):
                w.writestr(i, z.read(i), zipfile.ZIP_DEFLATED, 9)
        for n, b in sorted(new.items()):
            w.writestr(zipfile.ZipInfo(n, (2026, 1, 1, 0, 0, 0)), b, zipfile.ZIP_DEFLATED, 9)
    os.replace(out + ".tmp", out)
    print(f"{skills} skills and commands, {len(new)} files added. Packed with the JS block still inside: {whole or 'none'}")


def add(listing, clones, out):
    """Adds the skills that extra-skills.txt picks, replacing earlier copies of
    those sources. Only English text is taken: no pictures, binaries, links or
    files over 300 KB."""
    new, sources, hidden, left = {}, {}, [], 0
    for l in lines(text(listing)):
        if l.startswith("#"):
            continue
        short, repo, pattern = l.split(maxsplit=2)
        top, picked = os.path.join(clones, repo), 0
        for r, ds, fs in os.walk(top):
            ds[:] = sorted(x for x in ds if x != ".git")
            name = os.path.basename(r)
            if "SKILL.md" not in fs or not re.fullmatch(pattern, name):
                continue
            s = text(os.path.join(r, "SKILL.md"))
            if len(re.findall("[\u4e00-\u9fff]", s)) > len(s) * 0.02:
                print("not English, left out:", short, name)
                continue
            if f"{short}/{name}/SKILL.md" in new:
                raise SystemExit(f"{short}/{name} exists twice")
            picked += 1
            for d, _, files in os.walk(r):
                for f in sorted(files):
                    p = os.path.join(d, f)
                    if os.path.islink(p) or os.path.getsize(p) > 300 << 10:
                        left += 1
                        continue
                    b = open(p, "rb").read()
                    try:
                        if "\0" in (t := b.decode("utf-8")):
                            raise ValueError
                    except ValueError:
                        left += 1
                        continue
                    if HIDDEN.search(t):
                        hidden.append(os.path.relpath(p, clones))
                    new[f"{short}/{name}/{os.path.relpath(p, r)}"] = b
        for f in os.listdir(top):
            if f.upper().startswith(("LICENSE", "NOTICE")):
                new[f"{short}/{f}"] = open(os.path.join(top, f), "rb").read()
        lic = "yes" if any(f.upper().startswith("LICENSE") for f in os.listdir(top)) else "NONE"
        commit = subprocess.check_output(["git", "-C", top, "rev-parse", "HEAD"], text=True).strip()
        n = picked + (sources[short][0] if short in sources else 0)
        sources[short] = (n, f"{short}\thttps://github.com/{repo.replace('__', '/')}\t{commit}\t{n} picked skills\tlicense file: {lic}")
    with zipfile.ZipFile(out) as z, zipfile.ZipFile(out + ".tmp", "w", zipfile.ZIP_DEFLATED, compresslevel=9) as w:
        for i in z.infolist():
            if i.filename == "SOURCES.txt":
                old = [x for x in z.read(i).decode().splitlines() if x.split("\t")[0] not in sources]
                new["SOURCES.txt"] = ("\n".join(old + [v for _, v in sources.values()]) + "\n").encode()
            elif i.filename.split("/")[0] not in sources:
                w.writestr(i, z.read(i), zipfile.ZIP_DEFLATED, 9)
        for n, b in sorted(new.items()):
            w.writestr(zipfile.ZipInfo(n, (2026, 1, 1, 0, 0, 0)), b, zipfile.ZIP_DEFLATED, 9)
    os.replace(out + ".tmp", out)
    print(*(v for _, v in sources.values()), sep="\n")
    print(f"{sum(n for n, _ in sources.values())} skills added, {left} binary, large or linked files left out, {os.path.getsize(out) >> 10} KB")
    print("files with invisible characters:", *hidden, sep="\n  ")


if sys.argv[1] == "--add":
    add(*sys.argv[2:5])
elif sys.argv[1] == "--mine":
    mine(*sys.argv[2:4])
else:
    main(*sys.argv[1:3])
