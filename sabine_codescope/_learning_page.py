"""Self-contained symbol and ranked path page."""

import base64
import json
import posixpath
import re
import zlib
from collections import Counter
from itertools import groupby


def encoded(page):
    return json.dumps(page, separators=(",", ":"), ensure_ascii=True)


_MARKERS = "!#$%&()*+,-.:;<=>?@[]^{}~"


_PATH_LIMIT = 32768


def _inflate(data):
    """Accept exactly one checksummed stream with a bounded JSON payload."""
    if not isinstance(data, str) or not data or len(data) > _PATH_LIMIT:
        raise ValueError("invalid compressed paths")
    try:
        binary = base64.b85decode(data)
        stream = zlib.decompressobj()
        raw = stream.decompress(binary, _PATH_LIMIT + 1)
        if (len(raw) > _PATH_LIMIT or not stream.eof or stream.unused_data
                or stream.unconsumed_tail or base64.b85encode(binary).decode("ascii") != data):
            raise ValueError
        runs = json.loads(raw.decode("ascii"))
        if not isinstance(runs, list) or not runs:
            raise ValueError
        groups = []
        for run in runs:
            if not isinstance(run, list) or len(run) != 2:
                raise ValueError
            rank, names = run
            if (type(rank) is not int or rank < 0 or not isinstance(names, list) or not names
                    or any(not isinstance(n, str) or not n or n.startswith("/")
                           or ".." in n.split("/") for n in names)):
                raise ValueError
            groups.append([rank, "", names])
        return groups
    except (ValueError, RecursionError, zlib.error):
        raise ValueError("invalid compressed paths") from None


def _compressed(page, budget, checkpoint):
    """Keep metadata in clear text and compress only complete ranked path runs."""
    if len(encoded(page)) > _PATH_LIMIT:
        return None
    runs = []
    remaining = _PATH_LIMIT
    for rank, directory, names in page["groups"]:
        checkpoint()
        if not runs or runs[-1][0] != rank:
            runs.append([rank, []])
        if isinstance(names, str):
            names = names.split(" ")
        for name in names:
            relative = posixpath.join(directory, name)
            remaining -= len(relative) + 2
            if remaining < 0 or ".." in relative.split("/"):
                return None
            runs[-1][1].append(relative)
    raw = encoded(runs).encode("ascii")
    if not runs or len(raw) > _PATH_LIMIT:
        return None
    candidate = {k: v for k, v in page.items() if k != "groups"}
    candidate["zlib85"] = base64.b85encode(zlib.compress(raw, 9)).decode("ascii")
    if len(candidate["zlib85"]) <= _PATH_LIMIT and len(encoded(candidate)) <= budget:
        return candidate
    # A repeated extension can cost less inside the compressed stream
    # than a separate JSON field. Only retry if the first layout overflowed.
    suffix = candidate.pop("suffix")
    if not suffix or len(raw) + sum(len(names) for _, names in runs) * len(suffix) > _PATH_LIMIT:
        return None
    checkpoint()
    raw = encoded([[rank, [name + suffix for name in names]] for rank, names in runs]).encode("ascii")
    if len(raw) > _PATH_LIMIT:
        return None
    candidate["zlib85"] = base64.b85encode(zlib.compress(raw, 9)).decode("ascii")
    if len(candidate["zlib85"]) <= _PATH_LIMIT and len(encoded(candidate)) <= budget:
        return candidate
    return None


def layout(page):
    """Normalize each supported encoding without reading the source project."""
    if "zlib85" in page:
        return page["root"], page.get("suffix", ""), _inflate(page["zlib85"]), {}
    if "paths" not in page:
        return page["root"], page["suffix"], page["groups"], page.get("keys", {})
    data = page["paths"]
    if not isinstance(data, str) or len(data) > 32768:
        raise ValueError("invalid path column")
    parts = data.split("|")
    if len(parts) < 4:
        raise ValueError("invalid path column")
    root, suffix, words = parts[:3]
    words = words.split()
    groups = []
    for run in parts[3:]:
        rank, _, names = run.partition(" ")
        if not rank.isdecimal() or len(rank) > 10 or not names:
            raise ValueError("invalid path rank")
        groups.append([int(rank), "", names])
    markers = (c for c in _MARKERS if c not in root and c not in suffix)
    keys = dict(zip(markers, words))
    if len(keys) != len(words):
        raise ValueError("invalid path dictionary")
    return root, suffix, groups, keys


def paths(page):
    """Expand a page without the project, an external dictionary or a second request."""
    root, suffix, groups, keys = layout(page)
    table = str.maketrans(keys)
    remaining = 32768
    for _, directory, names in groups:
        for name in names.split(" ") if isinstance(names, str) else names:
            # One substitution pass only. Dictionary values are always literal.
            if table:
                # Enforce the encoder's expansion bound before allocating.
                remaining -= sum(len(table.get(ord(ch), ch)) for ch in name)
                if remaining < 0:
                    raise ValueError("expanded path data exceeds page limit")
                name = name.translate(table)
            yield posixpath.join(root, directory, name + suffix)


def _compact(page, budget, checkpoint):
    """Try a self-contained dictionary of repeated path fragments before truncation."""
    # Bound optional compression work independently of project size.
    if len(encoded(page)) > 32768:
        return None
    groups = []
    for score, directory, names in page["groups"]:
        if isinstance(names, str):
            names = names.split(" ")
        if not groups or groups[-1][0] != score:
            groups.append([score, "", []])
        groups[-1][2].extend(posixpath.join(directory, name) for name in names)

    text = " ".join(name for _, _, names in groups for name in names)
    if len(text) > 32768 or any(" " in n for _, _, names in groups for n in names):
        return None
    for group in groups:
        group[2] = " ".join(group[2])
    keys = {}
    candidate = dict(page, groups=groups, keys=keys)
    # A packed column uses positional keys, so only use it when the literal
    # input does not contain its delimiters. Ordinary JSON remains universal.
    column = ("|" not in page["root"] and "|" not in page["suffix"]
              and not any(c in text for c in _MARKERS + "|"))
    for mark in "!#$%&()*+,-.:;<=>?@[]^{}|~":
        if mark in text or mark in page["root"] or mark in page["suffix"]:
            continue
        checkpoint()
        if len(encoded(candidate)) <= budget:
            return candidate
        # Count short runs of path components and identifier words. Never
        # reuse a marker in a value or substitute across filename boundaries.
        counts = Counter()
        for _, _, names in groups:
            parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+|.", names)
            for i in range(len(parts)):
                if i % 256 == 0:
                    checkpoint()
                word = ""
                for part in parts[i:i + 7]:
                    if part.isspace() or part in keys:
                        break
                    word += part
                    if len(word) > 2:
                        counts[word] += 1
        # Each JSON dictionary entry costs seven punctuation/marker bytes.
        gain, fragment = max((((len(k) - 1) * n - len(k) - 7, k)
                              for k, n in counts.items() if n > 1), default=(0, ""))
        # A positional dictionary needs just a space between fragments.
        if not fragment or gain <= (-6 if column else 0):
            break
        keys[mark] = fragment
        for group in groups:
            group[2] = group[2].replace(fragment, mark)
    if len(encoded(candidate)) <= budget:
        return candidate
    if not column:
        return None
    markers = [c for c in _MARKERS if c not in page["root"] and c not in page["suffix"]]
    if len(keys) > len(markers):
        return None
    # The ordinary table may use the column separator as a key.
    rename = str.maketrans(dict(zip(keys, markers)))
    runs = [str(score) + " " + names.translate(rename) for score, _, names in groups]
    packed = {k: v for k, v in page.items() if k not in ("groups", "root", "suffix")}
    packed["paths"] = "|".join([page["root"], page["suffix"], " ".join(keys.values()), *runs])
    return packed if len(packed["paths"]) <= 32768 and len(encoded(packed)) <= budget else None


def render(project, scores, symbol, budget, checkpoint):
    """Share prefixes and suffixes without reordering or abbreviating filenames."""
    ordered = sorted(scores, key=lambda p: (-scores[p], p))
    # Every name consumes at least one byte. Avoid building a huge rejected page.
    candidates = ordered[:budget]
    checkpoint()

    def pack(count):
        selected = candidates[:count]
        root = posixpath.commonpath([posixpath.dirname(p) for p in selected]) if selected else ""
        suffix = posixpath.splitext(selected[0])[1] if selected else ""
        if suffix and not all(p.endswith(suffix) and posixpath.basename(p) != suffix for p in selected):
            suffix = ""
        groups = []
        for (score, folder), files in groupby(selected, lambda p: (scores[p], posixpath.dirname(p))):
            checkpoint()
            names = [posixpath.basename(p).removesuffix(suffix) for p in files]
            directory = folder[len(root):].lstrip("/")
            groups.append([score, directory, names])
        page = dict(symbol=symbol, root=root, suffix=suffix, groups=groups,
                    truncated=count < len(ordered))
        if selected:
            matches = [s for s in project.files[selected[0]]["symbols"]
                       if s[0] == symbol and s[1] != "variable"]
            if len(matches) == 1:
                page["definition"] = matches[0][1:4]
        if len(encoded(page)) > budget:
            for group in groups:
                if all(not any(ch.isspace() for ch in name) for name in group[2]):
                    group[2] = " ".join(group[2])
        return page

    high = len(candidates)
    page = pack(high)
    if high == len(ordered) and len(encoded(page)) > budget:
        page = (_compact(page, budget, checkpoint)
                or _compressed(page, budget, checkpoint) or page)
    if len(encoded(page)) > budget:
        low = 0
        while low < high:
            mid = (low + high + 1) // 2
            if len(encoded(pack(mid))) <= budget:
                low = mid
            else:
                high = mid - 1
        if not low:
            raise ValueError("budget cannot fit a context page")
        page = pack(low)

    # Keep one representative declaration per file whenever the whole column fits.
    remaining = budget - len(encoded(page)) - len(',"symbols":[]')
    representatives = []
    for path in paths(page):
        checkpoint()
        first = min(project.files[path]["symbols"],
                    key=lambda s: (s[0] != symbol, s[2]), default=None)
        remaining -= len(encoded(first)) + bool(representatives)
        if remaining < 0:
            break
        representatives.append(first)
    else:
        if representatives:
            page["symbols"] = representatives
    return page
