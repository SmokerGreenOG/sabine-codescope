"""Bounded transformation search over synthetic examples. No dynamic execution."""

import math


def sequence_patterns(name, pairs):
    if not all(type(x) in (str, list, tuple) and type(x) is type(y) for x, y in pairs):
        return
    if any(len(x) > len(y) for x, y in pairs):
        sizes = {len(y) for x, y in pairs if len(y) < len(x)}
    else:
        return
    offsets = {len(x) - len(y) for x, y in pairs if y}
    if len(offsets) == 1 and len({len(y) for _, y in pairs if y}) >= 2:
        offset = offsets.pop()
        if offset > 0:
            drop_first = all(x[offset:] == y for x, y in pairs)
            drop_last = all(x[:-offset] == y for x, y in pairs)
            if drop_first != drop_last:
                yield f"{name}[{offset}:]" if drop_first else f"{name}[:-{offset}]"
    for size in sorted(sizes - {0}):
        suffix = all(x[-size:] == y for x, y in pairs)
        prefix = all(x[:size] == y for x, y in pairs)
        if suffix != prefix:
            yield f"{name}[-{size}:]" if suffix else f"{name}[:{size}]"


def text_patterns(name, pairs):
    if not all(type(y) is str for _, y in pairs):
        return
    base = name if all(type(x) is str for x, _ in pairs) else f"str({name})"
    rows = [(str(x), y) for x, y in pairs]
    # Combine independent single-character edits only when all examples agree.
    changes = {}
    if all(len(x) == len(y) for x, y in rows):
        for x, y in rows:
            for a, b in zip(x, y):
                if a != b:
                    changes[a] = b
        if 1 <= len(changes) <= 4 and not changes.keys() & set(changes.values()):
            table = str.maketrans(changes)
            if all(x.translate(table) == y for x, y in rows):
                ops = "".join(f".replace({a!r}, {b!r})" for a, b in sorted(changes.items()))
                yield base + ops

    # Infer a common escaping symbol from literal insertions.
    inserted = set()
    for x, y in rows:
        if len(y) > len(x):
            index = next((i for i, (a, b) in enumerate(zip(x, y)) if a != b), len(x))
            if index < len(y) and not y[index].isalnum():
                inserted.add(y[index])
    for mark in sorted(inserted)[:4]:
        chars = {a for x, y in rows for a in x
                 if not a.isalnum() and y.count(mark + a) > x.count(mark + a)}
        if not 1 <= len(chars) <= 4:
            continue
        ordered = sorted(chars, key=lambda a: (a != mark, a))
        adjusted = rows
        expr = base
        for char in ordered:
            adjusted = [(x.replace(char, mark + char), y) for x, y in adjusted]
            expr += f".replace({char!r}, {mark + char!r})"
        if all(x == y for x, y in adjusted):
            yield expr

    # Limit replacement candidates to observed punctuation and separators.
    chars = sorted({a for x, y in rows if x != y for a in x if not a.isalnum()})
    for old in chars[:16]:
        for new in ("", " ", "_", "-"):
            if old == new:
                continue
            expr = f"{base}.replace({old!r}, {new!r})"
            for method in ("strip", "lower", "upper"):
                if all(getattr(x.replace(old, new), method)() == y for x, y in rows):
                    yield f"{expr}.{method}()"


def scaled_patterns(name, pairs):
    if not all(type(y) is float for _, y in pairs):
        return
    try:
        values = [(float(x), y) for x, y in pairs]
    except (TypeError, ValueError, OverflowError):
        return
    if not all(math.isfinite(x) for x, _ in values):
        return
    base = name if all(type(x) in (int, float) for x, _ in pairs) else f"float({name})"
    for power in range(1, 10):
        divisor = 10 ** power
        factor = 1 / divisor
        for digits in (None, 0, 1, 2, 3, 4):
            for op, constant in (("/", divisor), ("*", factor)):
                def matches(x, expected):
                    result = x / constant if op == "/" else x * constant
                    if digits is not None:
                        result = round(result, digits)
                    return repr(result) == repr(expected)

                if all(matches(x, y) for x, y in values):
                    expr = f"{base} {op} {constant}"
                    yield expr if digits is None else f"round({expr}, {digits})"


def _linear(name, points):
    if len(points) < 3:
        return None
    a, b = min(points)
    c, d = max(points)
    if a == c:
        return None
    slope = (d - b) / (c - a)
    if not math.isfinite(slope) or not slope or abs(slope) > 1_000_000:
        return None
    scale = round(slope)
    offset = round(b - a * scale)
    if abs(offset) > 1_000_000:
        return None
    if not all(repr(offset + x * scale) == repr(y) for x, y in points):
        return None
    if offset and scale < 0:
        return f"{offset} - {name} * {-scale}"
    product = f"{name} * {scale}"
    return f"{offset} + {product}" if offset else product


def conditional_scale(name, flag, examples):
    if not all(type(env[name]) in (int, float) and type(y) in (int, float)
               for env, y in examples):
        return
    positive, negative = [], []
    for env, y in examples:
        (positive if env[flag] else negative).append((env[name], y))
    yes, no = _linear(name, positive), _linear(name, negative)
    if yes and no and yes != no:
        yield f"{yes} if {flag} else {no}"
