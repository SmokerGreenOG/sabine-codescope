"""Bounded composition of text, numeric and collection operations on trusted examples."""

import math

from ._relations import _fits


def list_results(names, examples):
    """Only direct parameter projections, optionally empty for a missing parameter."""
    if not all(type(y) is list for _, y in examples):
        return
    for order in (names, names[::-1]):
        items = "[" + ", ".join(order) + "]"
        rows = [(tuple(env[k] for k in order), y) for env, y in examples]
        if _fits(rows, lambda *args: list(args)):
            yield items
        for i, key in enumerate(order):
            if any(args[i] is None for args, _ in rows) and _fits(
                    rows, lambda *args: [] if args[i] is None else list(args)):
                yield f"[] if {key} is None else {items}"


def _prefixes(name, pairs):
    if not all(type(y) is str for _, y in pairs):
        return
    if name != "str" and any(not x and y == "" for x, y in pairs):
        if all((str(x) if x else "") == y for x, y in pairs):
            yield f"str({name}) if {name} else ''"
    strings = all(type(x) is str for x, _ in pairs)
    if not strings and name == "str":
        return
    base = name if strings else f"str({name})"
    rows = [(str(x), y) for x, y in pairs]
    for remove in range(9 if strings else 1):
        # The shortest input identifies a candidate constant, longer ones verify it.
        width = len(rows[0][1]) - len(rows[0][0][remove:])
        if not 0 < width <= 24:
            continue
        prefix = rows[0][1][:width]
        if not all(y.startswith(prefix) for _, y in rows):
            continue
        if remove and len({x[remove:] for x, _ in rows if x[remove:]}) < 2:
            continue
        source = f"{base}[{remove}:]" if remove else base
        for method in ("", "lower", "upper", "casefold"):
            rest = [(getattr(x[remove:], method)() if method else x[remove:], y[width:])
                    for x, y in rows]
            expr = source + (f".{method}()" if method else "")
            if all(x == y for x, y in rest):
                yield f"{prefix!r} + {expr}"
                return
            changes = {(a, b) for x, y in rest for a, b in zip(x, y) if a != b}
            if len(changes) == 1:
                a, b = changes.pop()
                if not a.isalnum() and all(x.replace(a, b) == y for x, y in rest):
                    yield f"{prefix!r} + {expr}.replace({a!r}, {b!r})"
                    return


def unary_derived(name, pairs):
    yield from _prefixes(name, pairs)
    yield from _trim_segments(name, pairs)
    yield from _sequence_ops(name, pairs)
    if name != "len" and all(type(x) is str and type(y) is int for x, y in pairs):
        for method in ("lstrip", "rstrip"):
            for char in (" ", "\t", "0", "_"):
                if all(len(x) - len(getattr(x, method)(char)) == y for x, y in pairs):
                    yield f"len({name}) - len({name}.{method}({char!r}))"
    if all(type(x) in (float, int, bool) and type(y) is float
           and repr(0.0 - x) == repr(y) for x, y in pairs):
        yield f"0.0 - {name}"


def _regions(a, b, rows):
    if not all(type(z) is bool for _, z in rows):
        return
    positives = [v for args, ok in rows if ok for v in args]
    if len(positives) >= 6 and not {"min", "max"}.intersection((a, b)):
        low, high = min(positives), max(positives)
        outside = [args for args, ok in rows if not ok]
        if (low < high and any(min(args) < low <= max(args) <= high for args in outside)
                and any(low <= min(args) <= high < max(args) <= high + max(1, abs(high) * .01)
                        for args in outside)
                and _fits(rows, lambda x, y: min(x, y) >= low and max(x, y) <= high)):
            yield f"min({a}, {b}) >= {low!r} and max({a}, {b}) <= {high!r}"
    # A centered window has different upper and lower bounds for even lengths.
    for delta in (0, 1):
        if _fits(rows, lambda x, n: x < -(n // 2) or x > (n - delta) // 2):
            yield f"{a} < -({b} // 2) or {a} > ({b} - {delta}) // 2"


def _aligned_product(a, b, rows):
    if len(rows) < 6 or not all(type(z) in (int, float) and int(z) == z for _, z in rows):
        return
    block = math.gcd(*(int(z) for _, z in rows))
    if not 2 <= block <= 65536 or len({int(z) for _, z in rows}) < 4:
        return
    # Search a bounded family of grouped products rounded to an observed block.
    for group in range(1, 17):
        for factor in range(1, 9):
            def aligned(x, y):
                return (x * (y // group) * factor + (block - 1)) // block * block

            if _fits(rows, aligned):
                yield (f"({a} * ({b} // {group}) * {factor} + {block - 1})"
                       f" // {block} * {block}")
                return


def binary_derived(a, b, examples):
    rows = [((env[a], env[b]), y) for env, y in examples]
    if all(type(z) is bool for _, z in rows):
        marks = {x[len(y)] for (x, y), z in rows if z and type(x) is str and type(y) is str
                 and x.startswith(y) and len(x) > len(y) and not x[len(y)].isalnum()}
        for mark in sorted(marks)[:8]:
            if _fits(rows, lambda x, y: x == y or x.startswith(y + mark)):
                yield f"{a} == {b} or {a}.startswith({b} + {mark!r})"
    if all(type(x) is str and type(y) is str for (x, y), _ in rows):
        for method in ("removeprefix", "removesuffix"):
            if any(x != z for (x, _), z in rows) and _fits(rows, lambda x, y: getattr(x, method)(y)):
                yield f"{a}.{method}({b})"
    if any(not flag for (_, flag), _ in rows) and any(flag for (_, flag), _ in rows):
        for method in ("lower", "upper", "casefold", "strip"):
            if _fits(rows, lambda x, flag: x if flag else getattr(x, method)()):
                yield f"{a} if {b} else {a}.{method}()"
    yield from _membership(a, b, rows)
    # Require observable disagreement with equality before inferring identity.
    if any(x == y and x is not y for (x, y), _ in rows):
        if _fits(rows, lambda x, y: x is y):
            yield f"{a} is {b}"
        if _fits(rows, lambda x, y: x is not y):
            yield f"{a} is not {b}"
    if all(type(z) is float for _, z in rows):
        if _fits(rows, lambda x, y: (x - y) / y):
            yield f"({a} - {b}) / {b}"
        if "float" not in (a, b) and any(not y for (_, y), _ in rows):
            for scale in (1, 100, 1000):
                if _fits(rows, lambda x, y: float(y and x * float(scale) / y)):
                    yield f"float({b} and {a} * {float(scale)!r} / {b})"
                    break
    if not all(type(x) in (float, int, bool) for args, _ in rows for x in args):
        return
    if all(type(z) in (int, float) for _, z in rows):
        yield from _quadratic(a, b, rows)
    yield from _regions(a, b, rows)
    yield from _aligned_product(a, b, rows)
    if _fits(rows, lambda x, y: (x + y - 1) // y):
        yield f"({a} + {b} - 1) // {b}"
    if _fits(rows, lambda x, y: -(-x // y)):
        yield f"-(-{a} // {b})"
    if not {"int", "round"}.intersection((a, b)) and all(type(z) is int for _, z in rows):
        for scale in (1, 10, 100, 1000, 10000):
            if _fits(rows, lambda x, y: int(round(x * y / scale))):
                yield f"int(round({a} * {b} / {scale}))"
                break
    # Rational interpolation with fixed endpoints at zero and one.
    if len(rows) >= 6 and _fits(rows, lambda x, y: x * y / (1 + (x - 1) * y)):
        yield f"{a} * {b} / (1 + ({a} - 1) * {b})"


def _trim_segments(name, pairs):
    """Distinguish trimming the edges from dropping interior punctuation."""
    if not all(type(y) is str for x, y in pairs):
        return
    strings = all(type(x) is str for x, _ in pairs)
    if name == "str" and not strings:
        return
    data = [(str(x), y) for x, y in pairs]
    source = name if strings else f"str({name})"
    for method in ("lower", "upper", "casefold"):
        for x, y in data:
            normalized = getattr(x, method)()
            if normalized == y or not normalized.endswith(y):
                continue
            prefix = normalized[:len(normalized) - len(y)]
            if 0 < len(prefix) <= 12 and all(
                    getattr(val, method)().removeprefix(prefix) == out for val, out in data):
                yield f"{source}.{method}().removeprefix({prefix!r})"
            break
    if not all(type(x) is str or not x for x, _ in pairs):
        return
    source = name if strings else f"({name} or '')"
    observed = [(x or "", y) for x, y in pairs]
    borders = {c for x, y in observed if x != y for c in x.strip()[:1] + x.strip()[-1:]
               if not c.isalnum()}
    for mark in sorted(borders)[:16]:
        if all(x.strip(mark) == y for x, y in observed):
            yield f"{source}.strip({mark!r})"
        for trim in (False, True):
            values = [((x.strip() if trim else x).strip(mark), y) for x, y in observed]
            if any(not x.startswith(y) for x, y in values):
                continue
            base = source + (".strip()" if trim else "") + f".strip({mark!r})"
            stops = {c for x, y in values for c in x[len(y):len(y)+2]
                     if not c.isalnum() and c != mark}
            for sep in sorted(stops)[:12]:
                if all(x.partition(sep)[0].rstrip(mark) == y for x, y in values):
                    yield f"{base}.partition({sep!r})[0].rstrip({mark!r})"
                    return


def _membership(a, b, rows):
    """Infer a short key only from explicit positive and negative observations."""
    keys = {y for (x, y), z in rows if x and z is True and type(y) is str
            and y.isidentifier() and len(y) <= 32}
    if not any(x and z is False for (x, _), z in rows):
        return
    for key in sorted(keys, key=lambda s: (len(s), s))[:8]:
        if _fits(rows, lambda x, y: x and key in y):
            yield f"{a} and {key!r} in {b}"
            return


def _quadratic(a, b, rows):
    """Fit a monic quadratic plus an independent offset from repeated samples."""
    if len({x for (x, _), _ in rows}) < 4 or len({y for (_, y), _ in rows}) < 2:
        return
    for sign in (1, -1):
        observations = [(x, z - x*x - sign*y) for (x, y), z in rows]
        x, v = min(observations)
        y, w = max(observations)
        if y - x < 1:
            return
        slope = round((w - v) / (y - x))
        offset = round(v - slope*x)
        if max(abs(offset), abs(slope)) > 1024:
            continue
        def fitted(u, t):
            return u*u + slope*u + sign*t + offset

        if _fits(rows, fitted):
            op = "+" if sign == 1 else "-"
            yield f"{a} * {a} + {slope} * {a} {op} {b} + {offset}"
            return


def _sequence_ops(name, pairs):
    """Match small rotations, indexed fields and first-character transformations."""
    rows = [((x,), y) for x, y in pairs]
    if not all(type(x) is str or not x for x, _ in pairs):
        return
    if all(type(y) is bool for _, y in pairs):
        if all(type(x) is str for x, _ in pairs):
            extra = {x for x, y in pairs if y and not x.isalnum()}
            if len(extra) == 1:
                symbol = extra.pop()
                if len(symbol) == 1 and _fits(rows, lambda x: x.isalnum() or x == symbol):
                    yield f"{name}.isalnum() or {name} == {symbol!r}"
        if name == "bool":
            return
        for method in ("lower", "upper"):
            exclusions = {x[0] for x, y in pairs if x and not y
                          and getattr(x[0], method)() == x[0] and not x[0].isalnum()}
            for mark in sorted(exclusions)[:8]:
                if _fits(rows, lambda x: bool(x and getattr(x[0], method)() == x[0]
                                              and not x.startswith(mark))):
                    yield (f"bool({name} and {name}[0].{method}() == {name}[0]"
                           f" and not {name}.startswith({mark!r}))")
        return
    if not all(type(y) is str for _, y in pairs):
        return
    optional = any(type(x) is not str for x, _ in pairs)
    source = f"({name} or '')" if optional else name
    data = [(x or "", y) for x, y in pairs]
    for method in ("lower", "upper"):
        if all(getattr(x[:1], method)() + x[1:] == y for x, y in data):
            yield f"{source}[:1].{method}() + {source}[1:]"
    for old in ("_", "-", ".", "/", " "):
        for new in (" ", "_", "-"):
            if new != old and all(x.replace(old, new).capitalize() == y for x, y in data):
                yield f"{source}.replace({old!r}, {new!r}).capitalize()"
    if all(len(y) == 1 for _, y in data):
        indices = [i for i in range(-8, 8) if _fits(rows, lambda x: x[i])]
        if len(indices) == 1:
            yield f"{name}[{indices[0]}]"
    for shift in range(1, 9):
        if any(len(x) > shift and x != y for x, y in data):
            if all(x[shift:] + x[:shift] == y for x, y in data):
                yield f"{source}[{shift}:] + {source}[:{shift}]"
        defaults = {y for x, y in data if len(x) <= shift}
        if len(defaults) == 1 and len({x for x, _ in data if len(x) > shift}) >= 3:
            default = defaults.pop()
            if 0 < len(default) <= 8 and all(x[shift:] == y for x, y in data if len(x) > shift):
                yield f"{source}[{shift}:] or {default!r}"
