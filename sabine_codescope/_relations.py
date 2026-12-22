"""Small, test-gated relations on built-in scalars and flat tuple results."""

import operator


def _fits(rows, operation):
    try:
        for args, expected in rows:
            value = operation(*args)
            if type(value) is not type(expected) or repr(value) != repr(expected):
                return False
    except (TypeError, ValueError, IndexError, ArithmeticError, AttributeError):
        return False
    return True


def tuple_relations(names, examples):
    rows = [(tuple(env[n] for n in names), y) for env, y in examples]
    if len(names) == 1:
        if _fits(rows, lambda x: (x,)):
            yield f"({names[0]},)"
        return
    for a, b in (names, names[::-1]):
        rows = [((env[a], env[b]), y) for env, y in examples]
        pair = f"({a}, {b})"
        for index in (0, 1, -1):
            if _fits(rows, lambda x, y: (x[index], x[index] + y)):
                yield f"({a}[{index}], {a}[{index}] + {b})"
        if _fits(rows, lambda x, y: (x, y)):
            yield pair
        if _fits(rows, lambda x, y: (x, y) if x != y else (x,)):
            yield f"{pair} if {a} != {b} else ({a},)"
        if _fits(rows, lambda x, y: (x, y) if x < y else (y, x)):
            yield f"{pair} if {a} < {b} else ({b}, {a})"


def _affine(name, pairs):
    """Derive integer coefficients from two distinct values and verify the full set."""
    if not all(type(v) in (int, float, bool) for pair in pairs for v in pair):
        return
    floor = min(y for _, y in pairs)
    for clamp in (False, True):
        data = [(x, y) for x, y in pairs if not clamp or y != floor]
        if len(data) < 3 or (clamp and (name == "max" or len(data) + 2 > len(pairs))):
            continue
        x, y = min(data)
        z, w = max(data)
        if z - x < 1:
            continue
        scale = round((w - y) / (z - x))
        offset = round(y - scale * x)
        if not scale or not offset or max(abs(offset), abs(scale)) > 1000000:
            continue

        def transform(v):
            value = scale * v + offset
            return max(value, floor) if clamp else value

        if all(repr(transform(v)) == repr(expected) for v, expected in pairs):
            expr = name if scale == 1 else f"{scale} * {name}"
            expr += f" + {offset}" if offset > 0 else f" - {-offset}"
            yield f"max({expr}, {floor!r})" if clamp else expr


def _text_edges(name, pairs):
    if not all(type(x) is str and type(y) is str for x, y in pairs):
        return
    if all(x for x, _ in pairs):
        x, y = pairs[0]
        suffix = y[len(x):]
        if 0 < len(suffix) <= 16 and all(
                v[0].upper() + v[1:] + suffix == target for v, target in pairs):
            yield f"{name}[0].upper() + {name}[1:] + {suffix!r}"
    separators = {x[len(y)] for x, y in pairs if x.startswith(y) and len(x) > len(y)}
    if len(separators) == 1:
        mark = separators.pop()
        if sum(mark in x for x, _ in pairs) >= 2 and all(
                x.partition(mark)[0] == y for x, y in pairs):
            yield f"{name}.partition({mark!r})[0]"
    marks = {a for x, y in pairs if x != y for a in x if not a.isalnum()}
    for mark in sorted(marks)[:24]:
        if any(mark in x and x.partition(mark)[0].strip() != x.strip().partition(mark)[0]
               for x, _ in pairs) and all(x.partition(mark)[0].strip() == y for x, y in pairs):
            yield f"{name}.partition({mark!r})[0].strip()"
    # Infer a wrapper with literal escaping from an isolated delimiter sample.
    for x, y in pairs:
        if len(x) != 1 or x.isalnum() or not 3 <= len(y) <= 12 or y[0] != y[-1]:
            continue
        mark, escaped = y[0], y[1:-1]
        if mark == x and escaped != mark and all(
                mark + v.replace(mark, escaped) + mark == target for v, target in pairs):
            yield f"{mark!r} + {name}.replace({mark!r}, {escaped!r}) + {mark!r}"
            return


def sequence_relations(name, pairs):
    yield from _affine(name, pairs)
    yield from _text_edges(name, pairs)
    rows = [((x,), y) for x, y in pairs]
    if all(type(y) is str for x, y in pairs):
        yield from _joined(name, pairs)
    if name not in ("int", "float") and _fits(rows, lambda x: int(float(x))):
        yield f"int(float({name}))"
    if _fits(rows, lambda x: 1.0 / x if x else 0.0):
        yield f"1.0 / {name} if {name} else 0.0"
    if all(type(x) in (int, float) and type(y) in (int, float) for x, y in pairs):
        for divisor in range(2, 65):
            if _fits(rows, lambda x: x // divisor):
                yield f"{name} // {divisor}"
                break
    if name != "float" and _fits(rows, float):
        yield f"float({name})"
    if all(type(y) is str for x, y in pairs):
        source = name if all(type(x) is str for x, _ in pairs) else f"str({name})"
        for chars in ("\n", "\r", "\r\n", " ", "\t"):
            if any(str(x).strip(chars) != str(x) for x, _ in pairs):
                if _fits(rows, lambda x: str(x).strip(chars)):
                    yield f"{source}.strip({chars!r})"
        # Require a delimiter at the end of at least one retained prefix.
        markers = set()
        for x, y in pairs:
            tail = str(x).removeprefix(y)
            if tail and tail != str(x):
                for size in (1, 2, 3):
                    mark = tail[:size]
                    if not any(c.isalnum() for c in mark):
                        markers.add(mark)
        for mark in sorted(markers, key=lambda x: (len(x), x))[:24]:
            if _fits(rows, lambda x: str(x).partition(mark)[0]):
                yield f"{source}.partition({mark!r})[0]"
    if not all(type(x) is str and type(y) is bool for x, y in pairs):
        return
    for i in (0, -1):
        for method in ("isdigit", "isalpha", "isalnum", "isspace"):
            if _fits(rows, lambda x: getattr(x[i], method)()):
                yield f"{name}[{i}].{method}()"
    for sign, op in (("<=", operator.le), ("<", operator.lt),
                     (">=", operator.ge), (">", operator.gt), ("==", operator.eq)):
        if _fits(rows, lambda x: op(x[0], x[1])):
            yield f"{name}[0] {sign} {name}[1]"


def pair_relations(a, b, examples):
    rows = [((env[a], env[b]), y) for env, y in examples]
    yield from _template(a, b, rows)
    yield from _ratios_and_steps(a, b, rows)
    if any(x is None for (x, _), _ in rows):
        if _fits(rows, lambda x, y: None if x is None else x + y):
            yield f"None if {a} is None else {a} + {b}"
    for op in (min, max):
        if op.__name__ in (a, b):
            continue
        call = f"{op.__name__}({a}, {b})"
        if _fits(rows, op):
            yield call
        elif any(x is None for (x, _), _ in rows):
            if _fits(rows, lambda x, y: y if x is None else op(x, y)):
                yield f"{b} if {a} is None else {call}"
    if all(type(v) in (int, float) for args, _ in rows for v in args):
        if _fits(rows, lambda x, y: -(-x // y) * y):
            yield f"-(-{a} // {b}) * {b}"
        if _fits(rows, lambda x, y: (x // y) * y):
            yield f"({a} // {b}) * {b}"
    prefixes = {x[0] for (x, flag), y in rows if type(x) is str and x and not flag
                and y is False and not x[0].isalnum()}
    for mark in sorted(prefixes)[:8]:
        if _fits(rows, lambda x, flag: flag or not x.startswith(mark)):
            yield f"{b} or not {a}.startswith({mark!r})"
        elif _fits(rows, lambda x, flag: flag or x.startswith(mark * 2) or not x.startswith(mark)):
            yield f"{b} or {a}.startswith({mark * 2!r}) or not {a}.startswith({mark!r})"


def _joined(name, pairs):
    """Infer separators and adjacent escaping from distinct observed edits."""
    data = [(str(x), y) for x, y in pairs]
    source = name if all(type(x) is str for x, _ in pairs) else f"str({name})"
    chars = {c for x, _ in data for c in x if not c.isalnum() and not c.isspace()}
    separators = {"", " ", "\n", "\t", "-", "_"}
    for x, y in data:
        if len(x) == 2 and y.startswith(x[0]) and y.endswith(x[1]) and 2 < len(y) <= 6:
            separators.add(y[1:-1])
    escaped = {c for x, y in data if y.count("\\") > x.count("\\")
               for slash, c in zip(y, y[1:]) if slash == "\\" and c in chars}
    for sep in sorted(separators)[:12]:
        if sep and all(sep.join(x) == y for x, y in data):
            yield f"{sep!r}.join({source})"
        words = [(sep.join(x.split()), y) for x, y in data]
        expr = f"{sep!r}.join({source}.split())"
        if all(x == y for x, y in words):
            yield expr
        for method in ("lower", "upper", "casefold"):
            if all(getattr(x, method)() == y for x, y in words):
                yield f"{expr}.{method}()"
        for c in sorted(escaped)[:16]:
            if any(c in x for x, _ in words):
                replacement = "\\" + c
                if all(x.replace(c, replacement) == y for x, y in words):
                    yield f"{expr}.replace({c!r}, {replacement!r})"
    for old in sorted(chars)[:16]:
        for new in ("_", "-", ".", " "):
            if old != new and all(x.replace(old, new).strip(new) == y for x, y in data):
                yield f"{source}.replace({old!r}, {new!r}).strip({new!r})"
    # Collapse escapes only if both interactions are observed.
    slash = "\\"
    if any(slash * 2 in x for x, _ in data):
        for c in sorted(chars - {slash})[:16]:
            if any(slash + c in x for x, _ in data) and all(
                    x.replace(slash + c, c).replace(slash * 2, slash) == y for x, y in data):
                yield (f"{source}.replace({slash + c!r}, {c!r})"
                       f".replace({slash * 2!r}, {slash!r})")


def _template(a, b, rows):
    """Only keep short punctuation around two independent string parameters."""
    if not all(type(v) is str for args, z in rows for v in (*args, z)):
        return
    for (x, y), z in rows:
        if not x or not y or x in y or y in x or z.count(x) != 1 or z.count(y) != 1:
            continue
        left, _, rest = z.partition(x)
        mid, found, right = rest.partition(y)
        marks = left + mid + right
        if not found or len(marks) > 16 or sum(c.isalnum() for c in marks) > 1:
            continue
        if _fits(rows, lambda u, v: left + u + mid + v + right):
            terms = (repr(left) if left else "", a, repr(mid) if mid else "", b,
                     repr(right) if right else "")
            yield " + ".join(filter(None, terms))
        return


def _ratios_and_steps(a, b, rows):
    if all(type(v) in (int, float, bool) for args, z in rows for v in (*args, z)):
        if _fits(rows, lambda x, y: x // y):
            yield f"{a} // {b}"
        floor = min(z for _, z in rows)
        if "max" not in (a, b) and _fits(rows, lambda x, y: max(x // y, floor)):
            yield f"max({a} // {b}, {floor!r})"
        for scale in (10, 100, 1000):
            if _fits(rows, lambda x, y: x / y * scale):
                yield f"{a} / {b} * {scale}"
    if all(type(z) is float and z in (0., 1.) for _, z in rows):
        for sign, op in ((">=", operator.ge), (">", operator.gt)):
            if _fits(rows, lambda x, y: 1.0 if op(x, y) else 0.0):
                yield f"1.0 if {a} {sign} {b} else 0.0"
