"""Additional bounded hypotheses for scalar and string transformations."""

import itertools
import operator
import string


def _equal(left, right):
    return type(left) is type(right) and repr(left) == repr(right)


def _fallbacks(name, pairs):
    missing = [y for x, y in pairs if not x]
    if not missing or not all(_equal(x, y) for x, y in pairs if x):
        return
    value = missing[0]
    if (type(value) in (bool, int, float, type(None)) or
            (type(value) is str and len(value) <= 24 and not value.isalnum())):
        if all(_equal(y, value) for y in missing):
            yield f"{name} or {value!r}"


def _edge(name, pairs):
    """Infer an idempotent prefix or suffix from positive and negative examples."""
    for x, y in pairs:
        if 0 < len(y) - len(x) <= 8 and x:
            for end in (True, False):
                affix = y[len(x):] if end else y[:-len(x)]
                if not affix or len(affix) > 8:
                    continue
                method = "endswith" if end else "startswith"
                add = f"{name} + {affix!r}" if end else f"{affix!r} + {name}"
                for skip_empty in (False, True):
                    def change(s):
                        if (skip_empty and not s) or getattr(s, method)(affix):
                            return s
                        return s + affix if end else affix + s

                    if all(change(a) == b for a, b in pairs):
                        condition = f"not {name}.{method}({affix!r})"
                        if skip_empty:
                            condition = f"{name} and {condition}"
                        yield f"{add} if {condition} else {name}"
            return


def _edit(x, y):
    """Extract a replacement by excluding a shared prefix and suffix."""
    i = 0
    while i < min(len(x), len(y)) and x[i] == y[i]:
        i += 1
    j, k = len(x), len(y)
    while j > i and k > i and x[j - 1] == y[k - 1]:
        j -= 1
        k -= 1
    return x[i:j], y[i:k]


def _rewrite(name, pairs):
    for method in ("", "upper", "lower", "strip", "casefold"):
        base = f"{name}.{method}()" if method else name
        rows = [(getattr(x, method)() if method else x, y) for x, y in pairs]
        # Infer independent punctuation deletions before trimming whitespace.
        removed = {a for x, _ in rows for a in x if not a.isalnum() and not a.isspace()}
        removed.difference_update(a for _, y in rows for a in y)
        if 1 <= len(removed) <= 4:
            table = dict.fromkeys(map(ord, removed))
            if all(x.translate(table).strip() == y for x, y in rows):
                ops = "".join(f".replace({a!r}, '')" for a in sorted(removed))
                yield base + ops + ".strip()"
                return
        # Require repeated evidence for replacements involving words.
        edits = {}
        for x, y in rows:
            if x != y:
                old, new = _edit(x, y)
                if 1 <= len(old) <= 4 and len(new) <= 10:
                    edits.setdefault((old, new), set()).add(x)
        rules = sorted(
            rule for rule, support in edits.items()
            if len(support) >= 2 or (len(rule[0]) == 1 and not rule[0].isalnum())
        )
        if not 1 <= len(rules) <= 6:
            continue
        for n in range(1, min(3, len(rules)) + 1):
            for selected in itertools.combinations(rules, n):
                # A literal escape and an already escaped separator can differ.
                # Require an example for that interaction before suggesting a rule.
                if any(new.startswith("\\") and not old.startswith("\\")
                       and not any("\\" + old in x for x, _ in rows)
                       for old, new in selected):
                    continue

                def change(value):
                    for old, new in selected:
                        value = value.replace(old, new)
                    return value

                ops = "".join(f".replace({a!r}, {b!r})" for a, b in selected)
                if all(change(x) == y for x, y in rows):
                    yield base + ops
                    return
                if all(change(x).strip() == y for x, y in rows):
                    yield base + ops + ".strip()"
                    return


def unary_patterns(name, pairs):
    yield from _fallbacks(name, pairs)
    yield from _threshold(name, pairs)
    yield from _interval(name, pairs)
    if all(type(y) is bool for _, y in pairs):
        if all(type(x) is str for x, _ in pairs) and sum(y for _, y in pairs) >= 3:
            for alphabet in (string.digits, string.ascii_lowercase, string.ascii_uppercase,
                             string.ascii_letters, string.hexdigits, string.whitespace):
                if all((x in alphabet) == y for x, y in pairs):
                    yield f"{name} in {alphabet!r}"
        if all(bool(x) == y for x, y in pairs):
            yield f"bool({name})"
        if all(bool(x) != y for x, y in pairs):
            yield f"not {name}"
    text_rows = [(x, y) for x, y in pairs if type(x) is str and type(y) is str]
    if text_rows and all((type(x) is str and type(y) is str) or
                         (not x and _equal(x, y)) for x, y in pairs):
        yield from _edge(name, text_rows)
    if len(text_rows) == len(pairs):
        yield from _normalized(name, pairs)
        yield from _segments(name, pairs)
        yield from _composed_text(name, pairs)
        yield from _rewrite(name, pairs)


def _segments(name, pairs):
    for method in ("", "lower", "upper", "strip"):
        base = f"{name}.{method}()" if method else name
        rows = [(getattr(x, method)() if method else x, y) for x, y in pairs]
        marks = sorted({a for x, y in rows if x != y for a in x if not a.isalnum()})
        for mark in marks[:16]:
            if all(x.rstrip(mark) == y for x, y in rows):
                yield f"{base}.rstrip({mark!r})"
            if all(x.lstrip(mark) == y for x, y in rows):
                yield f"{base}.lstrip({mark!r})"
            if all(x.partition(mark)[0] == y for x, y in rows):
                yield f"{base}.partition({mark!r})[0]"
            if all(x.rsplit(mark, 1)[-1] == y for x, y in rows):
                yield f"{base}.rsplit({mark!r}, 1)[-1]"


def _interval(name, pairs):
    if not all(type(y) is int for _, y in pairs):
        return
    try:
        values = [(int(x), y) for x, y in pairs]
    except (ValueError, TypeError, OverflowError):
        return
    x, y = max(values, key=lambda row: abs(row[1]))
    if not y:
        return
    divisor = round(x / y)
    if 1 < divisor <= 1000000 and all(round(a / divisor) == b for a, b in values):
        yield f"round(int({name}) / {divisor})"


def _normalized(name, pairs):
    for first in ("strip", "lower", "upper", "casefold", "title", "capitalize"):
        for second in ("strip", "upper", "lower", "casefold", "title", "capitalize"):
            if first != second and all(getattr(getattr(x, first)(), second)() == y for x, y in pairs):
                yield f"{name}.{first}().{second}()"
                return


def _threshold(name, pairs):
    if not all(type(x) in (float, int) and type(y) in (float, int) for x, y in pairs):
        return
    same = [x for x, y in pairs if _equal(x, y)]
    changed = [(x, y) for x, y in pairs if not _equal(x, y)]
    if not same or len(changed) < 3:
        return
    threshold = max(same)
    if min(x for x, y in changed) <= threshold or int(threshold) != threshold:
        return
    for exponent in range(1, 7):
        divisor = 10 ** exponent
        if all(_equal(x / divisor, y) for x, y in changed):
            yield f"{name} if {name} <= {int(threshold)} else {name} / {divisor}"
            return


def _ordered(a, b, rows):
    for sign, op in (("<", operator.lt), ("<=", operator.le),
                     (">", operator.gt), (">=", operator.ge)):
        try:
            if all(_equal(x and op(x, y), z) for x, y, z in rows) and any(
                    not x for x, _, _ in rows):
                yield f"{a} and {a} {sign} {b}"
            if all(_equal(op(x, y), z) for x, y, z in rows):
                yield f"{a} {sign} {b}"
        except TypeError:
            continue
    try:
        if all(_equal((x > y) - (x < y), z) for x, y, z in rows):
            yield f"({a} > {b}) - ({a} < {b})"
    except TypeError:
        return


def _numeric(a, b, rows):
    if not all(type(v) in (float, int, bool) for row in rows for v in row):
        return
    for sign, op in (("+", operator.add), ("-", operator.sub), ("*", operator.mul),
                     ("/", operator.truediv), ("//", operator.floordiv), ("%", operator.mod)):
        try:
            if all(_equal(op(x, y), z) for x, y, z in rows):
                yield f"{a} {sign} {b}"
        except ArithmeticError:
            continue
    if all(type(z) is bool for _, _, z in rows):
        limit = max((abs(x - y) for x, y, z in rows if z), default=0)
        if limit and all((abs(x - y) <= limit) == z for x, y, z in rows):
            yield f"abs({a} - {b}) <= {limit!r}"


def binary_patterns(a, b, examples):
    rows = [(env[a], env[b], z) for env, z in examples]
    yield from _ordered(a, b, rows)
    yield from _numeric(a, b, rows)
    reverse = [(y, x, z) for x, y, z in rows]
    yield from _ordered(b, a, reverse)
    yield from _numeric(b, a, reverse)
    if not all(type(y) is bool for _, y in examples):
        return
    for op, match in (("==", lambda x, y: x == y), ("!=", lambda x, y: x != y)):
        tests = [(env[a], env[b], expected) for env, expected in examples]
        if all(match(x, y) == expected for x, y, expected in tests):
            yield f"{a} {op} {b}"
        if all(bool(x and y and match(x, y)) == expected for x, y, expected in tests):
            yield f"bool({a} and {b} and {a} {op} {b})"


def _composed_text(name, pairs):
    """Infer a short chain of transforms only from consistent edits."""
    if all(x.split() for x, _ in pairs):
        words = [(x.split()[0], y) for x, y in pairs]
        marks = {x[len(y)] for x, y in words if x.startswith(y) and x != y}
        if len(marks) == 1:
            sep = marks.pop()
            if not sep.isalnum() and all(x.partition(sep)[0] == y for x, y in words):
                yield f"{name}.split()[0].partition({sep!r})[0]"
    for method in ("lower", "upper", "casefold"):
        data = [(getattr(x.strip(), method)(), y) for x, y in pairs]
        if all(len(x) == len(y) for x, y in data):
            edits = {(u, v) for x, y in data for u, v in zip(x, y) if u != v}
            if 1 <= len(edits) <= 3 and all(not u.isalnum() and not v.isalnum() for u, v in edits):
                if len({v for _, v in edits}) == 1:
                    table = str.maketrans(dict(edits))
                    if all(x.translate(table) == y for x, y in data):
                        steps = "".join(f".replace({u!r}, {v!r})" for u, v in sorted(edits))
                        yield f"{name}.strip().{method}(){steps}"
                        return
    # Short escape codes can overlap. Require unambiguous order on compound examples.
    codes = {(x, y) for x, y in pairs if len(x) == 2 and not x[0].isalnum()
             and x[1].isdigit() and len(y) == 1 and not y.isalnum()}
    if not 2 <= len(codes) <= 4 or len({x[0] for x, _ in codes}) != 1:
        return
    matches = []
    for order in itertools.permutations(sorted(codes)):
        for x, y in pairs:
            for old, new in order:
                x = x.replace(old, new)
            if x != y:
                break
        else:
            matches.append(order)
    if len(matches) == 1:
        yield name + "".join(f".replace({u!r}, {v!r})" for u, v in matches[0])

def numeric_unary(name, pairs):
    """Require distinguishing evidence on both sides of zero."""
    if len(pairs) < 3 or not all(type(x) in (int, float) and type(y) is type(x) for x, y in pairs):
        return
    if not (any(x < 0 for x, _ in pairs) and any(x > 0 for x, _ in pairs)):
        return
    for template, operation in (("-{}", operator.neg), ("abs({})", abs),
                                ("-abs({})", lambda x: -abs(x)), ("~{}", operator.invert)):
        if operation is operator.invert and not all(type(x) is int for x, _ in pairs):
            continue
        if all(_equal(operation(x), y) for x, y in pairs):
            yield template.format(name)
