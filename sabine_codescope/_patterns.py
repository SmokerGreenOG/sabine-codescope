"""Small, bounded repair hypotheses from trusted host assertions, never model input."""

import ast
import keyword
import math
import re

from ._derived import binary_derived, list_results, unary_derived
from ._operations import binary_patterns, numeric_unary, unary_patterns
from ._relations import pair_relations, sequence_relations, tuple_relations
from ._scales import integer_scales, proportional, quantized, ramp
from ._transforms import (
    conditional_scale,
    scaled_patterns,
    sequence_patterns,
    text_patterns,
)


def _text(name, pairs):
    # A single case conversion, optional namespace removal and character substitution.
    for method in ("", "lower", "upper", "strip", "casefold", "title", "capitalize", "swapcase"):
        base = name + (f".{method}()" if method else "")
        rows = [(getattr(x, method)() if method else x, y) for x, y in pairs]
        if all(x == y for x, y in rows):
            yield base
            continue
        prefixes = {""}
        for x, y in rows:
            delta = len(x) - len(y)
            if 0 < delta <= 24 and x.endswith(y):
                prefixes.add(x[:delta])
        for prefix in sorted(prefixes)[:8]:
            cleaned = [(x.removeprefix(prefix), y) for x, y in rows]
            if any(len(x) != len(y) for x, y in cleaned):
                continue
            expr = base + (f".removeprefix({prefix!r})" if prefix else "")
            changes = {(a, b) for x, y in cleaned for a, b in zip(x, y) if a != b}
            if not changes:
                yield expr
            elif len(changes) == 1:
                old, new = changes.pop()
                if all(x.replace(old, new) == y for x, y in cleaned):
                    yield f"{expr}.replace({old!r}, {new!r})"
        for x, y in rows:
            if x and 0 < len(y) - len(x) <= 24:
                if y.endswith(x):
                    before = y[:-len(x)]
                    if all(before + a == b for a, b in rows):
                        yield f"{before!r} + {base}"
                if y.startswith(x):
                    after = y[len(x):]
                    if all(a + after == b for a, b in rows):
                        yield f"{base} + {after!r}"
                break


def _delimited(name, pairs):
    # Infer a symmetric delimiter, including doubling literal delimiters.
    mark = pairs[0][1][:1]
    if mark and not mark.isalnum():
        if any(mark in x for x, _ in pairs) and all(mark + x + mark == y for x, y in pairs):
            yield f"{mark!r} + {name} + {mark!r}"
        elif all(mark + x.replace(mark, mark * 2) + mark == y for x, y in pairs):
            yield f"{mark!r} + {name}.replace({mark!r}, {mark * 2!r}) + {mark!r}"


def _trim(name, pairs):
    """Search at most 32 distinct intermediate states, three operations deep."""
    if not all(y in x for x, y in pairs):
        return
    initial = tuple(x for x, _ in pairs)
    expected = tuple(y for _, y in pairs)
    queue = [(initial, name, 0)]
    seen = {initial}
    for values, text, depth in queue:
        if depth == 3:
            continue
        tails = set()
        for value, result in zip(values, expected):
            tail = value.strip().removeprefix(result)
            if value.strip().startswith(result) and 0 < len(tail) <= 24:
                tails.add(tail.lstrip())
        steps = [("strip", ())]
        for tail in sorted(tails - {""}, key=lambda t: (len(t) != 1, -len(t), t))[:8]:
            if len(tail) == 1 and not tail.isalnum():
                steps.append(("rstrip", (tail,)))
            steps.append(("removesuffix", (tail,)))
        for method, args in steps:
            updated = tuple(getattr(x, method)(*args) for x in values)
            if updated in seen or not all(y in x for x, y in zip(updated, expected)):
                continue
            expr = f"{text}.{method}({', '.join(map(repr, args))})"
            if updated == expected:
                yield expr
                return
            if len(queue) < 32:
                seen.add(updated)
                queue.append((updated, expr, depth + 1))


def _single(name, pairs):
    missing = [y for x, y in pairs if x is None]
    if (missing and (type(missing[0]) in (bool, int, float)
                     or (type(missing[0]) is str and len(missing[0]) <= 8
                         and not missing[0].isalnum()))
            and all(repr(y) == repr(missing[0]) for y in missing)
            and all(repr(x) == repr(y) for x, y in pairs if x is not None)):
        yield f"{missing[0]!r} if {name} is None else {name}"
    if any(x is None for x, _ in pairs) and all((x is None) == (y is None) for x, y in pairs):
        present = [(x, y) for x, y in pairs if x is not None]
        if len(present) >= 2:
            for expr in _single(name, present):
                yield f"None if {name} is None else {expr}"
    yield from sequence_relations(name, pairs)
    yield from sequence_patterns(name, pairs)
    yield from text_patterns(name, pairs)
    yield from scaled_patterns(name, pairs)
    yield from quantized(name, pairs)
    yield from proportional(name, pairs)
    yield from ramp(name, pairs)
    if all(type(x) is str and type(y) is str for x, y in pairs):
        yield from _text(name, pairs)
        yield from _delimited(name, pairs)
        yield from _trim(name, pairs)
    if all(type(x) is str and type(y) is int for x, y in pairs):
        defaults = {y for x, y in pairs if not x.isdigit()}
        digits = [(x, y) for x, y in pairs if x.isdigit()]
        if (len(defaults) == 1 and digits
                and all(x.isdecimal() and int(x) == y for x, y in digits)):
            yield f"int({name}) if {name}.isdigit() else {defaults.pop()}"
    if all((x is None and y is None) or (x is not None and str(x) == y) for x, y in pairs):
        if any(x is None for x, _ in pairs):
            yield f"None if {name} is None else str({name})"
    if all(str(x) == y for x, y in pairs):
        yield f"str({name})"
    if all(type(x) in (int, float) and type(y) is int for x, y in pairs):
        if all(type(x) is int for x, _ in pairs):
            ratio = next((y // x for x, y in pairs if x), None)
            if ratio and all(x * ratio == y for x, y in pairs):
                yield f"{name} * {ratio}"
                return
        yield from integer_scales(name, pairs)


def _pair(left, right, examples):
    yield from pair_relations(left, right, examples)
    yield from conditional_scale(left, right, examples)
    rows = [(env[left], env[right], expected) for env, expected in examples]
    labels = {b for a, b, y in rows if type(a) is bool and type(b) is str and a != y}
    if len(labels) == 1:
        label = labels.pop()
        if (re.fullmatch(r"[\w.-]{1,32}", label)
                and any(b != label for _, b, _ in rows)
                and all(((not a) if b == label else a) == y for a, b, y in rows)):
            yield f"not {left} if {right} == {label!r} else {left}"
    if all(type(a) is str and type(b) is str and (a if a in b else None) == y
           for a, b, y in rows):
        yield f"{left} if {left} in {right} else None"


def _scalar(value):
    if value is None or type(value) is bool:
        return True
    if type(value) is str:
        return len(value) <= 256
    if type(value) in (int, float):
        return abs(value) <= 1_000_000 and math.isfinite(value)
    return False


def _literal_wrapper(name, examples):
    """Match one unchanged parameter surrounded by short fixed literals."""
    wrappers = set()
    for env, result in examples:
        value = env[name]
        if (type(value) is not str or type(result) is not str or not value
                or result.count(value) != 1):
            return
        left, _, right = result.partition(value)
        if not 0 < len(left) + len(right) <= 24:
            return
        wrappers.add((left, right))
    if len(wrappers) == 1:
        left, right = wrappers.pop()
        yield " + ".join(part for part in (repr(left) if left else "", name, repr(right) if right else "") if part)


def _interval_stride(name, examples):
    """Infer a shared start and a positive binary stride, never fit two free coefficients."""
    if not all(type(env[name]) is int and env[name] and type(pair) is tuple
               and len(pair) == 2 and all(type(v) is int for v in pair) for env, pair in examples):
        return
    start = examples[0][1][0]
    if examples[1][1][0] != start or examples[0][0][name] == examples[1][0][name]:
        return
    ratios = {divmod(end - start, env[name]) for env, (_, end) in examples}
    if len(ratios) == 1:
        stride, remainder = ratios.pop()
        if not remainder and 2 <= stride <= 65536 and stride.bit_count() == 1:
            yield f"({start}, {start} + {name} * {stride})"


def _fixed_stride(names, examples):
    """Require the same integer stride independently from both observations."""
    if not all(type(y) is int and all(type(v) is int for v in env.values()) for env, y in examples):
        return
    if any(examples[0][0][name] == examples[1][0][name] for name in names):
        return
    matches = []
    for x, y in (names, names[::-1]):
        if any(not env[x] for env, _ in examples):
            continue
        ratios = {divmod(out - env[y], env[x]) for env, out in examples}
        if len(ratios) != 1:
            continue
        stride, remainder = ratios.pop()
        if not remainder and 2 <= stride <= 65536 and stride.bit_count() == 1:
            matches.append(f"{x} * {stride} + {y}")
    if len(matches) == 1:
        yield matches[0]


def _rounded_scale(names, examples):
    x, places = names
    if places not in {"digits", "ndigits", "precision", "decimals"} or x == "round":
        return
    if not all(type(e[x]) in (int, float) and e[x] and type(y) is float
               and type(e[places]) is int and 1 <= e[places] <= 16 for e, y in examples):
        return
    if examples[0][0][x] == examples[1][0][x]:
        return
    # Require independent agreement on the factor, not just two rounded matches.
    ratios = [y / e[x] for e, y in examples]
    if not all(0 < abs(r) <= 10000 for r in ratios):
        return
    factor = round(ratios[0], 8)
    if (all(math.isclose(factor, r, rel_tol=1e-12) for r in ratios)
            and all(round(factor * e[x], e[places]) == y for e, y in examples)):
        yield f"round({factor!r} * {x}, {places})"


def hypotheses(context, examples, *, allow_pair=False, offline=False):
    """Allow bounded scalar inputs and scalar or flat sequence observations."""
    if type(examples) not in (list, tuple) or len(examples) > 256:
        raise ValueError("expected at most 256 examples")
    if len(examples) < (2 if allow_pair else 3):
        return
    fn = ast.parse(context).body[0]
    args = fn.args
    names = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
    if len(names) not in (1, 2) or any(keyword.iskeyword(n) for n in names):
        return
    for env, expected in examples:
        small_sequence = (type(expected) in (tuple, list) and len(expected) <= 2
                          and (type(expected) is list or len(expected) > 0)
                          and all(_scalar(x) for x in expected))
        if (type(env) is not dict or len(env) != len(names)
                or any(type(k) is not str or k not in names for k in env)
                or not all(_scalar(x) for x in env.values()) or not (_scalar(expected) or small_sequence)):
            raise ValueError("expected small scalar examples for the original parameters")
    observations = {}
    for env, expected in examples:
        key = tuple(repr(env[name]) for name in names)
        if observations.setdefault(key, repr(expected)) != repr(expected):
            raise ValueError("conflicting examples for identical inputs")
    if len({repr(y) for _, y in examples}) < 2:
        return
    if len(examples) == 2:
        terms = set(re.findall("[a-z]+", fn.name.lower()))
        if len(names) == 1:
            name = names[0]
            if terms & {"range", "bounds", "interval", "columns", "span", "slice"}:
                yield from _interval_stride(name, examples)
            yield from _literal_wrapper(name, examples)
            if (all(type(env[name]) is str and type(y) is list and env[name].split() == y
                    for env, y in examples)
                    and any(len(y) != 1 for _, y in examples)):
                yield f"{name}.split()"
        else:
            yield from _rounded_scale(names, examples)
            if terms & {"stride", "offset", "index", "slot"}:
                yield from _fixed_stride(names, examples)
        return
    if any(type(y) is list for _, y in examples):
        yield from list_results(names, examples)
        return
    if any(type(y) is tuple for _, y in examples):
        yield from tuple_relations(names, examples)
        return
    if len(names) == 1:
        pairs = [(env[names[0]], y) for env, y in examples]
        yield from _single(names[0], pairs)
        yield from unary_patterns(names[0], pairs)
        if offline:
            yield from numeric_unary(names[0], pairs)
        yield from unary_derived(names[0], pairs)
    else:
        yield from binary_patterns(*names, examples)
        yield from _pair(*names, examples)
        yield from _pair(*reversed(names), examples)
        yield from binary_derived(*names, examples)
        yield from binary_derived(*reversed(names), examples)
