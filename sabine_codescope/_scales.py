"""Infer a small rational scale with optional rounding and saturation."""

import math


def _bounds(rows):
    # A saturated end has repeated values. Fit only the interior in that case.
    ys = [y for _, y in rows]
    low, high = min(ys), max(ys)
    yield None, None
    if ys.count(high) > 1:
        yield None, high
    if ys.count(low) > 1:
        yield low, None
    if ys.count(low) > 1 and ys.count(high) > 1:
        yield low, high


def _factors(rows, low, high):
    # Allow one unit of quantization error at either end of the observation.
    interior = [(x, y) for x, y in rows if y not in (low, high)]
    if len(interior) < 3:
        return
    a, b = min(interior)
    c, d = max(interior)
    if c - a < 1:
        return
    slope = (d - b) / (c - a)
    if not slope or abs(slope) > 1_000_000:
        return
    for divisor in range(1, 513):
        factor = round(slope * divisor)
        if not factor or math.gcd(factor, divisor) != 1:
            continue
        if abs((c - a) * factor / divisor - (d - b)) <= 2:
            yield factor, divisor


def _ratios(scale, divisor):
    # Floating point rounding depends on whether division happens first.
    yield f" * {scale} / {divisor}", lambda x: x * scale / divisor
    yield f" / {divisor} * {scale}", lambda x: x / divisor * scale
    for base in (10, 100, 1000, 10000):
        if base > divisor and base % divisor == 0:
            numerator = scale * (base // divisor)
            yield (f" / {base} * {numerator}",
                   lambda x, a=numerator, b=base: x / b * a)


def _matches(rows, operation, shift, cast, low, high):
    for x, y in rows:
        result = cast(operation(x + shift))
        if low is not None:
            result = max(result, low)
        if high is not None:
            result = min(result, high)
        if result != y:
            return False
    return True


def integer_scales(name, pairs):
    """Keep only expressions matching every regression example."""
    if len({x for x, _ in pairs}) < 4:
        return
    rows = sorted(pairs, key=lambda row: -abs(row[0]))
    emitted = 0
    for low, high in _bounds(rows):
        for scale, divisor in _factors(rows, low, high):
            for shift in (0, 1, -1):
                for cast in (round, int):
                    for suffix, operation in _ratios(scale, divisor):
                        if not _matches(rows, operation, shift, cast, low, high):
                            continue
                        value = name if not shift else f"({name} {'+' if shift > 0 else '-'} 1)"
                        expr = f"{cast.__name__}({value}{suffix})"
                        if low is not None:
                            expr = f"max({low}, {expr})"
                        if high is not None:
                            expr = f"min({high}, {expr})"
                        yield expr
                        emitted += 1
                        if emitted == 6:
                            return
            if emitted:
                return


def quantized(name, pairs):
    if not all(type(x) in (float, int) and type(y) is float for x, y in pairs):
        return
    for resolution in range(1, 101):
        if all(repr(round(x * resolution) / resolution) == repr(y) for x, y in pairs):
            yield f"round({name} * {resolution}) / {resolution}"
            return


def proportional(name, pairs):
    """Fit common float conversions, preserving operation order and signed zero."""
    from fractions import Fraction

    if not all(type(x) in (float, int) and type(y) is float for x, y in pairs):
        return
    x, y = max(pairs, key=lambda row: abs(row[0]))
    if not x or not y or abs(y) > abs(x) * 1_000_000:
        return
    ratio = Fraction(y / x).limit_denominator(1024)
    a, b = ratio.numerator, ratio.denominator
    if not a:
        return
    operations = (
        (f"{name} * {a} / {b}", lambda v: v * a / b),
        (f"{name} / {b} * {a}", lambda v: v / b * a),
        (f"{name} * {float(ratio)!r}", lambda v: v * float(ratio)),
    )
    for expr, operation in operations:
        for digits in (None, 0, 1, 2, 3, 4):
            for value, expected in pairs:
                result = operation(value)
                if digits is not None:
                    result = round(result, digits)
                if repr(result) != repr(expected):
                    break
            else:
                yield expr if digits is None else f"round({expr}, {digits})"
                return


def ramp(name, pairs):
    """Fit a bounded rising linear ramp only with sufficient interior evidence."""
    if not all(type(x) in (float, int) and type(y) is float for x, y in pairs):
        return
    low, high = min(y for _, y in pairs), max(y for _, y in pairs)
    if low != 0 or high <= 0:
        return
    points = sorted((x, y) for x, y in pairs if low < y < high)
    if len(points) < 3 or len(points) + 2 > len(pairs):
        return
    x, y = points[0]
    z, w = points[-1]
    if z <= x or w <= y:
        return
    width = high * (z - x) / (w - y)
    if not math.isfinite(width) or not 0 < width <= 1_000_000:
        return
    start = x - width * (y / high)
    for precision in range(7):
        a, b = round(start, precision), round(width, precision)
        if not b:
            continue
        if all(max(low, min(high, high * (v - a) / b)) == target for v, target in pairs):
            yield f"max({low!r}, min({high!r}, {high!r} * ({name} - {a!r}) / {b!r}))"
            return
