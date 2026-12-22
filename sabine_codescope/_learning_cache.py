"""Bounded replay of recent access costs; keys are session-only request digests."""


def victim(entries, clock, policy):
    def utility(k):
        _, hits, stamp, cost, space = entries[k]
        if policy == "lru":
            return stamp
        return (hits + 1) * cost / ((1 + clock - stamp) * space)
    return min(entries, key=utility)


def replay(trace, capacity, byte_limit, policy):
    entries = {}
    hits = size = 0
    saved = 0.0
    for clock, (key, cost, weight) in enumerate(trace):
        if key in entries:
            hits += 1
            saved += cost
            entries[key][1] += 1
            entries[key][2] = clock
        elif capacity and weight <= byte_limit:
            while entries and (len(entries) >= capacity or size + weight > byte_limit):
                size -= entries.pop(victim(entries, clock, policy))[4]
            entries[key] = [None, 0, clock, cost, weight]
            size += weight
    return {"hits": hits, "saved_seconds_estimate": saved}


def experiment(trace, capacity, byte_limit, current):
    if len(trace) < 24 or not capacity:
        return None
    other = "lru" if current == "weighted" else "weighted"
    report = dict(parent=current, strategy=other, action="rejected", kind="cache")
    gains = []
    for key, part in (("training_cache", trace[:len(trace)//2]), ("validation_cache", trace[len(trace)//2:])):
        old, new = [replay(part, capacity, byte_limit, p) for p in (current, other)]
        report[key] = dict(before=old, after=new)
        gains.append(new["hits"] > old["hits"] and new["saved_seconds_estimate"] >= old["saved_seconds_estimate"])
    if all(gains):
        report["action"] = "shadow"
    return report
