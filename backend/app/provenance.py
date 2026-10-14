from app.schemas import Source


def _feed_updated(name: str) -> str | None:
    from app.intel import store  # imported here to keep this module light

    return store.feed_status().get(name, {}).get("updated")


def derive_sources(data: dict) -> list[Source]:
    """Standard provenance, built from the fields the modules already report in their data."""
    found: dict[str, str | None] = {}

    updated = data.get("list_updated") or {}
    for name in data.get("sources") or []:
        found[name] = updated.get(name)

    origin = data.get("source")
    if isinstance(origin, str):
        found[origin.replace(" ", "_")] = None

    brand_source = data.get("brand_source")
    if brand_source == "tranco" or "rank" in data:
        found["tranco"] = _feed_updated("tranco")
    elif brand_source:
        found[f"{brand_source}_brands"] = None

    if data.get("basis") == "computed from feeds":
        found["threat_feeds"] = None
    elif data.get("basis") == "fallback list":
        found["heuristics"] = None

    return [Source(name=name, updated=when) for name, when in found.items()]
