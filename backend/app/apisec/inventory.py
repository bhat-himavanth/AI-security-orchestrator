"""The API being protected (data/api_inventory.json): which endpoints exist, who may call them, which fields a client
may write and which flows are sensitive. Without an inventory the inventory checks are skipped and a gap is reported."""
import re
from dataclasses import dataclass, field

from app.security_modules.utils import load_data


@dataclass
class Endpoint:
    index: int
    methods: set[str]
    template: str
    pattern: re.Pattern
    roles: list[str] = field(default_factory=list)
    fields: list[str] | None = None
    object_param: str | None = None
    flow: str | None = None
    flow_limit: int | None = None
    deprecated: bool = False
    login: bool = False
    issues_tokens: bool = False  # login and refresh answer with tokens on purpose: no secret check there
    params: dict | None = None   # Phase 26: the parameters this endpoint takes, {name: {"type": ..., "max": ...}}


@dataclass
class Match:
    endpoint: Endpoint | None   # the endpoint for this method and path
    path_known: bool            # the path exists, perhaps with another method
    params: dict[str, str]      # the values of the {name} parts of the path


def normalize_path(path: str) -> str:
    """Drop the query, double slashes and a trailing slash, so /a//b/ and /a/b?x=1 are the same path."""
    path = path.split("?", 1)[0].split("#", 1)[0]
    path = re.sub(r"/{2,}", "/", path)
    return path.rstrip("/") or "/"


def _compile(template: str) -> re.Pattern:
    parts = []
    for segment in normalize_path(template).split("/"):
        name = re.fullmatch(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", segment)
        parts.append(f"(?P<{name.group(1)}>[^/]+)" if name else re.escape(segment))
    return re.compile("^" + "/".join(parts) + "$")


class Inventory:
    def __init__(self, data: dict):
        self.endpoints = [
            Endpoint(
                index=number, methods={m.upper() for m in item["method"]}, template=item["path"], pattern=_compile(item["path"]),
                roles=item.get("roles", []), fields=item.get("fields"), object_param=item.get("object"),
                flow=item.get("flow"), flow_limit=item.get("flow_limit"), deprecated=item.get("deprecated", False),
                login=item.get("login", False), issues_tokens=item.get("issues_tokens", item.get("login", False)),
                params=item.get("params"),
            )
            for number, item in enumerate(data.get("endpoints", []))
        ]

    def __len__(self) -> int:
        return len(self.endpoints)

    def match(self, method: str, path: str) -> Match:
        path = normalize_path(path)
        known = False
        for endpoint in self.endpoints:
            found = endpoint.pattern.match(path)
            if not found:
                continue
            known = True
            if method.upper() in endpoint.methods:
                return Match(endpoint, True, found.groupdict())
        return Match(None, known, {})


def load_inventory(data: dict | None = None) -> Inventory:
    return Inventory(data if data is not None else load_data("api_inventory.json"))
