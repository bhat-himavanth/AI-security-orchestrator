"""One API request as a gateway, a reverse proxy or an application log reports it.

Only client_ip, method, path and status are required, so plain access logs work. The other fields switch on more
checks when a log has them: auth (logins, tokens, roles), body (injection, mass assignment), owner (object ownership)
and response (what came back). Every field has a size limit; the raw values never leave app/apisec/collect.py.
"""
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field, field_validator

from app.schemas import payload_problem

MAX_RECORDS = 500


class AuthInfo(BaseModel):
    subject: str | None = Field(default=None, max_length=128)    # account name or id the request ran as
    role: str | None = Field(default=None, max_length=64)        # role of that account, e.g. user or admin
    token_id: str | None = Field(default=None, max_length=128)   # an id of the token or API key, never the secret
    jwt: str | None = Field(default=None, max_length=4096)       # the bearer token, when the log has it; read, never kept


class ResponseInfo(BaseModel):
    bytes: int | None = Field(default=None, ge=0)
    sample: str | None = Field(default=None, max_length=4096)    # the start of the response body, when the gateway logs it


class ApiRecord(BaseModel):
    ts: float | str | None = None                                 # epoch seconds or ISO 8601; missing means now
    client_ip: str = Field(min_length=1, max_length=64)
    method: str = Field(min_length=1, max_length=10)
    path: str = Field(min_length=1, max_length=2048)
    query: str = Field(default="", max_length=4096)
    status: int = Field(ge=100, le=599)
    user_agent: str = Field(default="", max_length=512)
    headers: dict[str, str] = Field(default_factory=dict)
    body: Any = None
    req_bytes: int | None = Field(default=None, ge=0)
    auth: AuthInfo = Field(default_factory=AuthInfo)
    owner: str | None = Field(default=None, max_length=128)      # who owns the object this request returned
    geo: str | None = Field(default=None, max_length=8)          # country code of the client address
    login_success: bool | None = None                             # when the log states it; otherwise the status decides
    response: ResponseInfo = Field(default_factory=ResponseInfo)

    @field_validator("method")
    @classmethod
    def upper_method(cls, value: str) -> str:
        return value.strip().upper()

    @field_validator("headers")
    @classmethod
    def small_headers(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 30 or any(len(k) > 64 or len(v) > 2048 for k, v in value.items()):
            raise ValueError("at most 30 headers, names up to 64 and values up to 2048 characters")
        return {k.lower(): v for k, v in value.items()}

    @field_validator("body")
    @classmethod
    def small_body(cls, value: Any) -> Any:
        problem = payload_problem(value)
        if problem:
            raise ValueError("body: " + problem)
        return value

    def epoch(self, fallback: float | None = None) -> float:
        """The request time in epoch seconds. A missing or unreadable time becomes the fallback (normally now)."""
        if isinstance(self.ts, (int, float)) and not isinstance(self.ts, bool):
            return float(self.ts)
        if isinstance(self.ts, str) and self.ts.strip():
            try:
                parsed = datetime.fromisoformat(self.ts.strip().replace("Z", "+00:00"))
                return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()
            except ValueError:
                pass
        return fallback if fallback is not None else datetime.now(timezone.utc).timestamp()


class ApiBatch(BaseModel):
    source: str = Field(default="api", max_length=64)            # who sent the batch, e.g. nginx, gateway, simulator
    records: list[ApiRecord] = Field(min_length=1, max_length=MAX_RECORDS)
