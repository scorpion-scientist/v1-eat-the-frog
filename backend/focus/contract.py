import re
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PolicyRule(RequestModel):
    type: Literal["domain", "android_package"]
    value: str = Field(min_length=1, max_length=253)
    matching_mode: Literal["domain_and_subdomains", "exact"]

    @model_validator(mode="after")
    def validate_match(self):
        if self.type == "domain":
            try:
                self.value = self.value.encode("idna").decode("ascii").lower().removesuffix(".")
            except UnicodeError as exc:
                raise ValueError("Invalid domain") from exc
            labels = self.value.split(".")
            if (self.matching_mode != "domain_and_subdomains" or len(self.value) > 253
                or len(labels) < 2 or labels[-1].isdigit() or any(
                    not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in labels
                )):
                raise ValueError("Use a domain name and domain_and_subdomains")
        elif self.matching_mode != "exact" or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", self.value
        ):
            raise ValueError("Use an Android package name and exact matching")
        return self


class Enroll(RequestModel):
    token: str = Field(min_length=22, max_length=22, pattern=r"^[A-Za-z0-9_-]+$")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
    platform: Literal["android", "windows"]


class Start(RequestModel):
    device_ids: list[UUID] = Field(min_length=1, max_length=32)
    duration_seconds: int = Field(ge=60, le=14400, strict=True)
    rules: list[PolicyRule] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def unique_items(self):
        if len(set(self.device_ids)) != len(self.device_ids):
            raise ValueError("Select each device once")
        if len({(rule.type, rule.value) for rule in self.rules}) != len(self.rules):
            raise ValueError("Use each rule once")
        return self


class Ack(RequestModel):
    policy_version: int = Field(ge=0, le=2**63 - 1)
    status: Literal["applied", "partial", "failed"]
    errors: dict[Literal["app", "network", "policy"], str] = Field(default_factory=dict)


EnforcerState = Literal["inactive", "ready", "degraded", "unavailable", "unsupported"]


class Heartbeat(RequestModel):
    active_version: int | None = Field(default=None, ge=0, le=2**63 - 1)
    app: EnforcerState
    network: EnforcerState
    observed_at: int = Field(ge=0, le=2**53 - 1)


class PolicySnapshot(BaseModel):
    schema_version: Literal[1]
    device_id: UUID
    policy_version: int
    session_id: UUID | None
    state: Literal["ACTIVE", "ENDED", "INACTIVE"]
    issued_at: str
    server_time: str
    expires_at: str | None
    ttl_seconds: int
    rules: list[PolicyRule]
