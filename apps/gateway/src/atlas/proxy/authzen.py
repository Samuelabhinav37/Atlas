"""AuthZEN single-evaluation profile for the authenticated caller's tool actions."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Subject(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str
    id: str


class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str


class Resource(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str
    id: str
    properties: dict[str, Any] = Field(default_factory=dict)


class AuthorizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject: Subject
    action: Action
    resource: Resource
    context: dict[str, Any] = Field(default_factory=dict)
