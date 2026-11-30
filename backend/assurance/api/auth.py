"""Caller identity.

* AWS mode: API Gateway validates the Cognito JWT; claims arrive in the Lambda event
  (``requestContext.authorizer.claims``) via Mangum. Approval requires membership of the
  ``assurance-approvers`` group, execution of ``assurance-operators``.
* Local mode: identity comes from the ``X-User`` / ``X-Roles`` headers so the demo can play
  requester and approver. These headers are ignored in AWS mode.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, Request

from ..config import get_settings
from ..errors import AssuranceError

APPROVER = "assurance-approvers"
OPERATOR = "assurance-operators"


class Unauthorized(AssuranceError):
    status_code = 401
    code = "unauthorized"


class Forbidden(AssuranceError):
    status_code = 403
    code = "forbidden"


@dataclass
class Caller:
    user: str
    roles: set[str]


def get_caller(request: Request) -> Caller:
    settings = get_settings()
    if settings.is_local:
        user = request.headers.get("x-user", "demo.engineer").strip()[:64] or "demo.engineer"
        roles = {r.strip() for r in request.headers.get("x-roles", f"{APPROVER},{OPERATOR}").split(",") if r.strip()}
        return Caller(user, roles)
    event = request.scope.get("aws.event") or {}
    claims = ((event.get("requestContext") or {}).get("authorizer") or {}).get("claims") or {}
    user = claims.get("email") or claims.get("cognito:username")
    if not user:
        raise Unauthorized("Authentication required")
    groups = claims.get("cognito:groups") or ""
    if isinstance(groups, str):
        groups = [g.strip() for g in groups.strip("[]").replace(",", " ").split()]
    return Caller(user, set(groups))


def require(role: str):
    def dependency(caller: Caller = Depends(get_caller)) -> Caller:
        if role not in caller.roles:
            raise Forbidden(f"Requires role {role}")
        return caller

    return dependency
