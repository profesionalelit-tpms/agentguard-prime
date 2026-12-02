"""Autorización ReBAC (Fase 8, ADR-0043): modelo OpenFGA y enforcer en proceso."""

from gateway.authorization.enforcer import (
    AuthorizationUnavailable,
    InProcessEnforcer,
    TupleStore,
    check,
    default_enforcer,
)

__all__ = [
    "AuthorizationUnavailable",
    "InProcessEnforcer",
    "TupleStore",
    "check",
    "default_enforcer",
]
