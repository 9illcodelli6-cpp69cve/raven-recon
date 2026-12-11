"""Importers: turn files the researcher already has into RAVEN data.

Importers parse local files or text only (HAR, OpenAPI, Postman, Burp XML, tool
output, program scope exports). They never fetch anything. When a
:class:`raven.scope.Scope` is supplied, entries outside it are reported as
skipped instead of being imported.
"""
from .base import ImportedRequest, ImportResult, ImportError_, in_scope

__all__ = ["ImportedRequest", "ImportResult", "ImportError_", "in_scope"]
