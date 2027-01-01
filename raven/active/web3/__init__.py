"""Offline data-flow analysis of Solidity source (several files, inheritance, internal calls).

``syntax`` adds a statement and expression tree on top of the lexer and shallow parser of
:mod:`raven.analyzers.solidity_lint`; ``project`` loads files and resolves imports and
inheritance; ``flow`` walks every entry point with modifiers and internal calls expanded;
``detect`` and ``audit`` turn those traces into review candidates and audit tables.
Nothing here compiles, contacts a chain or sends a request.
"""
