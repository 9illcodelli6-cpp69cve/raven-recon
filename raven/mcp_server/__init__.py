"""RAVEN as an MCP server on standard input and output, so that an agent such as Claude Code can drive it.

The process holds the limits: scope, program rules, headers, session and mode are read once when the operator starts
it, and no tool takes, changes or returns them in full. One guard, one budget, one pace, one audit log for all calls.
It restricts what passes through RAVEN, nothing else: an agent with a shell of its own can still use that.
"""
