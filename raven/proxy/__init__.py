"""Recording proxy for the operator's own browsing of in-scope hosts.

The operator starts it in a terminal (``raven-active proxy``), browses the target in a separate
browser window, and gets a searchable record of the requests and answers, a redacted HAR and seeds
for ``scan``, ``authz`` and ``auto``. No AI agent can start it, use it or read its record: no agent
tool names it, and the local API cannot run it because its folder is a command-line parameter.

* ``ca``     certificate authority of one workspace: short-lived, limited by name constraints
* ``wire``   HTTP/1.1 heads, bodies and tunnels on sockets, strict about framing
* ``ws``     passive reader of WebSocket frames
* ``rules``  which hosts are recorded, and the operator's match-and-replace rules
* ``mask``   keeps credentials off the disk
* ``store``  SQLite record: writer thread, search, value trace, exports
* ``server`` the listener
* ``browser`` Chrome in a throw-away profile that trusts this run's key only
"""
