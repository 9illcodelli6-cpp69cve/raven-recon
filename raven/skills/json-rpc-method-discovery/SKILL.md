---
name: json-rpc-method-discovery
description: Load when one endpoint takes POST bodies with a method name and params, in JSON-RPC style. Finds callable methods, tells missing from forbidden ones by error code, and tests access and parameter handling per method.
pack: api
mode: guided
when: path:*jsonrpc*, path:*json-rpc*, path:*/rpc*, param:jsonrpc
cwe: CWE-862, CWE-749
ops: reqlab.textdiff_cluster, analyzers.error_leak, analyzers.js_endpoints_extract
---
# JSON-RPC Method Discovery

## Purpose
With one URL for everything, path-based controls see nothing and the method name is the real route. Build the list of methods and compare what each caller may run.

## Boundaries
- Guess only from names with a source: client code, documentation, the naming scheme of known methods. At most a few dozen calls.
- Node, wallet and device endpoints have methods that sign, send, stop or reconfigure. These are named in the report and not executed.

## Workflow
1. Record one valid call: `{"jsonrpc":"2.0","id":1,"method":"user.get","params":{"id":5}}`. Note the separator (`user.get`, `user_get`, `UserService/get`) and whether params are named or positional.
2. Ask for self-description, one request each: `rpc.discover` (OpenRPC), `system.listMethods`, `system.describe`, `help`, and a GET on the endpoint. Ethereum-style nodes answer `rpc_modules` with the enabled namespaces.
3. Extract names from scripts and mobile code with a search for the known prefix (`"user\.` and the like) in `run_command`. Derive siblings: `user.get` suggests `user.list`, `user.update`, `user.getByEmail`.
4. Separate the cases by error:
   | Code | Text | Meaning |
   |---|---|---|
   | -32601 | Method not found | absent, or hidden for your role |
   | -32602 | Invalid params | exists; you passed its access check, unless params are validated first, so confirm with valid params |
   | -32600, -32700 | Invalid request, Parse error | your envelope is wrong |
   | -32603 | Internal error | the handler failed; compare with valid params |
   | -32000 to -32099 | implementation defined | often "unauthorized", read the message |

   Calling a method with an empty `params` object uses this table and has no effect as long as it has required parameters. Check that in the client code before you do it with a writing method.
5. Call the list once anonymously and once as a low role, restricted to reads. Differences between -32601 and -32602 for the same name show role-based visibility.
6. Object ids in params receive the two-account test.
7. Parameter handling: named against positional order, additional named keys (the handler may take `user_id` from params and ignore the session), an array where a string is expected.
8. Protocol features: a batch `[{...},{...}]` with one permitted and one forbidden method; a call without `id`, a notification, which is executed without any answer and may escape logging or error handling. Use a read for the first and an own reversible object for the second.
9. Names resolved by reflection: `object.__class__`, `_private`, or `constructor`. A changed error text is a reason for source review; do not go beyond that.

## Evidence to keep
- The method list with the source of each name and the result for each identity.
- For a finding, request and answer, and a line stating what the method does according to documentation or code.

## When to stop
When the names with a source are used up, or one sensitive read is open to the wrong caller.

## Common mistakes
- Taking HTTP 200 as success: errors are in the body.
- Assuming that hidden methods are safe to try since they are "only test functions".
- Losing track of answers when all calls use `id: 1`.
