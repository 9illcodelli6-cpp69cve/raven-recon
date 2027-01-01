---
name: grpc-reflection-and-methods
description: Load when an in-scope host speaks gRPC over HTTP/2. Lists services by reflection or from proto files and client code, then checks which methods answer without or with low-privilege credentials.
pack: api
mode: auto
when: has:grpc, ctype:application/grpc*
cwe: CWE-306, CWE-862
tools: grpc
ops: importers.proto_import, importers.proto_decode_frames
---
# gRPC Reflection and Methods

## Purpose
gRPC services are built for other services and often rely on the network for protection. Get the list of methods, then separate those that merely exist from those that answer to the wrong caller.

## Boundaries
- The `grpc` tool lists services and calls lookups with an empty message only. Every other call, with arguments or as a second identity, is the operator's with `grpcurl`; you prepare it and read the output.
- Call reads and methods with empty or obviously harmless requests. Names such as `Delete`, `Reset`, `Drain`, `Shutdown` or `SetConfig` are listed in the report, not called.
- Streaming methods are opened briefly and closed.

## Workflow
1. `raven-active grpc https://api.example.com --scope api.example.com --json grpc.json`, also run by the autopilot. It asks for reflection, calls up to `--max-methods` read-looking methods without credentials and with yours, and reports field names, never values. `grpc.unauthenticated_access` is always `tentative`: judge whether the data is private.
2. Reflection by hand: `grpcurl api.example.com:443 list`, then `grpcurl api.example.com:443 describe pkg.Service`. Servers may offer `grpc.reflection.v1` or the older `v1alpha`. Behind a path-based proxy, reflection can be missing although the services are present.
3. Without reflection collect definitions from clients: `.proto` files in public repositories, generated `*_pb.js` and `*_grpc_web_pb.js` in bundles, and descriptors inside mobile applications or Go binaries. Run `importers.proto_import` on them, and use `grpcurl -import-path . -proto api.proto`.
4. Names alone are useful. A call to `/pkg.Service/Method` with an empty message distinguishes unknown from protected, see the table.
5. Build a matrix of methods against three identities: none, normal user, second user. Start with `Get`, `List`, `Describe`, `Export`, and any service with `Admin`, `Internal`, `Debug` or `Ops` in its name.
6. Credentials travel as metadata, `-H 'authorization: Bearer OWN'`. Look in client code for additional keys such as `x-user-id`, `x-tenant-id` or `x-internal`. If the server takes the identity from such a plain key, use your second account's id to show it.
7. For object access use B's id as A, exactly as in REST. Interceptors commonly authenticate, and leave ownership to each handler.
8. Look at the infrastructure services: `grpc.health.v1.Health` is harmless; `grpc.channelz.v1.Channelz` shows internal addresses and connections.

## Status codes as an oracle
| `grpc-status` | Reading |
|---|---|
| 12 UNIMPLEMENTED | "unknown service" or "unknown method": not there, or not routed |
| 16 UNAUTHENTICATED, 7 PERMISSION_DENIED | exists and is checked |
| 3 INVALID_ARGUMENT | your input was validated: authentication was passed or is absent, unless a validation interceptor runs before it; send a valid message to decide |
| 5 NOT_FOUND | the handler looked something up, check with an own id |
| 0 OK with data | compare with what the identity should see |

Status 3 and 5 for an anonymous caller are the strongest hints.

## Evidence to keep
- The `grpcurl` command with the token replaced, and the full output including trailers (`-v`).
- The definition of the method, or the source of its name.

## When to stop
When one sensitive method has answered the wrong identity, and one neighbour was tried to see whether the whole service is open.

## Common mistakes
- Reporting reflection as such. It is documentation, low at best.
- Reading the HTTP status: gRPC errors arrive with HTTP 200.
- Using `-plaintext` against a TLS port and concluding that the service is down.
