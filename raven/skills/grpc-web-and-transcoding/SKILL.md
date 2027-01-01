---
name: grpc-web-and-transcoding
description: Load when a browser or mobile client reaches gRPC services through gRPC-Web, Connect or a JSON transcoding gateway. Covers calling methods over HTTP/1.1, hidden routes of the gateway and metadata header smuggled in from outside.
pack: api
mode: guided
when: ctype:application/grpc-web*, ctype:application/connect*, header:grpc-*, header:x-grpc-web
cwe: CWE-862, CWE-290
checks: cors.misconfig
tools: grpc
ops: importers.proto_decode_frames, importers.proto_import, importers.proto_decode_message
---
# gRPC-Web, Connect and JSON Transcoding

## Purpose
These bridges make internal services callable with plain HTTP. They also carry more than intended: whole services instead of a few methods, query parameters mapped to unexpected fields, and client headers turned into trusted metadata.

## Boundaries
- The bridge forwards to internal services. Stay with services the product's own client uses, plus harmless reads on their neighbours.
- A neighbour that answers with internal operations data is shown once and not explored.

## Workflow
1. Recognise the bridge by content type:
   | Type | Protocol | By `http_request`? |
   |---|---|---|
   | `application/grpc-web-text` | base64 of the frames | yes |
   | `application/grpc-web+proto` | binary frames | no; most bridges accept the text form too, else operator with a proxy |
   | `application/json` to `/pkg.Service/Method`, `Connect-Protocol-Version: 1` | Connect unary | yes, plain JSON |
   | REST-looking JSON with `{"code":5,"message":...,"details":[]}` errors | transcoding gateway | yes |
2. For gRPC-Web text build the frame in the sandbox: one flag byte `00`, four bytes of big-endian length, the message, all base64-encoded. An empty request is `AAAAAAA=`. Decode answers with `importers.proto_decode_frames`; the frame with flag `80` holds the trailers and `grpc-status`.
   `raven-active grpc https://app.example.com --transport web --scope app.example.com` speaks the text form itself: reflection through the bridge, then lookups with an empty message. Silence means no reflection or no method without arguments, so steps 3 to 6 still apply.
3. Call one known method to calibrate, then a method of the same service that the client never uses, then another service named in the same proto package. Status 12 means not routed; anything else means that the bridge exposes more than the client needs.
4. Transcoding rules come from `google.api.http` options. Read them in the proto file if you have it:
   - with `body: "*"` every field is in the body
   - with `body: "item"` or no body, all remaining request fields are accepted as query parameters, including nested ones: `?filter.owner_id=...&show_deleted=true`
   - `additional_bindings` create second paths which a proxy rule may not cover
   - the native path `/pkg.Service/Method` may work beside the REST path
5. Metadata. grpc-gateway forwards headers with the prefix `Grpc-Metadata-` after removing the prefix. Send `Grpc-Metadata-X-User-Id` with your second account's id, using the key name that the service expects. Envoy passes most request headers through unchanged.
6. Browser angle: `cors.misconfig` on a service path. Bridges are often set to reflect any origin; this matters only with cookie authentication.

## Evidence to keep
- Request with decoded and encoded body, so that the vendor can read it without tools.
- The binding or header rule that explains the behaviour.

## When to stop
After one unintended method with data, or one accepted identity key. Do not list the complete internal service map by calling it.

## Common mistakes
- Missing the trailers inside the body and believing that the empty answer was a success.
- Testing authentication only on the REST path when the native path is open too.
- Writing "gRPC exposed": name method, identity and data.
