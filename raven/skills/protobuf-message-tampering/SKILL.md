---
name: protobuf-message-tampering
description: Load when requests carry protobuf bodies and you need to read, change and re-encode them. Covers hidden and unknown field numbers, enum and default-value tricks and merging rules that JSON testing habits miss.
pack: api
mode: guided
when: has:grpc, ctype:application/x-protobuf*, ctype:application/protobuf*, ctype:application/octet-stream+has:api
cwe: CWE-20, CWE-915
ops: importers.proto_decode_message, importers.proto_import, analyzers.mass_assignment_fields
---
# Protobuf Message Tampering

## Purpose
A binary body hides its structure from scanners, and from many reviewers. Once decoded it is ordinary input with a few rules of its own, which give tests that do not exist in JSON.

## Boundaries
- Re-encode an unchanged message first. Only when it is accepted do you change one field.
- Requests that write go to your own objects, with approval. Random mutation of the bytes is fuzzing, and not done against a live service.

## Workflow
1. Save a captured body as base64 and run `importers.proto_decode_message`. Without a schema you get field numbers and wire types: 0 varint, 1 eight bytes, 2 length-delimited, 5 four bytes.
2. Give meaning to the numbers. Change one value in the client (rename an object, tick a box), capture again and compare. Generated JavaScript (`setOwnerId`, `writeString(4, ...)`) or a `.proto` file settles it faster.
3. Encode with a small script in `run_command`: key = `(number << 3) | wire type`, then the value. With a schema, `protoc --encode` does it, if it is installed in the sandbox.
4. Look for gaps in the numbering. Fields 1, 2, 3, 7 in use suggest 4 to 6: removed or internal. Use numbers known from *response* messages or other versions of the definition first, for example `role = 6` in the returned user message. Add one to the request and read the object back.
5. Rules worth a test:
   | Rule | Test |
   |---|---|
   | proto3 enums are open | send a number outside the list for `status` or `plan` |
   | default values are not transmitted | omit `amount`, `limit`, `is_private`: is "missing" read as 0 or false, and is that safe? |
   | negative `int32` and `int64` are ten-byte varints | `quantity: -1` where the client uses a stepper |
   | last value of a singular field wins | repeat `account_id`, own id first |
   | repeated embedded messages are merged | split one sub-message into two parts |
   | the last member of a `oneof` wins | send both, if validation reads the first |
   | unknown fields are kept and forwarded | an edge service passes field 6 on, although it does not know it |
6. Strings inside length-delimited fields get the normal injection tests. Decoded object ids get the normal two-account test.
7. Some APIs accept JSON too. Try `Content-Type: application/json` with the field names; if it works, continue in JSON and keep the binary form for the special rules.

## Evidence to keep
- Hex or base64 of the message before and after, with the decoded view of both.
- Mapping of field numbers to names and how each was derived.

## When to stop
After the fields you can name have been covered. Blind trials of field numbers end at the gaps and five beyond the highest one.

## Common mistakes
- Changing a string without updating the lengths of all enclosing messages.
- Taking a length-delimited field for a sub-message when it is text that happens to decode.
- Concluding "ignored" because the response is equal; verify the stored state.
