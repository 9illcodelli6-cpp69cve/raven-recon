---
name: unsafe-deserialization-php-python-dotnet
description: Load when cookies, parameters or cache values hold PHP serialize, Python pickle, .NET, Ruby Marshal or node-serialize data. Covers markers, signature checks and inert objects that prove parsing without running code.
pack: injection
mode: guided
when: tech:php*+has:cookie, tech:*laravel*, tech:*asp.net*, tech:*flask*, tech:*rails*, param:__viewstate
cwe: CWE-502
ops: analyzers.deserialization_markers, analyzers.viewstate_review, reqlab.encoders_smart_decode
---
# Deserialization in PHP, Python, .NET, Ruby and Node

## Purpose
Each of these platforms has a native format that can build objects, a typical hiding place, and a harmless value to show that it was parsed. Here they stand side by side, so that a strange Base64 blob can be settled in a handful of requests.

## Boundaries
- Inert values only: an empty standard object, a plain string, an unknown type name. Pickle has no safe "demo command"; do not use `__reduce__` at all on a live host.
- A modified cookie concerns your session alone. Shared caches, queues and uploaded model files are off limits, as other users load them.
- If you come across a signing key (leaked `APP_KEY`, `SECRET_KEY`, machine key), report the leak and do not sign objects with it.

## Workflow
1. Decode layer by layer with `toolkit_run("reqlab.encoders_smart_decode", ...)`, then match:

| Platform | Raw marker | Base64 start |
|---|---|---|
| PHP | `a:2:{`, `O:8:"stdClass"`, `s:4:` | `YTo`, `Tzo`, `czo` |
| Python pickle | `\x80\x04\x95`, ends with `.` | `gASV` (protocol 4), `gAJ` (2) |
| .NET BinaryFormatter | `00 01 00 00 00 FF FF FF FF` | `AAEAAAD/////` |
| .NET ViewState | `FF 01` | `/w` |
| Ruby Marshal | `\x04\x08` | `BAh` |
| node-serialize | `_$$ND_FUNC$$_` inside JSON | |

2. Is it signed? Two parts joined by `--` or `.` suggest an HMAC (Rails, Flask, Django). Change one character. If the session is merely reset, the value is protected and the work ends here.
3. Unsigned: send the inert object that fits.
   - PHP: put `O:8:"stdClass":0:{}` where a string was. `Object of class stdClass could not be converted to string` proves instantiation. `unserialize(): Error at offset` proves only that the function is called.
   - Python: a pickled plain string, `gASVCAAAAAAAAACMBHpxODGULg==` (the text `zq81`). A complaint about the *string type* rather than the format means your pickle was loaded.
   - .NET JSON: add `"$type": "Zq.Nope81, Zq"`. `Error resolving type specified in JSON` reveals `TypeNameHandling`.
   - Ruby: the marshalled string `zq81`, with the same reasoning as for pickle.
4. ViewState: `toolkit_run("analyzers.viewstate_review", ...)`, and leave the MAC question to `aspnet-webforms-viewstate`.
5. With source or a known package list, look for classes with magic methods (`__wakeup`, `__destruct`, `__toString`) in a lab.

## Platform facts
- PHP 8.0 stopped `phar://` from unserializing metadata automatically; before that, any file function with a controlled path was a sink.
- `unserialize($x, ['allowed_classes' => false])` yields `__PHP_Incomplete_Class`, which is harmless.
- PyYAML requires an explicit `Loader` since 6.0; `yaml.load` with the unsafe loader equals pickle.
- .NET 9 removed the working `BinaryFormatter` implementation from the runtime.
- Model files (`.pkl`, old `.pt`, `joblib`) are pickles: see `ai-model-supply-chain`.

## Evidence to keep
- Decoded original, the single change, and the resulting error.
- Proof of the missing signature.
- The entry point that carries the value, and whether it works before login.

## When to stop
One platform-specific message from an inert object. Without errors, two attempts are enough; describe the unsigned blob as a lead for source review.

## Common mistakes
- Reading Laravel's `eyJpdiI6` cookie as serialized PHP. It is encrypted JSON.
- Miscounting lengths: in PHP `s:4:"zq81"` the number counts bytes.
- Calling a data change inside an unsigned array (`"admin";b:0`) deserialization. It is an access control flaw, and often the more valuable one: report it as such.
