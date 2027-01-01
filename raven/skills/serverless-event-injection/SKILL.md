---
name: serverless-event-injection
description: Load when uploads, queue messages, mails or database changes trigger cloud functions, or when you hold handler source. Follows outsider data through event fields that developers wrongly treat as coming from the platform.
pack: cloud-supply
mode: guided
when: has:upload+header:x-amzn-requestid, has:upload+header:x-amz-apigw-id, has:upload+tech:amazon*s3, file:terraform+file:javascript, file:terraform+file:python
cwe: CWE-20, CWE-78, CWE-74
checks: cmdi.echo, ssti.eval, nosqli.error
ops: analyzers.iac_review_file, analyzers.js_endpoints_extract
---
# Serverless Event Injection

## Purpose
In a function, `event` looks like trusted platform data. Parts of it are written by users: object names, metadata, message bodies, mail subjects, file contents. Input checks sit at the web tier, and the asynchronous path goes round them.

## Boundaries
- Failed events are retried and can land in a dead-letter queue that wakes an engineer. One marker per test, and tell the operator the time it was sent.
- Never make a function write to the bucket, table or queue that triggers it. Such a loop runs until someone notices the invoice.
- Function environments contain the role's credentials. Proof of execution is a computed value, never the environment or `/proc`.

## Workflow
1. Map triggers. From source: `aws_lambda_event_source_mapping`, `aws_s3_bucket_notification`, `serverless.yml` events, SAM `Events:`, `functions.cloudEvent`, Azure `function.json` bindings. From outside: features whose result arrives later (thumbnail, virus scan, import report, transcript, mail parser).
2. For every handler, list the fields an outsider writes, using the table.
3. Read or infer the sinks: a shell call for `ffmpeg`, `convert`, `pdftotext` or `unzip` with the file name; a path under `/tmp` built from the key; a query string; an HTML or template report; a log line that a dashboard renders.
4. Test with your own upload. Put one benign marker in the **name**, then separately in the metadata, then in the content, for example a file called `raven$((7*6)).png`. Watch the result page, notification mail or exported report for `42`.
5. Direct HTTP handlers are ordinary web inputs: `active_scan(urls, checks=["cmdi.echo", "ssti.eval", "nosqli.error"])` on their parameters.
6. Trust in the envelope: does the function believe `event.requestContext.authorizer`, a tenant id in the message body, or `source` of an event? If a second way to invoke it exists (function URL, public topic, shared queue), those fields are free to choose.
7. Warm state: module-level variables and `/tmp` survive between invocations of different users. Repeat your own request with two accounts and look for the first account's value.

## Fields a user controls
| Event | Field | Detail |
|---|---|---|
| S3 notification | `object.key` | URL-encoded with `+` for blanks, so code decodes it after any earlier check |
| S3 `head_object` | `x-amz-meta-*`, content type | chosen at upload, signed or not |
| SQS, SNS, Pub/Sub | body, attributes | often JSON inside JSON; the second parse is unchecked |
| Mail receiving (SES) | headers, attachment names | anybody can write a mail |
| DynamoDB stream, Firestore trigger | new values | written by the profile form months ago |
| API mapping template | `$input.params('x')` | placed into JSON without `$util.escapeJavaScript` breaks out |

## Evidence to keep
Upload request with the marker, time, place and time of the evaluated result, and if available the handler line. A delay of minutes is normal; state it.

## When to stop
One evaluated marker. If nothing comes back after two attempts per feature, look for the handler's source or leave it, and do not increase the number of uploads.

## Common mistakes
- Expecting the answer in the upload's response.
- Calling a missing thumbnail an injection: the image parser may simply have failed.
- Forgetting a plain control file with the same size and type.
