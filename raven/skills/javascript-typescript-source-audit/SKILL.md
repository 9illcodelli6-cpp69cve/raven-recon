---
name: javascript-typescript-source-audit
description: Load when reviewing Node.js, Deno, Bun or TypeScript server code and shared packages. Focuses on object-shaped input, prototype chains, async mistakes and types that vanish at runtime.
pack: code-report
mode: offline
when: file:javascript, file:typescript
cwe: CWE-1321, CWE-943, CWE-20, CWE-78
tools: routes, code, patchdiff
---
# JavaScript and TypeScript Source Audit

## Purpose
Find server-side bugs that come from the language: input that arrives as an object, inheritance through `__proto__`, promises nobody awaited, and TypeScript annotations that promise checks which never happen.

## Boundaries
- No `npm install`, no lifecycle scripts, no `npx`. Copy single functions into a file and run them with `node` in the sandbox.
- For live proof of prototype pollution the operator needs the state-changing permission, since the process stays polluted for everybody; prefer a lab.

## Workflow
1. Read `package.json` for `type`, framework, `scripts.start`, then find the real server entry and the order of `app.use` calls.
   For Express, Koa, Fastify, Nest and Next.js, `raven-active routes ./src` prints the mounted paths with their middleware. `raven-active code --path ./src` traces request data, and browser sources such as `location.hash`, to the sinks of point 4 (tRPC and React included). An empty result is no proof: EJS templates, stored values and generated code are not read.
2. Treat `req.body as CreateUserDto`, `: string` and generics as comments. Runtime checks are zod, joi, ajv, class-validator with a `ValidationPipe`. Look for `.passthrough()`, `additionalProperties` not set to false, and `whitelist` not enabled.
3. Ask for each string parameter what happens with an object or array. Express with the extended query parser turns `?u[$ne]=x` into an object; Mongo filters, `mysql` placeholders given objects, and `.includes()` checks then behave differently.
4. Sinks to search:
   - `child_process.exec`, `execSync`, or `spawn` with `shell: true`; also `execFile("git", [userValue])` where a leading `--` becomes an option
   - `eval`, `new Function`, `vm.runInNewContext` (Node's `vm` is not a security boundary), `vm2`
   - `require(variable)`, `import(variable)`, template `compile` from stored text
   - `sequelize.literal`, `knex.raw`, `$queryRawUnsafe`, TypeORM `where("name = '" + n + "'")`
   - `path.join(base, name)` without a later prefix check; `res.sendFile` without `root`
   - `fetch`, `axios`, `got` with a user URL, plus redirect settings
   - recursive `merge`, `set(obj, path, value)`, `Object.assign` in loops over keys
5. Prototype lookups as logic bugs: `roles[name]` or `handlers[action]` with `constructor`, `__proto__` or `toString`. Expect `Object.hasOwn`, `Map` or a null-prototype object.
6. Async defects with security value: a guard that is `async` but called without `await` always looks truthy; `forEach(async ...)` lets the response leave before the check; check-then-write around an `await` is a race window.
7. Regexes: `/g` with `.test()` keeps `lastIndex` between calls, so every second call may pass; missing `^$`; an unescaped dot in host lists.
8. Packages in a monorepo: a helper safe in the browser bundle may run on the server with request data.

## Evidence to keep
- Parser and validator configuration lines, because they decide whether objects can arrive.
- Node version, harness file and output for merge, regex and async claims.

## When to stop
- All mounted routers are covered and each raw-query or exec wrapper has its callers classified.
- Regex slowness alone: note it, do not load-test, and check if the program excludes it.

## Common mistakes
- Reporting pollution in a merge that only sees server config.
- Trusting `typeof x === "object"` although `null` and arrays pass it.
- Reading `.ts` while production runs an older `dist/`.
- Assuming parameterised drivers cover identifiers such as column names and sort order.
