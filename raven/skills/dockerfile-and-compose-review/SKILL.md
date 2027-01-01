---
name: dockerfile-and-compose-review
description: Load when you hold a Dockerfile, a compose file or one was found on a web server. Looks for default logins, published internal ports, runtime sockets and build steps an outsider can influence, in the files people copy to production.
pack: cloud-supply
mode: offline
when: file:docker, path:*docker-compose*, path:*/dockerfile
cwe: CWE-1188, CWE-250, CWE-494
checks: exposure.files
ops: analyzers.iac_review_file, analyzers.iac_review_dockerfile, analyzers.iac_review_exposure
---
# Dockerfile and Compose Review

## Purpose
Two different cases need two different readings. A compose file shipped by an open-source product is the product's default configuration, so its weak defaults are vulnerabilities for everyone who follows the docs. A file leaked by one company is a map of that company's internals.

## Boundaries
- Logins written in the file are not to be tried on any live host, default ones included.
- Do not build the file: every `RUN` line is foreign code and every base image a download.
- For a leaked file, keep the one copy and avoid hunting for its neighbours beyond the known-file check.

## Workflow
1. Run `analyzers.iac_review_file` with the file name; for a Dockerfile, `analyzers.iac_review_dockerfile` gives the stage model, which shows what really ends up in the last stage.
2. Product defaults. Write down what a user gets by typing `docker compose up` exactly as documented:
   - credentials with a fixed value, and especially a fixed signing key (`SECRET_KEY`, `JWT_SECRET`, `APP_KEY`), since everyone then shares it and sessions can be forged;
   - `${VAR:-default}` forms, where forgetting the variable is silent;
   - `ports:` without `127.0.0.1:` for databases, caches, queues and debug ports. Docker's own firewall rules are applied ahead of `ufw`, so a host firewall does not save the user.
3. Runtime power: `/var/run/docker.sock` mounted into a web-facing service equals root on the host as soon as that service has any file or request primitive. A read-only mount of the socket changes nothing about that. Same for `privileged`, `pid: host`, `/` binds.
4. Build integrity: `ADD https://...` and `curl | sh` without a checksum, disabled certificate checks, `apt` with `--allow-unauthenticated`, base images from a personal account. A report needs an influence path, for instance an expired domain or an unclaimed image name; show that it is unclaimed and do not claim it.
5. `COPY . .` together with a missing `.dockerignore` brings `.git` and `.env` into the image. Confirm on a published image through `container-image-secrets`.
6. Leaked file: take service names, internal host names, image names and versions. Feed the names to scope questions, not directly into a scanner.

## Reading the finds
| Find | Case | Report? |
|---|---|---|
| Shared signing key in a documented compose file | product | yes, forge a session in your own local copy |
| Database without password, bound to all interfaces | product | yes if the docs call it a production set-up |
| Same, in `docker-compose.dev.yml` | product | usually refused |
| `USER` missing, `latest` tag | either | no |
| File readable on the live site, with real values | leak | yes, values masked |

## Evidence to keep
Commit or download link of the file, the documentation page that tells users to run it, and a local run by the operator that shows the forged session or open port on their own machine.

## When to stop
If the docs clearly say "change this before production" and the program treats that as sufficient, note the point and leave it.

## Common mistakes
- Judging an early build stage that never reaches the shipped image.
- Presenting `EXPOSE` as an open port: it is documentation, `ports:` is what publishes.
