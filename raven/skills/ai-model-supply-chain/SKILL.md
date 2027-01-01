---
name: ai-model-supply-chain
description: Load when you hold source, notebooks or images that load models, tokenizers, datasets or agent plugins. Finds loading paths that execute code, unpinned hub references and write access to the artefacts that production trusts.
pack: ai-llm
mode: offline
when: file:python+has:llm, file:python+tech:*torch*, file:python+tech:*transformers*, file:python+tech:*keras*, file:docker+has:llm
cwe: CWE-502, CWE-829, CWE-494
ops: analyzers.dependency_manifest_analyze
---
# Model Supply Chain Review

## Purpose
A model file can be a program. Find every place where the code loads one, decide who is able to replace it, and separate a real path to production from a dangerous-looking function in a demo notebook.

## Boundaries
- This is reading. Do not upload models, register free names on a hub, or publish packages to prove a takeover; a screenshot of the unclaimed name is proof.
- Test artefacts stay in the offline sandbox and only set a marker, for example by creating `/work/rvn-loaded`.
- Never load an unknown model to "see what happens". Inspect it with `pickletools`, which parses without executing.

## Workflow
1. Search the tree with `run_command`:
```
grep -rnE "torch\.load|pickle\.loads?|joblib\.load|dill|cloudpickle|np\.load\(.*allow_pickle|load_model\(|from_pretrained\(|hf_hub_download|snapshot_download|load_dataset\(|trust_remote_code|safe_mode|torch\.hub\.load|mlflow\..*load_model" /work --include=*.py --include=*.ipynb
```
2. Classify each hit with the table below, then trace the *path* or *name* argument back to its origin: constant, configuration, database field, request parameter, user upload.
3. A name that a user supplies ("bring your own model", fine-tune import, adapter upload) combined with an executing format is the top candidate. Confirm in the sandbox with a harmless file and the library version from the lock file.
4. Check pinning. `from_pretrained("org/name")` without `revision=<commit hash>` follows whatever the owner pushes next. Worse is an organisation name that was renamed or removed, as somebody else may claim it.
5. Who can write? Look in CI, Terraform and Dockerfiles for the bucket, registry or volume that holds weights. A training job with pull-request input and write access to the production bucket is a full chain.
6. Files beside the weights: custom `modeling_*.py`, tokenizer code, `requirements.txt` in the model folder, GGUF metadata with a Jinja chat template. The last one led to code execution in llama-cpp-python 0.2.30 to 0.2.71 (CVE-2024-34359).
7. Run `analyzers.dependency_manifest_analyze` on the manifests and check AI libraries in `search_trusted`. Agent plugins and MCP servers started with `npx -y name` or `uvx name` are unpinned dependencies as well.

## Loader table
| Loader | Executes code | Detail |
|---|---|---|
| `pickle`, `joblib`, `dill` | yes | always |
| `torch.load` | depends | `weights_only=True` is the default from 2.6; versions before 2.6.0 are affected by CVE-2025-32434 even with it |
| `trust_remote_code=True` | yes | runs Python from the model repository |
| Keras `load_model` | depends | Lambda layers; `safe_mode=False` allows them, and Keras 3.0.0 to 3.11.2 ignored the setting for `.h5` files (CVE-2025-9905) |
| `numpy.load` | only with `allow_pickle=True` | |
| safetensors | no | the safe choice, if nothing falls back to `.bin` |

A pickle scanner in the pipeline is a filter with known gaps, not a boundary.

## Evidence to keep
- File and line of the loader, the origin of the name, the locked version, and who may write to the source.
- The sandbox log with the marker file, and the harmless artefact.

## When to stop
Stop when the chain from a less trusted writer to a loading process is shown or ruled out. Without that writer it is a hardening suggestion.

## Common mistakes
- Reporting `torch.load` on a file baked into the same image.
- Ignoring a silent fallback from safetensors to pickle when the first file is missing.
