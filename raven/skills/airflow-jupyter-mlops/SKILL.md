---
name: airflow-jupyter-mlops
description: Load when Airflow, Jupyter, JupyterHub, MLflow, Ray, Superset or a similar data platform answers, to prove missing sign-in from read-only endpoints without running code.
pack: stack
mode: guided
when: tech:apache-airflow, tech:jupyter, path:*/mlflow/*, path:*/hub/login*, path:*/superset/*
cwe: CWE-306, CWE-1188, CWE-200
tools: fingerprint
---
# Airflow, Jupyter and ML Platforms

## Purpose
These tools run code as their normal function. So "no sign-in" already equals code execution on a machine with data credentials, and the skill is to prove that from harmless version, status and listing calls.

## Boundaries
- Do not start a kernel, open a terminal, trigger a DAG, submit a job, or register a model.
- Connection, variable and environment pages hold credentials. Show that the page or route opens; mask the values.
- Notebook contents can be personal research data. File names are enough.

## Workflow
1. Identify the product and ask its quiet endpoints:

| Product | Version or health | Shows missing sign-in |
|---|---|---|
| Airflow 2 | `/api/v1/version`, `/health` | `/api/v1/dags?limit=1`, `/home` without redirect |
| Airflow 3 | `/api/v2/version`, `/api/v2/monitor/health` | `/api/v2/dags?limit=1` |
| Jupyter Server | `/api` | `/api/contents?content=0`, `/api/kernels`, `/lab` |
| JupyterHub | `/hub/api` | `/hub/signup` offers registration |
| MLflow | `/version`, `/health` | `/ajax-api/2.0/mlflow/experiments/search?max_results=1` |
| Ray | `/api/version` | `/api/jobs/` lists jobs, dashboard opens |
| Superset | `/health` | `/api/v1/dashboard/?q=(page_size:1)` as Public role |
| TensorBoard | `/data/environment` | `/data/runs` |
| Kubeflow, Prefect, Dagster | UI bundle | the UI's first list call, limited to one |

2. A version endpoint that answers without a login is normal for several of these. Only the third column makes a finding.
3. Jupyter tokens travel in URLs (`?token=`). Search `list_endpoints(contains="token=")` and archived addresses for the host. An old link is reported unused.
4. Airflow: which role does an anonymous visitor hold? `AUTH_ROLE_PUBLIC` set to Viewer shows DAG code at `/dags/<id>/code`; set to Admin it opens `/connection/list/`. Before 1.10.11 the experimental API accepted everyone by default (CVE-2020-13927).
5. Default signing keys: Airflow before 1.10.14 shipped a fixed `secret_key` (CVE-2020-17526), Superset up to 2.0.1 a fixed `SECRET_KEY` (CVE-2023-27524). Your own pre-login session cookie can be checked offline by the operator against the published default. Do not forge a signed-in cookie for the live system.
6. Older MLflow releases had several artifact path flaws, such as CVE-2023-1177; use the version and `search_trusted`.
7. Behind a proxy, test the path and the API separately: a login page on `/` with an open `/api/` or an open websocket route is common. Gradio and Streamlit demos belong here as well: `/config` and `/_stcore/health` identify them, and their file routes deserve a look with your own uploaded file.

## Evidence to keep
- The anonymous request and the shortened listing: DAG ids, experiment names, job count.
- One sentence on what the platform can execute, with the vendor's documentation as source.
- Ownership of the host, since many such servers are private experiments on cloud addresses.

## When to stop
Right after the listing. Tell the operator at once when a code-running interface is open: others will find it, and hours matter.

## Common mistakes
- Opening `/terminals/1` or a notebook "to confirm": that already creates a process or changes state.
- Reporting public binder or course hubs that are meant for everybody.
- Treating 403 with an XSRF message as sign-in: it may only lack the `_xsrf` cookie.
