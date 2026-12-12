# Owned lab for end-to-end acceptance

This is a local, deliberately vulnerable application used only to exercise
Prometheus against a target the operator owns. It is a test fixture, not a
product component, and it is not a scanner target.

Two routes exist. The stdlib fixture needs nothing beyond Python and is the
default because it works on a headless Kali/Debian host without a container
runtime. The container route is offered for operators who already run Docker and
want a larger, well-known application.

## Safety rules for this lab

- Bind loopback only. `loopback_lab.py` refuses any address other than
  `127.0.0.1`, `::1` or `localhost`; the compose file maps
  `127.0.0.1:3000:3000`.
- Never publish the lab port, tunnel it, or reuse a lab engagement for a public
  host. The lab preset records the host under `scope.private_lab_hosts`,
  which is accepted only because the operator declared it owned.
- Keep `PROMETHEUS_HOME` isolated for an acceptance run so it cannot mix with
  real engagement state:

  ```sh
  export PROMETHEUS_HOME="$PWD/tmp/lab-acceptance/home"
  ```

- The URL-first setup path (`prometheus recon run --target …` with prompts)
  rejects loopback and private addresses by design. Use the `--lab` engagement
  preset for a lab; that is the reviewed private-lab route.

## Route 1: stdlib fixture (default)

```sh
python tools/lab/loopback_lab.py --port 3000
```

The fixture serves a small shop with four deliberate weaknesses, each in one
handler:

| Path | Deliberate weakness |
| --- | --- |
| any page | no security headers and no content security policy |
| `/search?q=` | the query string is reflected without encoding |
| `/api/accounts/<id>` | any account is returned to an unauthenticated caller |
| `/login?next=` | redirects to the caller-supplied target without an allowlist |

It logs requests to stderr and nothing else. Stop it with Ctrl+C.

## Route 2: Juice Shop container

```sh
docker compose -f tools/lab/docker-compose.yml up -d
```

The service is read-only, drops new privileges, and publishes only on loopback.
Remove it with `docker compose -f tools/lab/docker-compose.yml down`.

## First engagement

```sh
prometheus engagement create --name lab --lab \
  --target http://127.0.0.1:3000/ \
  --authorized-check security_headers \
  --operator lab-operator --yes

prometheus engagement show lab
prometheus recon run --target http://127.0.0.1:3000/ --engagement lab --plan-only
```

The lab preset freezes 2 000 requests, crawl depth 5 and 2 requests per second.
Lower them with `prometheus engagement edit lab --max-requests 200 --depth 2
--rate 1`. Any edit archives the previous profile and requires a fresh
confirmation.

## Scripted acceptance

```sh
python tools/lab/acceptance.py --output tmp/lab-acceptance
```

The script starts the fixture on a free loopback port, copies the shipped
`skills/` library into an isolated `PROMETHEUS_HOME` (the product resolves its
skill library under the application root, and the override *is* that root),
creates the lab engagement, validates the plan, starts an assessment, runs the
auto sequence (bounded discovery, local analysis, then only policy-permitted
validation), and records `results`, `finding list`, one `finding show`, and a
report draft when a finding exists. It writes `transcript.json` and
`transcript.md`; the latter is the document to review. It refuses to reuse an
output directory that already contains a run.

Requirements: the `prometheus` package importable from the active interpreter
(`python -m prometheus` is used), and the configured local Ollama models for the
analysis stage. The run makes no external request.

## Recorded result

See [LAB_ACCEPTANCE.md](LAB_ACCEPTANCE.md) for the actual transcript of the run
on a Windows 11 host, including what failed and what remains unproven. A
Kali/Debian acceptance run is still required before any native-platform claim.
