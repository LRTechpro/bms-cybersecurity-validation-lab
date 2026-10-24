# BMS Cybersecurity Validation Engineering Lab

A containerized validation platform that turns battery management system
cybersecurity risks into **54 automated tests**, **tamper-evident evidence**,
and a **closed-loop finding → remediation → retest workflow**.

Simulation-only. Synthetic data. Pure Python engine, Flask dashboard, Docker
and Kubernetes delivery.

![Campaign dashboard](screenshots/01-campaign-dashboard.png)

---

## Running in Docker Desktop

These screenshots capture the BMS lab running locally on October 24, 2026.

### Running container and port mapping

Docker Desktop shows `bms-validation-dashboard` running from
`bms-validation-lab:1.0`, with host port `8085` mapped to container port `8080`.

![BMS container running in Docker Desktop with port mapping 8085 to 8080](screenshots/06-docker-desktop-running.png)

### Container logs and health checks

The container detail view shows Gunicorn listening on port `8080`, successful
`GET /api/health` responses with HTTP `200`, and successful dashboard and
evidence API requests.

![Running BMS container logs showing successful health checks and dashboard requests](screenshots/07-container-logs-health-check.png)

### Live dashboard served by the container

The browser at `http://localhost:8085` shows 54 of 54 cases completed, 54
expected outcomes matched, zero unexpected outcomes, and a verified evidence
chain. The one isolated error case is a deliberate crash test; the finding
workflow shows zero open findings and one closed finding.

![Live BMS dashboard at localhost port 8085 with campaign results and verified evidence chain](screenshots/08-live-bms-dashboard.png)

---

## The problem this solves

A modern electric vehicle's battery management system (BMS) decides when to
charge, when to stop, and when a battery has become unsafe. It is a computer,
it is networked, and it can be attacked. Regulators have noticed: UN R155 and
ISO/SAE 21434 now require manufacturers to show that vehicle cybersecurity was
engineered deliberately and verified with evidence.

That creates a problem that is as much about paperwork as about code. An
engineer can say "we tested the firmware signature check," but an auditor asks
harder questions:

- Which documented **risk** did that test address?
- Which **security requirement** did it verify?
- Where is the **evidence** that it ran, and what did it produce?
- When a test failed, what was **fixed**, and what **proved** the fix worked?
- How do I know this evidence was not **edited afterwards**?

Most test tooling answers the first question and leaves the rest to
spreadsheets. **This project answers all five, automatically.**

## What the application does

It runs a campaign of 54 security tests against a simulated BMS and produces a
complete, verifiable evidence package.

| It does this | So that |
|---|---|
| Executes 54 traceable test cases | Every documented risk has a test that exercises it |
| Links each test to a TARA ID, requirement ID, and architecture controls | An auditor can trace a result back to the risk it defends against |
| Writes a **hash-chained** evidence record per test | Editing, deleting, or reordering a result is detectable |
| Opens a **finding** when a test fails | Failures become tracked work, not a line in a log |
| Keeps that finding open until a linked **retest passes** | A fix is not "done" until something proves it |
| Isolates a deliberately crashing test case | One broken test cannot take down the campaign |
| Checkpoints progress | An interrupted campaign resumes instead of restarting |
| Serves all of it through a dashboard and JSON API | Engineers and non-specialists can both read the result |

### The property that matters most

Each evidence record stores the SHA-256 hash of the record before it. Change
one character in any result and every later hash stops matching, so the
dashboard refuses to display the evidence as trustworthy.

This is the difference between a test report and **evidence**. A test report
says a test passed. Evidence makes it possible to prove nobody quietly deleted
the tests that didn't.

---

## Architecture

```text
      TARA / cybersecurity goals / requirements / architecture controls
                                   |
                                   v
                      Risk-driven campaign builder (54 cases)
                                   |
              +--------------------+--------------------+
              |                    |                    |
              v                    v                    v
        Sensor trust          Commands            Software / OT trust
        range / rate          state machine       config / firmware / network
        cross-signal          authorization       Ed25519 / SHA-256 / roles
        replay / source       freshness           zones / ranges / recovery
              |                    |                    |
              +--------------------+--------------------+
                                   |
                                   v
                      PASS / FAIL / ERROR decision
                                   |
              +--------------------+--------------------+
              |                                         |
              v                                         v
     Mode-aware safe state                      Security events
     and controlled recovery                    and anomaly correlation
              |                                         |
              +--------------------+--------------------+
                                   |
                                   v
                    Hash-chained evidence records
                                   |
                                   v
        Finding -> remediation -> passing retest -> closure
                                   |
                                   v
              JSON evidence + Markdown report + campaign digest
                                   |
                                   v
                Flask dashboard + JSON API  (this layer is new)
                                   |
                        Docker  /  Docker Compose  /  Kubernetes
```

### Layering

The validation engine has **no dependency on the web layer**. The dashboard is
a reader of evidence files, plus one constrained action that shells out to the
same CLI entry point a human would use. The campaign can still be run entirely
from the command line, exactly as before the dashboard existed.

| Component | Responsibility |
|---|---|
| Domain models | Immutable readings, frames, commands, configurations, firmware packages, requests, events |
| Specialized validators | One security concern per class, each producing specific reasons |
| Trusted-state boundary | Prevent unvalidated data from becoming trusted state |
| Campaign builder | Dependency injection, ordered execution, interruption, resume, exception isolation |
| Safe-state controller | Deterministic actions selected by failure class and operating mode |
| Evidence store | Complete records with SHA-256 hash chaining and a campaign digest |
| Finding workflow | Deduplicate root causes; require a passing retest before closure |
| `web/evidence_service.py` | Read evidence, compute summaries, run the campaign safely |
| `web/app.py` | Flask routes, JSON API, security headers |

> **Design rationale.** I built this as layers instead of one large script.
> Immutable domain objects carry the exact input. Specialized validators
> evaluate one security responsibility at a time. The control decision stays
> separate from execution, so a validator cannot directly change trusted BMS
> state or execute a command. A campaign runner injects the test cases,
> isolates exceptions, checkpoints progress, and creates traceable evidence.
> Failures produce structured security events, mode-aware safe-state actions,
> and findings. A finding remains open after remediation and closes only when
> a new linked retest passes. This structure lets me add another threat or
> validator without rewriting the framework.

---

## Cybersecurity capabilities

The 54 cases cover eleven categories, every one traced to a TARA entry:

| Category | Cases | What it exercises |
|---|---|---|
| Sensor security | 6 | Range, rate-of-change, cross-signal plausibility, spoofed SOC |
| Communication security | 8 | Replay, sequence rollback, counter jump, freshness, source trust |
| Frame security | 5 | CAN/CAN-FD decoding, payload length, identifier, CRC/MAC metadata |
| Availability | 4 | Missing periodic messages, flooding, rate limiting, latency |
| Command security | 6 | Authorization, state machine order, precharge, replay, safe state |
| Diagnostic security | 6 | Session control, seed/key unlock, lockout, transfer ordering |
| Configuration security | 5 | Capacity, cell count, sensor scaling, authorized upgrade audit |
| Firmware security | 5 | Ed25519 signature, SHA-256 integrity, rollback, interrupted install |
| OT network security | 4 | Modbus identity, role, zone, function and range policy |
| Safe state | 4 | Mode-aware safe actions, recovery, stale estimates, error isolation |
| Remediation retest | 1 | Proves the fix for the one designed failure |

### Two cases are deliberately not PASS

This is intentional design, not a defect, and the dashboard labels both:

- **SENS-006** is designed to **FAIL**. It demonstrates a vulnerable baseline
  where a spoofed state-of-charge reaches trusted state because the input
  gate is bypassed. It opens finding **FND-001**, which is then closed by
  **RETEST-SENS-006**. This is the full defect lifecycle, demonstrated
  end-to-end rather than described.
- **SAFE-004** is designed to raise an **ERROR**. A test executor throws an
  unhandled exception on purpose, proving the campaign isolates a broken test
  instead of aborting the remaining 50 cases.

A campaign where all 54 "passed" would prove far less.

## Cryptographic controls

| Control | Implementation | What it guarantees |
|---|---|---|
| **Ed25519 signature verification** | `crypto_provider.py`, `firmware_validator.py` | A firmware image was signed by a trusted key |
| **SHA-256 image integrity** | `crypto_provider.py`, `firmware_manifest.py` | The image was not altered in transit; one changed bit is detected |
| **Anti-rollback** | `update_manager.py`, `secure_boot.py` | A correctly signed but older image is refused, blocking downgrade attacks |
| **Hash-chained evidence** | `evidence_report.py` | Test results cannot be edited, removed, or reordered undetected |

Notes on cryptographic handling:

- Ed25519 verifies signatures over the exact stored manifest bytes.
- SHA-256 verifies the firmware image digest carried in the manifest.
- Disposable private signing keys are generated **only in tests** and are never
  stored in runtime modules or container images.
- Application CRC is treated as error detection, **not** cryptographic
  authentication.
- The primitives come from the `cryptography` library. Nothing here
  reimplements a cryptographic algorithm.

---

## Dashboard

![Evidence and traceability](screenshots/02-evidence-traceability.png)

The dashboard reads the **real evidence files**. No statistic on the page is
invented, and no number is computed in the browser — if the engine reports 54
completed cases, the dashboard shows 54 because it counted the records.

**Campaign state**
- Campaign ID, code version, environment, and full campaign digest
- Evidence-chain verification status, shown as a word, not just a colour
- Cases completed out of 54, expected matches, unexpected results, isolated errors
- Open and closed findings

**Evidence exploration**
- Results grouped by security category with per-status breakdowns
- Full evidence table: test ID, category, scenario, TARA ID, requirement ID,
  architecture controls, expected result, actual result
- Search across every field, plus category and status filters
- Rows whose non-PASS result was intended are labelled **by design**

**Finding lifecycle**
- Detected-by test and its evidence hash
- Requirement and root cause
- Retest that closed it and that retest's evidence hash

**Actions**
- Run or resume the simulated campaign
- Download the complete JSON evidence report

**Accessibility and reach**
- Keyboard navigable with visible focus states throughout
- Live regions announce campaign progress and filter results
- Status is never conveyed by colour alone
- Responsive from 1600px down to 390px; respects `prefers-reduced-motion`
- A print stylesheet produces a clean evidence handout

![Cryptographic controls](screenshots/03-cryptographic-controls.png)

---

## Docker architecture

| Decision | Why |
|---|---|
| Two-stage build | Compilers stay in the builder stage and never reach the runtime image |
| Non-root user (UID 10001) | A container process that escapes its namespace as root is root on the host |
| No `curl` in the image | The health check uses the Python interpreter already present — one less package to patch, and one less tool for an attacker who gets a shell |
| Read-only root filesystem | A compromised process cannot modify the application code it is running |
| All Linux capabilities dropped | A web app on an unprivileged port needs none of them |
| `no-new-privileges` | Blocks privilege escalation through setuid binaries |
| Secrets excluded in `.dockerignore` | A key copied into an image is published to everyone who can pull it; deleting it in a later layer does **not** remove it from the earlier one |
| Named volume for evidence | Evidence survives container replacement |
| Gunicorn, not the Flask dev server | The Flask server is a development tool and is not a production server |
| `HEALTHCHECK` | Docker flags or restarts a container that stops answering |

## Kubernetes architecture

Manifests in [`k8s/`](k8s/) with full instructions in
[`k8s/README.md`](k8s/README.md):

| File | Object | Purpose |
|---|---|---|
| `00-namespace.yaml` | Namespace | Isolation; enforces the `restricted` Pod Security Standard |
| `01-pvc.yaml` | PersistentVolumeClaim | Durable evidence storage |
| `02-deployment.yaml` | Deployment | Dashboard with startup/readiness/liveness probes, resource limits, hardened security context |
| `03-service.yaml` | Service (NodePort) | Exposes the dashboard on `localhost:30085` |
| `04-campaign-job.yaml` | Job | Runs the campaign to completion, then stops |

A **Job** rather than a Deployment for the campaign, because a campaign is a
task that finishes; a Deployment would restart it forever.

**Stated limitations** (expanded in `k8s/README.md`): single replica, because
the evidence PVC is `ReadWriteOnce` and concurrent writers would corrupt the
hash chain; NodePort rather than Ingress + TLS, because a default Docker
Desktop cluster has no ingress controller; `imagePullPolicy: Never`, because
the image is built locally. These are limits of what can be honestly
demonstrated on a laptop, and they are written down rather than glossed over.

---

## Quick start

### Local

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m bms_security_lab.main --code-version local-build
python -m bms_security_lab.web.app
# open http://127.0.0.1:8080
```

### Docker

```powershell
docker build -t bms-validation-lab:1.0 .
docker run --rm -p 8085:8080 -v bms_evidence:/evidence bms-validation-lab:1.0
# open http://localhost:8085
```

### Docker Compose

```powershell
docker compose up --build
# open http://localhost:8085
docker compose ps          # health status
docker compose down        # stop, keep evidence
docker compose down -v     # stop and delete the evidence volume
```

### Kubernetes (Docker Desktop)

```powershell
docker build -t bms-validation-lab:1.0 .
kubectl apply -f k8s/00-namespace.yaml
kubectl apply -f k8s/01-pvc.yaml
kubectl apply -f k8s/02-deployment.yaml
kubectl apply -f k8s/03-service.yaml
kubectl wait --for=condition=available --timeout=120s deployment/bms-dashboard -n bms-lab
Start-Process "http://localhost:30085"

# Run the campaign as a Kubernetes Job
kubectl apply -f k8s/04-campaign-job.yaml
kubectl logs job/bms-campaign -n bms-lab
```

---

## Command reference

### Tests

```powershell
python -m pytest -q                                  # full suite
python -m pytest bms_security_lab/test_web_api.py -v # API and evidence tests
python -m pytest -k "chain or tamper" -v             # integrity tests only
```

### Campaign

```powershell
# Full campaign to the gitignored runs directory
python -m bms_security_lab.main --code-version local-build

# Demonstrate interruption: execute only 20 new cases
python -m bms_security_lab.main --max-cases 20 --code-version local-build

# Resume the remaining cases in the same directory
python -m bms_security_lab.main --code-version local-build
```

The checkpoint is bound to the campaign definition **and** the code version. A
changed code version marks prior progress stale and forces re-execution rather
than silently reusing obsolete results.

### Reproducing the released capstone evidence

`bms_security_lab/evidence/capstone/` is the preserved v1.0.0 reference record.
To re-verify it in place:

```powershell
python -m bms_security_lab.main --output-dir bms_security_lab/evidence/capstone --code-version f547b6e
```

The run resumes the recorded chain, re-executes nothing, and reports the same
campaign digest. A different code version archives the prior chain to
`evidence.stale.jsonl` rather than modifying the released evidence. The
dashboard's run endpoint additionally **refuses** to write to this directory.

### API

| Method | Endpoint | Returns |
|---|---|---|
| GET | `/api/health` | Liveness, evidence state, whether a campaign is running |
| GET | `/api/summary` | Campaign KPIs, categories, findings, crypto controls |
| GET | `/api/evidence` | Everything in `/api/summary` plus all 54 records |
| GET | `/api/evidence/download` | `campaign_evidence.json` as a file download |
| POST | `/api/run` | Runs or resumes the local simulated campaign |

```powershell
curl http://localhost:8085/api/health
curl http://localhost:8085/api/summary
curl -X POST http://localhost:8085/api/run
```

`POST /api/run` takes **no parameters**. The campaign it runs is fixed in code,
so no HTTP request can influence what is executed. Concurrent runs are refused
with HTTP 409 rather than being allowed to interleave and corrupt the evidence
chain.

---

## Evidence outputs

A campaign writes four files to its output directory:

| File | Contents |
|---|---|
| `evidence.jsonl` | One hash-chained record per test case — the authoritative chain |
| `campaign_evidence.json` | All records plus the campaign digest |
| `campaign_report.md` | Human-readable summary, findings, residual-risk decision |
| `checkpoint.json` | Resume state bound to the campaign signature (gitignored) |

Each record carries: campaign ID, test ID, TARA ID, cybersecurity goal,
requirement ID, architecture controls, input data, preconditions, expected and
observed results, status, reasons, environment, code version, the previous
record's hash, and its own hash.

```powershell
# Independently verify the chain
python -c "from bms_security_lab.evidence_report import EvidenceStore; s=EvidenceStore('bms_security_lab/evidence/runs/evidence.jsonl'); print('records:', len(s.records)); print('verified:', s.verify_chain()); print('digest:', s.campaign_digest())"
```

---

## Testing

**166 automated tests**: 136 covering the validation engine, 30 covering the
web layer and evidence integrity.

The integrity tests are the ones worth reading. They do not check that the
code runs — they check that **tampering is caught**:

- `test_tampered_record_breaks_the_chain` rewrites a FAIL to PASS, exactly as
  someone hiding a failed security test would, and asserts the load is rejected
- `test_truncated_chain_is_detected` deletes a record from the middle
- `test_corrupt_evidence_returns_409` confirms the API surfaces it clearly
- `test_summary_matches_engine_output` asserts every dashboard KPI equals the
  engine's own result, so the dashboard cannot drift from reality
- `test_second_concurrent_run_is_refused` and
  `test_file_lock_is_exclusive_across_instances` prove two campaigns cannot
  run at once and corrupt the chain

```powershell
python -m pytest -q
# 166 passed
```

CI runs the suite, executes a full 54-case campaign, verifies the hash chain,
builds the container image, asserts it runs as UID 10001, waits for the
`HEALTHCHECK` to report healthy, and runs a campaign inside the container.

---

## Security and data-handling boundaries

**What this project is:** a simulation-only engineering portfolio project
demonstrating BMS TARA, cybersecurity architecture, security requirements,
validation design, evidence generation, and container delivery.

**What it is not, and does not claim to be:**

- Not a production BMS, and not production-ready software
- Not a certified compliance tool. It is informed by UN R155 and ISO/SAE 21434
  concepts; it does not certify anything against them
- Not connected to any vehicle, battery, energized system, or BESS site
- Not authorized for use against live hardware or third-party devices

**Data handling:**

- **All data is synthetic**, generated by the simulation itself
- No OEM, employer, customer, vehicle, VIN, or proprietary information
- No real credentials, seed/key material, production firmware, or certificates
- Signing keys exist only inside test fixtures, are disposable, and never
  touch runtime modules or container images
- `.gitignore` and `.dockerignore` both exclude `*.pem`, `*.key`, and
  `private_keys/` so key material cannot be committed or built into an image

---

## Project structure

```text
bms_security_lab/
├── docs/                     TARA register, requirements, controls, traceability
├── evidence/capstone/        Released v1.0.0 evidence record (read-only)
├── web/                      Dashboard and API (new)
│   ├── app.py                Flask routes, JSON API, security headers
│   ├── evidence_service.py   Evidence loading, summaries, run lock
│   ├── templates/index.html  Dashboard shell
│   └── static/               Stylesheet and dashboard script
├── campaign_builder.py       54-case campaign, resume, exception isolation
├── evidence_report.py        Hash-chained evidence store and reports
├── finding.py                Finding registry and severity
├── remediation.py            Remediation and retest closure workflow
├── crypto_provider.py        Ed25519 and SHA-256 boundary
├── ... validators and models
└── test_*.py                 166 tests
k8s/                          Kubernetes manifests and deployment guide
screenshots/                  Dashboard screenshots
Dockerfile                    Hardened two-stage build
docker-compose.yml            One-command local deployment
USER_TESTING.md               Usability test checklist
```

---

## Author

**Harold L. R. Watkins**
Automotive cybersecurity and vehicle software engineering
GitHub: [LRTechpro](https://github.com/LRTechpro)

## License

Released under the MIT License. See [LICENSE](LICENSE).

The license covers the source code. It is not a warranty of fitness for any
safety-related or production purpose; see the boundaries section above.
