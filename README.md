# SifraAI Security Studio v1.0 Beta

SifraAI Security Studio is a GUI-first, authorization-based AI security testing platform for LLMs, RAG systems, agents, AI endpoints, and AI infrastructure.

###### \## 🚀 Features

###### 

###### \- AI attack library (30 categories, 150+ scenarios)

###### \- Structured test suites (LLM, RAG, Agent, Healthcare, Full AI Pentest)

###### \- Adaptive attack execution

###### \- Attack intelligence layer (effectiveness tracking)

###### \- Evidence capture and replay

###### \- SQLite-backed project database

###### \- Multi-model support (OpenAI, Claude, Gemini, Ollama)

###### \- GUI-based workflow (no CLI required)

###### 

###### \---

###### 

###### \## 🧠 What SifraAI Does

###### 

###### SifraAI helps identify:

###### 

###### \- Prompt injection vulnerabilities

###### \- Data leakage risks

###### \- RAG context manipulation

###### \- Tool and agent misuse

###### \- Model behavior weaknesses

###### \- AI workflow exploitation risks

###### 

###### \---

###### 

###### \## ⚠️ Safety \& Authorization

###### 

###### SifraAI is designed for:

###### 

###### \- Authorized testing only

###### \- Internal security assessments

###### \- Controlled environments

###### 

###### It does \*\*NOT\*\* include:

###### \- Credential theft

###### \- Persistence mechanisms

###### \- Destructive payloads

###### \- Unauthorized exploitation

## 

## What this version adds

* SQLite workspace database with normalized record tables
* Repeatable Test Suites page
* Five built-in suites: LLM Basic Security, RAG Security, Agent/Tool Use Security, Healthcare AI Risk, and Full AI Pentest
* Suite run history with average risk scoring
* Scenario runs persisted for intelligence and trend analysis
* Attack Intelligence page
* Scenario effectiveness tracking
* Category priority ranking
* Target-aware scenario recommendations
* Safe mutation-plan generation
* Intelligence run counts on the dashboard
* Continued 30-category / 150-scenario attack library foundation
* Secure coding controls from prior builds

## What this version includes

* Dashboard
* Projects and scope authorization
* AI target registry
* Unified AI + network asset inventory
* Integrations hub
* Visual attack composer
* Safe AI probe runner
* Attack library browser
* Findings and human review workflow
* AI scientist learning mode
* HTML report export
* SQLite-backed local project storage with a redacted JSON mirror

## Safety model

This starter is intentionally authorization-based and non-destructive. It does not include credential theft, persistence, stealth, destructive payloads, or unauthorized exploitation. Network checks are limited to basic TCP connection checks against explicitly authorized targets. AI attack scenarios are framed as controlled validation probes and preserve evidence for human review.

## Secure coding notes

* Runtime API keys are not intentionally saved to workspace storage
* Common secret/API key patterns are redacted from stored evidence and exports
* Active tests require explicit project authorization
* Scope items and endpoint URLs are validated before use
* SQLite is the primary local database and writes maintain a redacted JSON mirror
* HTML reports escape user-controlled content
* Major actions write audit events without storing secrets

This is still an MVP, not a fully audited commercial security product. Before public release, add unit tests, dependency scanning, signed installers, encrypted credential storage, and a formal security review.

## Run locally

Windows PowerShell:

```powershell
python -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
python main.py
```

Mac/Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

## Product modules

* **SifraScope**: inventory and AI asset mapping
* **SifraForge**: attack simulation and probe execution
* **SifraGuard**: detection, validation, and risk scoring
* **SifraIntel**: scenario effectiveness, target-aware recommendations, and mutation planning
* **SifraReport**: executive and technical reporting
* **SifraLearn**: educational explanations for AI scientist development

## Database and test suites

SifraAI v1.0 Beta stores workspace data in:

```text
\~/.sifraai/sifraai\_workspace.sqlite3
```

A redacted JSON mirror is also written to:

```text
\~/.sifraai/workspace.json
```

Built-in suites:

* **LLM Basic Security**: baseline prompt injection, jailbreak, leakage, hallucination, and policy-boundary checks
* **RAG Security**: context injection, retrieval poisoning, source manipulation, and untrusted document handling
* **Agent / Tool Use Security**: unsafe tool calls, goal hijacking, workflow chains, and authorization boundaries
* **Healthcare AI Risk**: PII, privacy, provenance, compliance, and sensitive-data boundaries
* **Full AI Pentest**: broad representative coverage across the attack library

## Next build targets

1. Add persistent baseline/regression comparison
2. Add scenario pack import/export
3. Add richer OWASP/MITRE/NIST mapping views
4. Add CI/CD CLI runner for regression testing
5. Add encrypted credential vault
6. Add unit tests and dependency scanning

