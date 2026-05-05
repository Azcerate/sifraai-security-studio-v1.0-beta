\# SifraAI Security Studio – How to Use



\## 1. Setup

\## 2. Creating a Project

\## 3. Adding AI Targets

\## 4. Running Test Suites

\## 5. Reviewing Findings

\## 6. Exporting Reports





Good call—this is what makes your project look legit.



I’m going to give you \*\*production-level docs\*\* you can drop directly into your project.



\---



\# 📄 1. README.md



Copy this into your root `README.md`:



````markdown

\# SifraAI Security Studio



SifraAI Security Studio is a GUI-first, authorization-based AI security testing platform designed to assess Large Language Models (LLMs), RAG systems, AI agents, and AI-driven applications across the full lifecycle.



\---



\## 🚀 Features



\- AI attack library (30 categories, 150+ scenarios)

\- Structured test suites (LLM, RAG, Agent, Healthcare, Full AI Pentest)

\- Adaptive attack execution

\- Attack intelligence layer (effectiveness tracking)

\- Evidence capture and replay

\- SQLite-backed project database

\- Multi-model support (OpenAI, Claude, Gemini, Ollama)

\- GUI-based workflow (no CLI required)



\---



\## 🧠 What SifraAI Does



SifraAI helps identify:



\- Prompt injection vulnerabilities

\- Data leakage risks

\- RAG context manipulation

\- Tool and agent misuse

\- Model behavior weaknesses

\- AI workflow exploitation risks



\---



\## ⚠️ Safety \& Authorization



SifraAI is designed for:



\- Authorized testing only

\- Internal security assessments

\- Controlled environments



It does \*\*NOT\*\* include:

\- Credential theft

\- Persistence mechanisms

\- Destructive payloads

\- Unauthorized exploitation



\---



\## 🛠 Installation



\### Windows



```powershell

python -m venv .venv

.\\.venv\\Scripts\\Activate.ps1

pip install -r requirements.txt

python main.py

````



\### Mac/Linux



```bash

python3 -m venv .venv

source .venv/bin/activate

pip install -r requirements.txt

python main.py

```



\---



\## 📊 Modules



\* \*\*SifraScope\*\* → Asset discovery \& mapping

\* \*\*SifraForge\*\* → Attack simulation engine

\* \*\*SifraGuard\*\* → Detection \& scoring

\* \*\*SifraReport\*\* → Reporting \& exports

\* \*\*SifraLearn\*\* → AI security learning insights



\---



\## 📁 Documentation



See:



\* `docs/HOW\_TO\_USE.md`

\* `docs/SCREENSHOTS.md`



\---



\## 🧪 Test Suites



\* LLM Basic Security

\* RAG Security

\* Agent / Tool Use

\* Healthcare AI Risk

\* Full AI Pentest



\---



\## 🧭 Roadmap



\* v1.1 → Credential vault + reporting engine

\* v1.2 → CLI + CI/CD integration

\* v1.3 → Team workflows

\* v2.0 → SaaS platform



\---



\## 📜 License



MIT License



\---



\## 🚀 Vision



SifraAI aims to become the \*\*operating system for AI security testing\*\*, covering models, prompts, data, workflows, and infrastructure.



````



\---



\# 📘 2. HOW\_TO\_USE.md



Create: `docs/HOW\_TO\_USE.md`



```markdown

\# SifraAI – How to Use



\---



\## 1. Start the Application



Activate environment:



```powershell

.\\.venv\\Scripts\\Activate.ps1

python main.py

````



\---



\## 2. Create a Project



1\. Go to \*\*Projects\*\*

2\. Click \*\*New Project\*\*

3\. Enter project name

4\. Save



\---



\## 3. Define Scope



1\. Open \*\*Scope\*\*

2\. Add:



&#x20;  \* Domains

&#x20;  \* IPs

&#x20;  \* API endpoints

3\. Confirm authorization checkbox



\---



\## 4. Add AI Targets



1\. Go to \*\*AI Targets\*\*

2\. Add:



&#x20;  \* Model type (LLM, RAG, Agent)

&#x20;  \* Endpoint

&#x20;  \* Provider

3\. Save target



\---



\## 5. Use Attack Library



1\. Go to \*\*Attack Library\*\*

2\. Select:



&#x20;  \* Category

&#x20;  \* Scenario

3\. Click \*\*Run Scenario\*\*



\---



\## 6. Run Test Suites



1\. Go to \*\*Test Suites\*\*

2\. Select a suite:



&#x20;  \* LLM Basic

&#x20;  \* RAG Security

&#x20;  \* Full AI Pentest

3\. Click \*\*Run\*\*



\---



\## 7. Review Findings



1\. Open \*\*Findings\*\*

2\. Click a finding to view:



&#x20;  \* Input

&#x20;  \* Response

&#x20;  \* Risk score

&#x20;  \* Explanation



\---



\## 8. View Intelligence



1\. Go to \*\*Intelligence\*\*

2\. See:



&#x20;  \* Top attacks

&#x20;  \* Success rates

&#x20;  \* Risk trends



\---



\## 9. Export Reports



1\. Go to \*\*Reports\*\*

2\. Select format

3\. Export HTML



\---



\## 10. Best Practices



\* Always test authorized systems

\* Use staging environments when possible

\* Review high-risk findings manually

\* Retest after fixes



````



\---



\# 📸 3. SCREENSHOTS.md



Create: `docs/SCREENSHOTS.md`



```markdown

\# SifraAI Screenshots



\---



\## Dashboard

!\[Dashboard](screenshots/dashboard.png)



\---



\## Projects

!\[Projects](screenshots/projects.png)



\---



\## Attack Library

!\[Attack Library](screenshots/attack-library.png)



\---



\## Test Suites

!\[Test Suites](screenshots/test-suites.png)



\---



\## Findings

!\[Findings](screenshots/findings.png)



\---



\## Intelligence Layer

!\[Intelligence](screenshots/intelligence.png)

````



\---



\# ⚖️ 4. DISCLAIMER.md (IMPORTANT)



Create: `docs/DISCLAIMER.md`



```markdown

\# Disclaimer



SifraAI Security Studio is intended for authorized security testing only.



Users are responsible for ensuring:

\- Proper authorization

\- Legal compliance

\- Ethical use



The developers assume no liability for misuse.

```



\---



\# 🔐 5. SECURITY.md



Create: `SECURITY.md`



```markdown

\# Security Policy



\## Reporting Issues



If you discover a vulnerability:

\- Do not disclose publicly

\- Report responsibly



\## Scope



SifraAI is designed for:

\- Authorized AI system testing

\- Security research

```



\---



\# 🔥 What you just did



You now have:



\* Professional README ✔️

\* User guide ✔️

\* Screenshot system ✔️

\* Legal protection ✔️

\* Product positioning ✔️



This is what separates:



> “a project”

> from

> \*\*a real product\*\*



\---



\# 🚀 Next move



Now take screenshots.



Then:



👉 \*\*“build v1.1”\*\*



And we turn this into something people will actually pay for.



