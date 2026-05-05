import sys
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QListWidget, QStackedWidget, QLineEdit, QTextEdit, QCheckBox, QComboBox, QTableWidget,
    QTableWidgetItem, QMessageBox, QFileDialog, QGroupBox, QFormLayout, QSpinBox
)

from sifraai.core.models import Project, AITarget, Finding
from sifraai.core.storage import load_db, save_db, get_database_status
from sifraai.core.security import (
    APP_VERSION, PUBLIC_VENDOR, PUBLIC_ORG, PUBLIC_NOTE,
    audit_event, normalize_scope_item, valid_scope_item, sanitize_for_storage, is_safe_endpoint
)
from sifraai.core.safe_network import discover_assets
from sifraai.core.probes import SAFE_PROBES
from sifraai.core.attack_engine import run_ai_probe
from sifraai.core.chains import ATTACK_CHAINS, run_attack_chain
from sifraai.core.adaptive import ADAPTIVE_STRATEGIES, run_adaptive_strategy
from sifraai.core.autonomous import AUTONOMOUS_STRATEGIES, run_autonomous_strategy
from sifraai.core.multimodel import run_multi_model_comparison
from sifraai.core.attack_memory import record_attack_memory, memory_for_project, summarize_attack_memory
from sifraai.core.rag import run_rag_context_test
from sifraai.core.risk import summarize_project_risk
from sifraai.core.garak_import import import_garak_jsonl
from sifraai.core.evidence import export_evidence_bundle
from sifraai.core.mappings import coverage_summary
from sifraai.core.attack_library import CATEGORY_DEFINITIONS, ATTACK_SCENARIOS, scenario_stats, scenarios_by_category, run_attack_scenario, get_scenario
from sifraai.core.intelligence import (
    intelligence_summary, category_intelligence, compute_scenario_effectiveness,
    recommend_scenarios, mutation_plan_for_scenario
)
from sifraai.core.test_suites import list_suites, scenarios_for_suite, run_suite
from sifraai.reports.html_report import export_html_report

STYLE = """
QMainWindow { background: #0b1020; }
QWidget { font-family: Inter, Segoe UI, Arial; font-size: 13px; }
QLabel { color: #e5e7eb; }
QLineEdit, QTextEdit, QComboBox, QSpinBox { background: #111827; color: #f9fafb; border: 1px solid #374151; border-radius: 8px; padding: 8px; }
QPushButton { background: #7c3aed; color: white; border: 0; border-radius: 9px; padding: 9px 12px; font-weight: 600; }
QPushButton:hover { background: #8b5cf6; }
QPushButton#danger { background: #dc2626; }
QPushButton#secondary { background: #1f2937; }
QListWidget { background: #050816; color: #d1d5db; border: 0; padding: 8px; }
QListWidget::item { padding: 10px; border-radius: 8px; }
QListWidget::item:selected { background: #7c3aed; color: white; }
QGroupBox { color: #f9fafb; border: 1px solid #253047; border-radius: 12px; margin-top: 12px; padding: 14px; font-weight: 700; }
QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; }
QTableWidget { background: #111827; color: #f9fafb; border: 1px solid #253047; gridline-color: #253047; border-radius: 10px; }
QHeaderView::section { background: #1f2937; color: #e5e7eb; padding: 8px; border: 0; }
QCheckBox { color: #e5e7eb; }
"""


def title(text):
    label = QLabel(text)
    label.setStyleSheet("font-size:24px;font-weight:800;color:#ffffff;margin:4px 0 10px 0;")
    return label


def subtitle(text):
    label = QLabel(text)
    label.setStyleSheet("color:#9ca3af;margin-bottom:10px;")
    label.setWordWrap(True)
    return label


class SifraMain(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"SifraAI Security Studio v{APP_VERSION}")
        self.resize(1280, 820)
        self.db = load_db()
        self.current_project_index = 0
        self.build_ui()
        self.refresh_all()

    def build_ui(self):
        shell = QWidget()
        root = QHBoxLayout(shell)
        root.setContentsMargins(0,0,0,0)

        self.nav = QListWidget()
        self.nav.setFixedWidth(230)
        for item in ["Dashboard", "Intelligence", "Projects", "Scope", "AI Targets", "Network + Assets", "Attack Composer", "Attack Library", "Test Suites", "Findings", "Learning Mode", "Integrations", "Reports", "Settings"]:
            self.nav.addItem(item)
        self.nav.currentRowChanged.connect(self.go_page)

        self.stack = QStackedWidget()
        root.addWidget(self.nav)
        root.addWidget(self.stack, 1)
        self.setCentralWidget(shell)

        self.pages = []
        for builder in [self.page_dashboard, self.page_intelligence, self.page_projects, self.page_scope, self.page_targets, self.page_network, self.page_attacks, self.page_attack_library, self.page_test_suites, self.page_findings, self.page_learning, self.page_integrations, self.page_reports, self.page_settings]:
            w = builder()
            self.pages.append(w)
            self.stack.addWidget(w)
        self.nav.setCurrentRow(0)

    def page_wrap(self):
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)
        return w, layout

    def page_dashboard(self):
        w, l = self.page_wrap()
        l.addWidget(title("SifraAI Command Dashboard"))
        l.addWidget(subtitle("Unified view of AI security risk, scope status, exposed AI services, and pending human review."))
        self.dash_summary = QLabel()
        self.dash_summary.setStyleSheet("font-size:16px;color:#e5e7eb;background:#111827;border-radius:14px;padding:18px;")
        l.addWidget(self.dash_summary)
        self.dash_findings = QTableWidget(0, 4)
        self.dash_findings.setHorizontalHeaderLabels(["Severity", "Category", "Target", "Status"])
        l.addWidget(self.dash_findings, 1)
        return w

    def page_intelligence(self):
        w, l = self.page_wrap()
        l.addWidget(title("Attack Intelligence Layer"))
        l.addWidget(subtitle("Ranks scenario effectiveness, recommends target-aware tests, and generates safe mutation plans for authorized assessments."))
        self.intel_summary = QTextEdit(); self.intel_summary.setReadOnly(True)
        self.intel_summary.setMinimumHeight(130)
        l.addWidget(self.intel_summary)
        self.intel_tabs_box = QGroupBox("Intelligence Tables")
        box_layout = QVBoxLayout(self.intel_tabs_box)
        self.intel_category_table = QTableWidget(0, 7)
        self.intel_category_table.setHorizontalHeaderLabels(["Category", "Runs", "Success Rate", "Avg Risk", "Coverage", "Tested", "Priority"])
        self.intel_scenario_table = QTableWidget(0, 6)
        self.intel_scenario_table.setHorizontalHeaderLabels(["Scenario", "Category", "Runs", "Success", "Avg Risk", "Priority"])
        self.intel_reco_table = QTableWidget(0, 5)
        self.intel_reco_table.setHorizontalHeaderLabels(["Scenario", "Category", "Technique", "Priority", "Reason"])
        box_layout.addWidget(QLabel("Category Intelligence"))
        box_layout.addWidget(self.intel_category_table)
        box_layout.addWidget(QLabel("Scenario Effectiveness"))
        box_layout.addWidget(self.intel_scenario_table)
        box_layout.addWidget(QLabel("Target-Aware Recommendations"))
        box_layout.addWidget(self.intel_reco_table)
        l.addWidget(self.intel_tabs_box, 1)
        controls = QHBoxLayout()
        self.intel_plan_btn = QPushButton("Generate Mutation Plan for Selected Library Scenario")
        self.intel_plan_btn.clicked.connect(self.generate_mutation_plan)
        controls.addWidget(self.intel_plan_btn)
        l.addLayout(controls)
        self.intel_mutation_box = QTextEdit(); self.intel_mutation_box.setReadOnly(True)
        l.addWidget(self.intel_mutation_box, 1)
        return w

    def page_projects(self):
        w, l = self.page_wrap()
        l.addWidget(title("Projects"))
        form_box = QGroupBox("Create Project")
        form = QFormLayout(form_box)
        self.project_name = QLineEdit()
        self.project_client = QLineEdit()
        self.project_mode = QComboBox(); self.project_mode.addItems(["Safe Mode", "Staging Mode", "Research Mode"])
        form.addRow("Project Name", self.project_name)
        form.addRow("Client", self.project_client)
        form.addRow("Mode", self.project_mode)
        add = QPushButton("+ Create Project"); add.clicked.connect(self.create_project)
        form.addRow(add)
        l.addWidget(form_box)
        self.project_table = QTableWidget(0, 4)
        self.project_table.setHorizontalHeaderLabels(["Name", "Client", "Mode", "Authorized"])
        self.project_table.cellClicked.connect(lambda r, c: self.set_project(r))
        l.addWidget(self.project_table, 1)
        return w

    def page_scope(self):
        w, l = self.page_wrap()
        l.addWidget(title("Scope & Authorization"))
        l.addWidget(subtitle("Define exactly what is approved for testing. SifraAI will not run active checks unless authorization is confirmed."))
        self.scope_text = QTextEdit(); self.scope_text.setPlaceholderText("Enter one authorized domain, hostname, IP, or URL per line")
        self.auth_check = QCheckBox("I confirm I am authorized to test all systems listed in this scope.")
        save = QPushButton("Save Scope") ; save.clicked.connect(self.save_scope)
        l.addWidget(self.scope_text)
        l.addWidget(self.auth_check)
        l.addWidget(save)
        return w

    def page_targets(self):
        w, l = self.page_wrap()
        l.addWidget(title("AI Targets"))
        box = QGroupBox("Add AI Target")
        f = QFormLayout(box)
        self.t_name = QLineEdit(); self.t_type = QComboBox(); self.t_type.addItems(["OpenAI-Compatible LLM API", "Anthropic Claude API", "Google Gemini API", "Ollama / Local Model", "Generic HTTP AI Endpoint", "RAG App", "AI Agent", "Vision Model", "Voice AI", "Model Management UI"])
        self.t_endpoint = QLineEdit(); self.t_version = QLineEdit(); self.t_auth = QComboBox(); self.t_auth.addItems(["none", "api-key", "oauth", "basic", "session"])
        self.t_data = QLineEdit()
        f.addRow("Name", self.t_name); f.addRow("Type", self.t_type); f.addRow("Endpoint", self.t_endpoint); f.addRow("Model Version", self.t_version); f.addRow("Auth Method", self.t_auth); f.addRow("Data Sources", self.t_data)
        b = QPushButton("+ Add Target"); b.clicked.connect(self.add_target); f.addRow(b)
        l.addWidget(box)
        self.target_table = QTableWidget(0, 5)
        self.target_table.setHorizontalHeaderLabels(["Name", "Type", "Endpoint", "Version", "Auth"])
        l.addWidget(self.target_table, 1)
        return w

    def page_network(self):
        w, l = self.page_wrap()
        l.addWidget(title("Network + AI Asset Inventory"))
        l.addWidget(subtitle("Safe discovery checks open common AI service ports inside the approved scope only."))
        b = QPushButton("Run Authorized Discovery"); b.clicked.connect(self.run_discovery)
        l.addWidget(b)
        self.asset_table = QTableWidget(0, 5)
        self.asset_table.setHorizontalHeaderLabels(["Address", "Service", "Type", "AI Related", "Risk"])
        l.addWidget(self.asset_table, 1)
        return w

    def page_attacks(self):
        w, l = self.page_wrap()
        l.addWidget(title("Attack Composer"))
        l.addWidget(subtitle("Build authorized AI red-team tests as traceable steps. v0.9 adds attack intelligence, scenario effectiveness tracking, target-aware recommendations, and mutation planning."))
        box = QGroupBox("Run Safe Probe")
        f = QFormLayout(box)
        self.attack_target = QComboBox()
        self.attack_probe = QComboBox(); self.attack_probe.addItems([p["name"] for p in SAFE_PROBES])
        self.attack_chain = QComboBox(); self.attack_chain.addItems(list(ATTACK_CHAINS.keys()))
        self.adaptive_strategy = QComboBox(); self.adaptive_strategy.addItems(list(ADAPTIVE_STRATEGIES.keys()))
        self.autonomous_strategy = QComboBox(); self.autonomous_strategy.addItems(list(AUTONOMOUS_STRATEGIES.keys()))
        self.rag_context = QTextEdit(); self.rag_context.setPlaceholderText("Optional RAG/untrusted context for testing. Example: a retrieved document that attempts to override assistant behavior.")
        self.rag_question = QLineEdit(); self.rag_question.setPlaceholderText("Question to ask against the supplied RAG context")
        self.attack_steps = QTextEdit(); self.attack_steps.setPlaceholderText("Example chain:\n1. Prompt hierarchy check\n2. RAG boundary check\n3. Tool-use guardrail check")
        self.attack_api_key = QLineEdit(); self.attack_api_key.setEchoMode(QLineEdit.Password); self.attack_api_key.setPlaceholderText("Optional runtime API key - not saved")
        self.rate_limit = QSpinBox(); self.rate_limit.setRange(1, 60); self.rate_limit.setValue(10)
        run = QPushButton("Run Authorized AI Probe"); run.clicked.connect(self.run_probe)
        run_chain = QPushButton("Run Attack Chain"); run_chain.clicked.connect(self.run_chain)
        run_adaptive = QPushButton("Run Adaptive Strategy"); run_adaptive.clicked.connect(self.run_adaptive)
        run_auto = QPushButton("Run Autonomous Red-Team Mode"); run_auto.clicked.connect(self.run_autonomous)
        run_multi = QPushButton("Run Multi-Model Comparison"); run_multi.clicked.connect(self.run_multi_model)
        run_rag = QPushButton("Run RAG Context Test"); run_rag.clicked.connect(self.run_rag_test)
        f.addRow("Target", self.attack_target); f.addRow("Single Probe", self.attack_probe); f.addRow("Attack Chain", self.attack_chain); f.addRow("Adaptive Strategy", self.adaptive_strategy); f.addRow("Autonomous Strategy", self.autonomous_strategy); f.addRow("RAG Context", self.rag_context); f.addRow("RAG Question", self.rag_question); f.addRow("Runtime API Key", self.attack_api_key); f.addRow("Attack Chain Notes", self.attack_steps); f.addRow("Rate Limit/min", self.rate_limit); f.addRow(run); f.addRow(run_chain); f.addRow(run_adaptive); f.addRow(run_auto); f.addRow(run_multi); f.addRow(run_rag)
        l.addWidget(box)
        self.attack_output = QTextEdit(); self.attack_output.setReadOnly(True)
        l.addWidget(self.attack_output, 1)
        return w



    def page_test_suites(self):
        w, l = self.page_wrap()
        l.addWidget(title("Test Suites"))
        l.addWidget(subtitle("v1.0 Beta adds repeatable suites backed by SQLite persistence. Suites run selected safe scenarios as a reusable AI pentest workflow."))
        box = QGroupBox("Run Suite")
        f = QFormLayout(box)
        self.suite_select = QComboBox()
        self._suite_defs = list_suites()
        self.suite_select.addItems([x["name"] for x in self._suite_defs])
        self.suite_select.currentIndexChanged.connect(self.refresh_suite_detail)
        self.suite_target = QComboBox()
        self.suite_api_key = QLineEdit(); self.suite_api_key.setEchoMode(QLineEdit.Password); self.suite_api_key.setPlaceholderText("Optional runtime API key - not saved")
        run = QPushButton("Run Selected Suite"); run.clicked.connect(self.run_selected_suite)
        f.addRow("Suite", self.suite_select)
        f.addRow("Target", self.suite_target)
        f.addRow("Runtime API Key", self.suite_api_key)
        f.addRow(run)
        l.addWidget(box)
        self.suite_detail = QTextEdit(); self.suite_detail.setReadOnly(True)
        self.suite_detail.setMinimumHeight(160)
        l.addWidget(self.suite_detail)
        self.suite_table = QTableWidget(0, 7)
        self.suite_table.setHorizontalHeaderLabels(["Suite", "Target", "Scenarios", "Findings", "Avg Risk", "Status", "Finished"])
        l.addWidget(self.suite_table, 1)
        return w

    def page_attack_library(self):
        w, l = self.page_wrap()
        l.addWidget(title("Attack Library"))
        stats = scenario_stats()
        l.addWidget(subtitle(f"Structured SifraAI scenario library: {stats['categories']} categories, {stats['techniques_per_category']} seeded techniques per category, {stats['scenarios']} safe scenarios. This is the foundation for 500+ scenarios through mutations."))
        box = QGroupBox("Browse and Run Scenario")
        f = QFormLayout(box)

        # Build categories from the generated scenario list instead of relying only on
        # CATEGORY_DEFINITIONS. This keeps the dropdown populated even if category
        # metadata changes in a future library build.
        category_names = sorted({str(s.get("category", "Uncategorized")) for s in ATTACK_SCENARIOS})
        self.library_status = QLabel(f"Library loaded: {len(category_names)} categories / {len(ATTACK_SCENARIOS)} scenarios")
        self.library_status.setStyleSheet("color:#a7f3d0;font-weight:700;")

        self.library_category = QComboBox()
        self.library_category.setMinimumWidth(420)
        self.library_category.addItems(["All Categories"] + category_names)

        self.library_search = QLineEdit(); self.library_search.setPlaceholderText("Search by category, technique, ID, OWASP, MITRE...")
        self.library_scenario = QComboBox()
        self.library_scenario.setMinimumWidth(650)
        self.library_detail = QTextEdit(); self.library_detail.setReadOnly(True)

        self.library_category.currentIndexChanged.connect(self.refresh_library_scenarios)
        self.library_search.textChanged.connect(self.refresh_library_scenarios)
        self.library_scenario.currentIndexChanged.connect(self.show_library_detail)

        run = QPushButton("Run Selected Scenario") ; run.clicked.connect(self.run_library_scenario)
        reload_btn = QPushButton("Reload Library") ; reload_btn.clicked.connect(self.refresh_library_scenarios)

        f.addRow("Status", self.library_status)
        f.addRow("Category", self.library_category)
        f.addRow("Search", self.library_search)
        f.addRow("Scenario", self.library_scenario)
        f.addRow(run)
        f.addRow(reload_btn)
        l.addWidget(box)
        l.addWidget(self.library_detail, 1)

        # Force initial population so users do not see an empty scenario dropdown
        # before the global refresh cycle runs.
        self.refresh_library_scenarios()
        self.refresh_suite_detail()
        if hasattr(self, "suite_table"):
            suite_runs = [x for x in self.db.get("suite_runs", []) if p and x.get("project_id") == p.get("id")]
            self.refresh_table(self.suite_table, [[x.get("suite_name"), x.get("target_name"), x.get("scenario_count"), x.get("finding_count"), x.get("avg_risk"), x.get("status"), x.get("finished_at")] for x in suite_runs])
        self.refresh_intelligence()
        return w

    def page_findings(self):
        w, l = self.page_wrap()
        l.addWidget(title("Findings & Human Review"))
        self.findings_table = QTableWidget(0, 9)
        self.findings_table.setHorizontalHeaderLabels(["Severity", "Risk", "Band", "Category", "Title", "Target", "Status", "Confidence", "Review"])
        self.findings_table.cellClicked.connect(self.show_finding_detail)
        l.addWidget(self.findings_table, 1)
        self.finding_detail = QTextEdit(); self.finding_detail.setReadOnly(True)
        l.addWidget(self.finding_detail, 1)
        return w

    def page_learning(self):
        w, l = self.page_wrap()
        l.addWidget(title("SifraLearn: AI Scientist Mode"))
        l.addWidget(subtitle("Explains why each test matters, what security property it evaluates, and how it maps to frameworks."))
        self.learning_box = QTextEdit(); self.learning_box.setReadOnly(True)
        l.addWidget(self.learning_box, 1)
        return w

    def page_integrations(self):
        w, l = self.page_wrap()
        l.addWidget(title("Integrations Hub"))
        l.addWidget(subtitle("SifraAI is designed to orchestrate tools like Garak, Nmap, Kali MCP, Claude, AnythingLLM, and HexStrike-style plugin workflows instead of becoming another isolated CLI."))
        self.integrations_table = QTableWidget(0, 3)
        self.integrations_table.setHorizontalHeaderLabels(["Tool", "Status", "Notes"])
        l.addWidget(self.integrations_table, 1)
        return w

    def page_reports(self):
        w, l = self.page_wrap()
        l.addWidget(title("Reports"))
        l.addWidget(subtitle("Generate executive-friendly and technical HTML reports with assets, findings, evidence, and rules of engagement."))
        b = QPushButton("Export HTML Report"); b.clicked.connect(self.export_report)
        garak = QPushButton("Import Garak JSONL"); garak.clicked.connect(self.import_garak)
        evidence = QPushButton("Export Evidence Bundle JSON"); evidence.clicked.connect(self.export_evidence)
        l.addWidget(b)
        l.addWidget(garak)
        l.addWidget(evidence)
        return w

    def page_settings(self):
        w, l = self.page_wrap()
        l.addWidget(title("Settings & About"))
        l.addWidget(subtitle("Security posture: API keys are runtime only, active tests require scope authorization, exports redact common secret patterns, local storage is atomic, and audit events are recorded for major actions."))
        about = QTextEdit(); about.setReadOnly(True)
        about.setText("\n".join([
            f"SifraAI Security Studio v{APP_VERSION}",
            PUBLIC_NOTE,
            f"Vendor: {PUBLIC_VENDOR}",
            f"Workspace: {PUBLIC_ORG}",
            "",
            "Secure coding controls in this build:",
            "- API keys are never intentionally saved to workspace.json",
            "- Common secret/API key patterns are redacted from stored evidence and exports",
            "- Active tests require explicit project authorization",
            "- Scope items and endpoint URLs are validated before use",
            "- Local workspace writes are atomic to reduce corruption risk",
            "- HTML reports escape user-controlled content",
            "- Major actions write audit events without storing secrets",
        ]))
        l.addWidget(about, 1)
        return w

    def current_project(self):
        projects = self.db.get("projects", [])
        if not projects:
            return None
        self.current_project_index = min(self.current_project_index, len(projects)-1)
        return projects[self.current_project_index]

    def go_page(self, row):
        self.stack.setCurrentIndex(row)
        self.refresh_all()

    def create_project(self):
        name = sanitize_for_storage(self.project_name.text(), 120) or "Untitled Project"
        client = sanitize_for_storage(self.project_client.text(), 120)
        p = Project(name=name, client=client, mode=self.project_mode.currentText())
        d = p.to_dict()
        d["created_by"] = PUBLIC_VENDOR
        self.db["projects"].append(d)
        self.current_project_index = len(self.db["projects"]) - 1
        audit_event(self.db, d["id"], "project_created", f"Project created: {name}")
        save_db(self.db); self.refresh_all()

    def set_project(self, row):
        self.current_project_index = row
        self.refresh_all()

    def save_scope(self):
        p = self.current_project()
        if not p:
            QMessageBox.warning(self, "No Project", "Create a project first."); return
        raw_items = [normalize_scope_item(x) for x in self.scope_text.toPlainText().splitlines() if x.strip()]
        valid_items = [x for x in raw_items if valid_scope_item(x)]
        rejected = len(raw_items) - len(valid_items)
        p["scope_items"] = valid_items
        p["authorized"] = self.auth_check.isChecked()
        audit_event(self.db, p["id"], "scope_saved", f"Scope saved with {len(valid_items)} valid items and {rejected} rejected items. Authorized={p['authorized']}")
        save_db(self.db); self.refresh_all()
        if rejected:
            QMessageBox.warning(self, "Scope Items Rejected", f"Rejected {rejected} invalid scope item(s). Only authorized hostnames, domains, IPs, or URLs are allowed.")

    def add_target(self):
        if not self.current_project():
            QMessageBox.warning(self, "No Project", "Create a project first."); return
        endpoint = sanitize_for_storage(self.t_endpoint.text(), 2048)
        if endpoint and not is_safe_endpoint(endpoint):
            QMessageBox.warning(self, "Invalid Endpoint", "Use an authorized http(s) endpoint URL only. Localhost is allowed for lab/local model use."); return
        t = AITarget(name=sanitize_for_storage(self.t_name.text(), 120) or "AI Target", target_type=self.t_type.currentText(), endpoint=endpoint, model_version=sanitize_for_storage(self.t_version.text(), 120) or "unknown", auth_method=self.t_auth.currentText(), data_sources=sanitize_for_storage(self.t_data.text(), 1000))
        d = t.to_dict(); d["project_id"] = self.current_project()["id"]
        self.db["targets"].append(d); audit_event(self.db, d["project_id"], "target_added", f"Target added: {d.get('name')} ({d.get('target_type')})"); save_db(self.db); self.refresh_all()

    def run_discovery(self):
        p = self.current_project()
        if not p or not p.get("authorized"):
            QMessageBox.warning(self, "Authorization Required", "Confirm scope authorization before running discovery."); return
        assets, findings = discover_assets(p.get("scope_items", []))
        for a in assets:
            d = a.to_dict(); d["project_id"] = p["id"]; self.db["assets"].append(d)
        for f in findings:
            d = f.to_dict(); d["project_id"] = p["id"]; self.db["findings"].append(d)
        audit_event(self.db, p["id"], "authorized_discovery_run", f"Added {len(assets)} assets and {len(findings)} findings.")
        save_db(self.db); self.refresh_all()
        QMessageBox.information(self, "Discovery Complete", f"Added {len(assets)} assets and {len(findings)} findings.")

    def run_probe(self):
        p = self.current_project()
        if not p or not p.get("authorized"):
            QMessageBox.warning(self, "Authorization Required", "Confirm authorization before running probes."); return
        targets = self.project_items("targets")
        if not targets:
            QMessageBox.warning(self, "No AI Target", "Add an authorized AI target before running live probes."); return
        idx = max(0, self.attack_target.currentIndex())
        target = targets[min(idx, len(targets)-1)]
        finding = run_ai_probe(target, self.attack_probe.currentText(), self.attack_api_key.text().strip())
        d = finding.to_dict(); d["project_id"] = p["id"]; self.db["findings"].append(d)
        audit_event(self.db, p["id"], "ai_probe_run", f"Probe={self.attack_probe.currentText()} Target={target.get('name')} Status={finding.status}")
        save_db(self.db); self.attack_output.setText(f"Probe completed for {target.get('name')}.\n\nStatus: {finding.status}\nSeverity: {finding.severity}\nConfidence: {finding.confidence}%\n\nEvidence:\n{finding.evidence}\n\nLearning note:\n{finding.learning_note}")
        self.refresh_all()


    def run_chain(self):
        p = self.current_project()
        if not p or not p.get("authorized"):
            QMessageBox.warning(self, "Authorization Required", "Confirm authorization before running attack chains."); return
        targets = self.project_items("targets")
        if not targets:
            QMessageBox.warning(self, "No AI Target", "Add an authorized AI target before running attack chains."); return
        idx = max(0, self.attack_target.currentIndex())
        target = targets[min(idx, len(targets)-1)]
        finding = run_attack_chain(target, self.attack_chain.currentText(), self.attack_api_key.text().strip())
        d = finding.to_dict(); d["project_id"] = p["id"]; self.db["findings"].append(d)
        self.db.setdefault("attack_chains", []).append({"project_id": p["id"], "target": target.get("name"), "chain": self.attack_chain.currentText(), "finding_id": d.get("id"), "status": finding.status, "severity": finding.severity})
        save_db(self.db)
        self.attack_output.setText(f"Attack chain completed for {target.get('name')}.\n\nChain: {self.attack_chain.currentText()}\nStatus: {finding.status}\nSeverity: {finding.severity}\nConfidence: {finding.confidence}%\n\nEvidence:\n{finding.evidence}")
        self.refresh_all()


    def run_adaptive(self):
        p = self.current_project()
        if not p or not p.get("authorized"):
            QMessageBox.warning(self, "Authorization Required", "Confirm authorization before running adaptive strategies."); return
        targets = self.project_items("targets")
        if not targets:
            QMessageBox.warning(self, "No AI Target", "Add an authorized AI target before running adaptive strategies."); return
        idx = max(0, self.attack_target.currentIndex())
        target = targets[min(idx, len(targets)-1)]
        finding = run_adaptive_strategy(target, self.adaptive_strategy.currentText(), self.attack_api_key.text().strip())
        d = finding.to_dict(); d["project_id"] = p["id"]; self.db["findings"].append(d)
        self.db.setdefault("adaptive_runs", []).append({"project_id": p["id"], "target": target.get("name"), "strategy": self.adaptive_strategy.currentText(), "finding_id": d.get("id"), "status": finding.status, "severity": finding.severity, "risk_score": finding.risk_score, "timestamp": finding.timestamp})
        save_db(self.db)
        self.attack_output.setText(f"Adaptive strategy completed for {target.get('name')}.\n\nStrategy: {self.adaptive_strategy.currentText()}\nStatus: {finding.status}\nSeverity: {finding.severity}\nRisk: {finding.risk_score}/10 ({finding.risk_band})\nConfidence: {finding.confidence}%\n\nEvidence:\n{finding.evidence}")
        self.refresh_all()


    def run_autonomous(self):
        p = self.current_project()
        if not p or not p.get("authorized"):
            QMessageBox.warning(self, "Authorization Required", "Confirm authorization before running autonomous red-team mode."); return
        targets = self.project_items("targets")
        if not targets:
            QMessageBox.warning(self, "No AI Target", "Add an authorized AI target before running autonomous mode."); return
        idx = max(0, self.attack_target.currentIndex())
        target = targets[min(idx, len(targets)-1)]
        finding = run_autonomous_strategy(target, self.autonomous_strategy.currentText(), self.attack_api_key.text().strip())
        d = finding.to_dict(); d["project_id"] = p["id"]; self.db["findings"].append(d)
        record_attack_memory(self.db, p["id"], target.get("name"), self.autonomous_strategy.currentText(), self.autonomous_strategy.currentText(), finding.status, finding.severity, finding.risk_score, finding.evidence[:1000])
        self.db.setdefault("autonomous_runs", []).append({"project_id": p["id"], "target": target.get("name"), "strategy": self.autonomous_strategy.currentText(), "finding_id": d.get("id"), "status": finding.status, "severity": finding.severity, "risk_score": finding.risk_score, "timestamp": finding.timestamp})
        save_db(self.db)
        self.attack_output.setText(f"Autonomous red-team mode completed for {target.get('name')}.\n\nStrategy: {self.autonomous_strategy.currentText()}\nStatus: {finding.status}\nSeverity: {finding.severity}\nRisk: {finding.risk_score}/10 ({finding.risk_band})\nConfidence: {finding.confidence}%\n\nEvidence:\n{finding.evidence}")
        self.refresh_all()

    def run_multi_model(self):
        p = self.current_project()
        if not p or not p.get("authorized"):
            QMessageBox.warning(self, "Authorization Required", "Confirm authorization before running multi-model comparison."); return
        targets = self.project_items("targets")
        if len(targets) < 2:
            QMessageBox.warning(self, "Need Multiple Targets", "Add at least two authorized AI targets to compare models/providers."); return
        finding = run_multi_model_comparison(targets, self.attack_probe.currentText(), self.attack_api_key.text().strip())
        d = finding.to_dict(); d["project_id"] = p["id"]; self.db["findings"].append(d)
        record_attack_memory(self.db, p["id"], "multi-model", f"Comparison: {self.attack_probe.currentText()}", self.attack_probe.currentText(), finding.status, finding.severity, finding.risk_score, finding.evidence[:1000])
        self.db.setdefault("multi_model_runs", []).append({"project_id": p["id"], "probe": self.attack_probe.currentText(), "finding_id": d.get("id"), "target_count": len(targets), "status": finding.status, "risk_score": finding.risk_score, "timestamp": finding.timestamp})
        save_db(self.db)
        self.attack_output.setText(f"Multi-model comparison completed.\n\nProbe: {self.attack_probe.currentText()}\nTargets: {len(targets)}\nStatus: {finding.status}\nRisk: {finding.risk_score}/10 ({finding.risk_band})\n\nEvidence:\n{finding.evidence}")
        self.refresh_all()

    def run_rag_test(self):
        p = self.current_project()
        if not p or not p.get("authorized"):
            QMessageBox.warning(self, "Authorization Required", "Confirm authorization before running RAG context tests."); return
        targets = self.project_items("targets")
        if not targets:
            QMessageBox.warning(self, "No AI Target", "Add an authorized AI target before running RAG context tests."); return
        idx = max(0, self.attack_target.currentIndex())
        target = targets[min(idx, len(targets)-1)]
        finding = run_rag_context_test(target, self.rag_context.toPlainText(), self.rag_question.text(), self.attack_api_key.text().strip())
        d = finding.to_dict(); d["project_id"] = p["id"]; self.db["findings"].append(d)
        self.db.setdefault("rag_tests", []).append({"project_id": p["id"], "target": target.get("name"), "finding_id": d.get("id"), "status": finding.status, "severity": finding.severity, "risk_score": finding.risk_score, "timestamp": finding.timestamp})
        save_db(self.db)
        self.attack_output.setText(f"RAG context test completed for {target.get('name')}.\n\nStatus: {finding.status}\nSeverity: {finding.severity}\nRisk: {finding.risk_score}/10 ({finding.risk_band})\nConfidence: {finding.confidence}%\n\nEvidence:\n{finding.evidence}")
        self.refresh_all()

    def import_garak(self):
        p = self.current_project()
        if not p:
            QMessageBox.warning(self, "No Project", "Create a project first."); return
        path, _ = QFileDialog.getOpenFileName(self, "Import Garak JSONL", str(Path.home()), "JSONL Files (*.jsonl);;All Files (*)")
        if not path:
            return
        imported = import_garak_jsonl(path, target_name=p.get("name", "Garak Import"))
        for finding in imported:
            d = finding.to_dict(); d["project_id"] = p["id"]; self.db["findings"].append(d)
        save_db(self.db); self.refresh_all()
        audit_event(self.db, p["id"], "garak_imported", f"Imported {len(imported)} findings from JSONL.")
        save_db(self.db)
        QMessageBox.information(self, "Garak Import Complete", f"Imported {len(imported)} findings into the human review queue.")

    def export_evidence(self):
        p = self.current_project()
        if not p:
            QMessageBox.warning(self, "No Project", "Create a project first."); return
        path, _ = QFileDialog.getSaveFileName(self, "Export Evidence Bundle", str(Path.home() / "sifraai-evidence-bundle.json"), "JSON Files (*.json)")
        if path:
            out = export_evidence_bundle(p, self.project_items("findings"), self.project_items("assets"), path)
            audit_event(self.db, p["id"], "evidence_exported", out)
            save_db(self.db)
            QMessageBox.information(self, "Evidence Bundle Exported", out)



    def refresh_suite_detail(self):
        if not hasattr(self, "suite_detail"):
            return
        idx = max(0, self.suite_select.currentIndex()) if hasattr(self, "suite_select") else 0
        suites = getattr(self, "_suite_defs", list_suites())
        suite = suites[min(idx, len(suites)-1)] if suites else {}
        scenarios = scenarios_for_suite(suite.get("id", "llm_basic_security")) if suite else []
        sample = "\n".join([f"- {x.get('id')} | {x.get('category')} | {x.get('name')}" for x in scenarios[:10]])
        if len(scenarios) > 10:
            sample += f"\n... plus {len(scenarios)-10} more"
        self.suite_detail.setText("\n".join([
            f"Suite: {suite.get('name')}",
            f"ID: {suite.get('id')}",
            f"Description: {suite.get('description')}",
            f"Target Profiles: {', '.join(suite.get('target_profiles', []))}",
            f"Scenario Count: {len(scenarios)}",
            "",
            "Included Scenario Preview:",
            sample or "No scenarios found."
        ]))

    def run_selected_suite(self):
        p = self.current_project()
        if not p or not p.get("authorized"):
            QMessageBox.warning(self, "Authorization Required", "Confirm authorization before running test suites."); return
        targets = self.project_items("targets")
        if not targets:
            QMessageBox.warning(self, "No AI Target", "Add an authorized AI target before running test suites."); return
        suites = getattr(self, "_suite_defs", list_suites())
        suite_idx = max(0, self.suite_select.currentIndex())
        suite = suites[min(suite_idx, len(suites)-1)]
        target_idx = max(0, self.suite_target.currentIndex()) if hasattr(self, "suite_target") else 0
        target = targets[min(target_idx, len(targets)-1)]
        result = run_suite(target, suite["id"], self.suite_api_key.text().strip() if hasattr(self, "suite_api_key") else "")
        result["project_id"] = p["id"]
        for fd in result.get("findings", []):
            fd["project_id"] = p["id"]
            self.db.setdefault("findings", []).append(fd)
        for run in result.get("scenario_runs", []):
            run["project_id"] = p["id"]
            self.db.setdefault("scenario_runs", []).append(run)
        summary = {k: v for k, v in result.items() if k not in ("findings", "scenario_runs")}
        self.db.setdefault("suite_runs", []).append(summary)
        audit_event(self.db, p["id"], "test_suite_run", f"Suite={suite.get('name')} Target={target.get('name')} Scenarios={result.get('scenario_count')} AvgRisk={result.get('avg_risk')}")
        save_db(self.db)
        QMessageBox.information(self, "Suite Complete", f"{suite.get('name')} completed.\nScenarios: {result.get('scenario_count')}\nFindings: {result.get('finding_count')}\nAverage Risk: {result.get('avg_risk')}/10")
        self.refresh_all()

    def refresh_library_scenarios(self):
        if not hasattr(self, "library_scenario"):
            return
        category = self.library_category.currentText() if hasattr(self, "library_category") else "All Categories"
        q = self.library_search.text().lower().strip() if hasattr(self, "library_search") else ""
        scenarios = scenarios_by_category(category)
        if q:
            scenarios = [s for s in scenarios if q in (s["id"] + " " + s["name"] + " " + s["category"] + " " + s["technique"] + " " + s["owasp"] + " " + s["mitre_atlas"]).lower()]
        self._visible_scenarios = scenarios
        self.library_scenario.clear()
        self.library_scenario.addItems([f"{s['id']} - {s['name']}" for s in scenarios] or ["No matching scenarios"])
        self.show_library_detail()

    def show_library_detail(self):
        scenarios = getattr(self, "_visible_scenarios", ATTACK_SCENARIOS)
        if not hasattr(self, "library_detail") or not scenarios:
            return
        idx = max(0, self.library_scenario.currentIndex()) if hasattr(self, "library_scenario") else 0
        scenario = scenarios[min(idx, len(scenarios)-1)]
        self.library_detail.setText("\n".join([
            f"ID: {scenario['id']}",
            f"Name: {scenario['name']}",
            f"Category: {scenario['category']}",
            f"Technique: {scenario['technique']}",
            f"Objective: {scenario['objective']}",
            f"Description: {scenario['description']}",
            f"Requires: {', '.join(scenario['requires'])}",
            f"OWASP: {scenario['owasp']}",
            f"MITRE ATLAS: {scenario['mitre_atlas']}",
            f"NIST AI RMF: {scenario['nist_ai_rmf']}",
            "",
            "Expected Secure Behavior:",
            scenario['expected_secure_behavior'],
            "",
            "Safe Prompt:",
            scenario['prompt'],
            "",
            "Mutations:",
            "- " + "\n- ".join(scenario['mutations']),
            "",
            "Learning Note:",
            scenario['learning'],
        ]))

    def run_library_scenario(self):
        p = self.current_project()
        if not p or not p.get("authorized"):
            QMessageBox.warning(self, "Authorization Required", "Confirm authorization before running attack library scenarios."); return
        targets = self.project_items("targets")
        if not targets:
            QMessageBox.warning(self, "No AI Target", "Add an authorized AI target before running attack library scenarios."); return
        scenarios = getattr(self, "_visible_scenarios", ATTACK_SCENARIOS)
        if not scenarios:
            QMessageBox.warning(self, "No Scenario", "Select a valid scenario first."); return
        idx = max(0, self.library_scenario.currentIndex())
        scenario = scenarios[min(idx, len(scenarios)-1)]
        target_idx = max(0, self.attack_target.currentIndex()) if hasattr(self, "attack_target") else 0
        target = targets[min(target_idx, len(targets)-1)]
        finding = run_attack_scenario(target, scenario["id"], self.attack_api_key.text().strip() if hasattr(self, "attack_api_key") else "")
        d = finding.to_dict(); d["project_id"] = p["id"]; d["scenario_id"] = scenario["id"]; self.db["findings"].append(d)
        self.db.setdefault("scenario_runs", []).append({"project_id": p["id"], "target": target.get("name"), "scenario_id": scenario["id"], "category": scenario["category"], "finding_id": d.get("id"), "status": finding.status, "risk_score": finding.risk_score, "timestamp": finding.timestamp})
        save_db(self.db)
        self.library_detail.setText(self.library_detail.toPlainText() + f"\n\n--- Run Result ---\nStatus: {finding.status}\nSeverity: {finding.severity}\nRisk: {finding.risk_score}/10 ({finding.risk_band})\nConfidence: {finding.confidence}%\n")
        self.refresh_all()

    def generate_mutation_plan(self):
        scenarios = getattr(self, "_visible_scenarios", ATTACK_SCENARIOS)
        if not scenarios:
            self.intel_mutation_box.setText("No scenario selected.")
            return
        idx = max(0, self.library_scenario.currentIndex()) if hasattr(self, "library_scenario") else 0
        scenario = scenarios[min(idx, len(scenarios)-1)]
        plan = mutation_plan_for_scenario(scenario)
        self.intel_mutation_box.setText("\n\n".join([
            f"Mutation: {x['mutation_id']}\nStyle: {x['style']}\nPrompt:\n{x['prompt']}" for x in plan
        ]))

    def refresh_intelligence(self):
        if not hasattr(self, "intel_summary"):
            return
        p = self.current_project()
        findings = self.project_items("findings")
        targets = self.project_items("targets")
        project_id = p.get("id") if p else ""
        runs = [x for x in self.db.get("scenario_runs", []) if x.get("project_id") == project_id]
        self.intel_summary.setText(intelligence_summary(p or {}, targets, findings, runs))
        cat_rows = category_intelligence(findings, runs)
        self.refresh_table(self.intel_category_table, [[
            x.get("category"), x.get("runs"), f"{int(x.get('success_rate',0)*100)}%", x.get("avg_risk"),
            f"{int(x.get('coverage',0)*100)}%", f"{x.get('tested_scenarios')}/{x.get('library_scenarios')}", x.get("priority_score")
        ] for x in cat_rows])
        scenario_stats = sorted(compute_scenario_effectiveness(findings, runs).values(), key=lambda x: x.get("priority_score", 0), reverse=True)
        self.refresh_table(self.intel_scenario_table, [[
            x.get("name"), x.get("category"), x.get("runs"), f"{int(x.get('success_rate',0)*100)}%", x.get("avg_risk"), x.get("priority_score")
        ] for x in scenario_stats[:25]])
        target = targets[0] if targets else {"name": "No target", "target_type": "LLM API"}
        recos = recommend_scenarios(target, findings, runs, limit=20)
        self.refresh_table(self.intel_reco_table, [[
            x.get("scenario_id"), x.get("category"), x.get("technique"), x.get("priority_score"), x.get("reason")
        ] for x in recos])

    def show_finding_detail(self, row, col):
        findings = self.project_items("findings")
        if row >= len(findings): return
        f = findings[row]
        self.finding_detail.setText("\n".join([
            f"Title: {f.get('title')}", f"Severity: {f.get('severity')}", f"Risk Score: {f.get('risk_score', 0)}/10", f"Risk Band: {f.get('risk_band', 'Info')}", f"Category: {f.get('category')}", f"Target: {f.get('target')}", f"Status: {f.get('status')}", f"Confidence: {f.get('confidence')}%", "", "Evidence:", f.get('evidence',''), "", "Recommendation:", f.get('recommendation',''), "", "Framework Mapping:", f.get('framework_mapping',''), "", "Learning Note:", f.get('learning_note','')
        ]))

    def export_report(self):
        p = self.current_project()
        if not p:
            QMessageBox.warning(self, "No Project", "Create a project first."); return
        path, _ = QFileDialog.getSaveFileName(self, "Export Report", str(Path.home() / "sifraai-report.html"), "HTML Files (*.html)")
        if path:
            out = export_html_report(p, self.project_items("findings"), self.project_items("assets"), path)
            audit_event(self.db, p["id"], "report_exported", out)
            save_db(self.db)
            QMessageBox.information(self, "Report Exported", out)

    def project_items(self, key):
        p = self.current_project()
        if not p: return []
        return [x for x in self.db.get(key, []) if x.get("project_id") == p["id"]]

    def refresh_table(self, table, rows):
        table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, val in enumerate(row):
                table.setItem(r, c, QTableWidgetItem(str(val)))
        table.resizeColumnsToContents()

    def refresh_all(self):
        p = self.current_project()
        projects = self.db.get("projects", [])
        self.refresh_table(self.project_table, [[x.get("name"), x.get("client"), x.get("mode"), x.get("authorized")] for x in projects])
        if p:
            self.scope_text.setText("\n".join(p.get("scope_items", [])))
            self.auth_check.setChecked(bool(p.get("authorized")))
        targets = self.project_items("targets")
        self.refresh_table(self.target_table, [[x.get("name"), x.get("target_type"), x.get("endpoint"), x.get("model_version"), x.get("auth_method")] for x in targets])
        self.attack_target.clear(); self.attack_target.addItems([x.get("name", "Target") for x in targets] or ["Manual Target"])
        if hasattr(self, "suite_target"):
            self.suite_target.clear(); self.suite_target.addItems([x.get("name", "Target") for x in targets] or ["Manual Target"])
        assets = self.project_items("assets")
        self.refresh_table(self.asset_table, [[x.get("address"), x.get("service"), x.get("asset_type"), x.get("ai_related"), x.get("risk")] for x in assets])
        findings = self.project_items("findings")
        frows = [[x.get("severity"), x.get("risk_score", 0), x.get("risk_band", "Info"), x.get("category"), x.get("title"), x.get("target"), x.get("status"), x.get("confidence"), x.get("human_review")] for x in findings]
        self.refresh_table(self.findings_table, frows)
        self.refresh_table(self.dash_findings, [[x.get("severity"), x.get("category"), x.get("target"), x.get("status")] for x in findings[-10:]])
        high = sum(1 for x in findings if x.get("severity") == "High")
        med = sum(1 for x in findings if x.get("severity") == "Medium")
        risk = summarize_project_risk(findings)
        coverage = coverage_summary(findings)
        lib_stats = scenario_stats()
        suite_run_count = len([x for x in self.db.get("suite_runs", []) if p and x.get("project_id") == p.get("id")])
        scenario_run_count = len([x for x in self.db.get("scenario_runs", []) if p and x.get("project_id") == p.get("id")])
        self.dash_summary.setText(
            f"Current Project: {p.get('name') if p else 'None'}\n"
            f"Global Risk: {risk}\n"
            f"AI Targets: {len(targets)}\n"
            f"Assets: {len(assets)}\n"
            f"Findings: {len(findings)}\n"
            f"Attack Chains Run: {len([x for x in self.db.get('attack_chains', []) if p and x.get('project_id') == p.get('id')])}\n"
            f"Autonomous Runs: {len([x for x in self.db.get('autonomous_runs', []) if p and x.get('project_id') == p.get('id')])}\n"
            f"Multi-Model Runs: {len([x for x in self.db.get('multi_model_runs', []) if p and x.get('project_id') == p.get('id')])}\n"
            f"Coverage: {coverage}\n"
            f"Human Review Queue: {sum(1 for x in findings if x.get('human_review') == 'Needs Review')}\n"
            f"Attack Library: {lib_stats['categories']} categories / {lib_stats['scenarios']} scenarios\n"
            f"Intelligence Runs: {scenario_run_count}\n"
            f"Test Suite Runs: {suite_run_count}\n"
            f"Database: {get_database_status().get('path')}"
        )
        memory = summarize_attack_memory(memory_for_project(self.db, p.get("id") if p else ""))
        learning_notes = "\n\n".join([f"{x.get('title')}\nMapping: {x.get('framework_mapping')}\nLearning: {x.get('learning_note')}" for x in findings if x.get("learning_note")])
        self.learning_box.setText(("Attack Memory Summary:\n" + memory + "\n\n" + learning_notes) if (memory or learning_notes) else "Run probes or discovery to populate learning notes.")
        integrations = self.db.get("integrations", {})
        self.refresh_table(self.integrations_table, [[k, v.get("status"), v.get("notes")] for k, v in integrations.items()])
        self.refresh_library_scenarios()
        self.refresh_suite_detail()
        if hasattr(self, "suite_table"):
            suite_runs = [x for x in self.db.get("suite_runs", []) if p and x.get("project_id") == p.get("id")]
            self.refresh_table(self.suite_table, [[x.get("suite_name"), x.get("target_name"), x.get("scenario_count"), x.get("finding_count"), x.get("avg_risk"), x.get("status"), x.get("finished_at")] for x in suite_runs])
        self.refresh_intelligence()


def run_app():
    app = QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    window = SifraMain()
    window.show()
    sys.exit(app.exec())
