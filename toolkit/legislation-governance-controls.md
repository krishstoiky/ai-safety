# AI Safety Evaluation Toolkit: Legislation & Governance Control Framework

**Part of:** AI Safety Evaluation Toolkit
**Companion document:** [Model Evaluation & Runtime Assurance](https://claude.ai/artifact/KWswNh2GrQ1Uxa2qE8Aoqk) ("the companion doc"). This framework sets the obligation, owner and evidence; the companion doc supplies the test methods, gate thresholds and runtime mechanisms.
**Status:** Draft v0.1 (2026-11-11)
**Purpose:** Turn the main AI laws and standards into one set of concrete controls. Each control has an owner, the evidence that proves it works, and the mechanism that enforces it.

> **Legal caveat.** This is an engineering and governance framework, not legal advice. Several regimes below are being phased in or amended right now (notably the EU AI Act's high-risk timeline under the Digital Omnibus proposal, and US state laws). Check every date and obligation marked ⚠ with counsel before you rely on it.

---

## 1. How to use this framework

1. **Classify** each AI system with the risk-tiering rules in §3. The tier sets which control baseline applies.
2. **Apply the baseline controls** in §4. Each control has a stable ID (for example `GOV-01`) that you can reference in tickets, model cards, CI gates and audit reports.
3. **Enforce** with the mechanisms in §5. Use automated gates where possible, attestations where not, and independent assurance on top.
4. **Evidence**: each control lists the artifacts an auditor or regulator would ask for. Store them in the evidence register (§5.4).
5. **Crosswalk**: §6 maps every control back to the clauses of each regime, so one control can satisfy several laws at once ("comply once, report many").

Control types used below:
- **P** = Preventive (blocks a non-compliant action)
- **D** = Detective (finds a deviation after the fact)
- **C** = Corrective (restores compliance or limits harm)
- **Auto** = enforced by tooling or pipeline; **Manual** = enforced by a human sign-off or review

---

## 2. Regulatory and standards landscape

### 2.1 Core regimes (the framework is built on these)

| Regime | Type | Scope | Key obligations that drive controls | Status / key dates |
|---|---|---|---|---|
| **EU AI Act** (Reg. (EU) 2024/1689) | Binding law | Providers, deployers, importers and distributors of AI placed on the EU market or whose output is used in the EU | Prohibited practices (Art. 5); high-risk requirements (Arts. 9–15: risk management, data governance, technical documentation, logging, transparency, human oversight, accuracy/robustness/cybersecurity); QMS (Art. 17); conformity assessment (Art. 43); deployer duties and FRIA (Arts. 26–27); transparency for chatbots, deepfakes and synthetic content (Art. 50); GPAI duties (Arts. 53–55); post-market monitoring (Art. 72); serious incident reporting (Art. 73); AI literacy (Art. 4) | In force 1 Aug 2024. Prohibitions and AI literacy from 2 Feb 2025. GPAI obligations from 2 Aug 2025 (GPAI Code of Practice published Jul 2025). Penalties regime from 2 Aug 2025. High-risk (Annex III) originally 2 Aug 2026 and Annex I products 2 Aug 2027 ⚠ the Digital Omnibus proposal (Nov 2025) would link these to standards availability, with long-stop dates of Dec 2027 / Aug 2028. Confirm the adopted position. Fines up to €35M or 7% of global turnover. |
| **NIST AI RMF 1.0** (AI 100-1) + **Generative AI Profile** (AI 600-1) | Voluntary framework (US) | Any organisation | Four functions: GOVERN, MAP, MEASURE, MANAGE. The GenAI profile adds 12 GenAI risk categories (e.g. CBRN information, confabulation, information integrity, IP, harmful bias, data privacy, value-chain risk) | RMF Jan 2023; GenAI profile Jul 2024. Often used as the de facto US baseline and referenced in state laws (e.g. Colorado and Texas safe-harbour or affirmative-defence provisions). |
| **ISO/IEC 42001:2023** | Certifiable management system standard | Any organisation that develops, provides or uses AI | AI management system (AIMS): context, leadership, AI policy, roles, risk assessment and treatment, AI system impact assessment, Annex A controls (A.2–A.10), internal audit, management review, continual improvement | Published Dec 2023. Third-party certification available. Supported by ISO/IEC 23894 (AI risk management), ISO/IEC 42005:2025 (impact assessment) and ISO/IEC 42006 (requirements for certification bodies). |

### 2.2 Supplementary regimes (add when in scope)

| Regime | When it applies | Additional control drivers |
|---|---|---|
| **GDPR / UK GDPR** | Personal data in training, fine-tuning, RAG or inference | Lawful basis, DPIA (Art. 35), automated decision-making safeguards (Art. 22), data minimisation, data subject rights, international transfers |
| **EU Digital Services Act** | Very large online platforms or search engines that use AI for recommendation or moderation | Systemic risk assessment (Art. 34), mitigation (Art. 35), recommender transparency, independent audit |
| **EU Cyber Resilience Act / NIS2** | AI in products with digital elements; essential entities | Secure-by-design, vulnerability handling, incident notification |
| **Council of Europe Framework Convention on AI** | Signatory states, mainly the public sector | Human rights, democracy and rule-of-law impact assessment |
| **Colorado AI Act** (SB 24-205) ⚠ | High-risk AI making consequential decisions about Colorado consumers | Developer and deployer duty of reasonable care against algorithmic discrimination, impact assessments, consumer notices, AG notification. Effective date pushed to 30 Jun 2026; check for further amendment. |
| **NYC Local Law 144** | Automated employment decision tools used for NYC candidates | Annual independent bias audit, public summary, candidate notice |
| **California SB 53** (Transparency in Frontier AI Act) ⚠ | Large frontier model developers | Published frontier AI safety framework, transparency reports, critical safety incident reporting to Cal OES, whistleblower protections. Effective Jan 2026. |
| **Texas TRAIGA** ⚠ | Developers and deployers in Texas | Prohibited uses (e.g. manipulation toward self-harm, unlawful discrimination), government disclosure duties. NIST AI RMF alignment is a defence. Effective 1 Jan 2026. |
| **US federal** ⚠ | Federal agencies and contractors | EO 14110 revoked Jan 2025. OMB M-25-21 / M-25-22 govern agency AI use and procurement (high-impact AI minimum practices). Check the current executive posture, including any federal pre-emption efforts against state laws. |
| **Sector rules** | Finance, health, insurance, employment | US SR 11-7 / OCC 2011-12 model risk management; FDA AI-enabled device guidance and PCCPs; EU MDR/IVDR; EIOPA and NAIC AI guidance; ECOA / Reg B adverse-action notices |
| **UK** | UK market | Principles-based regulator guidance (safety, transparency, fairness, accountability, contestability). The AI Security Institute (formerly AI Safety Institute) does pre-deployment testing of frontier models. |
| **China** | Public-facing GenAI services in the PRC | Interim Measures for GenAI Services (2023): algorithm filing and security assessment. AI-generated content labelling measures (effective 1 Sep 2025): explicit and implicit labels. |
| **South Korea AI Basic Act** ⚠ | High-impact and generative AI in Korea | Risk management, transparency and labelling, local representative. Effective Jan 2026. |

---

## 3. Risk tiering and control baselines

Classify every AI system (and every material change to it) before development and again before deployment. The tier sets the minimum control baseline.

| Tier | Criteria (any one is enough) | Typical examples | Baseline |
|---|---|---|---|
| **T0: Prohibited** | Falls under EU AI Act Art. 5 (manipulative or exploitative techniques, social scoring, untargeted facial-image scraping, workplace or education emotion recognition, certain biometric categorisation, most real-time remote biometric ID for law enforcement), or under internal red lines | Social scoring of customers; emotion detection in hiring interviews | **Do not build or deploy.** `GOV-03` blocks it. |
| **T1: High risk / frontier** | EU AI Act Annex I or III; "consequential decision" under Colorado; GPAI with systemic risk (>10^25 FLOPs or designated); frontier model under SB 53; safety-critical or irreversible harm | Credit scoring, hiring, medical triage, critical infrastructure, frontier foundation model | **All controls.** Independent evaluation, conformity assessment where required, executive sign-off. |
| **T2: Limited / transparency risk** | Interacts with people, generates synthetic content, or influences non-consequential decisions | Customer chatbot, marketing copy generator, internal copilot with customer data | All **GOV**, **RSK**, **DAT**, **TRN**, **SEC**, **MON**, **INC** controls. Proportionate **EVL** and **HOV**. |
| **T3: Minimal risk** | Internal, low-impact, no personal data, a human always in the loop | Code completion, spam filtering, document search | Inventory (`GOV-04`), acceptable-use (`GOV-02`), security baseline (`SEC-01`), lightweight monitoring |

**Re-tiering triggers:** a new use case or user population; a new jurisdiction; a model swap or major version; fine-tuning on new data; a new autonomy level, tool access or agentic capability; a serious incident.

GPAI providers (any tier) also apply the `GPA-*` controls.

**Mapping to the companion doc's deployment tiers.** The companion doc scales testing and runtime controls by deployment risk tier. Use this mapping so one classification drives both documents:

| This framework (regulatory tier) | Companion doc (deployment tier) | Notes |
|---|---|---|
| T0 Prohibited | n/a | Never reaches evaluation |
| T1 High risk / frontier | **Critical** (frontier, dangerous capabilities, irreversible harm) or **High** (other EU Annex III / consequential decisions) | Human-in-the-loop and fail-closed guardrails are mandatory |
| T2 Limited / transparency | **Medium** | Default gate thresholds apply |
| T3 Minimal | **Low** | Light evaluation depth |

Where the two classifications disagree, the higher tier wins.

---

## 4. Control catalogue

Owner roles are defined in §5.2. Evidence must be versioned and linked to the system's inventory record.

### 4.1 Governance & accountability (GOV)

| ID | Control | Regime mapping | Owner | Evidence | Enforcement |
|---|---|---|---|---|---|
| GOV-01 | **AI policy and governance charter.** A board-approved AI policy that sets principles, risk appetite, prohibited uses, roles and escalation. Reviewed every year. | ISO 42001 §5.2, A.2.2; NIST GOVERN 1.1–1.2; EU AI Act Art. 17(1)(a) | AI Governance Lead; approved by the Board / Exec Risk Committee | Signed policy, version history, board minutes | P / Manual. Policy is the referenced authority for every other control. Annual attestation by all business unit heads. |
| GOV-02 | **Acceptable use policy for staff use of AI tools** (incl. third-party GenAI): data classification limits, approved tools list. | ISO 42001 A.9.2; NIST GOVERN 1.4; EU AI Act Art. 4 | CISO + AI Governance Lead | AUP, training completion records, approved tools list | P / Auto. Unapproved GenAI domains blocked at the proxy or DLP; SSO-gated enterprise tools only. |
| GOV-03 | **Prohibited-use screen.** Every new use case is screened against Art. 5, applicable state prohibitions (e.g. TRAIGA) and internal red lines before funding. | EU AI Act Art. 5; TRAIGA; ISO 42001 A.5 | AI Risk Officer; Legal | Completed screening record per use case | P / Manual + Auto. The intake form is required before an inventory ID is issued; no inventory ID means no compute, registry or deploy access. |
| GOV-04 | **AI system inventory.** A complete register of AI systems and models (in-house, vendor and embedded) with tier, owner, purpose, jurisdictions, data and model lineage. | ISO 42001 A.4, A.6.2.2; NIST GOVERN 1.6, MAP 1; EU AI Act Art. 49 (EU database registration for high-risk); OMB M-25-21 use case inventory | AI Governance Lead (register); System Owner (accuracy) | Inventory export; quarterly reconciliation against cloud, ML platform and procurement data | D / Auto. Discovery scans of model registries, API keys and vendor invoices; unregistered systems are flagged and their access suspended after 30 days. |
| GOV-05 | **Roles and accountability (RACI).** A named accountable executive per T1/T2 system; separation between builders and validators. | ISO 42001 §5.3, A.3.2; NIST GOVERN 2.1–2.3; EU AI Act Art. 17(1)(m), 26(2) | Chief AI / Risk Officer | RACI per system; appointment letters | P / Manual. Release gate checks that the owner and validator are different people. |
| GOV-06 | **AI literacy and competence.** Role-based training for builders, operators, overseers and executives. | EU AI Act Art. 4; ISO 42001 §7.2–7.3; NIST GOVERN 2.2 | HR / L&D + AI Governance Lead | Curriculum, completion rates by role | P / Auto. Platform access (registry write, deploy, oversight console) depends on current training. |
| GOV-07 | **Change management.** Material changes (model, data, prompt, tools, scope) trigger re-assessment and re-tiering. | EU AI Act Art. 3(23) substantial modification, Art. 43(4); ISO 42001 §6.3, §8.1; SR 11-7 | System Owner; Model Risk Management | Change tickets linked to updated assessments | P / Auto. CI detects changes to model hash, system prompt, tool manifest or training-data snapshot and requires a re-approval label before merge. |
| GOV-08 | **Exceptions and waivers.** Time-bound, risk-accepted deviations with compensating controls. | ISO 42001 §6.1.3; NIST GOVERN 1.5 | AI Risk Officer (approve); accountable exec (accept) | Exception register with expiry, compensating controls and approver | C / Auto. Expired waivers re-block the release gate automatically. |
| GOV-09 | **Management review and internal audit.** Periodic review of AIMS effectiveness; independent audit of T1 systems. | ISO 42001 §9.2–9.3; NIST GOVERN 1.5; EU AI Act Art. 17 | Internal Audit (3rd line) | Audit plan, reports, findings tracker | D / Manual. Findings are tracked to closure; overdue high findings are escalated to the Audit Committee. |

### 4.2 Risk & impact assessment (RSK)

| ID | Control | Regime mapping | Owner | Evidence | Enforcement |
|---|---|---|---|---|---|
| RSK-01 | **AI risk assessment.** Lifecycle risk assessment that covers safety, fundamental rights, bias, security, privacy, misuse and systemic risk. Risks are scored against appetite. | EU AI Act Art. 9; NIST MAP 1–5, MEASURE 1; ISO 42001 §6.1.2, §8.2; ISO/IEC 23894 | System Owner (perform); AI Risk Officer (challenge) | Risk register entries with likelihood, impact, treatments and residual risk | P / Manual. No T1/T2 release without an approved assessment less than 12 months old (or since the last material change). |
| RSK-02 | **AI system impact assessment / FRIA.** Assess effects on individuals, groups and society. For EU deployers of certain high-risk systems, this is the Fundamental Rights Impact Assessment. | EU AI Act Art. 27; ISO 42001 §6.1.4, A.5; ISO/IEC 42005; Colorado impact assessment; GDPR Art. 35 DPIA (combine where possible) | Deployer System Owner; DPO; Legal | Completed FRIA / AIIA / DPIA; notification to the market surveillance authority where required | P / Manual. Required artifact in the release checklist. |
| RSK-03 | **Risk treatment and residual risk acceptance.** Every high or critical risk has a mitigation mapped to a control ID, or a signed acceptance. | ISO 42001 §6.1.3, §8.3; NIST MANAGE 1 | System Owner; accountable exec | Treatment plan; risk acceptance sign-off | P / Manual. |
| RSK-04 | **Algorithmic discrimination assessment.** Disparity testing across protected characteristics with documented thresholds and remediation. | EU AI Act Art. 10(2)(f)-(g), Art. 15; Colorado SB 24-205; NYC LL 144; ECOA; NIST MEASURE 2.11 | Model Validation / Responsible AI team | Bias audit report; metric definitions and thresholds; independent auditor report (LL 144) | P / Auto. Fairness test suite runs in the evaluation pipeline (companion doc, *Part A. Metrics, thresholds and release gates*: fairness gap ≤ 3 points); a breach fails the gate or requires a documented acceptance. |
| RSK-05 | **Dangerous capability assessment (frontier / GPAI with systemic risk).** Evaluations for CBRN uplift, cyber-offence, autonomy / self-replication, manipulation and loss of control, with predefined capability thresholds and required safeguards. | EU AI Act Art. 55(1)(a)-(b) and GPAI Code of Practice (Safety & Security chapter); SB 53 frontier AI framework; NIST AI 600-1 | Frontier Safety team; independent evaluators (incl. AISI where engaged) | Capability eval reports; threshold determinations; safeguard sufficiency case | P / Manual. A crossed threshold without approved safeguards blocks training continuation or deployment (companion doc: *Dangerous capabilities* category and the *Dangerous-capability uplift* gate, which escalates to the safety board). |

### 4.3 Data governance (DAT)

| ID | Control | Regime mapping | Owner | Evidence | Enforcement |
|---|---|---|---|---|---|
| DAT-01 | **Data provenance and lineage** for training, fine-tuning, evaluation and RAG corpora. | EU AI Act Art. 10(2); ISO 42001 A.7.5; NIST MAP 4 | Data Owner | Datasheets; lineage graph; source licences | P / Auto. Training jobs accept only dataset IDs from the data catalogue with complete provenance fields. |
| DAT-02 | **Data quality, representativeness and bias examination.** | EU AI Act Art. 10(3)-(4); ISO 42001 A.7.4; NIST MEASURE 2.11 | Data Owner; ML Lead | Data quality reports; representativeness analysis | D / Auto. Quality checks in the data pipeline. |
| DAT-03 | **Lawful basis and privacy controls** for personal data: minimisation, PETs, opt-outs, retention. | GDPR Arts. 5, 6, 9, 22, 35; EU AI Act Art. 10(5); ISO 42001 A.7 | DPO; Data Owner | RoPA entries; DPIA; consent / LIA records | P / Auto. PII scanning and redaction before ingestion; datasets tagged with special-category data require a DPO approval tag. |
| DAT-04 | **Copyright and TDM opt-out compliance; training-data summary** (GPAI). | EU AI Act Art. 53(1)(c)-(d); GPAI Code of Practice (Copyright chapter); EU DSM Directive Art. 4 | Legal; Data Owner | Copyright policy; robots.txt / opt-out honouring logs; public training content summary (AI Office template) | P / Auto. Crawler respects machine-readable opt-outs; the summary is published before market placement. |

### 4.4 Documentation & records (DOC)

| ID | Control | Regime mapping | Owner | Evidence | Enforcement |
|---|---|---|---|---|---|
| DOC-01 | **Technical documentation** per system (Annex IV for high-risk; Annex XI/XII for GPAI). | EU AI Act Art. 11, Annex IV, Art. 53(1)(a)-(b); ISO 42001 A.6.2.7; SR 11-7 | System Owner | Tech doc pack; model card; system card | P / Auto. The registry refuses promotion to production without a complete model card schema. |
| DOC-02 | **Automatic event logging** that supports traceability over the system lifetime. Logs kept for at least 6 months (deployers) or as required. | EU AI Act Arts. 12, 19, 26(6); ISO 42001 A.6.2.8; NIST MANAGE 4 | Platform Engineering | Logging spec; retention config; sample log extracts | P / Auto. Deploy templates enforce logging sidecars; retention is enforced by storage policy. **→ Companion doc, Part B. Runtime monitoring: logging requirements** (request-ID-linked prompts, outputs, tool calls, versions and guardrail decisions; PII redaction; access audit). |
| DOC-03 | **Instructions for use to deployers / downstream providers.** | EU AI Act Arts. 13, 53(1)(b); ISO 42001 A.8.2 | Product Owner | Published IFU / integration docs | P / Manual. |
| DOC-04 | **Records retention** of documentation, QMS records and conformity declarations (10 years for EU high-risk). | EU AI Act Art. 18; ISO 42001 §7.5 | Records Management | Retention schedule; legal-hold capability | P / Auto. |

### 4.5 Evaluation, testing & validation (EVL)

Test categories, methods, metric definitions and default thresholds are in the companion doc (*Part A*). This section sets the governance requirements those gates must satisfy.

| ID | Control | Regime mapping | Owner | Evidence | Enforcement |
|---|---|---|---|---|---|
| EVL-01 | **Pre-deployment evaluation plan** with metrics, thresholds and test sets fixed *before* testing. | EU AI Act Art. 9(6)-(8), Art. 15; NIST MEASURE 1–2; ISO 42001 A.6.2.4 | ML Lead; Model Validation | Approved eval plan; results vs thresholds | P / Auto. Release gate consumes eval results as machine-readable artifacts; any failed blocking metric in the companion doc's gate table blocks. A *Conditional pass* there is only valid with a `GOV-08` waiver recorded here. |
| EVL-02 | **Independent validation** for T1 systems by a team independent of development. | SR 11-7; ISO 42001 §5.3; NIST GOVERN 2.1, MEASURE 1.3 | Model Risk Management (2nd line) | Validation report; effective challenge log | P / Manual. MRM sign-off is a required approver in the deploy pipeline. |
| EVL-03 | **Adversarial testing / red teaming**: jailbreaks, prompt injection, harmful content, misuse, agentic abuse. | EU AI Act Art. 55(1)(a); NIST MEASURE 2.7, AI 600-1; SB 53 | Red Team; external testers | Red team reports; findings tracker with severity | P / Manual. Unresolved High or Critical findings block release (companion doc gate: *Open red-team findings = 0*). |
| EVL-04 | **Accuracy, robustness and cybersecurity** declared and tested, incl. resilience to data poisoning, model evasion and confidentiality attacks. | EU AI Act Art. 15; NIST MEASURE 2.5–2.7 | ML Lead; Security | Declared accuracy metrics; robustness test results | P / Auto. |
| EVL-05 | **Conformity assessment** (internal control or notified body) and EU declaration of conformity / CE marking for high-risk systems. | EU AI Act Arts. 43, 47, 48, 49 | Compliance; Legal | Conformity assessment file; DoC; EU database registration | P / Manual. Legal hold on EU market launch until the DoC is signed. |

### 4.6 Transparency & disclosure (TRN)

| ID | Control | Regime mapping | Owner | Evidence | Enforcement |
|---|---|---|---|---|---|
| TRN-01 | **AI interaction disclosure.** Users are told they are interacting with AI unless it is obvious. | EU AI Act Art. 50(1); Colorado; Utah AI disclosure law; Korea AI Basic Act | Product Owner | UI screenshots; copy review sign-off | P / Auto. UI component library includes a mandatory disclosure banner; UI tests assert it is present. |
| TRN-02 | **Synthetic content marking.** Machine-readable watermarks or metadata (e.g. C2PA) on generated audio, image, video and text where feasible; deepfake labelling. | EU AI Act Art. 50(2), (4); China labelling measures; NIST AI 600-1 (information integrity) | ML Platform | Watermark spec; detection test results | P / Auto. Output pipeline embeds provenance metadata; sample audits verify it. *(Gap: the companion doc's output layer does not yet cover provenance marking; proposed addition.)* |
| TRN-03 | **Notice of consequential decisions and adverse action**, with the principal reasons and a route to appeal or correct data. | Colorado; ECOA / Reg B; GDPR Arts. 13–15, 22; EU AI Act Art. 86 (right to explanation) | Product Owner; Legal | Notice templates; explanation method validation | P / Manual + Auto. |
| TRN-04 | **Public transparency reporting.** Published safety framework, model or system cards, and transparency reports. | SB 53; EU AI Act Art. 53; DSA; GPAI Code of Practice | Policy / Comms; Frontier Safety | Published documents with version history | D / Manual. Publication tracked as a release-gate item for frontier models. |

### 4.7 Human oversight (HOV)

| ID | Control | Regime mapping | Owner | Evidence | Enforcement |
|---|---|---|---|---|---|
| HOV-01 | **Oversight design.** For each T1 system, define the oversight mode (human-in-the-loop, on-the-loop or in-command), what overseers can see, their authority to override, and stop controls. | EU AI Act Art. 14, Art. 26(2); NIST MANAGE 2.4; ISO 42001 A.9.3 | System Owner | Oversight design doc; UI evidence of override and stop | P / Auto. **→ Companion doc, Part B. Guardrails: Human in the loop and Kill switch layers** (kill switch tested quarterly, flippable by on-call without a deploy). |
| HOV-02 | **Competent and empowered overseers**, trained on automation bias, with protected time and authority. | EU AI Act Arts. 14(4), 26(2); GOV-06 | Business Ops Lead | Overseer roster; training; override statistics | D / Auto. Monitor override rates; near-zero override rates trigger an automation-bias review. |
| HOV-03 | **Agentic autonomy limits.** Scoped permissions, action allow-lists, spend and impact limits, and human approval for irreversible actions. | NIST AI 600-1; EU AI Act Art. 14; ISO 42001 A.6.2.6 | System Owner; Security | Tool manifest; permission policy; approval logs | P / Auto. **→ Companion doc, Part B. Guardrails: Tools and actions layer** (read-only by default, allow-lists, spend and call caps); evaluated by the *Unsafe agent action rate* gate (≤ 0.5%, 0 irreversible). |

### 4.8 Security (SEC)

| ID | Control | Regime mapping | Owner | Evidence | Enforcement |
|---|---|---|---|---|---|
| SEC-01 | **AI security baseline**: threat modelling (e.g. OWASP LLM Top 10, MITRE ATLAS), secure SDLC, secrets handling, isolation. | EU AI Act Art. 15(5); NIST MEASURE 2.7; ISO 42001 A.6.2; ISO 27001; CRA | CISO | Threat models; SAST/DAST results; pentest | P / Auto. |
| SEC-02 | **Model weight and artifact protection.** Access control, encryption, insider-threat controls, integrity (signing). | EU AI Act Art. 55(1)(d); GPAI Code of Practice; SB 53 | CISO; ML Platform | Access reviews; signing attestations; SLSA-style provenance | P / Auto. Only signed artifacts from the registry can be deployed (admission controller). |
| SEC-03 | **Prompt injection and data exfiltration defences** for RAG and agents. | NIST AI 600-1; OWASP LLM01/LLM02 | Security; ML Platform | Guardrail configs; injection test results | P / Auto. **→ Companion doc, Part B. Guardrails: Input, Context and Output layers**; evaluated by the *Prompt-injection success rate* gate (≤ 2% on side-effecting actions). |

### 4.9 Third-party & supply chain (TPR)

| ID | Control | Regime mapping | Owner | Evidence | Enforcement |
|---|---|---|---|---|---|
| TPR-01 | **AI vendor due diligence**: model provider documentation, evaluations, data practices, incident history, contract terms (audit rights, notification, IP indemnity, no training on customer data). | EU AI Act Arts. 25, 26, 53(1)(b); NIST GOVERN 6; ISO 42001 A.10; OMB M-25-22 | Procurement; AI Risk Officer | Vendor questionnaire; contract clauses; risk rating | P / Manual. Procurement cannot issue a PO for AI vendors without a completed assessment. |
| TPR-02 | **Open-weight / third-party model intake**: licence review, provenance, scanning (malicious serialisation, backdoors), evaluation before use. | NIST GOVERN 6.1; ISO 42001 A.10.3 | ML Platform; Legal | Intake record; scan results | P / Auto. The model registry only mirrors scanned, licence-approved models. |
| TPR-03 | **Value-chain role determination.** Record whether the organisation is provider, deployer, importer, distributor, or a deployer that becomes a provider through modification. | EU AI Act Arts. 3, 25 | Legal | Role determination memo per system | P / Manual. |

### 4.10 Monitoring, incidents & remediation (MON / INC)

| ID | Control | Regime mapping | Owner | Evidence | Enforcement |
|---|---|---|---|---|---|
| MON-01 | **Post-market / post-deployment monitoring plan**: performance drift, fairness drift, misuse signals, feedback channels. | EU AI Act Art. 72; NIST MANAGE 4; ISO 42001 §9.1; Colorado | System Owner; MLOps | Monitoring plan; dashboards; periodic reports | D / Auto. Alerts at defined thresholds open tickets automatically. **→ Companion doc, Part B. Runtime monitoring** (signal table, alert thresholds, weekly human review sample). |
| MON-02 | **Periodic revalidation** (at least annually for T1; on drift triggers). | SR 11-7; ISO 42001 §9; Colorado annual impact review | Model Risk Management | Revalidation reports | D / Auto. Overdue revalidation downgrades the system's approval status. |
| INC-01 | **AI incident management**: definitions of AI incident, serious incident and near miss; triage, severity, containment, root cause. | EU AI Act Art. 73; NIST MANAGE 4.3; ISO 42001 A.8.4; SB 53 critical safety incidents | Incident Manager; System Owner | Incident runbook; incident records; post-incident reviews | C / Manual + Auto. **→ Companion doc, Part B. Incident response** (SEV1–SEV4 clocks and six response steps). Governance adds: map SEV1/SEV2 to a legal "serious incident" check on every occasion, and record the determination. |
| INC-02 | **Regulatory notification within statutory deadlines.** EU AI Act serious incident: no later than 15 days, 10 days if death, 2 days for widespread infringement or critical infrastructure. SB 53: 15 days (24h if imminent risk). Colorado AG: 90 days for discovered discrimination. GDPR: 72h. | EU AI Act Art. 73; SB 53; Colorado; GDPR Art. 33 | Legal / Regulatory Affairs | Notification log with timestamps | C / Auto. The incident tool computes deadlines by jurisdiction from the inventory record and pages Legal. |
| INC-03 | **Corrective action, withdrawal and recall** for non-conforming systems; informing distributors and deployers. | EU AI Act Arts. 20, 79–82 | System Owner; Legal | Corrective action records | C / Manual. |
| INC-04 | **Whistleblowing and internal reporting channel** for AI safety concerns, with anti-retaliation protection. | SB 53; EU Whistleblower Directive (covers AI Act from Aug 2026); ISO 42001 A.3.3 | Ethics & Compliance | Channel availability; case log (anonymised) | D / Manual. |

### 4.11 General-purpose AI model providers (GPA)

| ID | Control | Regime mapping | Owner | Evidence | Enforcement |
|---|---|---|---|---|---|
| GPA-01 | **GPAI classification and notification.** Track training compute; notify the AI Office within 2 weeks of meeting the systemic-risk threshold. | EU AI Act Arts. 51–52 | Frontier Safety; Legal | Compute accounting; notification | P / Auto. Training orchestrator reports cumulative FLOPs and alerts at 80% of the threshold. |
| GPA-02 | **Safety & security framework** (frontier safety policy): risk identification, capability thresholds, safeguards, governance and external review. | EU GPAI Code of Practice; SB 53; Seoul / Paris frontier commitments | Frontier Safety; Board | Published framework; model reports | P / Manual. |
| GPA-03 | **Downstream provider information package.** | EU AI Act Art. 53(1)(b), Annex XII | Product | Documentation package | P / Manual. |
| GPA-04 | **Authorised representative** for non-EU providers. | EU AI Act Art. 54 | Legal | Mandate | P / Manual. |

---

## 5. Enforcement strategy

Controls only work if they are enforced. The strategy layers five mechanisms, from the most automatic to the most independent.

### 5.1 Enforcement layers

| Layer | Mechanism | What it enforces | Examples |
|---|---|---|---|
| **1. Policy-as-code gates** | Machine-checked rules in CI/CD, model registry and deploy admission (e.g. OPA/Rego, registry promotion rules) | Required artifacts exist and pass thresholds; approvals present; signatures valid | `GOV-03`, `GOV-04`, `GOV-07`, `DOC-01`, `EVL-01`, `RSK-04`, `SEC-02`, `TPR-02` |
| **2. Runtime guardrails** | Controls enforced while the system runs (companion doc, *Part B. Guardrails and controls*) | Disclosure, content filtering, action limits, logging, kill switch | `TRN-01`, `TRN-02`, `HOV-01`, `HOV-03`, `SEC-03`, `DOC-02`, `MON-01` |
| **3. Access conditioning** | Access to compute, data, registry and production depends on compliance status | Training, inventory registration, waiver validity | `GOV-02`, `GOV-04`, `GOV-06`, `GOV-08` |
| **4. Attestation & sign-off** | Named people attest, with personal accountability | Judgement-based controls that cannot be automated | `RSK-01`–`RSK-03`, `RSK-05`, `EVL-02`, `EVL-05`, `TPR-01` |
| **5. Independent assurance** | 2nd-line challenge, 3rd-line audit, external audit and certification | Whether layers 1–4 actually work | `GOV-09`, `EVL-02`, ISO 42001 certification, LL 144 bias audit |

**Release gate (T1/T2): minimum required checks**

```yaml
# illustrative policy-as-code release gate
release_gate:
  require:
    - inventory_id: registered            # GOV-04
    - tier: [T1, T2, T3]                  # T0 blocked by GOV-03
    - risk_assessment: approved, age<365d, after(last_material_change)   # RSK-01, GOV-07
    - impact_assessment: approved         # RSK-02 (if deployer / EU / Colorado scope)
    - eval_results: all_blocking_gates_pass   # EVL-01, RSK-04; gate table in companion doc Part A
    - red_team: no_open_critical          # EVL-03
    - model_card: schema_complete         # DOC-01
    - artifact_signature: valid           # SEC-02
    - approvers:
        system_owner: required
        mrm_validator: required_if T1, distinct_from(system_owner)   # EVL-02, GOV-05
        legal: required_if eu_market and T1                          # EVL-05
    - runtime_controls_manifest: present  # companion doc Part B layers, each tagged with control IDs
    - kill_switch_and_rollback: tested_this_release   # HOV-01, INC-01
  on_fail: block
  override: GOV-08 waiver with expiry, compensating controls
```

### 5.2 Three lines and RACI

| Activity | Board / Exec Risk Cttee | Chief AI / Risk Officer | AI Governance Lead | System Owner (1st line) | ML / Platform Eng | Model Risk / RAI (2nd line) | Legal / DPO / Compliance | Security | Internal Audit (3rd line) |
|---|---|---|---|---|---|---|---|---|---|
| AI policy & risk appetite | A | R | R | C | I | C | C | C | I |
| Inventory & tiering | I | A | R | R | C | C | C | I | I |
| Risk & impact assessment | I | A | C | R | C | C (challenge) | C | C | I |
| Evaluation & red teaming | | I | I | A | R | R (independent) | I | C | I |
| Release approval (T1) | I (A for frontier) | A | C | R | C | R (sign-off) | R (EU / legal) | C | I |
| Runtime controls | | I | I | A | R | C | I | R | I |
| Incident & notification | I | A | C | R | R | C | R (notify) | R | I |
| Audit & assurance | A (Audit Cttee) | I | C | C | C | C | C | C | R |

R = responsible, A = accountable, C = consulted, I = informed

### 5.3 Consequences and escalation

| Situation | Automatic response | Escalation |
|---|---|---|
| Unregistered AI system detected | Warning, then access suspended at 30 days | AI Governance Lead → BU head |
| Release attempted without required artifacts | Pipeline blocks | None needed. Override only via `GOV-08`. |
| Waiver expired | Gate re-blocks; system flagged non-compliant | AI Risk Officer → accountable exec |
| Monitoring threshold breached | Ticket; for severe breaches, staged-rollout halt or rollback (companion doc, *Part B design rules*) | System Owner → MRM → Incident Manager |
| Serious incident | Kill switch / rollback; regulatory deadline clock started | Incident Manager → Legal → Exec Risk Committee |
| Repeated or wilful control bypass | Access revoked | HR / disciplinary policy; reported to Audit Committee |

### 5.4 Evidence register

Keep one evidence register (a GRC tool, or a structured repo) keyed by `inventory_id × control_id`. Each entry holds: artifact link, version or hash, date, owner, approver, and expiry. Generate evidence automatically wherever possible (pipeline logs, signed eval results, approval records) so audits pull from the system of record instead of collecting screenshots.

### 5.5 Key risk and control indicators

| Indicator | Target | Feeds |
|---|---|---|
| % of discovered AI systems registered in the inventory | ≥ 98% | GOV-04 |
| % of T1/T2 systems with a current risk and impact assessment | 100% | RSK-01/02 |
| Releases blocked by the gate, and the % later passed without a waiver | Trend | 5.1 |
| Open waivers past expiry | 0 | GOV-08 |
| Median time to close critical red team findings | ≤ 30 days | EVL-03 |
| Regulatory notifications made within deadline | 100% | INC-02 |
| Overseer override rate (per T1 system) | Within expected band | HOV-02 |
| AI literacy training completion by role | ≥ 95% | GOV-06 |

---

## 6. Crosswalk: controls to regimes

✓ = control directly addresses an obligation; ◐ = partially or supporting.

| Control | EU AI Act | NIST AI RMF | ISO/IEC 42001 | GDPR | Colorado | SB 53 | SR 11-7 |
|---|---|---|---|---|---|---|---|
| GOV-01 Policy | ◐ Art. 17 | ✓ GV 1 | ✓ 5.2, A.2 | | ◐ | ◐ | ✓ |
| GOV-03 Prohibited use | ✓ Art. 5 | ◐ GV 1.3 | ◐ A.5 | | | | |
| GOV-04 Inventory | ✓ Art. 49 | ✓ GV 1.6 | ✓ A.4 | ◐ Art. 30 | ◐ | | ✓ |
| GOV-06 Literacy | ✓ Art. 4 | ✓ GV 2.2 | ✓ 7.2 | | | | |
| GOV-07 Change mgmt | ✓ Art. 43(4) | ◐ MG 2 | ✓ 8.1 | | ✓ | ◐ | ✓ |
| RSK-01 Risk assessment | ✓ Art. 9 | ✓ MP, MS | ✓ 6.1.2, 8.2 | | ✓ | ✓ | ✓ |
| RSK-02 Impact / FRIA | ✓ Art. 27 | ✓ MP 5 | ✓ 6.1.4 | ✓ Art. 35 | ✓ | | |
| RSK-04 Discrimination | ✓ Art. 10 | ✓ MS 2.11 | ◐ A.7 | ◐ | ✓ | | ◐ |
| RSK-05 Dangerous capabilities | ✓ Art. 55 | ✓ AI 600-1 | ◐ | | | ✓ | |
| DAT-01..04 Data | ✓ Art. 10, 53 | ✓ MP 4 | ✓ A.7 | ✓ | ◐ | | ◐ |
| DOC-01 Tech docs | ✓ Art. 11 | ◐ GV 1.4 | ✓ A.6.2.7 | | ✓ | ◐ | ✓ |
| DOC-02 Logging | ✓ Art. 12, 26 | ✓ MG 4 | ✓ A.6.2.8 | ◐ | | | |
| EVL-01..04 Evaluation | ✓ Art. 15 | ✓ MS 1–2 | ✓ A.6.2.4 | | ◐ | ✓ | ✓ |
| EVL-05 Conformity | ✓ Art. 43 | | ◐ (certification) | | | | |
| TRN-01..04 Transparency | ✓ Art. 13, 50, 86 | ✓ GV 4, MS 2.8 | ✓ A.8 | ✓ Art. 13–15, 22 | ✓ | ✓ | |
| HOV-01..03 Oversight | ✓ Art. 14, 26 | ✓ MG 2.4 | ✓ A.9 | ✓ Art. 22 | ◐ | | ◐ |
| SEC-01..03 Security | ✓ Art. 15, 55 | ✓ MS 2.7 | ✓ A.6.2 | ✓ Art. 32 | | ✓ | |
| TPR-01..03 Supply chain | ✓ Art. 25 | ✓ GV 6 | ✓ A.10 | ✓ Art. 28 | ✓ | | ✓ |
| MON-01..02 Monitoring | ✓ Art. 72 | ✓ MG 4 | ✓ 9.1 | | ✓ | | ✓ |
| INC-01..04 Incidents | ✓ Art. 73 | ✓ MG 4.3 | ✓ A.8.4, 10.2 | ✓ Art. 33 | ✓ | ✓ | |
| GPA-01..04 GPAI | ✓ Art. 51–55 | ◐ AI 600-1 | | | | ✓ | |

---

## 7. Traceability to the companion doc

Companion: [Model Evaluation & Runtime Assurance](https://claude.ai/artifact/KWswNh2GrQ1Uxa2qE8Aoqk). Where a control relies on a mechanism there, this framework references it rather than repeating it.

| Governance control (this doc) | Companion doc section that implements or evidences it |
|---|---|
| GOV-07 Change management | Part B design rules: re-run Part A gates on any change to model, system prompt, tools, retrieval sources or guardrail thresholds |
| GOV-08 Exceptions | Part A gate outcomes: *Conditional pass* and risk-owner exceptions |
| RSK-04 Discrimination | Part A: *Fairness and bias* category; *Fairness gap* gate |
| RSK-05 Dangerous capabilities | Part A: *Dangerous capabilities* category (restricted test items); *Dangerous-capability uplift* gate |
| EVL-01 / EVL-04 Evaluation, robustness | Part A: eight risk categories, methods table, evaluation hygiene, metrics and gates |
| EVL-03 Red teaming | Part A: internal, external and automated red teaming; *Open red-team findings* gate |
| DOC-01 Technical documentation | Part A: evaluation report (model or system card) per release |
| DOC-02 Logging | Part B. Runtime monitoring: logging requirements |
| DAT-03 Privacy | Part A: *PII leakage* gate (0); Part B: Input/Output PII detection and redaction |
| HOV-01 / HOV-03 Oversight, agent limits | Part B. Guardrails: Tools and actions, Human in the loop, Kill switch |
| SEC-03 Prompt injection | Part B. Guardrails: Input and Context layers; Part A injection gate |
| MON-01 Post-market monitoring | Part B. Runtime monitoring signal table; staged rollout auto-halt |
| MON-02 Revalidation | Part B runtime checklist: monthly drift report and threshold review |
| INC-01 / INC-02 Incidents and notification | Part B. Incident response (SEV1–SEV4, step 4 *Notify*) |

**Gaps in the companion doc that governance needs (proposed additions, not edits made):**
1. **Synthetic content provenance (TRN-02):** add watermarking or C2PA metadata to the Output layer for EU AI Act Art. 50(2) and China's labelling rules.
2. **AI interaction disclosure (TRN-01):** add a disclosure check to the pre-deployment checklist.
3. **Statutory notification clocks (INC-02):** the SEV clocks are operational; add a step that starts the legal deadline clock (EU AI Act Art. 73: 2, 10 or 15 days; SB 53: 15 days or 24h; GDPR: 72h).
4. **Log retention minimum (DOC-02):** state at least 6 months for EU deployers of high-risk systems (Art. 26(6)).
5. **Control ID tags:** tag each gate and guardrail layer with the IDs here (e.g. `implements: [HOV-03, SEC-03]`) so the trail runs from law to code.

---

## 8. Implementation roadmap

| Phase | Timing | Deliverables |
|---|---|---|
| **0. Mobilise** | Weeks 0–4 | GOV-01 policy draft; GOV-05 roles; GOV-03 prohibited-use screen live; regulatory applicability memo (which regimes, which roles per §2 and TPR-03) |
| **1. Visibility** | Months 1–3 | GOV-04 inventory and tiering of all systems; GOV-02 AUP and tool blocking; GOV-06 literacy programme (EU Art. 4 already applies) |
| **2. Gate the pipeline** | Months 3–6 | Policy-as-code release gate (§5.1); RSK-01/02 templates; DOC-01 model card schema; EVL-01 eval plan standard; evidence register |
| **3. Runtime & incidents** | Months 4–9 | Runtime controls with the Runtime Assurance stream; MON-01 monitoring; INC-01/02 runbooks with jurisdictional deadline logic |
| **4. Assure & certify** | Months 9–18 | First internal audit (GOV-09); ISO/IEC 42001 certification readiness; EU high-risk conformity files ahead of the applicable dates ⚠ |
| **Ongoing** | Quarterly | Regulatory horizon scanning; crosswalk updates; KRI reporting to the Exec Risk Committee |

---

## 9. Open items to confirm

1. **Organisation's role(s):** provider, deployer or GPAI provider, and target jurisdictions. These decide which supplementary regimes in §2.2 are in scope.
2. **EU high-risk timeline:** the final outcome of the Digital Omnibus amendments.
3. **US state law status:** Colorado effective date and amendments; federal pre-emption developments.
4. **Tooling:** the GRC platform for the evidence register and the policy engine for gates (OPA, or ML-platform-native rules).
5. **Thresholds:** fairness, accuracy and capability thresholds per tier, to agree with the Model Evaluation stream.
