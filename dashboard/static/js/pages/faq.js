// FAQ: direct answers about what this product does and does not do. The question and answer text is the FAQS array below, which must stay in step with
// docs/FAQ.md (tests/test_docs_sync.py checks it); this page only changes how it is presented: searchable, grouped by topic, each answer deep-linkable
// (/faq#slug), with a "was this helpful" note. The helpful votes are stored in this browser only and are never sent anywhere.
import { escapeHtml } from "../dom.js";
import { onCleanup, emptyState, debounce } from "../ui.js";
import { copyText } from "../sxKit.js";
import { pageHead, replaceSearch, pageActions } from "../mxKit.js";
import { icon } from "../icons.js";
import { buildFaq, searchFaq, faqCounts, FAQ_CATEGORIES } from "../adminLogic.js";

export const title = "FAQ";

const FAQS = [
  ["How are findings assigned to people and teams?",
    "Each finding can carry an assignee, a team, a work status (open, in progress, blocked, " +
    "resolved) and notes. Teams are first-class records with a manager. Auto-route fills " +
    "gaps from asset ownership (preview first). Ownership Analytics shows coverage and " +
    "workload; Assignments is the work queue; Users & Teams manages people. Resolved is the " +
    "owner's report - the next scan confirms it."],
  ["Does this actually scan production infrastructure?",
    "No. Infra findings are ingested from Tenable/Armis exports or their APIs; " +
    "Quanta itself never touches a target system. The connectors are built against " +
    "each vendor's public API docs and unit-tested against mocked HTTP - they've never " +
    "been exercised against a real Tenable/Armis tenant (no credentials were available " +
    "while building them)."],
  ["Does anything here ever auto-apply to real systems?",
    "No. Every generated Ansible playbook is a reviewable, unexecuted file. The " +
    "dashboard's Run Pipeline and AI Assist actions default to a dry-run/preview and " +
    "require an explicit confirm checkbox to spend real API usage - see the safety " +
    "model in KNOWLEDGE_TRANSFER.md §4.3."],
  ["What languages can the code scanner find vulnerabilities in?",
    "Python, JavaScript/TypeScript, Java, Go, PHP, and Perl source, per " +
    ".claude/agents/vuln-scanner.md's per-language detection guidance. The scanner " +
    "itself is a Claude Code subagent (model-driven static analysis), not a compiled " +
    "tool - it doesn't need a compiler for whatever language it's scanning."],
  ["Is this agent-based or agentless scanning?",
    "Code scanning (/quanta-scan) is agentless - it reads source code already in a git " +
    "repo, nothing is installed on any target. Infrastructure findings come from " +
    "Tenable/Armis, and whether THEY use an agent or an agentless scan is a " +
    "configuration choice made in those tools, not something Quanta re-implements."],
  ["Is this SOC2 / NIST / PCI compliant?",
    "No, and it can't claim to be from a codebase alone - those are audits/" +
    "certifications performed by a licensed third party over operational evidence, not " +
    "a coding deliverable. See docs/COMPLIANCE_MAPPING.md in the repo for an honest, " +
    "explicitly-non-certifying mapping of what exists today to common control " +
    "categories."],
  ["Does it support multiple clients/tenants (MSSP)?",
    "There's a tenant switcher in the sidebar for demo purposes - it partitions the " +
    "same real dataset by asset category to show what an MSSP view could look like. " +
    "It is NOT real per-tenant authentication or data isolation (localStorage-only, " +
    "unconnected to login); that needs a real per-tenant data boundary layered on top " +
    "of the database and auth that already exist today (see KNOWLEDGE_TRANSFER.md " +
    "§11.1). Audited directly " +
    "(2026-09-01): no server route trusts a client-supplied tenant ID today, so " +
    "there's no real gap yet - only a standard (NIST AC-3/AC-4/AC-6, OWASP BOLA) to " +
    "build any future per-team/tenant scoping against from day one (see " +
    "KNOWLEDGE_TRANSFER.md §11)."],
  ["Can I formally accept risk on a finding instead of remediating it?",
    "Yes - the Exceptions page is a real, documented risk-acceptance workflow: " +
    "request an exception with a reason/compensating control, a requester, and an " +
    "approver, with an expiry date it auto-expires against unless revoked first. One " +
    "honest scope limit: an active exception doesn't yet pause SLA-breach counting in " +
    "the priority engine."],
  ["Does it track who owns each asset?",
    "Yes - the Asset Inventory page aggregates every asset with findings against it " +
    "and lets you attach an owner/team, stored in a real, editable local file - not a " +
    "sync from a real CMDB/asset-management system. It also has a CMDB CSV import " +
    "panel to bulk-assign owner/team from an uploaded export."],
  ["Is \"Container Vulnerabilities\" the same as \"Container/Host Runtime Security\"?",
    "No - genuinely different, same build-time-vs-runtime distinction real container-" +
    "security products draw. Container Vulnerabilities (Application Vulnerabilities " +
    "hub) is static Dockerfile/base-image analysis from code scanning. Container/Host " +
    "Runtime Security (Infrastructure hub) is Falco-style behavioral detection on an " +
    "already-running container/host. Different tools, different findings in real " +
    "deployments - kept as two categories here too."],
  ["Are Container and API Vulnerabilities real categories, or placeholders?",
    "Both real, different maturity. Container Vulnerabilities surfaces findings the " +
    "scanner already detected (root user, baked-in secrets, unpinned base image) - they " +
    "were just falling into a generic \"Other\" bucket before a small category-mapping " +
    "fix. API Vulnerabilities is new detection guidance for future scans (missing auth, " +
    "wildcard CORS, mass assignment) - wired up and real, but shows 0 findings today " +
    "since the demo app has no planted example (DAST, by contrast, now has real sample " +
    "data - see the next answer)."],
  ["Where did SAST/DAST/Secrets/SCA/Container/API go from the sidebar?",
    "Still real, working pages - just not separate menu entries. They're cards on the " +
    "Application Vulnerabilities hub (/appsec) instead, so the main menu shows one " +
    "entry per domain, not per sub-category. Infrastructure Vulnerabilities got the " +
    "same treatment: /infrastructure splits it into OS/Network/Network Security/OT-IoT/" +
    "Cloud cards. Cloud Infrastructure and DAST both used to honestly show 0 findings; " +
    "both now have real sample data (~300 each, real CVEs from NVD for Cloud, real " +
    "CWE/OWASP classes for DAST since dynamic-testing bugs aren't CVE-numbered). API " +
    "Vulnerabilities still shows 0, same honest treatment, for the reason above."],
  ["Is the AI Vulnerabilities page's MITRE ATLAS mapping authoritative?",
    "No, and it says so on the page itself. The twelve AI/ML vulnerability categories " +
    "(prompt injection, model poisoning, supply-chain compromise, etc.) each cross-" +
    "reference a MITRE ATLAS tactic/technique - this module's own reading of published " +
    "ATLAS docs, not a verified mapping, same \"suggestion to verify\" posture as the " +
    "existing ATT&CK heat map. Unlike API Vulnerabilities, this one isn't stuck at 0: " +
    "vulnerable-demo-app/ai_assistant.py plants 4 real AI/ML vulnerabilities (hardcoded " +
    "LLM API key, insecure model deserialization, prompt injection, excessive agency), " +
    "a real scan found all 4, and 3 tag against this taxonomy for real - Prompt " +
    "Injection, AI Supply Chain Compromise, and Excessive Agency show genuine non-zero " +
    "counts. Every other category is still honestly at 0 - nothing faked to look " +
    "populated."],
  ["Is the owner suggestion on Asset Inventory real machine learning?",
    "No. It's three transparent, weighted pattern-matching signals - hostname naming " +
    "convention, IP subnet, and asset type (plus MAC vendor matching for type " +
    "suggestions) - against assets that already have an owner, with the exact reasoning " +
    "shown on hover. Not a trained model: this demo's asset list has about a dozen " +
    "entries, far too few to train or validate real ML on. Never auto-applied - a " +
    "one-click \"Use\" button, same posture as the ATT&CK tags and compensating-control " +
    "suggestions."],
  ["Is there real machine learning anywhere in this app now?",
    "Yes, on /ml-insights - real scikit-learn, genuinely fit at request time: " +
    "IsolationForest anomaly detection (per asset type), KMeans risk-archetype " +
    "clustering, and TF-IDF + cosine-similarity \"Similar findings\" search. All three " +
    "are unsupervised (no labeled examples needed), unlike owner suggestion above which " +
    "would need labels this demo doesn't have enough of. It never replaces or feeds into " +
    "the deterministic Remediation Policy or Priority Rules engines, and it still doesn't " +
    "do supervised learning or remediation-outcome prediction - there's no real " +
    "resolved/fixed_at field anywhere to learn that from. See the full FAQ.md entry for " +
    "the complete reasoning."],
  ["Is there a login now? What are the demo credentials?",
    "Yes - a real local login MVP, not a placeholder. Two demo accounts ship in the " +
    "seed file (intentionally public, since it's a demo seed, not a real secret): " +
    "admin@quanta.local / ChangeMe123! (admin) and analyst@quanta.local / " +
    "ChangeMe123! (user). There's also real OpenID Connect (SSO) client code, but it " +
    "stays inert - the \"Sign in with SSO\" button won't even appear - unless a real " +
    "identity provider is configured. See dashboard/README.md's Authentication section " +
    "for the full design, including exactly which routes require login."],
  ["Does a suggested compensating control mean it's approved or certified?",
    "No. The Exceptions request form suggests candidate compensating controls based " +
    "on keywords in the finding's title/description - same explicitly-non-authoritative " +
    "heuristic as the MITRE ATT&CK tagging. It's a drafting aid, not a determination " +
    "that a control is actually in place, adequate, or certified by anyone."],
  ["Is the Inbox real messaging between users?",
    "No. It's a feed of system-generated notifications only - SLA breaches, KEV-listed " +
    "findings, expiring exceptions, pending generic-ingested findings - never a message " +
    "one person wrote to another. Real person-to-person messaging would need the auth/" +
    "user system this wave added plus a persistence layer to store messages against."],
  ["Is the internal/external-facing tag on the Risk dashboard from a real network scan?",
    "No. It's manually set only, exactly like asset ownership - there's no network " +
    "scan, firewall analysis, or exposure-scanning tool behind it. It defaults to " +
    "\"Unknown\" until someone sets it."],
  ["Does Notification Settings actually send real emails?",
    "Yes, if you configure real SMTP (SMTP_HOST/SMTP_PORT/SMTP_FROM_ADDRESS " +
    "environment variables) - genuinely inert until then, honestly shown as " +
    "configured/not-configured rather than implying it works either way. Uses " +
    "Python's stdlib smtplib, no new dependency; not exercised against a real mail " +
    "server during development - send yourself a real test first. Scheduled reports " +
    "and team alerts both run on an in-process timer (hourly by default) that only " +
    "ticks while the dashboard server stays running - point a real external cron at " +
    "POST /api/notification-settings/run-checks-now for delivery that doesn't depend " +
    "on server uptime."],
  ["Does the AD/PAM integration on Remediation Policy connect to a real directory or vault?",
    "AD, yes if configured (AD_SERVER/AD_BASE_DN environment variables) - but strictly " +
    "read-only, only checking group membership for a Remediation Approval, never " +
    "creating/modifying/resetting anything; honestly reported as null (\"not checked\") " +
    "when unconfigured, never faked as pass/fail. PAM is different in kind, not just " +
    "configuration: this app never holds or fetches a live privileged credential at " +
    "all - a generated playbook instead gets a real Vault/CyberArk Ansible lookup " +
    "snippet in its vars block, and the actual secret fetch happens later, when your " +
    "own change-management process runs that playbook. See REMEDIATION_WORKFLOWS.md's " +
    "\"Remediation Policy\" section for the full model."],
  ["What's the difference between an Exception and a Remediation Approval?",
    "Opposite questions. An Exception means \"accept the risk instead of fixing this\" " +
    "- a time-boxed waiver. A Remediation Approval means \"yes, proceed with fixing " +
    "this\" - the human sign-off a normal/emergency-change-type finding needs before " +
    "its generated playbook is considered ready to hand off. A finding only ever needs " +
    "one or the other, never both."],
  ["Why don't domains like IaC/SCA/Runtime have a maintenance window the way OS/Endpoint do?",
    "Because they're genuinely different remediation mechanisms. OS/Endpoint/Network " +
    "really do get a scheduled patch pushed to a running system in a time window. IaC/" +
    "SCA findings get fixed by a pull request merging (auto-mergeable for low-risk " +
    "patch-level changes, the real Renovate/Dependabot convention) - nothing is being " +
    "patched live. Runtime findings (behavioral alerts) are investigative SOC triage, " +
    "not a patchable CVE at all. The cadence/window fields still exist for consistency, " +
    "but for these three, read them as \"how often to check,\" not \"when the outage happens.\""],
  ["Is \"cloud vulnerabilities\" just Kubernetes, or real cloud-provider issues too?",
    "Both, and it's all real. The ~1,400 cloud-infrastructure sample findings are " +
    "genuine NVD-sourced CVEs spanning Kubernetes/Docker/Terraform AND real, provider-" +
    "specific services - Amazon S3/Lambda/IAM/RDS/CloudFormation, Azure Active " +
    "Directory/Storage/DevOps, Google Cloud Storage/SDK. They get the same KEV/EPSS " +
    "enrichment and priority scoring as every other category, plus a dedicated cloud " +
    "Remediation Policy domain with AWS/Azure/GCP-native PAM backends."],
  ["Where does my data go?",
    "Nowhere - everything is local files in this repo (git history, JSON, YAML). " +
    "There's no cloud service and no telemetry."],
  ["How much does a real scan or AI-assist call cost?",
    "Running /quanta-scan or /remediate for real calls the Claude API and spends usage/" +
    "credits, spend-capped via --max-budget-usd (default shown on the Run Pipeline " +
    "page). AI Assist's real (confirmed) calls do the same, at whatever your Claude " +
    "plan's per-request cost is - always preview first, it's free."],
  ["Is Quantum Readiness a real \"quantum vulnerability scanner\"?",
    "No - no such product category exists to honestly claim, since a quantum computer " +
    "capable of breaking real RSA/ECDSA doesn't exist yet. It classifies real, " +
    "already-normalized findings by a disclosed keyword heuristic (same tier as ATT&CK " +
    "tagging) into asymmetric crypto (RSA/ECDSA/Diffie-Hellman - genuinely quantum-" +
    "relevant, Shor's algorithm breaks these) and legacy protocol (SSLv2/SSLv3/3DES/" +
    "RC4/MD5-sig - classically broken already, not itself quantum-relevant). Migration " +
    "guidance cites real NIST FIPS 203/204/205 (Aug 2024) and NIST IR 8547 (draft) - " +
    "2030 deprecation/2035 disallowal for the weaker 112-bit tier, e.g. RSA-2048; CNSA " +
    "2.0 is a separate NSS-specific framework with its own dates, not the same ones. " +
    "Nothing fabricated - every matched " +
    "finding is real, already-shipped sample data."],
  ["Is there a single aggregate score on the main dashboard, like Tenable's Cyber Exposure Score?",
    "Yes, on the Overview page - real-time, not fabricated. Deliberately NOT claimed as " +
    "equivalent to Tenable's Cyber Exposure Score (proprietary, unpublished formula) or " +
    "any other named product - research confirms no citable industry-standard aggregate " +
    "exposure score exists (SSVC is a per-vulnerability decision tree, not a fleet " +
    "aggregate). It's an original, disclosed rollup of three real signals: average " +
    "per-asset Risk Score, CISA KEV prevalence, and average FIRST.org EPSS - see the " +
    "\"How is this calculated?\" panel right under the tile for the full math."],
  ["Is \"staging validated\" on Remediation Approvals a real staging-environment check?",
    "No - metadata only, same honest pattern as ad_group_validated on the same record. " +
    "It records who attests a change was tested in staging and when (ISO/IEC " +
    "27002:2022 §8.32) - no real staging environment behind it. The page also now " +
    "surfaces each finding's real generated-playbook rollback procedure (a genuine " +
    "\"# Rollback: ...\" comment the fixer subagent wrote) - \"Not yet available\" " +
    "honestly means no playbook has been generated for that finding yet."],
  ["Does this use React, Node.js, or Perl? Is there a real Infrastructure-as-Code layer?",
    "No React, no Node.js/npm - deliberately, since this machine had no Node.js/npm " +
    "installed and an untested React build isn't \"modern,\" it's just unverified. See " +
    "dashboard/README.md's \"Why FastAPI + vanilla JS\" section. Perl only appears as " +
    "one of six languages the code scanner can find vulnerabilities IN, not something " +
    "Quanta is built in. Real Infrastructure-as-Code already exists though: the " +
    "remediation-fixer subagents generate real, reviewable Ansible playbooks (or " +
    "PowerShell DSC for Windows) - never auto-applied. /api/*'s JSON contract is " +
    "already the seam a future React frontend would build against."],
  ["How do I log out, and why does it show two different messages?",
    "Logging out (account menu, Profile, or idle-timeout) signs you out first, then " +
    "sends you to a display-only confirmation screen - it shows \"signed out after " +
    "inactivity\" or a generic \"session ended\" message depending on which happened; " +
    "the page itself never calls the logout API."],
  ["How do I change my password?",
    "On the Profile page: one field, a new password (8+ characters). No \"confirm " +
    "password\" or \"current password\" field - submitting changes it immediately."],
  ["How do I add a user or change someone's role/team?",
    "Admin Settings, \"Team Management\" (admin-only). Add User takes email/name/" +
    "password/role/team. For an existing user, role is a per-row dropdown that saves " +
    "on change; team is a free-text field with its own Save button. This is also the " +
    "entire RBAC configuration surface - there's no separate RBAC settings page."],
  ["How do I change an asset's owner, team, IP/MAC, or environment?",
    "Click \"Edit\" on that asset's row in Asset Inventory. The modal covers Owner, " +
    "Team, IP, MAC, Environment, and a remediation-schedule override - each field " +
    "saves independently. Bulk changes come from the CMDB CSV import panel on the " +
    "same page. Internal/external-facing classification is set separately, inline on " +
    "the Risk Management page."],
  ["Can I change an asset's EOL/EOS status?",
    "No - and this is worth being precise about, since it looks editable from a " +
    "distance. EOL/EOS is a read-only badge, computed server-side by matching the " +
    "asset's OS string against a real vendor-lifecycle table. There is no form field " +
    "for it anywhere in the app, on purpose: it's a fact derived from the OS string, " +
    "not an opinion an owner should be able to override."],
  ["How do I request an exception - and is there a separate approval step?",
    "Request one from the Exceptions page: pick the finding, write a reason (keyword-" +
    "suggested compensating controls can be inserted with one click), set an expiry. " +
    "\"Approved by\" is a plain text field filled in at request time - there's no " +
    "separate in-app approval action for exceptions. The only action afterward is " +
    "Revoke (admin-only, active exceptions only); expiry is automatic."],
  ["How do I approve, reject, or trigger a remediation request?",
    "On Remediation Approvals: findings needing change management appear under " +
    "\"awaiting a request.\" Once requested, a row gets Approve (with an optional real " +
    "AD group-membership check), Reject (with a reason), Mark staging validated (an " +
    "attestation, not a real check), and - once approved - Trigger Remediation, which " +
    "is confirm-gated and spends real API usage to generate the playbook."],
  ["How do I connect a scanner?",
    "Admin only, on Connections: add a connection, pick the source (Tenable, Qualys, " +
    "Prisma Cloud, Cortex XSIAM, Infoblox, Axonius or Active Directory), enter its " +
    "credentials, Test connection, then set a schedule or Sync now. Credentials are " +
    "stored encrypted and never shown again. Each sync is a queued job; a second click " +
    "does not queue another. If scanner credentials must stay out of other systems, have " +
    "the scanner push to Quanta with an API key instead."],
  ["How do I open ServiceNow or Jira tickets automatically for urgent findings?",
    "Add a ServiceNow, Jira Cloud or Splunk connection on Connections (a \"push\" " +
    "connection) and set its rule: minimum severity, KEV only, minimum EPSS, and the " +
    "most tickets per run. Each run opens tickets for matching findings not yet sent, " +
    "most urgent first, never duplicating on a re-run. Ticket state is read back each " +
    "sync."],
  ["How do I create an API key for a scanner, SOAR playbook or CI job?",
    "On Connections, in \"Send data to Quanta\", click Create an API key: name it, tick " +
    "only the access it needs (send findings in, report ticket status, read findings out, report controls, AI usage or SIEM alerts) " +
    "and pick an expiry (never, 30, 90 or 365 days). The key is shown once - copy " +
    "it. Send it as Authorization: Bearer <key>. Revoke in the key table stops it " +
    "immediately."],
  ["How do I import a scanner CSV?",
    "On Connections, \"Import a scanner file\": choose a CSV in the Tenable column " +
    "layout, enter a source name, upload. Tick \"this is the complete export\" only if " +
    "the file is everything that scanner currently reports - it then removes that " +
    "source's findings missing from the file."],
  ["How do I see which ticket belongs to a finding?",
    "Open the finding (click its ID). \"External tickets\" lists tickets a push " +
    "connection opened for it: reference, system, state (Open, In progress, Blocked, " +
    "Resolved) and the last error. State flows back each sync and updates the finding's " +
    "assignment status; a resolved ticket does not close the finding - the next scan " +
    "decides."],
  ["How do I set up scheduled reports or team alerts?",
    "Reports generates on-demand snapshots and has its own \"Schedule automatic email " +
    "reports\" panel. Notification Settings is the fuller surface: the same report-" +
    "schedule config, team alert-subscription rules, a Preview-then-confirm Send-Test " +
    "flow, and a \"Run checks now\" button. Real sending needs SMTP configured " +
    "server-side."],
  ["How is AI Assist different from Ask Quanta?",
    "AI Assist calls the real Claude API (explain/draft remediation/summarize a " +
    "finding, confirm-gated, real cost) - free preview of the prompt if unconfirmed. " +
    "Ask Quanta is free and deterministic: it matches a finding ID/CVE/count/asset " +
    "name, or this FAQ's own entries by keyword overlap. It is explicitly not an LLM " +
    "and not a chatbot - there is no persistent conversational chat interface " +
    "anywhere in this app."],
  ["How do I get step-by-step instructions to fix a finding?",
    "Open the finding and read \"How to fix this\": summary, why it matters, ordered steps, how to " +
    "confirm the fix, what to do if you cannot fix it now, effort and references. It says what it " +
    "matched on and is tailored from what Quanta knows (fixed version, KB number, KEV, EPSS, SLA). " +
    "On Code Scan use the \"How to fix\" button. It changes nothing itself and states what Quanta " +
    "can automate for that finding."],
  ["What does Quanta recommend if I cannot fix a finding right now, and how complete is the guidance?",
    "Each entry lists compensating controls. If the asset's firewall and EDR coverage is recorded in " +
    "security_controls.yaml (ships empty) it shows your real coverage; otherwise it says the controls " +
    "are general. The knowledge base is hand-curated for 29 common classes, not every CWE; unmatched " +
    "findings get a generic approach, labelled generic. Compensating controls reduce risk, they do not " +
    "close the finding."],
  ["How are support tickets prioritised, routed and measured?",
    "Priority is impact times urgency (P1 to P4). Routing rules send a ticket to a team queue; team " +
    "members work it and administrators see everything. Each priority has response and resolution " +
    "targets with at-risk and breached states, and the clock pauses while a ticket waits on the " +
    "requester. Analytics cover SLA compliance, first response, time to resolve, reopen rate, backlog " +
    "age and workload by team, plus satisfaction ratings. A ticket can link to a finding. SLA breaches alert " +
    "the assignee, team manager and admins once per level."],
  ["How do I request a new feature, or report a bug?",
    "Open a ticket from the Support page (type: feature request or bug). It is stored in " +
    "this deployment's own database and triaged by your administrators, who can assign it, " +
    "reply, and optionally escalate it to the vendor by email. Nothing goes to a public tracker."],
  ["What do the scopes on a Quanta API key allow?",
    "ingest:write sends findings, scanner files, SARIF and coverage reports in; " +
    "tickets:update reports ticket status changes; read:findings exports findings; " +
    "controls:write reports security controls an EDR or firewall observes; ai-usage:write " +
    "reports AI usage (gateway events or OpenTelemetry JSON); soc:write sends SIEM or XDR " +
    "alerts for triage. Tick only what a given job needs."],
  ["Does Quanta certify compliance, and what is Risk & Compliance for?",
    "No. Quanta supplies evidence and workflow; it does not certify compliance, and a passing " +
    "test shows that Quanta observed something, not that an auditor would agree. The /grc " +
    "page (admin) maps controls in NIST 800-53 r5, CSF 2.0 and an AI-governance set (built-in " +
    "subsets, or a full catalog you import as OSCAL JSON) to automated tests with thresholds " +
    "in remediation/config/grc_tests.yaml, collected about daily."],
  ["How is the app organised, and where do the connectors live?",
    "Into eight modules in the sidebar: Threat Detection & Response (SOC operations, alert triage, hunting, " +
    "detection engineering, threat intelligence, dark web watch, SOAR), Application Security, DevSecOps & Supply " +
    "Chain (control library, SBOMs, fix pull requests, pipeline gates), Infrastructure & Exposure, AI Security, " +
    "Remediation & Workflow, Risk, Governance & Compliance, and Administration. The sidebar shows one module at a " +
    "time (pick another with Switch module or All modules). Each module ends with the connectors that feed it, and All modules (under " +
    "Home) shows what every module holds right now and what to connect when it is empty. Credentials for every " +
    "connector are managed on Connections under Administration."],
  ["What does the API Security page do, and does it change my WAF?",
    "No, it never changes a WAF or gateway. It builds an inventory of your APIs from OpenAPI files " +
    "and the access logs you import (Quanta cannot sniff traffic), checks it against the OWASP API " +
    "Security Top 10 (2023) with an evidence chain and a cURL request a developer can use to confirm " +
    "a true or false positive, and shows what each caller reached. Protection policies (rate limit, " +
    "bad sources, data-loss limit, geography, signature) start in monitor mode; blocking needs a second " +
    "administrator. A policy is sent as a signed request to a URL you own, or turned into AWS WAF / " +
    "Cloud Armor rules for you to review. Data sensitivity comes only from the classification framework you import."],
  ["Is the Hunting & SOC page a SIEM? Does it run hunt queries?",
    "No to both. Quanta knows which assets carry exploitable vulnerabilities, so it proposes " +
    "one hunt per open CVE on the CISA KEV list or with EPSS of 0.5 or more, with the hosts, " +
    "the ATT&CK techniques it tags and ready-made queries rendered as Splunk SPL by a small " +
    "translator for Sigma-style selections. You run them in your own SIEM and record each " +
    "result and the hunt's outcome here (closing needs one)."],
  ["How do SOC cases, queues and escalation work?",
    "On the SOC Operations page, a case sits in the L1, L2 or L3 queue. Priority is impact times " +
    "urgency (P1 to P4), and the acknowledge, pickup and resolve clocks come from the targets in " +
    "remediation/config/soc_ops.yaml. Escalating, resolving or closing needs a written summary of at " +
    "least 20 characters, so the next person never starts cold. A case left in a tier past its resolve " +
    "target moves up one tier automatically, with an event saying why. The Metrics tab shows MTTA, " +
    "MTTR, service-level compliance, backlog and how often the first-look recommendation matched the " +
    "analyst's resolution."],
  ["Which models does the SOC tooling use? Is a language model involved?",
    "Almost none. The alert verdict is a weighted score, reports are assembled from stored data, " +
    "technique identification is a Naive Bayes classifier, the playbook recommender is a similarity-" +
    "weighted success rate, and detection use cases come from counting patterns. A language model is " +
    "used only to draft a playbook and to refine a use case, each asked for explicitly, validated, and " +
    "never acted on automatically. The SOC, Hunting and Detection Engineering document gives the method " +
    "for each."],
  ["Does Quanta crawl the dark web? How do the dark-web sources get in?",
    "No. Quanta never connects to Tor, crawls onion sites, or logs in to forums. On Dark Web Watch it " +
    "reads public ransomware leak-site lists on a schedule and matches them locally against your domains " +
    "and brand names, asks IntelligenceX, DeHashed, LeakCheck or Snusbase about your own domains when you " +
    "add a key (counts and masked identifiers only; passwords are never kept), and takes in the output of " +
    "the crawlers and monitoring platforms your analysts run in an isolated environment, pasted or posted " +
    "to /api/ingest/darkweb. A hit raises a SOC alert."],
  ["Where do threat-model threats come from? Is an LLM involved?",
    "From explicit rules you can read in remediation/threatmodel/rules.py, not an LLM. You " +
    "describe a system as components, data flows and trust zones; the rules raise STRIDE " +
    "threats and recompute them on every read, so an edited model never leaves stale threats. " +
    "Each is scored likelihood x impact, with residual risk reduced by recorded control " +
    "coverage, and joined to live findings by ATT&CK technique or CWE overlap."],
  ["How do I see AI spend, and does Quanta read our prompts?",
    "The /ai-usage page (admin) shows tokens and spend by team, application and model, " +
    "budgets, unusual days, cache-hit rate and AI tools nobody reviewed. Quanta stores " +
    "counts, models, times and attribution only, never prompts or responses. Sources: " +
    "Anthropic and OpenAI usage connections (Admin key), gateway events, OpenTelemetry JSON, " +
    "and Quanta's own calls."],
  ["How do I read the guidance on a finding, and does it change by scan type?",
    "Open the finding (click its ID anywhere) and read \"How to fix this\". Guidance is chosen " +
    "from the finding's scan type and its CWE or asset type: code flaws found by static " +
    "analysis (SAST) or by testing a running app (DAST), vulnerable libraries (SCA, with the " +
    "fixed version and upgrade command when known), committed secrets, " +
    "infrastructure-as-code, container images, CI/CD pipeline weaknesses, test-coverage gaps " +
    "in secu"],
  ["How do I bring in SARIF, pipeline or coverage results from my CI?",
    "Create an API key with the ingest:write scope (Connections, \"Send data to Quanta\"), then " +
    "post the file from your pipeline: SARIF 2.1.0 from Semgrep, CodeQL, ZAP, Trivy, Checkov, " +
    "gitleaks and similar tools to POST /api/ingest/sarif; a Cobertura, JaCoCo or lcov report " +
    "to POST /api/ingest/coverage (only security-relevant files become findings)."],
  ["How do I record a security control on an asset?",
    "Admin only. On Security Controls, under \"Add a control\", enter the asset name or a " +
    "pattern such as WEB-*, choose the kind of control (for example EDR, network filtering, " +
    "MFA), describe it in your own words and click Add control. To load many at once, use \"or " +
    "import a CSV\"."],
  ["What do verified, claimed, absent and unknown mean in the compensating-control advice?",
    "In place (verified): a connector or script observed the control on that asset. In place " +
    "(recorded, not verified): a person recorded it. Not in place: controls are recorded for " +
    "the asset but this mitigation is not among them. Not known for this asset: nothing is " +
    "recorded, so Quanta does not guess."],
  ["How do I build a threat model and review its threats?",
    "Admin only. Under \"New model\", name it and start from an editable example, from your " +
    "assets (components drafted from the findings), or empty. Open the model, adjust " +
    "components, data flows and trust zones in the JSON editor (properties you leave out " +
    "count as not recorded) and click Save model."],
  ["How do I import a framework and collect evidence?",
    "Admin only. On Risk & Compliance, open the Controls tab. The built-in catalogs (NIST " +
    "800-53 r5, CSF 2.0 and an AI-governance set) are subsets. To work against every control, " +
    "use \"Import a full catalog\": give it an id and upload the framework's OSCAL JSON (for a " +
    "licensed standard, your licensed copy in OSCAL form). Then open the Evidence tab and " +
    "click Collect evidence now; it also runs about once a day."],
  ["How do I attest to a control Quanta cannot observe?",
    "On the Controls tab of Risk & Compliance, click Attest beside the control, say whether " +
    "it is effective, partially-effective or ineffective, and give the statement it rests on " +
    "(required). The attestation sits beside the automated evidence rather than replacing it, " +
    "and shows as expired when it is no longer current."],
  ["How do I register a risk?",
    "Admin only. Open the Risk register tab. \"Worth registering\" lists suggestions drawn from " +
    "live findings and threat models: click one to add it. Or fill in \"Add a risk\": title, " +
    "owner, likelihood and impact from 1 to 5, a treatment (mitigate, accept, transfer, " +
    "avoid) with the plan or reason, and a review date. The register shows inherent and " +
    "residual level, owner, status and whether a review is overdue."],
  ["How do I start a hunt from a proposal and close it with an outcome?",
    "Admin only. Quanta is not a SIEM and does not run queries; it proposes where to look and " +
    "you run the queries in your own tool. On Proposed hunts, each card is an open CVE that " +
    "is on the KEV list or has an EPSS of 0.5 or more, with the hosts, the ATT&CK techniques " +
    "Quanta tags and ready-made queries (Splunk SPL, to be adapted to your data model)."],
  ["How do I triage a SOC alert?",
    "Alerts reach Quanta from your SIEM or XDR through POST /api/ingest/alerts with an API " +
    "key that has the soc:write scope. On the Alert triage tab they are ranked by a priority " +
    "that reflects what Quanta knows about the host: its owner, open findings, and " +
    "known-exploited ones, with the reasons listed."],
  ["How do I set an AI budget, and see which AI tools nobody reviewed?",
    "Admin only. AI Usage shows tokens and spend by team, application, model and source. " +
    "Quanta stores counts only, never prompts or responses, and the page lists which sources " +
    "are reporting; cost is reported or estimated, and requests of unknown cost are counted " +
    "separately, never shown as zero."],
  ["How do I feed AI usage into Quanta?",
    "Three ways. Add an Anthropic usage or OpenAI usage connection on Connections, using that " +
    "provider's Admin key. Or post events from a gateway or script to POST " +
    "/api/ingest/ai-usage, or send OpenTelemetry JSON to /api/ingest/otlp/v1/traces, with an " +
    "API key that has the ai-usage:write scope. Quanta's own calls are included. See " +
    "docs/INTEGRATION_API.md."],
  ["How do I register an application?",
    "Admin only. On Applications & SBOM, add an application and fill in environment, " +
    "platform, owner and team, business criticality, whether it is internet-facing and, for " +
    "fix pull requests, its Git provider, repository, default branch and dependency-file " +
    "paths. Criticality and the internet-facing flag feed the ranking, so they are your " +
    "statement, not something Quanta discovers."],
  ["How do I upload or generate an SBOM for an application?",
    "Admin only. On the application's Context & SBOM tab, upload a CycloneDX or SPDX JSON " +
    "file, or generate one from requirements.txt, package.json, package-lock.json, pom.xml " +
    "or go.mod (only a lock file gives transitive dependencies; no package manager is run). " +
    "CI can upload with an ingest:write key to POST /api/ingest/sbom. Quanta ships no " +
    "advisory database: components show as vulnerable only from scanner findings or the " +
    "admin-confirmed OSV check (package URLs only; unit-tested against fakes, not run live)."],
  ["How do I read the dependency and exposure graph and the ranked work?",
    "The graph shows the dependency tree (direct and transitive, with blast radius) and the " +
    "lane from the internet through any recorded WAF, load balancer, DMZ and firewall; with " +
    "nothing recorded the lane is absent, not guessed. Ranked work shows each finding with " +
    "its score breakdown (CVSS, EPSS, KEV, application criticality, package sensitivity, " +
    "attack surface, attack-chain position, a lower multiplier for a denied network path). " +
    "The weights are a disclosed choice, not a standard."],
  ["What do the relationship graphs show, and how do I read them?",
    "Every module has a Relationship graph page (/graphs?module=soc, appsec, devsecops, infra, " +
    "ai, remediation, grc, admin; the first entry in each module's menu). It draws how the things " +
    "in that module are connected, from what Quanta has recorded: alerts with the hosts, users " +
    "and techniques they share (SOC); APIs, endpoints and the data they return (Application " +
    "Security); applications and the packages they share, with the fix pull requests aimed at " +
    "them (DevSecOps); the internet, firewall rules, hops and assets (Infrastructure); AI systems " +
    "and the models, providers and tools they use (AI Security); teams, people and assets with " +
    "their exceptions and approvals (Remediation); controls, evidence and risks (GRC); and " +
    "connections, API key scopes and the modules they feed (Administration). With nothing " +
    "recorded the page says what to connect, and never draws an invented picture. The panel on " +
    "the right reads the structure: clusters are parts that share nothing, choke points are nodes " +
    "many shortest paths pass through, single points of failure are nodes whose removal splits " +
    "their cluster, and a route between two nodes shows the fewest hops that connect them. Click " +
    "a node for its facts, drag to move it, scroll to zoom, filter by kind, change colour and " +
    "size, switch to a table (the keyboard and screen-reader alternative), or download JSON or " +
    "SVG. These measures describe structure, not risk by themselves: a choke point is where paths " +
    "concentrate, so check what sits on it. A graph shows at most the 400 best-connected nodes " +
    "and says so when it caps. The administrator modules' graphs need an administrator."],
  ["What is simulated data, and how do I switch to live data?",
    "Simulated data is demonstration data that goes through the real connector code. A fictional " +
    "estate is rendered into each vendor's real response format and replayed through the " +
    "connector's own request building, paging, parsing, merge and enrichment, so demonstrations " +
    "exercise the real workflows instead of showing a committed file. Every simulated record is " +
    "tagged Simulated, never overwrites a live record, and is refused in a production environment " +
    "unless an operator allows it on purpose. Load it from Connections (Load demonstration data) " +
    "or with 'python cli/quanta_admin.py seed-demo'; remove it with 'seed-demo --remove', which " +
    "deletes only simulated records. To go live, edit the connection from simulation to live, " +
    "enter the real URL and credentials and run it: nothing downstream changes. A production " +
    "deployment should start empty ('python cli/quanta_admin.py clear-sample-data --yes') and use " +
    "only live connections. It proves Quanta's parsing and workflows, not that a vendor's live " +
    "service behaves identically, and no connector has been run against a live account."],
  ["How do I move a change from development to production?",
    "The same container image is promoted unchanged through dev, test and prod; only " +
    "configuration differs (QUANTA_ENV and the per-environment Helm values). Merge to master " +
    "through a pull request with green CI, tag a release vX.Y.Z that matches the VERSION file and " +
    "has a changelog entry, and the release workflow builds the image once, deploys to dev, then " +
    "test (with a smoke test of /healthz, /readyz and the version), then prod, which waits for " +
    "the reviewers configured on the prod GitHub Environment. Run 'python cli/quanta_release.py " +
    "check --target prod' first: it fails on anything that would make prod unsafe (a short " +
    "session secret, bundled sample data, simulation on, pending migrations, no recent backup). " +
    "New features can be switched on per environment in remediation/config/features.yaml, so they " +
    "can be tried in dev before prod. To roll back, 'python cli/quanta_release.py rollback-plan' " +
    "prints the ordered steps (helm rollback, and a database restore only for a release that " +
    "dropped something: schema changes are expand-only). The workflows and Helm overlays are " +
    "checked statically; they have not been run against a live cluster."],
  ["What is the Security Posture Review and how do I read it?",
    "Open Security Posture Review in the Risk, Governance & Compliance module (administrators). " +
    "It assesses what Quanta has recorded, and this deployment's own settings, against ten " +
    "frameworks: zero trust, secure by design, threat modelling, defence in depth, architecture, " +
    "the secure development lifecycle, the AI development lifecycle, software supply chain, AI " +
    "supply chain and open-source dependencies, 194 checks in all. Each check is a pass, partial, " +
    "gap, or not observable, and opens to show the recorded facts it looked at, what to do, and " +
    "the exact setting to change (an environment variable, a config file key, a Helm value or a " +
    "page). A score appears only when enough could be observed; what Quanta cannot see (build " +
    "provenance, backups, model evaluation, endpoint protection state) is listed as not " +
    "observable, never counted as a pass, so an empty estate does not look good. The overview " +
    "ranks the biggest gaps first. The scores and stages are Quanta's own summary (none of the " +
    "standards publishes a number) and the thresholds are in " +
    "remediation/config/posture_policy.yaml. It reads and advises only: it changes nothing and is " +
    "not an audit or certification."],
  ["How do I propose and open a fix pull request?",
    "Admin only. Store a GitHub or GitLab connection, set the repository on the application, " +
    "create a proposal from the ranked work, review it on Fix Pull Requests and approve it. " +
    "Opening is a dry run until you tick confirm, then creates a new branch and a pull " +
    "request. Quanta never merges, never writes to a default or protected branch and refuses " +
    "pipeline files, CODEOWNERS, keys and env files. It runs no package manager or tests, so " +
    "refresh the lock file and run your tests on the branch (the PR opens as a draft when a " +
    "lock file exists). The connectors are unit-tested against fakes, not run on a live host."],
  ["How do I keep pull request status up to date automatically?",
    "An hourly scheduler tick follows open fix pull requests and re-checks merged ones " +
    "against the latest scan; it does nothing when none is open. It is on by default (set " +
    "QUANTA_GITOPS_SYNC to false, 0 or no to turn it off). You can also set up the webhook so " +
    "the host tells Quanta immediately. Fix Pull Requests shows whether each is active."],
  ["How do I set up the GitHub or GitLab webhook?",
    "Set QUANTA_GIT_WEBHOOK_SECRET (or QUANTA_GIT_WEBHOOK_SECRET_FILE), then add a webhook " +
    "for pull request events pointing at POST /api/inbound/git-webhook with the same secret. " +
    "GitHub signs the body (X-Hub-Signature-256); GitLab sends X-Gitlab-Token. No secret " +
    "means every delivery is refused (503), a bad signature gets 401, and a pull request " +
    "Quanta did not open is ignored. Unit-tested against hand-signed payloads; none received " +
    "from a live host."],
  ["What do I do after a merge to get verification sooner?",
    "On the merged proposal, use Queue a rescan on the scanner connections (admin). It queues " +
    "a sync on each enabled scanner pull connection; if none is configured it tells you to " +
    "upload the next scan instead. Then Verify reads that scan."],
  ["Why did my dependency pull request open as a draft?",
    "The repository has a lock file, and Quanta never runs a package manager. Refresh the " +
    "lock file on the branch, run your tests and mark the pull request ready when checks " +
    "pass. The proposal page shows a callout saying so."],
  ["How do I load demo data for the application pages?",
    "Run python cli/quanta_admin.py seed-appsec-demo (optionally --name NAME). It registers a " +
    "demo application from the sample SBOM plus five findings under source appsec-demo and " +
    "prints the network_topology.yaml entry for the exposure lane. --remove undoes exactly " +
    "those. It is sample data, not a scan result."],
  ["How do I use the release gate in CI?",
    "Create an API key with the read:findings scope, then on Pipeline Gates copy the GitHub " +
    "Actions, GitLab CI or shell snippet. It calls GET /api/gate/evaluate and fails the job " +
    "when the result says block. The policy (pipeline_gates.yaml) sets each check to block, " +
    "warn or off; an approved exception is not counted; every evaluation is recorded."],
  ["How do I use the secure design assistant?",
    "Open Secure Design and answer the questionnaire. You get requirements with OWASP ASVS " +
    "references, pipeline controls to put in place and questions for the threat model, from " +
    "explicit rules rather than a model. Treat it as a starting checklist for design review."],
  ["How do I add our own DevSecOps control?",
    "Admin only. On DevSecOps, open the Our own controls tab and add a control specific to " +
    "your organisation. It uses the same evidence model as the built-in library and can be " +
    "edited or deleted later."],
  ["How does this compare to ServiceNow's Vulnerability Response / USEM module?",
    "The core bet is remediation, not just detection: three separate mechanisms by " +
    "asset domain (Ansible playbooks, a real git-PR flow for app code, and a " +
    "compensating-control-only track for OT/IoT) under one RBAC model, rather than " +
    "one generic 'auto-remediate' button. See docs/enterprise-suite/whitepaper.html " +
    "§02 for the full comparison, including where legacy tools still legitimately win."],
  ["Has Quanta filed for, or been granted, any patents?",
    "No. A patent-landscape review (not a legal opinion) found the broad 'AI generates " +
    "a remediation playbook' concept already claimed by other companies' existing " +
    "patents, so that alone is unlikely to be novel. A couple of narrower angles are " +
    "flagged as worth a real attorney's opinion, not claimed as patentable here - see " +
    "docs/enterprise-suite/whitepaper.html §04."],
  ["Why was this incident routed to me?",
    "Open the incident (the SOC page, or /soc?incident=ID) and read \"Why routed here\": it is a " +
    "stored list, not a guess. Quanta first picked the tier from the alert's severity, any " +
    "known-exploited vulnerability on the host, whether the host is a crown jewel, how far the " +
    "kill chain has progressed and the confidence of the first-look verdict. It then picked the " +
    "analyst from those who are available, in shift (or on call for P1 and P2) and under their " +
    "capacity, preferring the right specialty, someone who already worked related incidents, the " +
    "lowest tier that is sufficient and the lightest weighted load. If nobody qualified, the " +
    "incident is queued and the lead is alerted instead of being given to someone who does not " +
    "qualify. An administrator can test the rules without changing anything with 'POST " +
    "/api/soc/routing/preview', and edits them in 'remediation/config/soc_routing.yaml'. " +
    "Reassigning is a recorded action, not a hidden override. See SOC_INCIDENTS."],
  ["Why are there no cases to create?",
    "Analysts do not create cases. Every alert Quanta investigates is grouped into an incident " +
    "automatically (same host, account or public indicator, a burst of the same rule, a shared " +
    "vulnerability, the same technique, a kill-chain step forward), summarised and routed, and " +
    "the existing case row is the work item the incident is routed as, with its service-level " +
    "clocks. Repeats of the same rule on the same host within 30 minutes are counted as " +
    "duplicates, never dropped. Manual creation still exists as an audited exception under More " +
    "on the SOC page: it needs a written reason of at least 10 characters, which is recorded on " +
    "the incident and in the activity log. An alert that was never investigated (below the " +
    "auto-investigate severity floor, or past the per-request cap) is not grouped until someone " +
    "investigates it. Setting 'incidents.enabled: false' in 'soc_routing.yaml' restores the older " +
    "one-case-per-alert rule."],
  ["What is in an incident investigation report, and how far can I trust it?",
    "Open the incident from the SOC page. The report is assembled from stored data, not written " +
    "by a model: a verdict with its rationale, a bounded historical correlation (\"None in 90 " +
    "days\" or the exact counts), an entities table, indicators with reputation, ATT&CK next " +
    "steps, an attack flow and recommended actions. Every statement cites evidence listed in the " +
    "report; a statement with no valid evidence reference is dropped and counted, never filled " +
    "in. Unknown is a value: an owner or privilege no record gives is shown as unknown, and an " +
    "indicator nobody looked up is not-looked-up, never clean. Live evidence (reputation lookups, " +
    "SIEM searches from a fixed query playbook with hard stops) runs only after you confirm, " +
    "private addresses are never sent to the reputation service, and any action that would change " +
    "an environment is flagged as needing a second person. A ServiceNow or Jira ticket sent to " +
    "'POST /api/ingest/itsm-ticket' (key scope 'soc:write') becomes an alert and arrives with the " +
    "report waiting; a comment back to the ticket is a dry run until confirmed and is never " +
    "posted twice. See INVESTIGATION_REPORTS. Built against public documentation and fakes; never " +
    "run against a live SIEM, reputation service or ITSM."],
  ["How do suggested hunts work, and why do they say \"cannot tell\"?",
    "The Threat Hunting page opens on Suggested hunts. Each card is a hypothesis to test (\"if " +
    "this actor is active here, we would expect to see this evidence on these hosts\"), built from " +
    "data Quanta already holds: imported intelligence reports, threat actors for your industry, " +
    "Anthropic CVD advisories, known-exploited vulnerabilities, ATT&CK techniques that no enabled " +
    "detection rule claims, baselines, exposure, identity and the outcomes of past hunts. It " +
    "shows why now (records you can open), the evidence chain, the ATT&CK techniques, ready-made " +
    "SPL, KQL and Sigma leads, likely benign explanations and a scored priority with its working. " +
    "\"Cannot tell\" is deliberate: Quanta only marks a data source as connected when a connection " +
    "proves it, and otherwise says it cannot tell, because your logs may live in a system it " +
    "cannot see. A generator with no data (no reports imported, no industry set, no detection " +
    "rules recorded) says so in a plain sentence, so an empty board is never mistaken for " +
    "\"nothing to hunt\". Accept a hypothesis to create an ordinary hunt, run the leads in your own " +
    "SIEM (or through the confirm-gated Splunk search if you connected one), record each result, " +
    "and close the hunt with an outcome; concluding it feeds the next suggestions, and a hunt " +
    "that found something can be promoted to a detection use case, which never counts as coverage " +
    "until a rule is deployed. Quanta never runs anything by itself. See HUNT_ENGINE."],
  ["How do I feed the attack surface page?",
    "Quanta never scans and never contacts a target. You run discovery tools yourself, only " +
    "against domains and ranges you own or are authorised in writing to test, and import their " +
    "JSON output on Attack Surface (Module 4, administrators) under Import and scope, or from a " +
    "pipeline with 'POST /api/ingest/asm?tool=httpx&scope=example.com' and an API key with the " +
    "'asm:write' scope. Supported: subfinder ('-oJ'), dnsx ('-json'), httpx ('-json', ideally " +
    "with '-tech-detect -web-server -tls-grab'), naabu ('-json') and nuclei ('-jsonl'). First " +
    "declare your scope (domains and CIDR ranges; the seeds CSV is administrator only), because " +
    "an asset outside it is stored and flagged but never raises a finding. Importing the same " +
    "data twice changes nothing; each import records what is new, changed (a new technology or " +
    "certificate) or disappeared, and \"disappeared\" counts only from a complete import " +
    "('complete=true') by a tool that can speak for absence, for the scope you name. Findings " +
    "publish to the queue as source 'asm' on request ('publish=true'). The page always says how " +
    "old the import is. See ATTACK_SURFACE."],
  ["What does the Integrity page check, and what will it repair?",
    "On the Activity Log page, the Integrity tab (administrators) answers three questions: is the " +
    "running code the released code, are the stores consistent, and what can be repaired safely. " +
    "The code check compares a SHA-256 manifest built into the image ('python cli/quanta_admin.py " +
    "integrity-manifest') with the files on disk; a changed policy file under " +
    "'remediation/config/' is reported as a policy change, not tampering, and no manifest reports " +
    "\"no baseline\", never ok. The store checks look at the database, tables against migrations, " +
    "the findings file and its '.bak', orphaned assignments and approvals, stale lock files, file " +
    "snapshots, disk space, clock skew and API key and licence expiry. \"Could not check\" is never " +
    "shown as ok. Exactly four repairs exist: remove lock files whose owner process is gone, " +
    "restore the findings file from its '.bak' (keeping the bad copy), recreate missing tables, " +
    "and rebuild file snapshots. Each previews first, runs only with confirm ('python " +
    "cli/quanta_admin.py check-integrity --heal --confirm' or the page) and is written to the " +
    "activity log. Anything else (a corrupt database, an unknown file, a clock) is reported for a " +
    "person. See INTEGRITY."],
  ["How do I enable the MCP endpoint safely?",
    "It is off until you set 'QUANTA_MCP_ENABLED=true' and restart (until then '/mcp' answers " +
    "404). Then, on Connections, create an API key with the 'mcp:read' and 'read:findings' " +
    "scopes, ideally bound to one team so it sees only that team's findings and assets, and point " +
    "your MCP client at 'https://<your-quanta>/mcp' with an 'Authorization: Bearer' header (the " +
    "Connections page shows a copy-paste config with a placeholder key). Only an API key opens " +
    "it, never a browser session, never anonymous and never a token in a URL. It offers seven " +
    "read-only tools (search findings, get a finding, list assets, known-exploited open findings, " +
    "top priorities, attack paths for an asset and a posture summary), each checked on every " +
    "call, with closed input schemas, size-capped and secret-masked output marked untrusted, rate " +
    "limits and an audit entry for every call and denial (never the result body). It cannot " +
    "change anything. Treat what an assistant does with the answers as you would any export of " +
    "that data: it leaves Quanta. See MCP_ENDPOINT."],
  ["What is the confidence gate, and when can Quanta act without a person?",
    "Some Quanta judgements are typed decisions: a fixed set of answers, each with a probability " +
    "and a confidence, from a deterministic evaluator. The gate routes each decision to auto, " +
    "review or human by the lowest of its probability and confidence against thresholds in " +
    "'remediation/config/decision_policy.yaml' (for the alert verdict: auto at 0.95 or more, " +
    "review at 0.6 or more, otherwise a person decides). Auto is possible only when the policy " +
    "says the decision is reversible and local AND the code says it does not touch a customer " +
    "environment; that second flag is not editable in the YAML. A decision that touches an " +
    "environment (whether a remediation needs a change approval) tops out at review whatever its " +
    "confidence, and a Critical alert is never auto-closed as a likely false positive. The " +
    "shipped starting probabilities are stated priors, below the auto threshold, so nothing " +
    "reaches auto until the calibration report ('GET /api/decisions/calibration', administrators: " +
    "reliability, Brier score, calibration error, override rate) supports raising it; the report " +
    "only recommends and never changes the file. See DECISIONS."],
  ["What are Insights on Home, and what is structured Ask?",
    "Insights are things that changed and why they matter, found by 17 deterministic detectors " +
    "over your own data (new known-exploited findings week over week, SLA trend, a burst of " +
    "findings on one asset, an asset that became internet-facing or lost its owner, a control " +
    "that disappeared, an expiring exception, a stalled approval, a quiet source, a noisy " +
    "detection rule, an alert-volume anomaly and more). Each card has the evidence, a confidence, " +
    "and a next best action on the right page. If a source is unavailable it is a gap note, and " +
    "with too little history it says \"not enough history\" instead of guessing. Snooze, dismiss or " +
    "mark one acted: the decision sticks to the situation across refreshes, and the learned " +
    "weighting is bounded and visible to administrators. Refresh is hourly " +
    "('QUANTA_INSIGHTS=false' turns it off). Ask Quanta tries structured Ask first: a fixed " +
    "grammar is parsed into a structured query, run with your own permissions, and the exact " +
    "query is shown. No model is called. See INSIGHTS."],
  ["What is the Anthropic CVD feed, and how do I use it?",
    "It is a threat-intelligence source: Anthropic's public coordinated-vulnerability-disclosure " +
    "page and its published payload, read only (nothing about your estate is sent, and nothing " +
    "unofficial is read). On Zero-day Watch, an administrator tests the connection and fetches (a " +
    "preview until you confirm); advisories are matched to your findings. A CVE match is exact; a " +
    "name match reuses the zero-day-watch product vocabulary and is NOT a version check. Ledger " +
    "entries that have not yet revealed a project or CVE cannot match. The hourly refresh is off " +
    "unless 'QUANTA_CVD_FEED_REFRESH=true'. Honest limit: the payload schema is undocumented, so " +
    "the parser is tolerant and was never run against the live site; check the first real fetch. " +
    "See CVD_FEED."],
  ["How do I use the command palette and live updates?",
    "Press Ctrl or Cmd+K anywhere to search every page you may open (a module your licence does " +
    "not cover, a page behind a feature flag that is off, and admin-only pages for non-admins are " +
    "not offered), recent pages, actions (switch module, toggle theme, copy link) and findings " +
    "and assets. '/' focuses the search box, '?' lists the shortcuts, and 'g h', 'g m', 'g q' go " +
    "to Home, all modules and the queue. Pages that show live work (the SOC board, the " +
    "notification bell) share one read-only event stream ('GET /api/events'); if it drops, the " +
    "browser falls back to polling and pauses while the tab is hidden. The Design System page " +
    "('/design-system') is the living style guide for the shared components. See UI_KIT and " +
    "SOC_HUNT_UI."],
  ["What if I find a bug or need help?",
    "See the Support page, or docs/SUPPORT.md in the repo."],
];

const VOTE_KEY = "quanta.faq.votes";
const readVotes = () => { try { return JSON.parse(window.localStorage.getItem(VOTE_KEY) || "{}"); } catch { return {}; } };
const writeVotes = (v) => { try { window.localStorage.setItem(VOTE_KEY, JSON.stringify(v)); } catch { /* private window: the vote is simply not remembered */ } };
const reEscape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export async function render(container) {
  const items = buildFaq(FAQS);
  const counts = faqCounts(items);
  const params = new URLSearchParams(window.location.search);
  const st = { q: params.get("q") || "", cat: FAQ_CATEGORIES.includes(params.get("topic")) ? params.get("topic") : "", open: new Set(window.location.hash ? [decodeURIComponent(window.location.hash.slice(1))] : []), scrolled: false };
  let votes = readVotes();
  let alive = true;
  onCleanup(() => { alive = false; });

  container.innerHTML = `${pageHead({ title: "FAQ", sub: "Direct answers about what this product does and does not do today. No marketing language." })}
    <div class="ad-bar"><label class="ad-search ad-grow"><span class="ui-sr">Search the FAQ</span>${icon("search", 15)}<input type="search" id="faq-q" placeholder="Search questions and answers" value="${escapeHtml(st.q)}" autocomplete="off"></label>
      <button type="button" class="ui-btn ui-btn-ghost" id="faq-all">Expand all</button><button type="button" class="ui-btn ui-btn-ghost" id="faq-none">Collapse all</button></div>
    <div class="ad-chips ad-topics" role="group" aria-label="Topics"><button type="button" class="ad-facet" data-topic="" aria-pressed="${st.cat === ""}"><span>All</span><b>${items.length}</b></button>
      ${FAQ_CATEGORIES.filter((c) => counts[c]).map((c) => `<button type="button" class="ad-facet" data-topic="${escapeHtml(c)}" aria-pressed="${st.cat === c}"><span>${escapeHtml(c)}</span><b>${counts[c]}</b></button>`).join("")}</div>
    <p class="ui-muted" id="faq-n" role="status"></p><div class="ad-faq" id="faq-list"></div>
    <p class="ui-muted">Did not find it? Ask <a href="/ask" data-link>Ask Quanta</a> (free, searches this app's own content) or <a href="/support" data-link>open a ticket</a>.</p>`;
  const list = container.querySelector("#faq-list");
  const thanks = (v) => (v === "up" ? "Thanks, glad it helped." : v === "down" ? "Thanks. If you still need help, open a ticket." : "Was this helpful?");

  function draw() {
    if (!alive) return;
    const rows = searchFaq(items, st.q, st.cat);
    container.querySelector("#faq-n").textContent = `${rows.length} of ${items.length} answers${st.q ? ` match "${st.q}"` : ""}`;
    if (!rows.length) { list.innerHTML = emptyState({ title: "No answer matches", body: "Try fewer words, or clear the topic.", actionLabel: "Open a ticket", actionHref: "/support" }); return; }
    const words = st.q.trim().split(/\s+/).filter(Boolean);
    const mark = (t) => { let out = escapeHtml(t); for (const w of words) out = out.replace(new RegExp(`(${reEscape(escapeHtml(w))})`, "ig"), "<mark>$1</mark>"); return out; };
    const groups = new Map();
    for (const r of rows) { if (!groups.has(r.category)) groups.set(r.category, []); groups.get(r.category).push(r); }
    list.innerHTML = [...groups.entries()].map(([cat, rs]) => `<section class="ad-faq-group" aria-label="${escapeHtml(cat)}"><h3>${escapeHtml(cat)}</h3>${rs.map((r) => `<details class="ad-faq-item" id="${escapeHtml(r.slug)}" data-slug="${escapeHtml(r.slug)}"${st.open.has(r.slug) ? " open" : ""}>
        <summary>${mark(r.question)}</summary><div class="ad-faq-a"><p>${mark(r.answer)}</p>
        <div class="ad-faq-foot"><span class="ui-muted" data-vote-msg="${escapeHtml(r.slug)}">${thanks(votes[r.slug])}</span>
          <button type="button" class="ui-btn ui-btn-ghost" data-vote="up" data-s="${escapeHtml(r.slug)}" aria-pressed="${votes[r.slug] === "up"}" aria-label="Yes, this was helpful">Yes</button>
          <button type="button" class="ui-btn ui-btn-ghost" data-vote="down" data-s="${escapeHtml(r.slug)}" aria-pressed="${votes[r.slug] === "down"}" aria-label="No, this was not helpful">No</button>
          <button type="button" class="ui-btn ui-btn-ghost" data-link-copy="${escapeHtml(r.slug)}" aria-label="Copy a link to this answer">Copy link</button></div></div></details>`).join("")}</section>`).join("");
    const target = window.location.hash && document.getElementById(decodeURIComponent(window.location.hash.slice(1)));
    if (target && !st.scrolled) { st.scrolled = true; target.scrollIntoView({ block: "start" }); }
  }
  const sync = () => { const p = new URLSearchParams(); if (st.q) p.set("q", st.q); if (st.cat) p.set("topic", st.cat); replaceSearch(p.toString() ? `?${p}` : ""); };
  container.querySelector("#faq-q").addEventListener("input", debounce((e) => { st.q = e.target.value; sync(); draw(); }, 150));
  container.querySelector(".ad-topics").addEventListener("click", (e) => {
    const b = e.target.closest("[data-topic]"); if (!b) return;
    st.cat = b.dataset.topic; container.querySelectorAll("[data-topic]").forEach((x) => x.setAttribute("aria-pressed", String(x === b))); sync(); draw();
  });
  container.querySelector("#faq-all").addEventListener("click", () => { list.querySelectorAll("details").forEach((d) => { d.open = true; st.open.add(d.dataset.slug); }); });
  container.querySelector("#faq-none").addEventListener("click", () => { list.querySelectorAll("details").forEach((d) => { d.open = false; }); st.open.clear(); });
  list.addEventListener("toggle", (e) => { const d = e.target; if (!d.dataset || !d.dataset.slug) return; if (d.open) st.open.add(d.dataset.slug); else st.open.delete(d.dataset.slug); }, true);
  list.addEventListener("click", (e) => {
    const v = e.target.closest("[data-vote]");
    if (v) {
      votes = { ...votes, [v.dataset.s]: v.dataset.vote }; writeVotes(votes);
      list.querySelectorAll("[data-vote-msg]").forEach((m) => { if (m.dataset.voteMsg === v.dataset.s) m.textContent = thanks(v.dataset.vote); });
      list.querySelectorAll("[data-vote]").forEach((b) => { if (b.dataset.s === v.dataset.s) b.setAttribute("aria-pressed", String(b.dataset.vote === v.dataset.vote)); });
      return;
    }
    const c = e.target.closest("[data-link-copy]");
    if (c) { copyText(`${window.location.origin}/faq#${c.dataset.linkCopy}`, "Link copied"); window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}#${c.dataset.linkCopy}`); }
  });
  pageActions([{ label: "FAQ: search the FAQ", icon: "faq", run: () => container.querySelector("#faq-q").focus() }]);
  draw();
}
