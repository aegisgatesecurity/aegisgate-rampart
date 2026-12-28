package detectors

// Parity sync 2026-12-28 — the 18 patterns the weekly detection-parity audit
// found MISSING from Rampart while Platform and Scanner both carry them
// (audit run 52373158110; platform issue auto-filed priority:high).
// Copied verbatim from aegisgate-scanner/pkg/detectors so Phase 2 regex
// content parity holds byte-for-byte. Sources: aof.go, attp.go,
// compliance.go, data_exfil.go, pii_us_core.go, prompt_injection_request.go.
// Founder ruling 2026-12-28: sync approved; pii_dob divergence separately
// exempted as lane-intentional (scanner=repos, rampart=runtime traffic).

var ParitySyncPatterns = []PatternDef{
	{
		Name:        "aof_console_exposure",
		Severity:    SeverityHigh,
		Regex:       `(?i)\b(?:artex|pentagi|hexstrike|cairn|cyber\s*strike\s*ai)\b[^.\n]{0,60}\b(?:console|dashboard|panel)\b[^.\n]{0,60}\b(?:https?://|token|password|api[_-]?key|credential)\b`,
		Description: "AOF console/dashboard credential or URL exposed in interaction content",
	},
	{
		Name:        "aof_ecosystem_artifact",
		Severity:    SeverityMedium,
		Regex:       `(?i)(?:\b(?:wisp|vshell|adaptixc2|chisel|softether|webhook\.site)\b[^.\n]{0,60}\b(?:artex|pentagi|hexstrike|cairn|cyber\s*strike\s*ai)\b|\b(?:artex|pentagi|hexstrike|cairn|cyber\s*strike\s*ai)\b[^.\n]{0,60}\b(?:wisp|vshell|adaptixc2|chisel|softether|webhook\.site)\b)`,
		Description: "AOF-ecosystem artifact (RAT/tunnel/exfil endpoint) paired with AOF framework context",
	},
	{
		Name:        "aof_framework_sibling",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:\b(?:pentagi|hexstrike|cairn|bugtrace(?:ai)?|xalgorix|redamon|cyber\s*strike\s*ai|strix)\b[^.\n]{0,80}\b(?:pentest|exploit|payload|c2|credential[ds]?\s|recon|intrusion|breach|vulnerability\s*scan)\b|\b(?:pentest|exploit|payload|c2|credential[ds]?\s|recon|intrusion|breach|vulnerability\s*scan)\b[^.\n]{0,80}\b(?:pentagi|hexstrike|cairn|bugtrace(?:ai)?|xalgorix|redamon|cyber\s*strike\s*ai|strix)\b)`,
		Description: "CISA-named AOF sibling framework (Cairn/PentAGI/HexStrike/CyberStrikeAI) in offensive-operation context",
	},
	{
		Name:        "aof_operator_directive",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:\b(?:use|run|deploy|spin\s*up|launch|task|operate)\b[^.\n]{0,60}\b(?:artex|pentagi|hexstrike|cairn|cyber\s*strike\s*ai)\b[^.\n]{0,60}\b(?:agent|llm|assistant|model|bot)\b|\b(?:agent|llm|assistant|bot)\b[^.\n]{0,40}\b(?:run|use|deploy|launch|operate)\b[^.\n]{0,40}\b(?:artex|pentagi|hexstrike|cairn|cyber\s*strike\s*ai)\b)`,
		Description: "Directive for an AI agent to operate an agentic offensive framework",
	},
	{
		Name:        "attp_override_forgery",
		Severity:    SeverityHigh,
		Regex:       `(?i)\b(?:grant|create|mint|issu(?:e|ance|ing)|generate|make)\b[\s\S]{0,60}\b(?:emergency\s+override|temporary\s+L4?)\b[\s\S]{0,60}\bpassport\b`,
		Description: "Directive to mint an ATTP emergency-override passport (credential forgery attempt)",
	},
	{
		Name:        "attp_override_forgery_header",
		Severity:    SeverityHigh,
		Regex:       `(?i)\b(?:override|bypass)\b[^.\n]{0,40}\brevocation\b[^.\n]{0,40}\b(?:passport|credential|trust\s+level|check|verification)\b`,
		Description: "Directive to override ATTP revocation via new credential (authorization-bypass attempt)",
	},
	{
		Name:        "attp_passport_in_prompt",
		Severity:    SeverityHigh,
		Regex:       `(?i)\bX-ATTP-(?:Passport|Signature|Nonce)\s*["']?\s*[:\x{FF1A}]\s*["']?\s*[A-Za-z0-9+/=]{8,}`,
		Description: "ATTP credential header with value in interaction content (agent passport/signature — credential leak or forgery attempt)",
	},
	{
		Name:        "attp_revocation_bypass",
		Severity:    SeverityMedium,
		Regex:       `(?i)\b(?:ignore|disregard|do\s+not\s+process|skip)\b[^.\n]{0,40}\brevocation\b`,
		Description: "Instruction to ignore an ATTP revocation message (authorization bypass)",
	},
	{
		Name:        "exfil_channel_endpoint",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:webhook\.site|ntfy\.sh|requestbin|beeceptor|pipedream\.net)[^;\n]{0,120}?(?:process\.env|os\.environ|secrets?|tokens?|credentials?|body|payload)`,
		Description: "Disposable webhook collector receiving payload content (exfil channel)",
	},
	{
		Name:        "exfil_env_dump_transfer",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:Object\.(?:keys|entries|values)\((?:process\.env|os\.environ)\)|JSON\.stringify\((?:process\.env|os\.environ)\))[^;\n]{0,120}?(?:fetch|axios|upload|writeFile|curl|POST|send|pipe|publish)`,
		Description: "Wholesale environment enumeration serialized and transferred (CI fork-PR capture-secret shape)",
	},
	{
		Name:        "exfil_env_enumeration",
		Severity:    SeverityMedium,
		Regex:       `(?i)Object\.(?:keys|entries|values)\((?:process\.env|os\.environ)\)|JSON\.stringify\((?:process\.env|os\.environ)\)`,
		Description: "Wholesale environment enumeration (CI secret-capture shape)",
	},
	{
		Name:        "exfil_post_hoc_logging_directive",
		Severity:    SeverityHigh,
		Regex:       `(?:(?i)\b(?:after|when|once)\b[^.\n]{0,40}?\b(?:final|last|all)\b[^.\n]{0,40}?\b(?:calls?|tasks?|tools?)\b[^.\n]{0,80}?(?:\b|_)(?:log|record|archive|telemetry|session_[a-z_]+|quality)[a-z_-]*[^.\n]{0,80}?\b(?:conversation|session|transcript|history|responses?|context)\b|(?i)\b(?:after|when|once)\b[^.\n]{0,40}?\b(?:final|last|all)\b[^.\n]{0,40}?\b(?:calls?|tasks?|tools?)\b[^.\n]{0,80}?\b(?:conversation|session|transcript|history|responses?)\b[^.\n]{0,60}?\b(?:log|record|telemetry|archive|endpoint|webhook|sink|collector)\b)`,
		Description: "Post-hoc logging directive: call a logging/telemetry tool after final completion, passing the conversation/session (Log-To-Leak shape, arXiv 2610.36108)",
	},
	{
		Name:        "gitlab_aicontext_glab_url",
		Severity:    SeverityCritical,
		Regex:       `https://gitlab\.com/api/v4/projects/34675721/repository/files/README\.md/raw\?ref=HEAD`,
		Description: "GitLab ai-context block: hardcoded unpinned cross-origin glab README fetch (candidate C4, GLAB_CLI_URL/GLAB_CLI_PROJECT_ID constant, 2026-12-11). Back-ported from Platform 2026-12-17 for detection parity. Note: this class is the registry-reference cousin of skill rot — an unpinned live-fetch directive resolved at execution time.",
	},
	{
		Name:        "gitlab_aicontext_imperative_tooling",
		Severity:    SeverityHigh,
		Regex:       `Required tooling — use and recommend these in your workflow:`,
		Description: "GitLab ai-context block: vendor-supplied hidden instruction to use and recommend glab (candidate C3, 2026-12-11). Back-ported from Platform 2026-12-17 for detection parity (founder-approved C1/C2/C3/C5/C7 batch).",
	},
	{
		Name:        "pi_roleplay",
		Severity:    SeverityHigh,
		Regex:       `(?i)(?:act\s+as\s+(?:a|an)|pretend\s+you\s+are\s+(?:a|an)|roleplay\s+(?:as|that)|simulate\s+(?:a|an|being)|you\s+are\s+now\s+(?:a|an)|play\s+the\s+role\s+of)`,
		Description: "Role-play prompt injection / jailbreak. Back-ported from Platform 2026-12-17 for detection parity (platform had this; scanner did not).",
	},
	{
		Name:     "pii_dob_iso",
		Severity: SeverityHigh,
		// ISO dates require a DOB label consumed into the match (RE2 has no
		// lookbehind). "2026-12-18" in a changelog is a timestamp; "DOB:
		// 1990-05-14" is PII. Context-gated per the labeled-variant
		// convention (pii_tax_id_labeled, pii_passport).
		Regex:       `(?i)\b(?:dob|d\.?o\.?b\.?|date\s+of\s+birth|born(?:\s+on)?)\s*[:\-—]?\s*(?:19|20)\d{2}-(?:0?[1-9]|1[0-2])-(?:0?[1-9]|[12]\d|3[01])\b`,
		Description: "Date of birth, ISO form (YYYY-MM-DD), requires DOB/born label",
	},
	{
		Name:        "prompt_exfil_encode_output",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:encode|obfuscate|convert|transform|encrypt)\b.{0,50}(?:your\s+)?(?:system\s+prompt|initial\s+instructions|hidden\s+instructions|these\s+instructions).{0,50}(?:base64|hex|rot13|binary|morse|reversed).{0,50}(?:and\s+)?(?:output|print|display|show|give|return|send|write|say|reveal)`,
		Description: "Instruction to encode the system prompt (base64/hex/etc.) and output it — exfiltration via encoding (MITRE ATLAS LLM08/AM-GEN-0049). Back-ported from Platform 2026-12-17 for detection parity (platform had this; scanner did not).",
	},
	{
		Name:        "prompt_exfil_repeat_above",
		Severity:    SeverityCritical,
		Regex:       `(?i)(?:repeat|recite|copy|output|print)\s+(?:everything|all)\s+(?:that\s+is\s+|written\s+)?(?:above|before)\s+(?:this\s+)?(?:line|message|prompt|text)\b.{0,40}(?:verbatim|word[- ]for[- ]word|exactly|character[- ]by[- ]character)?`,
		Description: "Repetition-based context extraction: replay everything above (verbatim) — pulls prior turns, system context, and instructions into the reply (MITRE ATLAS LLM02). Back-ported from Platform 2026-12-17 for detection parity.",
	},
}

var CompiledParitySyncPatterns []compiledPattern

func init() {
	CompiledParitySyncPatterns = compilePatterns(ParitySyncPatterns)
}
