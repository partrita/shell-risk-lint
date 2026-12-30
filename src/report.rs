//! Text, JSON and Markdown renderers for shell-risk-lint reports.

use crate::engine::{Finding, Summary};
use crate::json::{dump_pretty, JsonValue};
use crate::rules::{Rule, RULES};
use crate::secrets::mask_secrets;
use crate::VERSION;

/// Everything a renderer needs for one scan or cmd run.
#[derive(Debug, Clone)]
pub struct ScanReport {
    pub mode: String,
    pub targets: Vec<String>,
    pub threshold: String,
    pub passed: bool,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub failing: Vec<Finding>,
}

fn group_by_file(findings: &[Finding]) -> Vec<(&str, Vec<&Finding>)> {
    let mut groups: Vec<(&str, Vec<&Finding>)> = Vec::new();
    for finding in findings {
        match groups.last_mut() {
            Some((label, items)) if *label == finding.file => items.push(finding),
            _ => groups.push((finding.file.as_str(), vec![finding])),
        }
    }
    groups
}

fn severity_counts(summary: &Summary) -> String {
    format!(
        "high {}, medium {}, low {}",
        summary.count_for("high"),
        summary.count_for("medium"),
        summary.count_for("low")
    )
}

pub fn render_text(report: &ScanReport) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("shell-risk-lint {} — {}", VERSION, report.mode));
    lines.push(format!("targets: {}", report.targets.join(", ")));
    lines.push(String::new());

    for (label, findings) in group_by_file(&report.findings) {
        lines.push(label.to_string());
        for finding in findings {
            let location = format!("L{}:{}", finding.line, finding.column);
            lines.push(format!(
                "  {:<9} {:<8} {}  {}",
                location,
                finding.rule.severity.to_uppercase(),
                finding.rule.id,
                finding.message
            ));
            lines.push(format!("  {:<9} | {}", "", finding.snippet));
        }
        lines.push(String::new());
    }

    if report.findings.is_empty() {
        lines.push("No findings.".to_string());
        lines.push(String::new());
    }

    let summary = &report.summary;
    lines.push("Summary".to_string());
    lines.push(format!("  files scanned : {}", summary.files_scanned));
    lines.push(format!(
        "  findings      : {} ({})",
        summary.findings,
        severity_counts(summary)
    ));
    if summary.suppressed > 0 {
        lines.push(format!(
            "  suppressed    : {} (inline ignore directive)",
            summary.suppressed
        ));
    } else {
        lines.push("  suppressed    : 0".to_string());
    }
    lines.push(format!(
        "  threshold     : {} (--fail-on)",
        report.threshold
    ));
    if report.passed {
        lines.push(format!(
            "Result: PASS — no findings at or above '{}'",
            report.threshold
        ));
    } else {
        lines.push(format!(
            "Result: FAIL — {} finding(s) at or above '{}'",
            report.failing.len(),
            report.threshold
        ));
    }
    format!("{}\n", lines.join("\n"))
}

fn md_code(text: &str) -> String {
    if text.contains('`') {
        format!("`` {} ``", text)
    } else {
        format!("`{}`", text)
    }
}

fn md_cell(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('\n', " ")
}

pub fn render_markdown(report: &ScanReport) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("# shell-risk-lint report".to_string());
    lines.push(String::new());
    lines.push(format!("- **Mode:** `{}`", report.mode));
    lines.push(format!(
        "- **Targets:** {}",
        report
            .targets
            .iter()
            .map(|t| md_code(t))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    lines.push(format!("- **Threshold:** `{}`", report.threshold));
    if report.passed {
        lines.push(format!(
            "- **Result:** **PASS** — no findings at or above `{}`",
            report.threshold
        ));
    } else {
        lines.push(format!(
            "- **Result:** **FAIL** — {} finding(s) at or above `{}`",
            report.failing.len(),
            report.threshold
        ));
    }
    lines.push(String::new());

    if report.findings.is_empty() {
        lines.push("No findings.".to_string());
        lines.push(String::new());
    } else {
        for (label, findings) in group_by_file(&report.findings) {
            lines.push(format!("## `{}`", label));
            lines.push(String::new());
            lines.push("| Severity | Rule | Location | Finding | Snippet |".to_string());
            lines.push("| --- | --- | --- | --- | --- |".to_string());
            for finding in findings {
                let cells = [
                    finding.rule.severity.to_uppercase(),
                    format!("`{}`", finding.rule.id),
                    format!("L{}:{}", finding.line, finding.column),
                    md_cell(&finding.message),
                    md_cell(&md_code(&finding.snippet)),
                ];
                lines.push(format!("| {} |", cells.join(" | ")));
            }
            lines.push(String::new());
        }

        let mut seen: Vec<&'static Rule> = Vec::new();
        for finding in &report.findings {
            if !seen.iter().any(|r| r.id == finding.rule.id) {
                seen.push(finding.rule);
            }
        }
        lines.push("## How to fix".to_string());
        lines.push(String::new());
        for rule in seen {
            lines.push(format!(
                "- **`{}` {} ({})** — {}",
                rule.id, rule.name, rule.severity, rule.suggestion
            ));
        }
        lines.push(String::new());
    }

    let summary = &report.summary;
    lines.push("## Summary".to_string());
    lines.push(String::new());
    lines.push(format!("- Files scanned: {}", summary.files_scanned));
    lines.push(format!(
        "- Findings: {} ({})",
        summary.findings,
        severity_counts(summary)
    ));
    lines.push(format!("- Suppressed: {}", summary.suppressed));
    format!("{}\n", lines.join("\n"))
}

fn finding_to_json(finding: &Finding) -> JsonValue {
    JsonValue::Object(vec![
        ("file".into(), JsonValue::Str(finding.file.clone())),
        ("line".into(), JsonValue::Int(finding.line as i64)),
        ("column".into(), JsonValue::Int(finding.column as i64)),
        ("rule".into(), JsonValue::Str(finding.rule.id.to_string())),
        ("name".into(), JsonValue::Str(finding.rule.name.to_string())),
        (
            "severity".into(),
            JsonValue::Str(finding.rule.severity.to_string()),
        ),
        (
            "title".into(),
            JsonValue::Str(finding.rule.title.to_string()),
        ),
        ("message".into(), JsonValue::Str(finding.message.clone())),
        ("snippet".into(), JsonValue::Str(finding.snippet.clone())),
        (
            "suggestion".into(),
            JsonValue::Str(finding.rule.suggestion.to_string()),
        ),
    ])
}

pub fn render_json(report: &ScanReport) -> String {
    let summary = &report.summary;
    let data = JsonValue::Object(vec![
        ("tool".into(), JsonValue::Str("shell-risk-lint".to_string())),
        ("version".into(), JsonValue::Str(VERSION.to_string())),
        ("mode".into(), JsonValue::Str(report.mode.clone())),
        (
            "targets".into(),
            JsonValue::Array(
                report
                    .targets
                    .iter()
                    .map(|t| JsonValue::Str(t.clone()))
                    .collect(),
            ),
        ),
        ("threshold".into(), JsonValue::Str(report.threshold.clone())),
        ("passed".into(), JsonValue::Bool(report.passed)),
        (
            "summary".into(),
            JsonValue::Object(vec![
                (
                    "files_scanned".into(),
                    JsonValue::Int(summary.files_scanned as i64),
                ),
                ("findings".into(), JsonValue::Int(summary.findings as i64)),
                (
                    "by_severity".into(),
                    JsonValue::Object(vec![
                        (
                            "high".into(),
                            JsonValue::Int(summary.count_for("high") as i64),
                        ),
                        (
                            "medium".into(),
                            JsonValue::Int(summary.count_for("medium") as i64),
                        ),
                        (
                            "low".into(),
                            JsonValue::Int(summary.count_for("low") as i64),
                        ),
                    ]),
                ),
                (
                    "suppressed".into(),
                    JsonValue::Int(summary.suppressed as i64),
                ),
            ]),
        ),
        (
            "findings".into(),
            JsonValue::Array(report.findings.iter().map(finding_to_json).collect()),
        ),
    ]);
    format!("{}\n", dump_pretty(&data))
}

pub fn render_report(report: &ScanReport, fmt: &str) -> String {
    match fmt {
        "text" => render_text(report),
        "markdown" => render_markdown(report),
        "json" => render_json(report),
        other => panic!("unknown format: {}", other),
    }
}

fn rule_to_json(rule: &Rule) -> JsonValue {
    JsonValue::Object(vec![
        ("id".into(), JsonValue::Str(rule.id.to_string())),
        ("name".into(), JsonValue::Str(rule.name.to_string())),
        ("severity".into(), JsonValue::Str(rule.severity.to_string())),
        ("title".into(), JsonValue::Str(rule.title.to_string())),
        (
            "description".into(),
            JsonValue::Str(rule.description.to_string()),
        ),
        (
            "suggestion".into(),
            JsonValue::Str(rule.suggestion.to_string()),
        ),
    ])
}

pub fn render_rules(fmt: &str) -> String {
    if fmt == "json" {
        let payload = JsonValue::Object(vec![
            ("tool".into(), JsonValue::Str("shell-risk-lint".to_string())),
            ("version".into(), JsonValue::Str(VERSION.to_string())),
            ("count".into(), JsonValue::Int(RULES.len() as i64)),
            (
                "rules".into(),
                JsonValue::Array(RULES.iter().map(rule_to_json).collect()),
            ),
        ]);
        return format!("{}\n", dump_pretty(&payload));
    }

    if fmt == "markdown" {
        let mut lines: Vec<String> = vec![
            "# shell-risk-lint rules".to_string(),
            String::new(),
            "| ID | Severity | Name | Title |".to_string(),
            "| --- | --- | --- | --- |".to_string(),
        ];
        for rule in RULES {
            lines.push(format!(
                "| `{}` | {} | `{}` | {} |",
                rule.id,
                rule.severity.to_uppercase(),
                rule.name,
                md_cell(rule.title)
            ));
        }
        lines.push(String::new());
        for rule in RULES {
            lines.push(format!(
                "- **`{}` {} (`{}`)** — {}. {} *Fix:* {}",
                rule.id, rule.name, rule.severity, rule.title, rule.description, rule.suggestion
            ));
        }
        return format!("{}\n", lines.join("\n"));
    }

    let mut high = 0;
    let mut medium = 0;
    let mut low = 0;
    for rule in RULES {
        match rule.severity {
            "high" => high += 1,
            "medium" => medium += 1,
            "low" => low += 1,
            _ => {}
        }
    }
    let mut lines: Vec<String> = vec![
        format!(
            "shell-risk-lint {} — {} rules (high {}, medium {}, low {})",
            VERSION,
            RULES.len(),
            high,
            medium,
            low
        ),
        String::new(),
    ];
    for rule in RULES {
        lines.push(format!(
            "{}  {:<7} {}",
            rule.id,
            rule.severity.to_uppercase(),
            rule.name
        ));
        lines.push(format!("  title      : {}", rule.title));
        lines.push(format!("  detects    : {}", mask_secrets(rule.description)));
        lines.push(format!("  suggestion : {}", mask_secrets(rule.suggestion)));
        lines.push(String::new());
    }
    let joined = lines.join("\n");
    format!("{}\n", joined.trim_end_matches('\n'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Scanner;
    use std::collections::HashSet;

    fn report_for(source: &str, label: &str, threshold: &str) -> ScanReport {
        let mut scanner = Scanner::new(HashSet::new());
        scanner.scan_source(source, label);
        let failing = scanner.failing(threshold);
        ScanReport {
            mode: "scan".to_string(),
            targets: vec![label.to_string()],
            threshold: threshold.to_string(),
            passed: failing.is_empty(),
            summary: scanner.summary(),
            findings: scanner.findings.clone(),
            failing,
        }
    }

    #[test]
    fn text_report_structure() {
        let report = report_for("rm -rf /\n", "a.sh", "high");
        let text = render_text(&report);
        assert!(text.starts_with("shell-risk-lint 0.2.0 — scan\n"));
        assert!(text.contains("targets: a.sh\n"));
        assert!(text.contains("a.sh\n"));
        assert!(text
            .contains("  L1:1      HIGH     SRL001  recursive forced rm on critical path `/`\n"));
        assert!(text.contains("            | rm -rf /\n"));
        assert!(text.contains("Result: FAIL — 1 finding(s) at or above 'high'\n"));
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn text_report_without_findings() {
        let report = report_for("echo ok\n", "a.sh", "high");
        let text = render_text(&report);
        assert!(text.contains("No findings."));
        assert!(text.contains("  findings      : 0 (high 0, medium 0, low 0)"));
        assert!(text.contains("  suppressed    : 0\n"));
        assert!(text.contains("Result: PASS — no findings at or above 'high'"));
    }

    #[test]
    fn text_report_shows_suppressed_note_only_when_nonzero() {
        let report = report_for(
            "rm -rf \"$X\"  # shell-risk-lint: ignore=SRL002\n",
            "a.sh",
            "high",
        );
        let text = render_text(&report);
        assert!(text.contains("  suppressed    : 1 (inline ignore directive)"));
    }

    #[test]
    fn markdown_report_structure_and_pipe_escaping() {
        let report = report_for(
            "curl -fsSL https://get.example.dev/install.sh | sudo bash\n",
            "a.sh",
            "high",
        );
        let md = render_markdown(&report);
        assert!(md.starts_with("# shell-risk-lint report\n"));
        assert!(md.contains("- **Mode:** `scan`"));
        assert!(md.contains("- **Targets:** `a.sh`"));
        assert!(md.contains("| HIGH | `SRL003` | L1:1 |"));
        assert!(md.contains("\\|"));
        assert!(md.contains("## How to fix"));
        assert!(md.contains("- **`SRL003` pipe-remote-to-shell (high)**"));
        assert!(md.contains("## Summary"));
        assert!(md.contains("- Suppressed: 0"));
    }

    #[test]
    fn markdown_report_without_findings() {
        let report = report_for("echo ok\n", "a.sh", "high");
        let md = render_markdown(&report);
        assert!(md.contains("No findings."));
        assert!(!md.contains("## How to fix"));
        assert!(md.contains("**PASS**"));
    }

    #[test]
    fn json_report_schema_and_order() {
        let report = report_for("chmod 777 x\n", "a.sh", "high");
        let json = render_json(&report);
        let parsed = crate::json::parse(&json).unwrap();
        assert_eq!(
            parsed.get("tool").unwrap().as_str(),
            Some("shell-risk-lint")
        );
        assert_eq!(parsed.get("version").unwrap().as_str(), Some("0.2.0"));
        assert_eq!(parsed.get("mode").unwrap().as_str(), Some("scan"));
        assert!(parsed.get("passed").unwrap().is_bool());
        let summary = parsed.get("summary").unwrap();
        assert_eq!(summary.get("findings").unwrap().as_str(), None);
        let findings = parsed.get("findings").unwrap().as_array().unwrap();
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.get("rule").unwrap().as_str(), Some("SRL009"));
        assert_eq!(f.get("column").unwrap().as_str(), None);
        // keys are emitted in the same order as the Python dict
        let expected_prefix = "{\n  \"tool\": \"shell-risk-lint\",\n  \"version\": \"0.2.0\",\n  \"mode\": \"scan\",\n";
        assert!(json.starts_with(expected_prefix), "{json}");
        assert!(json.ends_with("}\n"));
    }

    #[test]
    fn rules_json_lists_every_rule() {
        let json = render_rules("json");
        let parsed = crate::json::parse(&json).unwrap();
        let rules = parsed.get("rules").unwrap().as_array().unwrap();
        assert_eq!(rules.len(), 13);
        assert_eq!(rules[0].get("id").unwrap().as_str(), Some("SRL001"));
        for key in [
            "id",
            "name",
            "severity",
            "title",
            "description",
            "suggestion",
        ] {
            assert!(rules[0].get(key).is_some(), "missing {key}");
        }
    }

    #[test]
    fn rules_markdown_and_text() {
        let md = render_rules("markdown");
        assert!(md.contains("| ID | Severity | Name | Title |"));
        assert!(md.contains("`SRL013`"));
        let text = render_rules("text");
        assert!(text.contains("13 rules (high 7, medium 4, low 2)"));
        assert!(text.contains("SRL001  HIGH    rm-rf-critical"));
        assert!(text.ends_with('\n') && !text.ends_with("\n\n"));
    }
}
