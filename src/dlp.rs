use regex::bytes::{NoExpand, Regex};
use serde_json::Value;
use tracing::{debug, trace};

use crate::config::{DlpAction, DlpPattern};

/// Maximum depth when unwrapping JSON objects/arrays encoded inside JSON strings
/// (e.g. OpenAI `tool_calls[].function.arguments`).
const MAX_NESTED_JSON_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedactMode {
    /// Apply only patterns configured with [`DlpAction::Redact`].
    RedactOnly,
    /// Apply all patterns regardless of [`DlpAction`].
    All,
}

impl RedactMode {
    fn applies(self, action: DlpAction) -> bool {
        match self {
            Self::RedactOnly => action == DlpAction::Redact,
            Self::All => true,
        }
    }
}

fn first_non_ws_byte(bytes: &[u8]) -> Option<u8> {
    bytes
        .iter()
        .copied()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn looks_like_json_container(bytes: &[u8]) -> bool {
    matches!(first_non_ws_byte(bytes), Some(b'{' | b'['))
}

fn parse_json_body(body: &[u8]) -> Option<Value> {
    if !matches!(first_non_ws_byte(body), Some(b'{' | b'[' | b'"')) {
        return None;
    }
    let value = serde_json::from_slice::<Value>(body).ok()?;
    match value {
        Value::Object(_) | Value::Array(_) | Value::String(_) => Some(value),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct CompiledPattern {
    pub name: String,
    pub regex: Regex,
    pub action: DlpAction,
}

#[derive(Debug, Clone)]
pub struct DlpScanner {
    patterns: Vec<CompiledPattern>,
    scan_responses: bool,
}

/// Result of scanning bytes for sensitive data.
#[derive(Debug, Clone)]
pub struct ScanResult {
    /// Pattern names that matched with action=block.
    pub blocked: Vec<String>,
    /// The bytes with action=redact patterns replaced.
    pub redacted: Vec<u8>,
    /// Whether any redaction was applied.
    pub was_redacted: bool,
}

impl DlpScanner {
    pub fn new(patterns: &[DlpPattern], scan_responses: bool) -> Result<Self, regex::Error> {
        let compiled = patterns
            .iter()
            .map(|p| {
                trace!(name = %p.name, action = ?p.action, "Compiling DLP pattern");
                Ok(CompiledPattern {
                    name: p.name.clone(),
                    regex: Regex::new(&p.regex)?,
                    action: p.action,
                })
            })
            .collect::<Result<Vec<_>, regex::Error>>()?;
        debug!(
            pattern_count = compiled.len(),
            scan_responses, "DLP scanner initialized"
        );
        Ok(Self {
            patterns: compiled,
            scan_responses,
        })
    }

    /// Marks any block-action pattern that matches `input`.
    fn scan_bytes_for_block(&self, input: &[u8], block_matched: &mut Option<&mut [bool]>) {
        let Some(matched) = block_matched.as_deref_mut() else {
            return;
        };
        for (idx, p) in self.patterns.iter().enumerate() {
            if p.action == DlpAction::Block && !matched[idx] && p.regex.is_match(input) {
                matched[idx] = true;
            }
        }
    }

    /// Applies applicable redaction patterns to `input`.
    /// Returns `Some(redacted)` if at least one pattern matched, or `None` if clean.
    fn redact_bytes(
        &self,
        input: &[u8],
        redact_matched: &mut [bool],
        mode: RedactMode,
    ) -> Option<Vec<u8>> {
        let mut current: Option<Vec<u8>> = None;

        for (idx, p) in self.patterns.iter().enumerate() {
            if !mode.applies(p.action) {
                continue;
            }
            let haystack = current.as_deref().unwrap_or(input);
            if p.regex.is_match(haystack) {
                let replacement = format!("[REDACTED:{}]", p.name);
                current = Some(
                    p.regex
                        .replace_all(haystack, NoExpand(replacement.as_bytes()))
                        .into_owned(),
                );
                redact_matched[idx] = true;
            }
        }

        current
    }

    fn redact_str(
        &self,
        input: &str,
        redact_matched: &mut [bool],
        mode: RedactMode,
    ) -> Option<String> {
        let bytes = self.redact_bytes(input.as_bytes(), redact_matched, mode)?;
        Some(
            String::from_utf8(bytes)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        )
    }

    fn matches_any_redact(&self, input: &[u8], mode: RedactMode) -> bool {
        self.patterns
            .iter()
            .any(|p| mode.applies(p.action) && p.regex.is_match(input))
    }

    /// Recursively scans and redacts unescaped JSON values so regex matches cannot
    /// consume JSON escape sequences or structural delimiters.
    fn process_json_value(
        &self,
        value: &mut Value,
        block_matched: &mut Option<&mut [bool]>,
        redact_matched: &mut [bool],
        mode: RedactMode,
        any_redacted: &mut bool,
        depth: usize,
    ) {
        match value {
            Value::String(s) => {
                if depth < MAX_NESTED_JSON_DEPTH
                    && looks_like_json_container(s.as_bytes())
                    && let Ok(mut nested) = serde_json::from_str::<Value>(s)
                    && matches!(nested, Value::Object(_) | Value::Array(_))
                {
                    let mut nested_redacted = false;
                    self.process_json_value(
                        &mut nested,
                        block_matched,
                        redact_matched,
                        mode,
                        &mut nested_redacted,
                        depth + 1,
                    );
                    if nested_redacted && let Ok(serialized) = serde_json::to_string(&nested) {
                        *s = serialized;
                        *any_redacted = true;
                    }
                    return;
                }

                self.scan_bytes_for_block(s.as_bytes(), block_matched);
                if let Some(new_s) = self.redact_str(s, redact_matched, mode) {
                    *s = new_s;
                    *any_redacted = true;
                }
            }
            Value::Number(n) => {
                let raw = n.to_string();
                self.scan_bytes_for_block(raw.as_bytes(), block_matched);
                if let Some(new_s) = self.redact_str(&raw, redact_matched, mode) {
                    *value = Value::String(new_s);
                    *any_redacted = true;
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.process_json_value(
                        item,
                        block_matched,
                        redact_matched,
                        mode,
                        any_redacted,
                        depth,
                    );
                }
            }
            Value::Object(map) => {
                let mut any_key_redacted = false;
                for (k, v) in map.iter_mut() {
                    self.scan_bytes_for_block(k.as_bytes(), block_matched);
                    if self.matches_any_redact(k.as_bytes(), mode) {
                        any_key_redacted = true;
                    }
                    self.process_json_value(
                        v,
                        block_matched,
                        redact_matched,
                        mode,
                        any_redacted,
                        depth,
                    );
                }
                if any_key_redacted {
                    let old_map = std::mem::take(map);
                    for (k, v) in old_map {
                        let new_k = match self.redact_str(&k, redact_matched, mode) {
                            Some(redacted_k) => {
                                *any_redacted = true;
                                redacted_k
                            }
                            None => k,
                        };
                        map.insert(new_k, v);
                    }
                }
            }
            Value::Bool(_) | Value::Null => {}
        }
    }

    fn collect_matched_names(&self, matched: &[bool], log_message: &'static str) -> Vec<String> {
        self.patterns
            .iter()
            .enumerate()
            .filter(|(idx, _)| matched[*idx])
            .map(|(_, p)| {
                debug!(pattern = %p.name, "{log_message}");
                p.name.clone()
            })
            .collect()
    }

    /// Scans body and applies both block detection and redaction.
    /// Returns blocked pattern names and redacted body.
    pub fn scan_and_redact(&self, body: &[u8]) -> ScanResult {
        trace!(
            body_len = body.len(),
            "Scanning body for block+redact patterns"
        );
        if self.patterns.is_empty() {
            return ScanResult {
                blocked: Vec::new(),
                redacted: body.to_vec(),
                was_redacted: false,
            };
        }

        let mut block_matched = vec![false; self.patterns.len()];
        let mut redact_matched = vec![false; self.patterns.len()];

        let redacted = if let Some(mut value) = parse_json_body(body) {
            let mut any_redacted = false;
            let mut block_slot = Some(block_matched.as_mut_slice());
            self.process_json_value(
                &mut value,
                &mut block_slot,
                &mut redact_matched,
                RedactMode::RedactOnly,
                &mut any_redacted,
                0,
            );
            if any_redacted {
                serde_json::to_vec(&value).unwrap_or_else(|_| body.to_vec())
            } else {
                body.to_vec()
            }
        } else {
            let mut block_slot = Some(block_matched.as_mut_slice());
            self.scan_bytes_for_block(body, &mut block_slot);
            self.redact_bytes(body, &mut redact_matched, RedactMode::RedactOnly)
                .unwrap_or_else(|| body.to_vec())
        };

        let blocked = self.collect_matched_names(&block_matched, "Block pattern matched");
        let redacted_names =
            self.collect_matched_names(&redact_matched, "Redact pattern matched, masking PII");
        let was_redacted = !redacted_names.is_empty();

        trace!(
            blocked_count = blocked.len(),
            was_redacted, "Scan-and-redact complete"
        );

        ScanResult {
            blocked,
            redacted,
            was_redacted,
        }
    }

    /// Redacts all sensitive data (both block and redact patterns) from body.
    /// Used for response scanning where we want to redact rather than block.
    pub fn redact_all(&self, body: &[u8]) -> (Vec<u8>, Vec<String>) {
        trace!(body_len = body.len(), "Redacting all patterns from body");
        if self.patterns.is_empty() {
            return (body.to_vec(), Vec::new());
        }

        let mut redact_matched = vec![false; self.patterns.len()];

        let redacted = if let Some(mut value) = parse_json_body(body) {
            let mut any_redacted = false;
            let mut block_slot = None;
            self.process_json_value(
                &mut value,
                &mut block_slot,
                &mut redact_matched,
                RedactMode::All,
                &mut any_redacted,
                0,
            );
            if any_redacted {
                serde_json::to_vec(&value).unwrap_or_else(|_| body.to_vec())
            } else {
                body.to_vec()
            }
        } else {
            self.redact_bytes(body, &mut redact_matched, RedactMode::All)
                .unwrap_or_else(|| body.to_vec())
        };

        let redacted_names =
            self.collect_matched_names(&redact_matched, "Redact pattern matched, masking PII");
        trace!(redacted_count = redacted_names.len(), "Redact-all complete");
        (redacted, redacted_names)
    }

    /// Whether response scanning is enabled.
    pub fn scan_responses(&self) -> bool {
        self.scan_responses
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DlpPattern;

    fn default_patterns() -> Vec<DlpPattern> {
        vec![
            DlpPattern {
                name: "credit_card".to_string(),
                regex: r"\b(?:\d[ -]*?){13,19}\b".to_string(),
                action: DlpAction::Block,
            },
            DlpPattern {
                name: "ssn".to_string(),
                regex: r"\b\d{3}-\d{2}-\d{4}\b".to_string(),
                action: DlpAction::Block,
            },
            DlpPattern {
                name: "email".to_string(),
                regex: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b".to_string(),
                action: DlpAction::Block,
            },
        ]
    }

    fn mixed_patterns() -> Vec<DlpPattern> {
        vec![
            DlpPattern {
                name: "ssn".to_string(),
                regex: r"\b\d{3}-\d{2}-\d{4}\b".to_string(),
                action: DlpAction::Block,
            },
            DlpPattern {
                name: "email".to_string(),
                regex: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b".to_string(),
                action: DlpAction::Redact,
            },
            DlpPattern {
                name: "phone_number".to_string(),
                regex: r"\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}\b".to_string(),
                action: DlpAction::Redact,
            },
        ]
    }

    fn subslice(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    #[test]
    fn test_detect_credit_card() {
        let scanner = DlpScanner::new(&default_patterns(), false).unwrap();
        let result = scanner.scan_and_redact(b"My card is 4111 1111 1111 1111 please charge it");
        assert!(result.blocked.contains(&"credit_card".to_string()));
    }

    #[test]
    fn test_detect_ssn() {
        let scanner = DlpScanner::new(&default_patterns(), false).unwrap();
        let result = scanner.scan_and_redact(b"My SSN is 123-45-6789");
        assert!(result.blocked.contains(&"ssn".to_string()));
    }

    #[test]
    fn test_detect_email() {
        let scanner = DlpScanner::new(&default_patterns(), false).unwrap();
        let result = scanner.scan_and_redact(b"Contact me at user@example.com");
        assert!(result.blocked.contains(&"email".to_string()));
    }

    #[test]
    fn test_no_sensitive_data() {
        let scanner = DlpScanner::new(&default_patterns(), false).unwrap();
        let result = scanner.scan_and_redact(b"Tell me about the weather today");
        assert!(result.blocked.is_empty());
    }

    #[test]
    fn test_multiple_detections() {
        let scanner = DlpScanner::new(&default_patterns(), false).unwrap();
        let result =
            scanner.scan_and_redact(b"Card: 4111111111111111, SSN: 123-45-6789, email: a@b.com");
        assert!(result.blocked.contains(&"credit_card".to_string()));
        assert!(result.blocked.contains(&"ssn".to_string()));
        assert!(result.blocked.contains(&"email".to_string()));
    }

    #[test]
    fn test_empty_patterns() {
        let scanner = DlpScanner::new(&[], false).unwrap();
        let result = scanner.scan_and_redact(b"4111111111111111");
        assert!(result.blocked.is_empty());
    }

    // ========== Redaction Tests ==========

    #[test]
    fn test_redact_email() {
        let scanner = DlpScanner::new(&mixed_patterns(), false).unwrap();
        let result = scanner.scan_and_redact(b"Contact me at user@example.com");
        assert!(result.blocked.is_empty());
        assert!(result.was_redacted);
        assert!(subslice(&result.redacted, b"[REDACTED:email]"));
        assert!(!subslice(&result.redacted, b"user@example.com"));
    }

    #[test]
    fn test_redact_phone() {
        let scanner = DlpScanner::new(&mixed_patterns(), false).unwrap();
        let result = scanner.scan_and_redact(b"Call me at 555-123-4567");
        assert!(result.blocked.is_empty());
        assert!(result.was_redacted);
        assert!(subslice(&result.redacted, b"[REDACTED:phone_number]"));
        assert!(!subslice(&result.redacted, b"555-123-4567"));
    }

    #[test]
    fn test_block_ssn_and_redact_email() {
        let scanner = DlpScanner::new(&mixed_patterns(), false).unwrap();
        let result = scanner.scan_and_redact(b"SSN: 123-45-6789, email: user@example.com");
        assert!(result.blocked.contains(&"ssn".to_string()));
        assert!(result.was_redacted);
        assert!(subslice(&result.redacted, b"[REDACTED:email]"));
    }

    #[test]
    fn test_scan_only_returns_block_patterns() {
        let scanner = DlpScanner::new(&mixed_patterns(), false).unwrap();
        // Email is action=redact, so blocked should NOT contain it
        let result = scanner.scan_and_redact(b"Contact me at user@example.com");
        assert!(!result.blocked.contains(&"email".to_string()));
    }

    #[test]
    fn test_scan_returns_block_patterns() {
        let scanner = DlpScanner::new(&mixed_patterns(), false).unwrap();
        let result = scanner.scan_and_redact(b"My SSN is 123-45-6789");
        assert!(result.blocked.contains(&"ssn".to_string()));
    }

    #[test]
    fn test_redact_all_replaces_everything() {
        let scanner = DlpScanner::new(&mixed_patterns(), false).unwrap();
        let (redacted, names) =
            scanner.redact_all(b"SSN: 123-45-6789, email: user@example.com, phone: 555-123-4567");
        assert!(names.contains(&"ssn".to_string()));
        assert!(names.contains(&"email".to_string()));
        assert!(names.contains(&"phone_number".to_string()));
        assert!(subslice(&redacted, b"[REDACTED:ssn]"));
        assert!(subslice(&redacted, b"[REDACTED:email]"));
        assert!(subslice(&redacted, b"[REDACTED:phone_number]"));
        assert!(!subslice(&redacted, b"123-45-6789"));
        assert!(!subslice(&redacted, b"user@example.com"));
        assert!(!subslice(&redacted, b"555-123-4567"));
    }

    #[test]
    fn test_redact_all_clean_bytes() {
        let scanner = DlpScanner::new(&mixed_patterns(), false).unwrap();
        let (redacted, names) = scanner.redact_all(b"Hello, how are you?");
        assert!(names.is_empty());
        assert_eq!(redacted, b"Hello, how are you?");
    }

    #[test]
    fn test_no_redaction_when_clean() {
        let scanner = DlpScanner::new(&mixed_patterns(), false).unwrap();
        let result = scanner.scan_and_redact(b"Hello world");
        assert!(result.blocked.is_empty());
        assert!(!result.was_redacted);
        assert_eq!(result.redacted, b"Hello world");
    }

    #[test]
    fn test_scan_responses_flag() {
        let scanner = DlpScanner::new(&[], true).unwrap();
        assert!(scanner.scan_responses());
        let scanner = DlpScanner::new(&[], false).unwrap();
        assert!(!scanner.scan_responses());
    }

    #[test]
    fn test_redact_multiple_occurrences() {
        let patterns = vec![DlpPattern {
            name: "email".to_string(),
            regex: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b".to_string(),
            action: DlpAction::Redact,
        }];
        let scanner = DlpScanner::new(&patterns, false).unwrap();
        let result = scanner.scan_and_redact(b"a@b.com and c@d.com");
        assert!(result.was_redacted);
        assert_eq!(result.redacted, b"[REDACTED:email] and [REDACTED:email]");
    }

    #[test]
    fn test_non_utf8_input() {
        let patterns = vec![DlpPattern {
            name: "phone_number".to_string(),
            regex: r"\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}\b".to_string(),
            action: DlpAction::Redact,
        }];
        let scanner = DlpScanner::new(&patterns, false).unwrap();
        let input = b"Call \xFF\xFE\xFD 555-123-4567";
        std::str::from_utf8(input.as_slice()).unwrap_err(); // Confirm it's not valid UTF-8

        let result = scanner.scan_and_redact(input);
        assert!(result.was_redacted);
        assert!(result.blocked.is_empty());
        assert_eq!(
            &result.redacted,
            b"Call \xFF\xFE\xFD [REDACTED:phone_number]"
        );

        let (redacted, names) = scanner.redact_all(input);
        assert!(names.contains(&"phone_number".to_string()));
        assert!(subslice(
            &redacted,
            b"Call \xFF\xFE\xFD [REDACTED:phone_number]"
        ));
    }

    // ========== JSON Escape-Safety Tests (Issue #154) ==========

    #[test]
    fn test_redact_json_email_after_escapes() {
        let patterns = vec![DlpPattern {
            name: "email".to_string(),
            regex: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b".to_string(),
            action: DlpAction::Redact,
        }];
        let scanner = DlpScanner::new(&patterns, false).unwrap();

        let body = serde_json::json!({
            "model": "gpt-4",
            "messages": [{
                "role": "user",
                "content": "hi\nuser@example.com\tsecond@example.com\rthird@example.com\x08fourth@example.com\x0cfifth@example.com\"sixth@example.com\\seventh@example.com"
            }]
        });
        let raw = serde_json::to_vec(&body).unwrap();

        let result = scanner.scan_and_redact(&raw);
        assert!(result.blocked.is_empty());
        assert!(result.was_redacted);

        let parsed: serde_json::Value = serde_json::from_slice(&result.redacted)
            .expect("redacted JSON request body must remain valid JSON");
        assert_eq!(
            parsed["messages"][0]["content"],
            "hi\n[REDACTED:email]\t[REDACTED:email]\r[REDACTED:email]\x08[REDACTED:email]\x0c[REDACTED:email]\"[REDACTED:email]\\[REDACTED:email]"
        );
    }

    #[test]
    fn test_redact_json_multiple_emails_after_newlines() {
        let patterns = vec![DlpPattern {
            name: "email".to_string(),
            regex: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b".to_string(),
            action: DlpAction::Redact,
        }];
        let scanner = DlpScanner::new(&patterns, false).unwrap();

        let mut content = String::from("List:");
        let mut expected = String::from("List:");
        for i in 0..25 {
            content.push_str(&format!("\nuser{i}@example.com"));
            expected.push_str("\n[REDACTED:email]");
        }
        let raw = serde_json::to_vec(&serde_json::json!({
            "messages": [{"role": "user", "content": content}]
        }))
        .unwrap();

        let result = scanner.scan_and_redact(&raw);
        assert!(result.was_redacted);
        let parsed: serde_json::Value = serde_json::from_slice(&result.redacted)
            .expect("redacted JSON with 25 emails after newlines must remain valid JSON");
        assert_eq!(parsed["messages"][0]["content"], expected);
    }

    #[test]
    fn test_redact_json_pattern_cannot_break_json_structure() {
        let patterns = vec![DlpPattern {
            name: "token".to_string(),
            regex: r"token=\S+".to_string(),
            action: DlpAction::Redact,
        }];
        let scanner = DlpScanner::new(&patterns, false).unwrap();
        let raw = br#"{"messages":[{"role":"user","content":"token=secret123"}]}"#;

        let result = scanner.scan_and_redact(raw);
        assert!(result.was_redacted);
        let parsed: serde_json::Value = serde_json::from_slice(&result.redacted)
            .expect("greedy non-whitespace regex must not consume closing JSON quote/braces");
        assert_eq!(parsed["messages"][0]["content"], "[REDACTED:token]");
    }

    #[test]
    fn test_json_word_boundary_after_escape_not_bypassed() {
        let block_scanner = DlpScanner::new(
            &[DlpPattern {
                name: "ssn".to_string(),
                regex: r"\b\d{3}-\d{2}-\d{4}\b".to_string(),
                action: DlpAction::Block,
            }],
            false,
        )
        .unwrap();
        let redact_scanner = DlpScanner::new(
            &[DlpPattern {
                name: "ssn".to_string(),
                regex: r"\b\d{3}-\d{2}-\d{4}\b".to_string(),
                action: DlpAction::Redact,
            }],
            false,
        )
        .unwrap();

        let raw = br#"{"messages":[{"role":"user","content":"SSN:\n123-45-6789"}]}"#;

        let block_result = block_scanner.scan_and_redact(raw);
        assert_eq!(block_result.blocked, vec!["ssn"]);

        let redact_result = redact_scanner.scan_and_redact(raw);
        assert!(redact_result.was_redacted);
        let parsed: serde_json::Value = serde_json::from_slice(&redact_result.redacted).unwrap();
        assert_eq!(parsed["messages"][0]["content"], "SSN:\n[REDACTED:ssn]");
    }

    #[test]
    fn test_json_unicode_escape_detected_and_false_positive_avoided() {
        let patterns = vec![DlpPattern {
            name: "email".to_string(),
            regex: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b".to_string(),
            action: DlpAction::Redact,
        }];
        let scanner = DlpScanner::new(&patterns, false).unwrap();

        // Escaped '@' (\u0040) still represents user@example.com and must be redacted.
        let escaped_email = br#"{"content":"reach user\u0040example.com"}"#;
        let result = scanner.scan_and_redact(escaped_email);
        assert!(result.was_redacted);
        let parsed: serde_json::Value = serde_json::from_slice(&result.redacted).unwrap();
        assert_eq!(parsed["content"], "reach [REDACTED:email]");

        // Escaped UTF-16 surrogate pair (\uD83D\uDE00) before an email must not lose hex digits.
        let after_surrogate = br#"{"content":"\uD83D\uDE00user@example.com"}"#;
        let result = scanner.scan_and_redact(after_surrogate);
        assert!(result.was_redacted);
        let parsed: serde_json::Value = serde_json::from_slice(&result.redacted)
            .expect("surrogate pair escape before email must remain valid JSON");
        assert_eq!(parsed["content"], "\u{1F600}[REDACTED:email]");

        // Escaped newline followed by '@example.com' is NOT an email ('n' belongs to '\n').
        let non_email = br#"{"content":"hello\n@example.com"}"#;
        let result = scanner.scan_and_redact(non_email);
        assert!(!result.was_redacted);
        assert_eq!(result.redacted, non_email);
    }

    #[test]
    fn test_redact_json_nested_json_string_tool_arguments() {
        let patterns = vec![DlpPattern {
            name: "email".to_string(),
            regex: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b".to_string(),
            action: DlpAction::Redact,
        }];
        let scanner = DlpScanner::new(&patterns, false).unwrap();

        let inner_args = serde_json::json!({
            "body": "Hello\nuser@example.com"
        })
        .to_string();
        let raw = serde_json::to_vec(&serde_json::json!({
            "messages": [{
                "role": "assistant",
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {
                        "name": "send_email",
                        "arguments": inner_args
                    }
                }]
            }]
        }))
        .unwrap();

        let result = scanner.scan_and_redact(&raw);
        assert!(result.was_redacted);
        let outer: serde_json::Value =
            serde_json::from_slice(&result.redacted).expect("outer JSON must remain valid");
        let args_str = outer["messages"][0]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        let inner: serde_json::Value = serde_json::from_str(args_str)
            .expect("nested tool arguments JSON must also remain valid");
        assert_eq!(inner["body"], "Hello\n[REDACTED:email]");
    }

    #[test]
    fn test_redact_json_number_and_object_key() {
        let patterns = vec![
            DlpPattern {
                name: "credit_card".to_string(),
                regex: r"\b4[0-9]{12}(?:[0-9]{3})?\b".to_string(),
                action: DlpAction::Redact,
            },
            DlpPattern {
                name: "email".to_string(),
                regex: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b".to_string(),
                action: DlpAction::Redact,
            },
        ];
        let scanner = DlpScanner::new(&patterns, false).unwrap();
        let raw = br#"{"card":4111111111111111,"user@example.com":"hi\nother@example.com"}"#;

        let result = scanner.scan_and_redact(raw);
        assert!(result.was_redacted);
        let parsed: serde_json::Value = serde_json::from_slice(&result.redacted)
            .expect("JSON with redacted number and key must remain valid JSON");
        assert_eq!(parsed["card"], "[REDACTED:credit_card]");
        assert_eq!(parsed["[REDACTED:email]"], "hi\n[REDACTED:email]");
        assert!(parsed.get("user@example.com").is_none());
    }

    #[test]
    fn test_redact_all_json_response_after_escape() {
        let scanner = DlpScanner::new(&mixed_patterns(), true).unwrap();
        let raw = br#"{"choices":[{"message":{"content":"Email:\nuser@example.com\nSSN:\t123-45-6789"}}]}"#;

        let (redacted, names) = scanner.redact_all(raw);
        assert_eq!(names, vec!["ssn", "email"]);
        let parsed: serde_json::Value = serde_json::from_slice(&redacted)
            .expect("redacted JSON response must remain valid JSON");
        assert_eq!(
            parsed["choices"][0]["message"]["content"],
            "Email:\n[REDACTED:email]\nSSN:\t[REDACTED:ssn]"
        );
    }

    #[test]
    fn test_clean_json_body_preserved_verbatim() {
        let scanner = DlpScanner::new(&mixed_patterns(), false).unwrap();
        let raw = b"{ \"z\": 1, \"a\": \"hello\\nworld\" }";
        let result = scanner.scan_and_redact(raw);
        assert!(result.blocked.is_empty());
        assert!(!result.was_redacted);
        assert_eq!(result.redacted, raw);
    }
}
