//! Secret detection patterns and deterministic masking.
//!
//! The patterns mirror the Python `re` expressions of v0.1.0. Python's
//! backreference for the quote character (`(['"]?)(value)\2`) is not supported
//! by the Rust `regex` crate, so the assignment/key-value patterns spell out
//! the three quote cases (single-quoted, double-quoted, bare) as alternatives
//! and the replacement helpers read the quote from whichever group matched.
//! The accepted spans are identical.

use std::sync::OnceLock;

use regex::{Captures, Regex};

pub const TOKEN_LITERAL_PATTERN_SOURCE: &[(&str, &str)] = &[
    (
        "AWS access key",
        r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b",
    ),
    (
        "GitHub token",
        r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
    ),
    (
        "API secret key",
        r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}\b",
    ),
    ("Stripe live key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{30,}\b"),
    (
        "JWT",
        r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\b",
    ),
    ("private key block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
];

/// Environment variable / config key names that hold secrets.
pub const SECRET_NAME_PATTERN: &str = r"(?:[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|AUTH_KEY)[A-Z0-9_]*)";

const VALUE8: &str = r"[A-Za-z0-9_\-./+=]{8,}";
const VALUE6: &str = r"[A-Za-z0-9_\-./+=]{6,}";

pub struct SecretRegexes {
    /// (label, compiled regex) for literal credential shapes.
    pub token_literals: Vec<(&'static str, Regex)>,
    /// `^NAME$` for a secret-looking variable name.
    pub secret_name: Regex,
    /// `NAME=literal` where NAME looks like a secret.
    /// Groups: 1 name, 2 single-quoted value, 3 double-quoted value, 4 bare value.
    pub secret_assignment: Regex,
    /// `$NAME` / `${NAME}` references to secret-looking variables.
    pub secret_var_ref: Regex,
    /// `Authorization: <x>` header on a command line.
    pub auth_header: Regex,
    /// `Bearer <x>` / `Basic <x>` credentials. Groups: 1 scheme, 2 value.
    pub bearer: Regex,
    /// `password=...`, `token: ...`, `api_key=...` style values.
    /// Groups: 1 key, 2 separator, 3 single-quoted value, 4 double-quoted value, 5 bare value.
    pub keyvalue: Regex,
    /// URL credentials: `scheme://user:password@host`. Groups: 1 prefix, 2 password.
    pub url_cred: Regex,
}

static REGEXES: OnceLock<SecretRegexes> = OnceLock::new();

/// The compiled pattern set, built once per process.
pub fn regexes() -> &'static SecretRegexes {
    REGEXES.get_or_init(|| {
        let token_literals = TOKEN_LITERAL_PATTERN_SOURCE
            .iter()
            .map(|(label, source)| {
                (
                    *label,
                    Regex::new(source).expect("valid token literal pattern"),
                )
            })
            .collect();
        let secret_name = Regex::new(&format!("^{}$", SECRET_NAME_PATTERN))
            .expect("valid secret name pattern");
        let secret_assignment = Regex::new(&format!(
            r#"\b({})\s*=\s*(?:'({value})'|"({value})"|({value}))"#,
            SECRET_NAME_PATTERN,
            value = VALUE8
        ))
        .expect("valid secret assignment pattern");
        let secret_var_ref =
            Regex::new(&format!(r"\$\{{?({})\}}?", SECRET_NAME_PATTERN)).expect("valid var ref");
        let auth_header = Regex::new(r#"(?i)\bAuthorization:\s*['"]?\S+"#).expect("valid header");
        let bearer = Regex::new(&format!(r"(?i)\b(Bearer|Basic)\s+({})", VALUE6))
            .expect("valid bearer pattern");
        let keyvalue = Regex::new(&format!(
            r#"(?i)\b([A-Za-z0-9_]*(?:token|secret|password|passwd|api[_-]?key|access[_-]?key)[A-Za-z0-9_]*)\s*([=:])\s*(?:'({value})'|"({value})"|({value}))"#,
            value = VALUE6
        ))
        .expect("valid keyvalue pattern");
        let url_cred =
            Regex::new(r"\b([a-z][a-z0-9+.\-]*://[^/\s:@]+):([^/\s@]+)@").expect("valid url cred");
        SecretRegexes {
            token_literals,
            secret_name,
            secret_assignment,
            secret_var_ref,
            auth_header,
            bearer,
            keyvalue,
            url_cred,
        }
    })
}

/// Mask a secret value deterministically: keep a 4-char prefix and 2-char suffix.
pub fn mask_value(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 2..].iter().collect();
    format!("{}****{}", prefix, suffix)
}

/// The quote character and value of an assignment-pattern match (groups 2–4).
pub fn assignment_quote_and_value(caps: &Captures) -> (&'static str, String) {
    if let Some(m) = caps.get(2) {
        ("'", m.as_str().to_string())
    } else if let Some(m) = caps.get(3) {
        ("\"", m.as_str().to_string())
    } else {
        (
            "",
            caps.get(4)
                .map(|m| m.as_str().to_string())
                .unwrap_or_default(),
        )
    }
}

/// The quote character and value of a key-value-pattern match (groups 3–5).
pub fn keyvalue_quote_and_value(caps: &Captures) -> (&'static str, String) {
    if let Some(m) = caps.get(3) {
        ("'", m.as_str().to_string())
    } else if let Some(m) = caps.get(4) {
        ("\"", m.as_str().to_string())
    } else {
        (
            "",
            caps.get(5)
                .map(|m| m.as_str().to_string())
                .unwrap_or_default(),
        )
    }
}

/// Return `text` with suspected token/key values masked. Non-secret text is unchanged.
pub fn mask_secrets(text: &str) -> String {
    if text.is_empty() {
        return text.to_string();
    }
    let re = regexes();
    let mut out = text.to_string();

    for (label, pattern) in &re.token_literals {
        // The private key header carries no value — keep it readable for the user.
        if *label == "private key block" {
            continue;
        }
        let replaced = pattern
            .replace_all(&out, |caps: &Captures| mask_value(&caps[0]))
            .into_owned();
        out = replaced;
    }

    out = re
        .secret_assignment
        .replace_all(&out, |caps: &Captures| {
            let (quote, value) = assignment_quote_and_value(caps);
            format!("{}={}{}{}", &caps[1], quote, mask_value(&value), quote)
        })
        .into_owned();
    out = re
        .bearer
        .replace_all(&out, |caps: &Captures| {
            format!("{} {}", &caps[1], mask_value(&caps[2]))
        })
        .into_owned();
    out = re
        .keyvalue
        .replace_all(&out, |caps: &Captures| {
            let (quote, value) = keyvalue_quote_and_value(caps);
            format!(
                "{}{}{}{}{}",
                &caps[1],
                &caps[2],
                quote,
                mask_value(&value),
                quote
            )
        })
        .into_owned();
    out = re
        .url_cred
        .replace_all(&out, |caps: &Captures| {
            format!("{}:{}@", &caps[1], mask_value(&caps[2]))
        })
        .into_owned();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_value_keeps_prefix_and_suffix() {
        assert_eq!(
            mask_value(concat!("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz012345")),
            "ghp_****45"
        );
        assert_eq!(mask_value("12345678"), "****");
        assert_eq!(mask_value("123456789"), "1234****89");
        assert_eq!(mask_value(""), "****");
    }

    #[test]
    fn mask_value_is_char_based() {
        assert_eq!(mask_value("가나다라마바사아자차"), "가나다라****자차");
    }

    #[test]
    fn aws_key_is_masked() {
        let text = format!(
            "export AWS_ACCESS_KEY_ID={}",
            concat!("AKIA", "IOSFODNN7EXAMPLE")
        );
        let masked = mask_secrets(&text);
        assert!(masked.contains("AKIA"), "{masked}");
        assert!(masked.contains("****"), "{masked}");
        assert!(!masked.contains("IOSFODNN7EXAMPLE"), "{masked}");
    }

    #[test]
    fn github_token_is_masked() {
        let token = format!("ghp_{}", "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5");
        let masked = mask_secrets(&format!("echo {token}"));
        assert_eq!(masked, "echo ghp_****Y5");
    }

    #[test]
    fn github_pat_fine_grained_is_masked() {
        let token = format!("github_pat_{}", "A1b2C3d4E5f6G7h8I9j0K1l2");
        let masked = mask_secrets(&token);
        assert_eq!(masked, "gith****l2");
    }

    #[test]
    fn api_secret_keys_are_masked() {
        let text = concat!("sk-proj-", "abcdefghijklmnop1234");
        assert_eq!(mask_secrets(text), "sk-p****34");
        let text = concat!("sk-ant-", "abcdefghijklmnop1234");
        assert_eq!(mask_secrets(text), "sk-a****34");
        let text = concat!("sk-", "abcdefghijklmnop1234");
        assert_eq!(mask_secrets(text), "sk-a****34");
    }

    #[test]
    fn stripe_slack_google_jwt_are_masked() {
        assert_eq!(
            mask_secrets(concat!("sk_live_", "abcdefghijklmnop")),
            "sk_l****op"
        );
        assert_eq!(
            mask_secrets(concat!("rk_live_", "abcdefghijklmnop")),
            "rk_l****op"
        );
        assert_eq!(
            mask_secrets(concat!("xoxb-", "1234567890-abcdef")),
            "xoxb****ef"
        );
        assert_eq!(
            mask_secrets(concat!("AIza", "SyA1234567890abcdefghijklmnopqrs")),
            "AIza****rs"
        );
        let jwt = concat!(
            "eyJhbGciOiJIUzI1NiJ9",
            ".",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            ".",
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        );
        assert_eq!(mask_secrets(jwt), "eyJh****8U");
    }

    #[test]
    fn private_key_header_is_kept_readable() {
        let text = "-----BEGIN RSA PRIVATE KEY-----";
        assert_eq!(mask_secrets(text), text);
        let text = "-----BEGIN OPENSSH PRIVATE KEY-----";
        assert_eq!(mask_secrets(text), text);
    }

    #[test]
    fn secret_assignment_is_masked_keeping_name_and_quote() {
        assert_eq!(
            mask_secrets(concat!(
                "export GITHUB_TOKEN=",
                "ghp_",
                "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
            )),
            "export GITHUB_TOKEN=ghp_****45"
        );
        assert_eq!(
            mask_secrets("API_KEY='abcdefghijkl'"),
            "API_KEY='abcd****kl'"
        );
        assert_eq!(
            mask_secrets("DB_PASSWORD=\"supersecretpw\""), // ggignore
            "DB_PASSWORD=\"supe****pw\""
        );
    }

    #[test]
    fn short_values_are_masked_as_stars() {
        assert_eq!(mask_secrets("TOKEN=abcdefgh"), "TOKEN=****");
    }

    #[test]
    fn bearer_and_basic_credentials_are_masked() {
        assert_eq!(
            mask_secrets("Authorization: Bearer abcdefghijkl"), // ggignore
            "Authorization: Bearer abcd****kl"
        );
        assert_eq!(
            mask_secrets("Authorization: Basic dXNlcjpwYXNzd29yZA=="), // ggignore
            "Authorization: Basic dXNl****=="
        );
    }

    #[test]
    fn keyvalue_forms_are_masked() {
        assert_eq!(
            mask_secrets("curl https://x/?access_token=abcdefghij"),
            "curl https://x/?access_token=abcd****ij"
        );
        assert_eq!(
            mask_secrets("password: \"hunter2secret\""), // ggignore
            "password:\"hunt****et\""
        );
        assert_eq!(
            mask_secrets("api_key = 'abcdef123456'"),
            "api_key='abcd****56'"
        );
    }

    #[test]
    fn url_credentials_are_masked() {
        assert_eq!(
            mask_secrets("postgres://admin:s3cr3tp4ssw0rd@db.internal:5432/app"), // ggignore
            "postgres://admin:s3cr****rd@db.internal:5432/app"
        );
    }

    #[test]
    fn non_secret_text_is_unchanged() {
        for text in [
            "echo hello world",
            "git push origin main",
            "curl https://example.com/health",
            "FOO=bar",
            "Authorization is handled elsewhere",
            "",
        ] {
            assert_eq!(mask_secrets(text), text);
        }
    }

    #[test]
    fn private_key_block_matches_pattern() {
        let re = regexes();
        let (_, pat) = re
            .token_literals
            .iter()
            .find(|(label, _)| *label == "private key block")
            .unwrap();
        assert!(pat.is_match("-----BEGIN PRIVATE KEY-----"));
        assert!(pat.is_match("-----BEGIN EC PRIVATE KEY-----"));
        assert!(!pat.is_match("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn secret_name_regex_accepts_secret_names_only() {
        let re = regexes();
        assert!(re.secret_name.is_match("AWS_SECRET_ACCESS_KEY"));
        assert!(re.secret_name.is_match("GITHUB_TOKEN"));
        assert!(re.secret_name.is_match("MY_APIKEY"));
        assert!(re.secret_name.is_match("API_KEY"));
        assert!(!re.secret_name.is_match("PATH"));
        assert!(!re.secret_name.is_match("HOME_DIR"));
        assert!(!re.secret_name.is_match(""));
    }
}
