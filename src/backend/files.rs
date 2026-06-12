//! Static file backend compatible with Mosquitto password and ACL files.
//!
//! The backend eagerly loads password and ACL data during startup, then serves
//! auth requests without further file I/O. This preserves predictable callback
//! latency at the cost of requiring a restart to pick up on-disk changes.
//!
//! # Go / TypeScript orientation
//!
//! The file parsing uses Rust's iterator-based I/O.  `BufReader::lines()`
//! returns an iterator (like Go's `bufio.Scanner` or TypeScript's async
//! generator).  The `for (line_number, line) in reader.lines().enumerate()`
//! loop is equivalent to Go's:
//! ```go
//! scanner := bufio.NewScanner(f)
//! for lineNum := 0; scanner.Scan(); lineNum++ { ... }
//! ```
//!
//! Pattern matching with `match` replaces Go's `switch` statements or
//! TypeScript's `switch` / discriminated-union narrowing — but Rust's
//! `match` is exhaustive: the compiler rejects code that doesn't handle every
//! possible variant.
//!
//! `HashMap::entry(...).or_default()` is the idiomatic Rust "get or insert
//! default" pattern.  In Go it would be `if _, ok := m[k]; !ok { m[k] = T{} }`;
//! in TypeScript it would be `m.get(k) ?? m.set(k, defaultValue).get(k)!`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordVerifier};
use libc::c_int;

use crate::config::RustAuthConfig;
use crate::ffi;

// This backend reads Mosquitto-compatible password and ACL files into memory at
// startup, then serves auth checks without additional I/O.
const MOSQ_ACL_READ: i32 = 1;
const MOSQ_ACL_WRITE: i32 = 2;
const MOSQ_ACL_SUBSCRIBE: i32 = 4;
const RUST_AUTH_ACL_READWRITE: i32 = 0x03;
const RUST_AUTH_ACL_DENY: i32 = 0x11;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HasherKind {
    Bcrypt,
    Argon2id,
}

#[derive(Clone, Debug)]
struct AclRecord {
    topic: String,
    access: i32,
}

#[derive(Clone, Debug, Default)]
struct FileUser {
    password_hash: String,
    acl_records: Vec<AclRecord>,
}

// User-specific ACLs and global ACL patterns are stored separately because the
// original file format gives them different precedence rules.
pub struct FilesBackend {
    users: HashMap<String, FileUser>,
    acl_records: Vec<AclRecord>,
    check_users: bool,
    check_acls: bool,
    static_files_only: bool,
    hasher_kind: HasherKind,
}

impl FilesBackend {
    /// Builds the files backend and preloads any configured password and ACL files.
    pub fn new(config: &RustAuthConfig) -> Result<Self, c_int> {
        // These legacy hasher tuning options are intentionally unsupported in the
        // Rust port, so reject them during startup instead of ignoring them.
        if config.option("files_hasher_algorithm").is_some()
            || config.option("files_hasher_salt_encoding").is_some()
            || config.option("hasher_algorithm").is_some()
            || config.option("hasher_salt_encoding").is_some()
        {
            return Err(ffi::MOSQ_ERR_INVAL);
        }

        let password_path = config.option("files_password_path").unwrap_or_default();
        let acl_path = config.option("files_acl_path").unwrap_or_default();
        let check_users = !password_path.is_empty();
        let check_acls = !acl_path.is_empty();

        let static_files_only = config
            .option("backends")
            .map(split_csv)
            .map(|parts| parts.len() <= 1)
            .unwrap_or(true);

        let hasher_kind = parse_hasher(config.option("files_hasher"), check_users)?;

        if let Some(register_mode) = config.option("files_register") {
            let register_parts = split_csv(register_mode);
            if register_parts.iter().any(|part| part == "user") && !check_users {
                return Err(ffi::MOSQ_ERR_INVAL);
            }
        }

        let mut backend = Self {
            users: HashMap::new(),
            acl_records: Vec::new(),
            check_users,
            check_acls,
            static_files_only,
            hasher_kind,
        };

        if backend.check_users {
            backend.read_passwords(password_path)?;
        }

        if backend.check_acls {
            backend.read_acls(acl_path)?;
        }

        Ok(backend)
    }

    fn read_passwords(&mut self, password_path: &str) -> Result<(), c_int> {
        // Password files are intentionally permissive: malformed lines are skipped
        // the same way Mosquitto's own parsers skip unusable entries.
        let file = File::open(password_path).map_err(|_| ffi::MOSQ_ERR_INVAL)?;
        let reader = BufReader::new(file);

        for (line_number, line) in reader.lines().enumerate() {
            let line = line.map_err(|_| ffi::MOSQ_ERR_INVAL)?;
            if is_comment_or_empty(&line) {
                continue;
            }

            let Some((username, password_hash)) = line.split_once(':') else {
                eprintln!(
                    "[files] {}:{}: skipping malformed password line (missing separator)",
                    password_path,
                    line_number + 1
                );
                continue;
            };

            if password_hash.contains(':') {
                eprintln!(
                    "[files] {}:{}: skipping malformed password line (unexpected extra separator)",
                    password_path,
                    line_number + 1
                );
                continue;
            }

            self.users
                .entry(username.to_string())
                .or_default()
                .password_hash = password_hash.to_string();
        }

        Ok(())
    }

    fn read_acls(&mut self, acl_path: &str) -> Result<(), c_int> {
        // ACL parsing mirrors Mosquitto's `acl_file` behavior closely: `user`
        // switches context, `topic` can be user-scoped or global, and `pattern`
        // is always treated as global with runtime substitution.
        let file = File::open(acl_path).map_err(|_| ffi::MOSQ_ERR_INVAL)?;
        let reader = BufReader::new(file);

        let mut current_user = String::new();
        let mut current_user_exists = false;
        let mut user_seen = false;

        for (line_number, line) in reader.lines().enumerate() {
            let line = line.map_err(|_| ffi::MOSQ_ERR_INVAL)?;
            if is_comment_or_empty(&line) {
                continue;
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let fields = split_fields(trimmed);
            if fields.is_empty() {
                continue;
            }

            let prefix = fields[0];
            if prefix == "user" {
                user_seen = true;
                let username = trimmed
                    .strip_prefix("user")
                    .map(str::trim)
                    .unwrap_or_default();
                if username.is_empty() {
                    eprintln!(
                        "[files] {}:{}: invalid acl line (empty user)",
                        acl_path,
                        line_number + 1
                    );
                    return Err(ffi::MOSQ_ERR_INVAL);
                }

                if self.users.contains_key(username) {
                    current_user_exists = true;
                    current_user = username.to_string();
                } else if self.check_users {
                    current_user_exists = false;
                    current_user = username.to_string();
                } else {
                    self.users.entry(username.to_string()).or_default();
                    current_user_exists = true;
                    current_user = username.to_string();
                }

                continue;
            }

            if prefix != "topic" && prefix != "pattern" {
                eprintln!(
                    "[files] {}:{}: invalid acl line (unknown directive)",
                    acl_path,
                    line_number + 1
                );
                return Err(ffi::MOSQ_ERR_INVAL);
            }

            let record = match parse_acl_record(trimmed, &fields) {
                Ok(record) => record,
                Err(_) => {
                    eprintln!(
                        "[files] {}:{}: invalid acl line (malformed topic/pattern entry)",
                        acl_path,
                        line_number + 1
                    );
                    return Err(ffi::MOSQ_ERR_INVAL);
                }
            };

            if prefix == "topic" {
                if !current_user.is_empty() {
                    if !current_user_exists {
                        continue;
                    }

                    if let Some(user) = self.users.get_mut(&current_user) {
                        user.acl_records.push(record);
                    }
                } else if !user_seen {
                    self.acl_records.push(record);
                }
            } else {
                self.acl_records.push(record);
            }
        }

        Ok(())
    }

    fn compare_password(&self, password: &str, password_hash: &str) -> bool {
        // Hash verification failures are treated as simple auth rejects rather
        // than backend errors because the stored credential itself is invalid.
        match self.hasher_kind {
            HasherKind::Bcrypt => bcrypt::verify(password, password_hash).unwrap_or(false),
            HasherKind::Argon2id => {
                let parsed = match PasswordHash::new(password_hash) {
                    Ok(parsed) => parsed,
                    Err(_) => return false,
                };

                Argon2::default()
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            }
        }
    }
}

impl super::Backend for FilesBackend {
    fn auth_user(&self, request: &ffi::rust_auth_auth_user_request) -> ffi::rust_auth_auth_result {
        let username = ffi::c_string_or_empty(request.username);
        let password = ffi::c_string_or_empty(request.password);

        // Unknown users are a normal reject, not an operational failure.
        let Some(user) = self.users.get(&username) else {
            return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED;
        };

        if self.compare_password(&password, &user.password_hash) {
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        } else {
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED
        }
    }

    fn auth_acl(&self, request: &ffi::rust_auth_auth_acl_request) -> ffi::rust_auth_auth_result {
        if request.topic.is_null() {
            return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;
        }

        let username = ffi::c_string_or_empty(request.username);
        let client_id = ffi::c_string_or_empty(request.client_id);
        let topic = ffi::c_string_or_empty(request.topic);
        let request_access = request.access;

        // If no ACL file was configured, the files backend behaves like the C
        // plugin: grant when it is the only backend, otherwise defer via reject.
        if !self.check_acls {
            return if self.static_files_only {
                ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
            } else {
                ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED
            };
        }

        // Substituting wildcard-bearing usernames or client IDs into `pattern`
        // rules would effectively inject MQTT wildcards into the ACL itself.
        if contains_mqtt_wildcards(&username) || contains_mqtt_wildcards(&client_id) {
            for record in &self.acl_records {
                if pattern_substitution_is_unsafe(
                    &record.topic,
                    contains_mqtt_wildcards(&username),
                    contains_mqtt_wildcards(&client_id),
                ) {
                    return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED;
                }
            }
        }

        // User-specific rules win first. A matching deny short-circuits immediately.
        if let Some(user) = self.users.get(&username) {
            let mut user_allow_match = false;

            for record in &user.acl_records {
                if !topic_match(&record.topic, &topic) {
                    continue;
                }

                if record.access == RUST_AUTH_ACL_DENY {
                    return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED;
                }

                if acl_access_granted(request_access, record.access, &topic) {
                    user_allow_match = true;
                }
            }

            if user_allow_match {
                return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED;
            }
        }

        // Fall back to global rules, applying `%c` and `%u` substitutions per request.
        let mut global_allow_match = false;
        for record in &self.acl_records {
            let substituted = substitute_acl_topic(&record.topic, &client_id, &username);
            if !topic_match(&substituted, &topic) {
                continue;
            }

            if record.access == RUST_AUTH_ACL_DENY {
                return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED;
            }

            if acl_access_granted(request_access, record.access, &topic) {
                global_allow_match = true;
            }
        }

        if global_allow_match {
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        } else {
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED
        }
    }
}

fn parse_hasher(hasher_name: Option<&str>, check_users: bool) -> Result<HasherKind, c_int> {
    // pbkdf2 exists in some historic configs but is not implemented here.
    if let Some(hasher_name) = hasher_name
        && hasher_name.eq_ignore_ascii_case("pbkdf2")
    {
        return Err(ffi::MOSQ_ERR_INVAL);
    }

    match hasher_name {
        Some(value) if value.eq_ignore_ascii_case("bcrypt") => Ok(HasherKind::Bcrypt),
        Some(value) if value.eq_ignore_ascii_case("argon2id") => Ok(HasherKind::Argon2id),
        Some(_) => Err(ffi::MOSQ_ERR_INVAL),
        None if check_users => Err(ffi::MOSQ_ERR_INVAL),
        None => Ok(HasherKind::Bcrypt),
    }
}

fn split_csv(value: &str) -> Vec<String> {
    // Split comma-separated option values while tolerating incidental whitespace.
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn split_fields(line: &str) -> Vec<&str> {
    // ACL lines use shell-like whitespace separation rather than CSV semantics.
    line.split_whitespace().collect()
}

fn parse_acl_record(trimmed: &str, fields: &[&str]) -> Result<AclRecord, c_int> {
    // `topic foo/bar` defaults to readwrite, while three-field entries spell the
    // permission explicitly.
    if fields.len() == 2 {
        return Ok(AclRecord {
            topic: fields[1].to_string(),
            access: RUST_AUTH_ACL_READWRITE,
        });
    }

    if fields.len() < 3 {
        return Err(ffi::MOSQ_ERR_INVAL);
    }

    let after_prefix = trimmed
        .split_once(char::is_whitespace)
        .map(|(_, rest)| rest.trim())
        .unwrap_or_default();
    let (permission, topic) = after_prefix
        .split_once(char::is_whitespace)
        .map(|(permission, topic)| (permission.trim(), topic.trim()))
        .unwrap_or(("", ""));

    if permission.is_empty() || topic.is_empty() {
        return Err(ffi::MOSQ_ERR_INVAL);
    }

    let access = match permission {
        "read" => MOSQ_ACL_READ,
        "write" => MOSQ_ACL_WRITE,
        "readwrite" => RUST_AUTH_ACL_READWRITE,
        "subscribe" => MOSQ_ACL_SUBSCRIBE,
        "deny" => RUST_AUTH_ACL_DENY,
        _ => return Err(ffi::MOSQ_ERR_INVAL),
    };

    Ok(AclRecord {
        topic: topic.to_string(),
        access,
    })
}

fn is_comment_or_empty(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.is_empty() || trimmed.starts_with('#')
}

fn contains_mqtt_wildcards(value: &str) -> bool {
    value.contains('+') || value.contains('#')
}

fn pattern_substitution_is_unsafe(
    topic_pattern: &str,
    username_has_wildcards: bool,
    client_id_has_wildcards: bool,
) -> bool {
    (username_has_wildcards && topic_pattern.contains("%u"))
        || (client_id_has_wildcards && topic_pattern.contains("%c"))
}

fn substitute_acl_topic(topic_pattern: &str, client_id: &str, username: &str) -> String {
    // Replacement is intentionally literal; MQTT wildcard semantics are handled later by `topic_match`.
    topic_pattern
        .replace("%c", client_id)
        .replace("%u", username)
}

fn acl_access_granted(request_access: i32, record_access: i32, topic: &str) -> bool {
    // Subscribe checks are compatible with read permissions except for the literal
    // `#` topic, which Mosquitto handles specially.
    record_access == request_access
        || record_access == RUST_AUTH_ACL_READWRITE
        || (request_access == MOSQ_ACL_SUBSCRIBE
            && topic != "#"
            && (record_access == MOSQ_ACL_READ || record_access == MOSQ_ACL_SUBSCRIBE))
}

fn topic_match(saved_topic: &str, given_topic: &str) -> bool {
    // Match MQTT topic levels using the same single-level (`+`) and multi-level
    // (`#`) wildcard rules as the C++ harness.
    if saved_topic == given_topic {
        return true;
    }

    let mut saved_levels = saved_topic.split('/').peekable();
    let mut given_levels = given_topic.split('/').peekable();

    while let Some(saved_level) = saved_levels.next() {
        if saved_level == "#" {
            return saved_levels.peek().is_none();
        }

        let Some(given_level) = given_levels.next() else {
            return false;
        };

        if saved_level != "+" && saved_level != given_level {
            return false;
        }
    }

    given_levels.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Backend;
    use std::ffi::CString;

    #[test]
    fn topic_match_cases_align_with_cpp_harness() {
        let cases = [
            ("a/b", "a/b", true),
            ("a/+", "a/b", true),
            ("a/+", "a/", true),
            ("a/+", "a", false),
            ("a/#", "a/b/c", true),
            ("a/#", "b", false),
            ("a/#/c", "a/x/c", false),
            ("a/", "a/", true),
            ("a/", "a", false),
            ("a", "a/", false),
            ("a//c", "a//c", true),
            ("a/+/c", "a//c", true),
            ("#", "", true),
            ("+", "", true),
        ];

        for (saved, given, expected) in cases {
            assert_eq!(
                topic_match(saved, given),
                expected,
                "saved={saved}, given={given}"
            );
        }
    }

    #[test]
    fn acl_access_rules_match_expected_behavior() {
        assert!(acl_access_granted(MOSQ_ACL_READ, MOSQ_ACL_READ, "a"));
        assert!(acl_access_granted(
            MOSQ_ACL_WRITE,
            RUST_AUTH_ACL_READWRITE,
            "a"
        ));
        assert!(acl_access_granted(
            MOSQ_ACL_SUBSCRIBE,
            MOSQ_ACL_READ,
            "topic/1"
        ));
        assert!(acl_access_granted(
            MOSQ_ACL_SUBSCRIBE,
            MOSQ_ACL_SUBSCRIBE,
            "topic/1"
        ));
        assert!(!acl_access_granted(MOSQ_ACL_SUBSCRIBE, MOSQ_ACL_READ, "#"));
        assert!(!acl_access_granted(MOSQ_ACL_READ, MOSQ_ACL_WRITE, "a"));
    }

    #[test]
    fn pattern_substitution_flags_wildcard_identity_inputs() {
        assert!(pattern_substitution_is_unsafe("devices/%u", true, false));
        assert!(pattern_substitution_is_unsafe("clients/%c", false, true));
        assert!(!pattern_substitution_is_unsafe(
            "devices/static",
            true,
            false
        ));
        assert!(!pattern_substitution_is_unsafe("clients/%u", false, true));
    }

    #[test]
    fn bcrypt_hasher_verifies_legacy_2a_and_2b_hashes() {
        let backend = FilesBackend {
            users: HashMap::new(),
            acl_records: Vec::new(),
            check_users: true,
            check_acls: false,
            static_files_only: false,
            hasher_kind: HasherKind::Bcrypt,
        };

        assert!(backend.compare_password(
            "test_password",
            "$2a$10$7jgeNNYTrTGqCT6Y7ifozOyM1N7CAku26Ez4Kx8nseRna/U9bBb1a"
        ));
        assert!(backend.compare_password(
            "correctbatteryhorsestapler",
            "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie"
        ));
        assert!(!backend.compare_password(
            "wrong_password",
            "$2a$10$7jgeNNYTrTGqCT6Y7ifozOyM1N7CAku26Ez4Kx8nseRna/U9bBb1a"
        ));
    }

    #[test]
    fn auth_acl_rejects_wildcard_username_when_acl_uses_substitution() {
        let backend = FilesBackend {
            users: HashMap::new(),
            acl_records: vec![AclRecord {
                topic: "devices/%u".to_string(),
                access: MOSQ_ACL_READ,
            }],
            check_users: false,
            check_acls: true,
            static_files_only: false,
            hasher_kind: HasherKind::Bcrypt,
        };
        let username = CString::new("bad+#").expect("cstring");
        let client_id = CString::new("client-1").expect("cstring");
        let topic = CString::new("devices/alice").expect("cstring");
        let request = ffi::rust_auth_auth_acl_request {
            username: username.as_ptr(),
            client_id: client_id.as_ptr(),
            topic: topic.as_ptr(),
            access: MOSQ_ACL_READ,
        };

        assert_eq!(
            backend.auth_acl(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED
        );
    }

    #[test]
    fn substitute_acl_topic_replaces_both_identity_placeholders() {
        assert_eq!(
            substitute_acl_topic("devices/%u/%c", "client-1", "alice"),
            "devices/alice/client-1"
        );
    }
}
