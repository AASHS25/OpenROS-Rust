//! Authentication, RBAC (`/user`, `/user group`), and `/certificate` registry for OpenROS-Rust.
//!
//! - Password hashing uses salted PBKDF2-HMAC-SHA256 with constant-time verification (`subtle`).
//! - Built-in RouterOS groups: `full`, `write`, `read`.
//! - Supports policies: `read`, `write`, `api`, `winbox`, `web`, `rest-api`, `ssh`, `sensitive`,
//!   `password`, `policy`, `reboot`, `local`, `test`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::Hmac;
use pbkdf2::pbkdf2;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const PBKDF2_ITERS: u32 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    Local,
    Ssh,
    Reboot,
    Read,
    Write,
    Policy,
    Test,
    Winbox,
    Password,
    Web,
    Sensitive,
    Api,
    RestApi,
}

impl Policy {
    pub fn all() -> BTreeSet<Self> {
        BTreeSet::from([
            Self::Local,
            Self::Ssh,
            Self::Reboot,
            Self::Read,
            Self::Write,
            Self::Policy,
            Self::Test,
            Self::Winbox,
            Self::Password,
            Self::Web,
            Self::Sensitive,
            Self::Api,
            Self::RestApi,
        ])
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "ssh" => Ok(Self::Ssh),
            "reboot" => Ok(Self::Reboot),
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "policy" => Ok(Self::Policy),
            "test" => Ok(Self::Test),
            "winbox" => Ok(Self::Winbox),
            "password" => Ok(Self::Password),
            "web" => Ok(Self::Web),
            "sensitive" => Ok(Self::Sensitive),
            "api" => Ok(Self::Api),
            "rest-api" => Ok(Self::RestApi),
            other => Err(format!("unknown user policy '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserGroup {
    pub name: String,
    pub policies: BTreeSet<Policy>,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAccount {
    pub name: String,
    pub group: String,
    pub password_hash: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateRecord {
    pub name: String,
    pub common_name: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub is_ca: bool,
    #[serde(default)]
    pub acme: bool,
    #[serde(default)]
    pub scep_url: String,
    #[serde(default)]
    pub cert_path: String,
    #[serde(default)]
    pub key_path: String,
    #[serde(default)]
    pub fingerprint_sha256: String,
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(raw: &str) -> Option<Vec<u8>> {
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for i in (0..raw.len()).step_by(2) {
        let byte = u8::from_str_radix(&raw[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

fn derive_salt(username: &str) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(username.as_bytes());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.update(nanos.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    let digest = h.finalize();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&digest[..16]);
    salt
}

/// Hash a password with PBKDF2-HMAC-SHA256 using an explicit 16-byte salt.
pub fn hash_password_with_salt(password: &str, salt: &[u8]) -> String {
    let mut dk = [0u8; 32];
    let _ = pbkdf2::<Hmac<Sha256>>(password.as_bytes(), salt, PBKDF2_ITERS, &mut dk);
    format!(
        "pbkdf2_sha256${PBKDF2_ITERS}${}${}",
        hex_encode(salt),
        hex_encode(&dk)
    )
}

/// Verify a password against a stored `pbkdf2_sha256$...` hash in constant time.
pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    let parts: Vec<&str> = stored_hash.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters) = parts[1].parse::<u32>() else {
        return false;
    };
    let (Some(salt), Some(expected)) = (hex_decode(parts[2]), hex_decode(parts[3])) else {
        return false;
    };
    if expected.len() != 32 || iters == 0 {
        return false;
    }
    let mut computed = [0u8; 32];
    let _ = pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, iters, &mut computed);
    bool::from(computed.ct_eq(expected.as_slice()))
}

pub fn validate_username(user: &str) -> Result<(), String> {
    let bytes = user.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 31
        || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(format!("invalid username '{user}'"));
    }
    Ok(())
}

/// Central RBAC user, group, and certificate store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthStore {
    groups: BTreeMap<String, UserGroup>,
    users: BTreeMap<String, UserAccount>,
    certificates: BTreeMap<String, CertificateRecord>,
    /// Per-source-IP brute-force tracker: `peer_ip -> (consecutive_failures, last_failure_unix_secs)`.
    #[serde(skip)]
    login_failures: BTreeMap<String, (u32, u64)>,
}

impl Default for AuthStore {
    fn default() -> Self {
        Self::with_admin_password("")
    }
}

impl AuthStore {
    /// Initialize with standard RouterOS groups (`full`, `write`, `read`) and an `admin` account.
    pub fn with_admin_password(admin_password: &str) -> Self {
        let mut groups = BTreeMap::new();
        groups.insert(
            "full".into(),
            UserGroup {
                name: "full".into(),
                policies: Policy::all(),
                comment: "Full administrative access".into(),
            },
        );
        let mut write_policies = Policy::all();
        write_policies.remove(&Policy::Policy);
        write_policies.remove(&Policy::Sensitive);
        groups.insert(
            "write".into(),
            UserGroup {
                name: "write".into(),
                policies: write_policies,
                comment: "Read/write network configuration".into(),
            },
        );
        groups.insert(
            "read".into(),
            UserGroup {
                name: "read".into(),
                policies: BTreeSet::from([
                    Policy::Local,
                    Policy::Ssh,
                    Policy::Read,
                    Policy::Winbox,
                    Policy::Web,
                    Policy::Api,
                    Policy::RestApi,
                ]),
                comment: "Read-only monitoring access".into(),
            },
        );

        let mut store = Self {
            groups,
            users: BTreeMap::new(),
            certificates: BTreeMap::new(),
            login_failures: BTreeMap::new(),
        };
        let salt = derive_salt("admin");
        store.users.insert(
            "admin".into(),
            UserAccount {
                name: "admin".into(),
                group: "full".into(),
                password_hash: hash_password_with_salt(admin_password, &salt),
                disabled: false,
                comment: "System default administrator".into(),
            },
        );
        store
    }

    /// Returns `Some(remaining_lockout_secs)` if `peer_ip` has exceeded 5 consecutive
    /// failed login attempts within the last 300 seconds (5-minute brute-force lockout).
    pub fn is_ip_locked(&self, peer_ip: &str) -> Option<u64> {
        if peer_ip.is_empty() || peer_ip == "127.0.0.1" || peer_ip == "::1" {
            return None;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Some(&(fails, last_ts)) = self.login_failures.get(peer_ip)
            && fails >= 5
        {
            let elapsed = now.saturating_sub(last_ts);
            if elapsed < 300 {
                return Some(300 - elapsed);
            }
        }
        None
    }

    pub fn record_login_failure(&mut self, peer_ip: &str) {
        if peer_ip.is_empty() || peer_ip == "127.0.0.1" || peer_ip == "::1" {
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = self.login_failures.entry(peer_ip.to_string()).or_insert((0, now));
        if now.saturating_sub(entry.1) >= 300 {
            entry.0 = 1;
        } else {
            entry.0 = entry.0.saturating_add(1);
        }
        entry.1 = now;
        if self.login_failures.len() > 2048 {
            self.login_failures
                .retain(|_, &mut (_, ts)| now.saturating_sub(ts) < 300);
        }
    }

    pub fn record_login_success(&mut self, peer_ip: &str) {
        self.login_failures.remove(peer_ip);
    }

    pub fn add_group(&mut self, group: UserGroup) -> Result<(), String> {
        validate_username(&group.name)?;
        self.groups.insert(group.name.clone(), group);
        Ok(())
    }

    pub fn add_user(
        &mut self,
        name: &str,
        group: &str,
        password: &str,
        comment: &str,
    ) -> Result<(), String> {
        validate_username(name)?;
        if !self.groups.contains_key(group) {
            return Err(format!("unknown user group '{group}'"));
        }
        if password
            .bytes()
            .any(|b| matches!(b, b'\0' | b'\r' | b'\n' | b':'))
        {
            return Err("password cannot contain NUL, colon, or newline".into());
        }
        let salt = derive_salt(name);
        self.users.insert(
            name.to_string(),
            UserAccount {
                name: name.to_string(),
                group: group.to_string(),
                password_hash: hash_password_with_salt(password, &salt),
                disabled: false,
                comment: comment.to_string(),
            },
        );
        Ok(())
    }

    pub fn set_user_disabled(&mut self, name: &str, disabled: bool) -> Result<(), String> {
        let user = self
            .users
            .get_mut(name)
            .ok_or_else(|| format!("unknown user '{name}'"))?;
        user.disabled = disabled;
        Ok(())
    }

    pub fn remove_user(&mut self, name: &str) -> Result<(), String> {
        self.users
            .remove(name)
            .ok_or_else(|| format!("unknown user '{name}'"))?;
        Ok(())
    }

    /// Rebuild groups and users atomically from `/user/group` and `/user` table rows.
    pub fn sync_from_tables(
        &mut self,
        group_rows: &[BTreeMap<String, String>],
        user_rows: &[BTreeMap<String, String>],
    ) {
        let mut fresh = Self::with_admin_password("");
        for g in group_rows {
            if let Some(name) = g.get("name")
                && !name.trim().is_empty()
            {
                let mut policies = BTreeSet::new();
                if let Some(p_raw) = g.get("policy") {
                    for tok in p_raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if let Ok(pol) = Policy::parse(tok) {
                            policies.insert(pol);
                        }
                    }
                }
                if !policies.is_empty() {
                    let _ = fresh.add_group(UserGroup {
                        name: name.clone(),
                        policies,
                        comment: g.get("comment").cloned().unwrap_or_default(),
                    });
                }
            }
        }
        if !user_rows.is_empty() {
            fresh.users.clear();
            for u in user_rows {
                let Some(name) = u.get("name") else {
                    continue;
                };
                let group = u
                    .get("group")
                    .map(String::as_str)
                    .unwrap_or("read");
                let password = u.get("password").map(String::as_str).unwrap_or("");
                let comment = u.get("comment").map(String::as_str).unwrap_or("");
                let disabled = u.get("disabled").map(String::as_str) == Some("yes");
                if fresh.add_user(name, group, password, comment).is_ok() && disabled {
                    let _ = fresh.set_user_disabled(name, true);
                }
            }
        }
        self.groups = fresh.groups;
        self.users = fresh.users;
    }

    /// Authenticate `username` + `password` and enforce `required_policy`.
    /// Note: `root` is accepted as an alias for `admin` (matching OpenROS).
    pub fn authenticate(
        &self,
        username: &str,
        password: &str,
        required_policy: Policy,
    ) -> Result<String, String> {
        let canonical = if username == "root" {
            "admin"
        } else {
            username
        };
        let user = self
            .users
            .get(canonical)
            .ok_or_else(|| "invalid user name or password".to_string())?;
        if user.disabled || !verify_password(password, &user.password_hash) {
            return Err("invalid user name or password".into());
        }
        if !self.has_policy(canonical, required_policy) {
            return Err(format!(
                "user '{canonical}' lacks required policy '{required_policy:?}'"
            ));
        }
        Ok(canonical.to_string())
    }

    pub fn has_policy(&self, username: &str, policy: Policy) -> bool {
        let canonical = if username == "root" {
            "admin"
        } else {
            username
        };
        let Some(user) = self.users.get(canonical) else {
            return false;
        };
        if user.disabled {
            return false;
        }
        self.groups
            .get(&user.group)
            .is_some_and(|g| g.policies.contains(&policy))
    }

    pub fn list_users(&self) -> Vec<&UserAccount> {
        self.users.values().collect()
    }

    pub fn list_groups(&self) -> Vec<&UserGroup> {
        self.groups.values().collect()
    }

    pub fn add_certificate(&mut self, cert: CertificateRecord) -> Result<(), String> {
        if cert.name.trim().is_empty() {
            return Err("certificate name cannot be empty".into());
        }
        self.certificates.insert(cert.name.clone(), cert);
        Ok(())
    }

    pub fn list_certificates(&self) -> Vec<&CertificateRecord> {
        self.certificates.values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_and_rbac_policies_enforced() {
        let mut store = AuthStore::with_admin_password("super-secret-123");
        assert_eq!(
            store
                .authenticate("admin", "super-secret-123", Policy::Winbox)
                .unwrap(),
            "admin"
        );
        // root aliases admin
        assert_eq!(
            store
                .authenticate("root", "super-secret-123", Policy::Api)
                .unwrap(),
            "admin"
        );
        assert!(store.authenticate("admin", "wrong", Policy::Api).is_err());

        store
            .add_user("monitor", "read", "readonly-pass-12", "NOC viewer")
            .unwrap();
        assert!(
            store
                .authenticate("monitor", "readonly-pass-12", Policy::RestApi)
                .is_ok()
        );
        assert!(
            store
                .authenticate("monitor", "readonly-pass-12", Policy::Write)
                .is_err()
        );

        store.set_user_disabled("monitor", true).unwrap();
        assert!(
            store
                .authenticate("monitor", "readonly-pass-12", Policy::Read)
                .is_err()
        );
    }

    #[test]
    fn certificate_registry_stores_ca_and_acme() {
        let mut store = AuthStore::default();
        store
            .add_certificate(CertificateRecord {
                name: "local-ca".into(),
                common_name: "OpenROS Local CA".into(),
                issuer: "OpenROS Local CA".into(),
                is_ca: true,
                acme: false,
                scep_url: String::new(),
                cert_path: "/etc/openros/certs/ca.crt".into(),
                key_path: "/etc/openros/certs/ca.key".into(),
                fingerprint_sha256: "ab".repeat(32),
            })
            .unwrap();
        assert_eq!(store.list_certificates().len(), 1);
    }
}
