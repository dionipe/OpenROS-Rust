//! Host names in firewall addresses. A name that does not resolve leaves only its own rule or
//! address-list entry out of the ruleset; it is looked up again until it can be installed.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Start of the error and warning text for a name that does not resolve.
pub const UNRESOLVED: &str = "host name does not resolve";

/// Longer than the retry period, so that a render seldom has to wait for a lookup.
const CACHE_FOR: Duration = Duration::from_secs(90);
const LOOKUP_WAIT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Names {
    cache: BTreeMap<String, (Instant, Vec<IpAddr>)>,
    /// `(name, wants IPv6)` of what is currently left out.
    pending: BTreeSet<(String, bool)>,
}

static NAMES: Mutex<Names> = Mutex::new(Names {
    cache: BTreeMap::new(),
    pending: BTreeSet::new(),
});

fn names() -> MutexGuard<'static, Names> {
    NAMES.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn is_host_name(value: &str) -> bool {
    (value.contains('.') || value == "localhost")
        && value.len() <= 253
        && value.chars().any(|c| c.is_ascii_alphabetic())
        && !value.starts_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn lookup(name: &str) -> Vec<IpAddr> {
    let (tx, rx) = std::sync::mpsc::channel();
    let owned = name.to_string();
    std::thread::spawn(move || {
        let found: Vec<IpAddr> = (owned.as_str(), 0u16)
            .to_socket_addrs()
            .map(|it| it.map(|a| a.ip()).collect())
            .unwrap_or_default();
        let _ = tx.send(found);
    });
    rx.recv_timeout(LOOKUP_WAIT).unwrap_or_default()
}

/// Look `name` up and remember the answer. A failed lookup keeps the last known addresses.
fn refresh(name: &str) -> Vec<IpAddr> {
    let mut found = lookup(name);
    found.sort();
    found.dedup();
    let mut guard = names();
    if found.is_empty()
        && let Some((_, last)) = guard.cache.get(name)
    {
        found = last.clone();
    }
    guard
        .cache
        .insert(name.to_string(), (Instant::now(), found.clone()));
    found
}

/// The addresses of `name` in one family, as an nftables expression.
pub fn resolve(name: &str, v6: bool) -> Result<String, String> {
    let cached = names()
        .cache
        .get(name)
        .filter(|(at, _)| at.elapsed() < CACHE_FOR)
        .map(|(_, found)| found.clone());
    let found: Vec<String> = cached
        .unwrap_or_else(|| refresh(name))
        .iter()
        .filter(|a| a.is_ipv6() == v6)
        .map(ToString::to_string)
        .collect();
    let key = (name.to_string(), v6);
    match found.as_slice() {
        [] => {
            names().pending.insert(key);
            Err(format!("{UNRESOLVED}: '{name}'"))
        }
        [one] => {
            names().pending.remove(&key);
            Ok(one.clone())
        }
        _ => {
            names().pending.remove(&key);
            Ok(format!("{{ {} }}", found.join(", ")))
        }
    }
}

/// `true` when the last attempt to install `value` (optionally negated) found no address.
/// Never looks anything up.
pub fn is_pending(value: &str, v6: bool) -> bool {
    let name = value.trim().trim_start_matches('!').trim();
    names().pending.contains(&(name.to_string(), v6))
}

/// Look the pending names up again. Returns those that now resolve; the caller reloads the
/// firewall when there are any. Blocks for the lookups.
pub fn retry_pending() -> Vec<String> {
    let pending: Vec<(String, bool)> = names().pending.iter().cloned().collect();
    let mut resolved = Vec::new();
    for (name, v6) in pending {
        if refresh(&name).iter().any(|a| a.is_ipv6() == v6) {
            names().pending.remove(&(name.clone(), v6));
            if !resolved.contains(&name) {
                resolved.push(name);
            }
        }
    }
    resolved
}
