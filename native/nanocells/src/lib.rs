//! Pure decisions on bounded observations supplied by the BioCybe daemon.
//! No filesystem, network, process control, callbacks or persistent state.
#![forbid(unsafe_code)]

use pyo3::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Integrity and Decoy share one digest. Absence and unsafe objects are
/// distinguished by the collector, which never follows the replacement.
#[pyfunction]
fn file_check(expected: &str, decoy: bool, content: Option<&[u8]>) -> (String, Option<String>) {
    let actual = content.map(|data| format!("{:x}", Sha256::digest(data)));
    let kind = match actual.as_deref() {
        Some(hash) if hash == expected => "ok",
        _ if decoy => "decoy_tamper",
        _ => "integrity_change",
    };
    (kind.into(), actual)
}

/// Sentinel: an executable path in the process table is also in drift.
/// A path match does not establish which bytes are mapped into memory.
#[pyfunction]
fn sentinel(changed: BTreeSet<String>, processes: Vec<(u32, String)>) -> Vec<(u32, String)> {
    processes
        .into_iter()
        .filter(|(_, path)| changed.contains(path))
        .collect()
}

/// Network: only count established non-loopback connections for the
/// selected processes. Endpoints are discarded before journalling.
#[pyfunction]
fn network(peers: Vec<String>) -> usize {
    peers
        .into_iter()
        .filter_map(|s| s.split('%').next()?.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
        .count()
}

fn package_key(name: &str) -> String {
    name.split(['-', '_', '.'])
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase()
}

/// Vulnerability: exact reviewed versions only. No lexical version comparison.
#[pyfunction]
fn exposures(installed: Vec<(String, String)>, advisories: Vec<(String, String)>) -> Vec<usize> {
    let versions: BTreeSet<_> = installed
        .into_iter()
        .map(|(name, version)| (package_key(&name), version))
        .collect();
    advisories
        .into_iter()
        .enumerate()
        .filter_map(|(i, (name, version))| {
            versions
                .contains(&(package_key(&name), version))
                .then_some(i)
        })
        .collect()
}

/// Neural: group independent changes by directory, never by host alone.
/// Return only directories containing a decoy AND another changed reference.
#[pyfunction]
fn corroborated(changes: Vec<(String, String, bool)>) -> Vec<String> {
    let mut groups: BTreeMap<String, (bool, BTreeSet<String>)> = BTreeMap::new();
    for (directory, path, decoy) in changes {
        let (seen, paths) = groups.entry(directory).or_default();
        *seen |= decoy;
        paths.insert(path);
    }
    groups
        .into_iter()
        .filter_map(|(dir, (decoy, paths))| (decoy && paths.len() > 1).then_some(dir))
        .collect()
}

#[pymodule]
fn biocybe_nanocells(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("API_VERSION", 1)?;
    m.add_function(wrap_pyfunction!(file_check, m)?)?;
    m.add_function(wrap_pyfunction!(sentinel, m)?)?;
    m.add_function(wrap_pyfunction!(network, m)?)?;
    m.add_function(wrap_pyfunction!(exposures, m)?)?;
    m.add_function(wrap_pyfunction!(corroborated, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguishes_decoy_drift_and_unavailable() {
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(file_check(hash, true, Some(b"abc")).0, "ok");
        assert_eq!(file_check(hash, true, Some(b"abd")).0, "decoy_tamper");
        assert_eq!(
            file_check(hash, false, None),
            ("integrity_change".into(), None)
        );
    }
    #[test]
    fn exact_process_path_and_unicast_only() {
        let paths = BTreeSet::from(["/bin/a".into()]);
        let p = vec![(3, "/bin/abc".into()), (4, "/bin/a".into())];
        assert_eq!(sentinel(paths, p), vec![(4, "/bin/a".into())]);
        let peers = [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "::",
            "bad",
            "192.0.2.1",
            "fe80::a%2",
        ];
        assert_eq!(network(peers.into_iter().map(String::from).collect()), 2);
    }
    #[test]
    fn advisory_names_are_normalized_versions_are_exact() {
        let entries = vec![
            ("foo-BAR".into(), "1.20".into()),
            ("Foo.bar".into(), "1.2".into()),
        ];
        assert_eq!(
            exposures(vec![("Foo__bar".into(), "1.2".into())], entries),
            vec![1]
        );
    }
    #[test]
    fn no_corroboration_from_duplicates_or_distinct_folders() {
        let decoy = ("x".into(), "a".into(), true);
        let mut changes = vec![decoy.clone(), decoy, ("y".into(), "b".into(), false)];
        assert!(corroborated(changes.clone()).is_empty());
        changes.push(("x".into(), "c".into(), false));
        assert_eq!(corroborated(changes), vec!["x"]);
    }
}
