//! The dependency rule: domain <- application <- {infrastructure, http}.
//! Inner layers must not name the crates or modules of the outer ones.

use std::fs;
use std::path::Path;

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push((path.display().to_string(), fs::read_to_string(&path).unwrap()));
        }
    }
}

fn assert_free_of(layer: &str, forbidden: &[&str]) {
    let mut files = Vec::new();
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(layer), &mut files);
    assert!(!files.is_empty(), "no sources found for {layer}");
    for (path, text) in files {
        for word in forbidden {
            assert!(!text.contains(word), "{path} must not use `{word}`");
        }
    }
}

#[test]
fn domain_is_pure() {
    assert_free_of(
        "domain",
        &[
            "axum",
            "rusqlite",
            "tower",
            "reqwest",
            "tokio",
            "crate::application",
            "crate::infrastructure",
            "crate::http",
            "crate::config",
        ],
    );
}

#[test]
fn application_knows_no_transport_or_storage() {
    assert_free_of(
        "application",
        &["axum", "rusqlite", "tower", "reqwest", "crate::infrastructure", "crate::http", "crate::config"],
    );
}
