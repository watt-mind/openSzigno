//! End-to-end tests for `openszigno preflight --cegeljaras`: the envelope,
//! the exit statuses, and the human report. Every dossier is synthetic and
//! built at run time by `create`.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

fn scratch() -> TempDir {
    let base = std::env::temp_dir()
        .canonicalize()
        .expect("the temporary directory must resolve");
    tempfile::tempdir_in(base).expect("a temporary directory must be available")
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_openszigno"))
        .args(args)
        .output()
        .expect("CLI must run")
}

fn path_of(path: &Path) -> String {
    path.to_str().expect("a UTF-8 path").to_owned()
}

/// An unsigned 2026 founding dossier, as `create --cegeljaras` writes it.
fn founding(dir: &Path) -> String {
    let form = dir.join("form.xml");
    std::fs::write(&form, b"<?xml version=\"1.0\"?><Nyomtatvany/>").expect("form written");
    let deed = dir.join("deed.pdf");
    std::fs::write(&deed, b"%PDF-1.4\n%synthetic\n").expect("deed written");
    let output = dir.join("kft.es3");
    let created = run(&[
        "create",
        "--output",
        &path_of(&output),
        "--cegeljaras",
        "2026",
        "--title",
        "Bejegyzési kérelem",
        "--created",
        "2026-12-02T10:00:00Z",
        "--form",
        &path_of(&form),
        "--document",
        &format!("{}::A létesítő okirat", path_of(&deed)),
    ]);
    assert!(created.status.success());
    path_of(&output)
}

#[test]
fn an_unsigned_dossier_is_pending_before_signing_and_exits_zero() {
    let dir = scratch();
    let dossier = founding(dir.path());
    let output = run(&[
        "preflight",
        &dossier,
        "--cegeljaras",
        "--before-signing",
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON value");
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "preflight");
    assert_eq!(report["data"]["status"], "pending_signature");
    assert_eq!(report["data"]["schema"], 2026);
    assert_eq!(report["data"]["summary"]["failed"], 0);
}

#[test]
fn an_unsigned_dossier_fails_once_it_should_be_signed() {
    let dir = scratch();
    let dossier = founding(dir.path());
    let output = run(&["preflight", &dossier, "--cegeljaras", "--json"]);
    assert_eq!(output.status.code(), Some(8));
    let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON value");
    assert_eq!(report["data"]["status"], "failed");

    let human = run(&["preflight", &dossier, "--cegeljaras"]);
    assert_eq!(human.status.code(), Some(8));
    let text = String::from_utf8(human.stdout).expect("UTF-8");
    assert!(
        text.starts_with("Preflight (cegeljaras, schema 2026): failed\n"),
        "{text}"
    );
    assert!(text.contains("  [failed] signed: "), "{text}");
    assert!(text.contains("no signature was verified"), "{text}");
}

#[test]
fn the_profile_flag_is_required_and_a_non_dossier_is_refused() {
    let dir = scratch();
    let dossier = founding(dir.path());
    assert_eq!(run(&["preflight", &dossier]).status.code(), Some(2));
    let not_a_dossier = dir.path().join("x.es3");
    std::fs::write(&not_a_dossier, b"<x/>").expect("written");
    let output = run(&[
        "preflight",
        &path_of(&not_a_dossier),
        "--cegeljaras",
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(4));
}
