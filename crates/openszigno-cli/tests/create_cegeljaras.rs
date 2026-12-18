//! End-to-end tests for `openszigno create --cegeljaras`: a company-court
//! e-dossier that the rest of the tool reads back, and what it refuses.
//! Every input is synthetic and written at run time.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

const CREATED: &str = "2026-12-02T10:00:00Z";
const FORM_TITLE: &str = "A kérelem formanyomtatványa";
const DEED_ROLE: &str = "A létesítő okirat";

fn scratch() -> TempDir {
    let base = std::env::temp_dir()
        .canonicalize()
        .expect("the temporary directory must resolve");
    tempfile::tempdir_in(base).expect("a temporary directory must be available")
}

fn run(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_openszigno"))
        .args(args)
        .output()
        .expect("CLI must run")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("stdout must be exactly one JSON value")
}

fn path_of(path: &Path) -> String {
    path.to_str().expect("a UTF-8 path").to_owned()
}

/// Write the synthetic inputs: an application form and a deed.
fn inputs(dir: &Path) -> (String, String) {
    let form = dir.join("form.xml");
    std::fs::write(&form, b"<?xml version=\"1.0\"?><Nyomtatvany/>").expect("form written");
    let deed = dir.join("deed.pdf");
    std::fs::write(&deed, b"%PDF-1.4\n%synthetic\n").expect("deed written");
    (path_of(&form), path_of(&deed))
}

fn create(dir: &Path, name: &str, extra: &[String]) -> (Output, String) {
    let output = path_of(&dir.join(name));
    let mut args: Vec<String> = [
        "create",
        "--json",
        "--output",
        &output,
        "--created",
        CREATED,
    ]
    .iter()
    .map(|value| (*value).to_owned())
    .collect();
    args.extend(extra.iter().cloned());
    (run(&args), output)
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn a_founding_dossier_is_written_in_the_2026_namespace_and_reads_back() {
    let dir = scratch();
    let (form, deed) = inputs(dir.path());
    let (output, path) = create(
        dir.path(),
        "kft.es3",
        &strings(&[
            "--cegeljaras",
            "2026",
            "--title",
            "Bejegyzési kérelem",
            "--form",
            &form,
            "--document",
            &format!("{deed}::{DEED_ROLE}"),
            "--company-form",
            "9",
            "--company-name",
            "Minta Kft.",
            "--ack-email",
            "iroda@pelda.hu",
        ]),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json(&output);
    assert_eq!(report["data"]["cegeljaras"]["schema"], 2026);
    assert_eq!(report["data"]["documents"][0]["title"], FORM_TITLE);
    assert_eq!(
        report["data"]["documents"][0]["mime_type"]["subtype"],
        "xml"
    );
    assert_eq!(
        report["data"]["documents"][1]["mime_type"]["extension"],
        "pdf"
    );
    let codes: Vec<&str> = report["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .filter_map(|warning| warning["code"].as_str())
        .collect();
    assert!(
        codes.contains(&"cegeljaras_signature_required"),
        "{codes:?}"
    );

    let xml = std::fs::read_to_string(&path).expect("the dossier is written");
    assert!(xml.contains("xmlns:es=\"http://www.e-cegjegyzek.hu/2026/e-cegeljaras#\""));
    assert!(xml.contains("<es:Documents Id=\"Object0\">"));

    // Read back without --allow-namespace.
    let inspect = run(&strings(&["inspect", "--json", &path]));
    assert!(inspect.status.success());
    let inspected = json(&inspect);
    assert_eq!(
        inspected["data"]["dossier"]["namespace"],
        "http://www.e-cegjegyzek.hu/2026/e-cegeljaras#"
    );
    assert_eq!(inspected["data"]["dossier"]["documents"], 2);
}

#[test]
fn the_default_create_output_has_no_cegeljaras_block() {
    let dir = scratch();
    let (_, deed) = inputs(dir.path());
    let (output, _) = create(
        dir.path(),
        "plain.es3",
        &strings(&["--title", "Plain", "--document", &deed]),
    );
    assert!(output.status.success());
    assert!(json(&output)["data"].get("cegeljaras").is_none());
}

fn refusal(dir: &Path, name: &str, extra: &[String]) -> (i32, String) {
    let (output, path) = create(dir, name, extra);
    assert!(!Path::new(&path).exists(), "a refused run writes nothing");
    let report = json(&output);
    (
        output.status.code().expect("an exit status"),
        report["errors"][0]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    )
}

#[test]
fn what_the_court_would_refuse_is_refused_before_anything_is_written() {
    let dir = scratch();
    let (form, deed) = inputs(dir.path());
    let base = |title: &str| strings(&["--cegeljaras", "2026", "--title", title]);

    let mut not_a_procedure = base("Kft alapítás");
    not_a_procedure.extend(strings(&["--document", &format!("{deed}::{DEED_ROLE}")]));
    assert_eq!(
        refusal(dir.path(), "a.es3", &not_a_procedure),
        (4, "invalid_cegeljaras_profile".to_owned())
    );

    let mut not_a_role = base("Bejegyzési kérelem");
    not_a_role.extend(strings(&["--document", &deed]));
    assert_eq!(
        refusal(dir.path(), "b.es3", &not_a_role),
        (4, "invalid_cegeljaras_document".to_owned())
    );

    let mut two_forms = base("Bejegyzési kérelem");
    two_forms.extend(strings(&[
        "--form",
        &form,
        "--document",
        &format!("{form}::{FORM_TITLE}::text/xml"),
    ]));
    assert_eq!(
        refusal(dir.path(), "c.es3", &two_forms),
        (4, "invalid_cegeljaras_document".to_owned())
    );

    let mut both_identities = base("Változás bejegyzési kérelem");
    both_identities.extend(strings(&[
        "--document",
        &format!("{deed}::{DEED_ROLE}"),
        "--company-form",
        "9",
        "--company-registration-number",
        "01-09-123456",
    ]));
    let (output, _) = create(dir.path(), "d.es3", &both_identities);
    assert_eq!(output.status.code(), Some(2), "clap refuses the pair");
}

#[test]
fn an_unpublished_schema_year_or_a_stray_profile_option_is_a_usage_error() {
    let dir = scratch();
    let (_, deed) = inputs(dir.path());
    for extra in [
        strings(&[
            "--cegeljaras",
            "2014",
            "--title",
            "Hiánypótlás",
            "--document",
            &deed,
        ]),
        strings(&[
            "--title",
            "Plain",
            "--document",
            &deed,
            "--company-form",
            "9",
        ]),
        strings(&[
            "--cegeljaras",
            "2026",
            "--title",
            "Hiánypótlás",
            "--embed",
            &deed,
        ]),
    ] {
        let (output, _) = create(dir.path(), "e.es3", &extra);
        assert_eq!(output.status.code(), Some(2), "{extra:?}");
    }
}
