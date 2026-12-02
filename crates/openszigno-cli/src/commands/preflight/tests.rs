//! Preflight findings over synthetic dossiers built in memory. Signatures
//! here are shapes only: nothing in them verifies, which is all preflight
//! looks at.

use super::*;

use openszigno_author::cegeljaras::{Company, Profile};
use openszigno_author::{DocumentSpec, DossierSpec};
use serde_json::Value;

const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";

fn document(title: &str, bytes: &[u8], media_type: Option<&str>) -> DocumentSpec {
    DocumentSpec {
        title: title.to_owned(),
        media_type: media_type.map(str::to_owned),
        bytes: bytes.to_vec(),
        compress: false,
        encrypt: false,
    }
}

fn scan_pdf(bits: &str) -> Vec<u8> {
    format!(
        "%PDF-1.4\n3 0 obj << /Type /Page /MediaBox [0 0 595 842] >> endobj\n\
         4 0 obj << /Type /XObject /Subtype /Image /Width 2480 /Height 3508 {bits} \
         /Length 1 >>\nstream\nx\nendstream endobj\n"
    )
    .into_bytes()
}

/// A valid 2026 founding dossier: the form and one deed.
fn founding(deed: Vec<u8>) -> Vec<u8> {
    founding_with(vec![
        document(FORM_TITLE, b"<form/>", Some("text/xml")),
        document("A létesítő okirat", &deed, None),
    ])
}

/// A 2026 founding dossier of the given documents; a document without a
/// media type is taken as a PDF.
fn founding_with(documents: Vec<DocumentSpec>) -> Vec<u8> {
    let extensions: Vec<Option<String>> = documents
        .iter()
        .map(|document| {
            Some(if document.media_type.as_deref() == Some("text/xml") {
                "xml".to_owned()
            } else {
                "pdf".to_owned()
            })
        })
        .collect();
    let spec = DossierSpec {
        title: "Bejegyzési kérelem".to_owned(),
        created: "2026-12-02T10:00:00Z".to_owned(),
        documents,
        encryption: None,
    };
    let profile = Profile {
        schema: Schema::Y2026,
        company: Company::default(),
        ack_email: None,
    };
    openszigno_author::build_cegeljaras(&spec, &profile, &extensions, &Limits::default())
        .expect("the synthetic dossier builds")
        .bytes
}

/// A signature shape with one reference, with or without a signature
/// timestamp. Nothing in it verifies.
fn signature(id: &str, reference: &str, timestamped: bool) -> String {
    let unsigned = if timestamped {
        "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>\
         <xades:SignatureTimeStamp/></xades:UnsignedSignatureProperties>\
         </xades:UnsignedProperties>"
    } else {
        ""
    };
    format!(
        "<ds:Signature Id=\"{id}\"><ds:SignedInfo><ds:Reference URI=\"{reference}\"/>\
         </ds:SignedInfo><ds:SignatureValue/><ds:Object>\
         <xades:QualifyingProperties xmlns:xades=\"{XADES}\" Target=\"#{id}\">\
         <xades:SignedProperties><xades:SignedSignatureProperties>\
         <xades:SigningTime>2026-12-02T10:00:00Z</xades:SigningTime>\
         </xades:SignedSignatureProperties></xades:SignedProperties>{unsigned}\
         </xades:QualifyingProperties></ds:Object></ds:Signature>\n"
    )
}

/// Insert a dossier-level signature shape over `#Object0`, with or without
/// a signature timestamp, just before the closing root tag.
fn with_dossier_signature(bytes: &[u8], timestamped: bool) -> Vec<u8> {
    with_dossier_signature_over(bytes, "#Object0", timestamped)
}

fn with_dossier_signature_over(bytes: &[u8], reference: &str, timestamped: bool) -> Vec<u8> {
    let text = String::from_utf8(bytes.to_vec()).expect("UTF-8");
    let signature = signature("s0", reference, timestamped);
    text.replace("</es:Dossier>", &format!("{signature}</es:Dossier>"))
        .into_bytes()
}

/// Insert a signature shape inside each listed document, over its object,
/// timestamped or not.
fn with_document_signatures(bytes: &[u8], signed: &[(usize, bool)]) -> Vec<u8> {
    let text = String::from_utf8(bytes.to_vec()).expect("UTF-8");
    let mut parts: Vec<String> = text.split("</es:Document>").map(str::to_owned).collect();
    for &(index, timestamped) in signed {
        let signature = signature(&format!("d{index}"), &format!("#obj{index}"), timestamped);
        parts[index].push_str(&signature);
    }
    parts.join("</es:Document>").into_bytes()
}

fn finding_of<'a>(data: &'a Value, code: &str) -> &'a Value {
    data["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["code"] == code)
        .unwrap_or_else(|| panic!("no {code} finding"))
}

fn indexes(value: &Value) -> Vec<u64> {
    value
        .as_array()
        .map(|list| list.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default()
}

fn preflight_of(bytes: &[u8], before_signing: bool) -> (Value, u8) {
    let limits = Limits::default();
    let dossier = openszigno_core::parse(bytes, &limits).expect("the dossier parses");
    let Ok(success) = run(bytes, &dossier, before_signing, &limits) else {
        panic!("preflight must complete");
    };
    // Every fixed string must survive the display bound whole.
    let notice = success.data["notice"].as_str().expect("a notice");
    let details = success.data["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|finding| finding["detail"].as_str());
    for text in details.chain([notice]) {
        assert!(
            !text.ends_with("..."),
            "cut short by the display bound: {text}"
        );
    }
    (success.data, success.exit)
}

fn status_of<'a>(data: &'a Value, code: &str) -> &'a str {
    finding_of(data, code)["status"]
        .as_str()
        .unwrap_or_else(|| panic!("no {code} status"))
}

#[test]
fn an_unsigned_dossier_is_pending_before_signing_and_failed_after() {
    let bytes = founding(scan_pdf("/BitsPerComponent 1"));
    let (data, exit) = preflight_of(&bytes, true);
    assert_eq!(exit, 0, "{data:#}");
    assert_eq!(data["status"], "pending_signature");
    for code in [
        "cegeljaras_schema",
        "procedure_title",
        "documents_id",
        "has_documents",
        "single_form",
        "form_media_type",
        "document_roles",
        "media_types",
        "extension_declared",
        "dossier_size",
        "documents_decode",
        "document_size",
        "scan_resolution",
        "scan_black_and_white",
    ] {
        assert_eq!(status_of(&data, code), "passed", "{code}");
    }
    assert_eq!(status_of(&data, "signed"), "pending");
    assert_eq!(status_of(&data, "signature_level"), "pending");

    let (data, exit) = preflight_of(&bytes, false);
    assert_eq!(exit, PREFLIGHT_FAILED_EXIT);
    assert_eq!(data["status"], "failed");
    assert_eq!(status_of(&data, "signed"), "failed");
}

#[test]
fn a_frame_signature_passes_only_with_a_signature_timestamp() {
    let base = founding(scan_pdf("/BitsPerComponent 1"));
    let (data, exit) = preflight_of(&with_dossier_signature(&base, true), false);
    assert_eq!(exit, 0, "{data:#}");
    assert_eq!(data["status"], "passed");
    assert_eq!(status_of(&data, "signed"), "passed");
    assert_eq!(status_of(&data, "signature_level"), "passed");
    assert_eq!(data["signatures"][0]["level"], "xades-t");
    assert_eq!(status_of(&data, "ocsp_checkable"), "not_performed");

    let (data, exit) = preflight_of(&with_dossier_signature(&base, false), false);
    assert_eq!(exit, PREFLIGHT_FAILED_EXIT);
    assert_eq!(status_of(&data, "signature_level"), "failed");
    assert_eq!(data["signatures"][0]["level"], "xades-bes");
}

#[test]
fn a_colour_low_resolution_scan_only_warns() {
    let bytes = founding(
        "%PDF-1.4\n3 0 obj << /Type /Page /MediaBox [0 0 595 842] >> endobj\n\
         4 0 obj << /Subtype /Image /Width 1240 /Height 1754 /ColorSpace /DeviceRGB \
         /BitsPerComponent 8 >>\nstream\nx\nendstream endobj\n"
            .as_bytes()
            .to_vec(),
    );
    let (data, exit) = preflight_of(&bytes, true);
    assert_eq!(exit, 0);
    assert_eq!(status_of(&data, "scan_resolution"), "warning");
    assert_eq!(status_of(&data, "scan_black_and_white"), "warning");
    assert_eq!(data["documents"][1]["pdf"]["dpi"], 150);
    assert_eq!(data["summary"]["warnings"], 2);
}

#[test]
fn a_default_profile_dossier_fails_the_court_rules() {
    let spec = DossierSpec {
        title: "Synthetic".to_owned(),
        created: "2026-12-02T10:00:00Z".to_owned(),
        documents: vec![
            document(FORM_TITLE, b"<form/>", Some("application/pdf")),
            document("photo.jpg", b"\xff\xd8", None),
        ],
        encryption: None,
    };
    let bytes = openszigno_author::build(&spec, &Limits::default())
        .expect("builds")
        .bytes;
    let (data, exit) = preflight_of(&bytes, true);
    assert_eq!(exit, PREFLIGHT_FAILED_EXIT);
    for code in [
        "cegeljaras_schema",
        "procedure_title",
        "documents_id",
        "form_media_type",
        "media_types",
        "extension_declared",
    ] {
        assert_eq!(status_of(&data, code), "failed", "{code}");
    }
    assert_eq!(status_of(&data, "document_roles"), "not_performed");
    // The form is declared a PDF but is not one: it may be a scan, so the
    // scan rules say they could not tell rather than pass or skip it.
    for code in ["scan_resolution", "scan_black_and_white"] {
        assert_eq!(status_of(&data, code), "not_performed", "{code}");
        assert_eq!(indexes(&finding_of(&data, code)["undetermined"]), [0]);
    }
    // No document title reaches the output.
    assert!(!data.to_string().contains("photo.jpg"));
}

#[test]
fn levels_follow_the_evidence_a_signature_carries() {
    let mut signature = SignatureSummary {
        id: None,
        placement: SignaturePlacement::Dossier,
        document_index: None,
        parent_signature_id: None,
        canonicalization_method: None,
        signature_method: None,
        digest_methods: Vec::new(),
        reference_count: 0,
        reference_uris: Vec::new(),
        xades_namespace: None,
        xades_properties: Vec::new(),
        claimed_roles: Vec::new(),
        evidence: openszigno_core::SignatureEvidence::default(),
        claimed_signing_time: None,
        key_info_certificates: 0,
    };
    assert_eq!(level(&signature), "xmldsig");
    signature.xades_namespace = Some(XADES.to_owned());
    assert_eq!(level(&signature), "xades-bes");
    signature.xades_properties = vec!["SignaturePolicyIdentifier".to_owned()];
    assert_eq!(level(&signature), "xades-epes");
    signature.evidence.signature_timestamps = 1;
    assert_eq!(level(&signature), "xades-t");
    signature.evidence.certificates = 2;
    signature.evidence.ocsp_responses = 1;
    assert_eq!(level(&signature), "xades-lt");
    signature.evidence.archive_timestamps = 1;
    assert_eq!(level(&signature), "xades-a");
}

#[test]
fn a_dossier_signature_counts_only_over_the_documents() {
    let base = founding(scan_pdf("/BitsPerComponent 1"));
    let (data, exit) = preflight_of(&with_dossier_signature_over(&base, "#dossier", true), false);
    assert_eq!(exit, PREFLIGHT_FAILED_EXIT, "{data:#}");
    assert_eq!(status_of(&data, "signed"), "failed");
    assert_eq!(indexes(&finding_of(&data, "signed")["documents"]), [0, 1]);

    let (data, exit) = preflight_of(&with_dossier_signature_over(&base, "", true), false);
    assert_eq!(exit, 0, "an empty URI covers the whole document: {data:#}");
    assert_eq!(status_of(&data, "signed"), "passed");
}

#[test]
fn per_document_signatures_pass_only_when_every_document_carries_one() {
    let base = founding(scan_pdf("/BitsPerComponent 1"));
    let (data, exit) = preflight_of(
        &with_document_signatures(&base, &[(0, true), (1, true)]),
        false,
    );
    assert_eq!(exit, 0, "{data:#}");
    assert_eq!(status_of(&data, "signed"), "passed");
    assert_eq!(status_of(&data, "signature_level"), "passed");
    assert_eq!(data["signatures"][1]["placement"], "document");
    assert_eq!(data["signatures"][1]["document_index"], 1);

    let (data, exit) = preflight_of(&with_document_signatures(&base, &[(0, true)]), false);
    assert_eq!(exit, PREFLIGHT_FAILED_EXIT);
    assert_eq!(status_of(&data, "signed"), "failed");
    assert_eq!(indexes(&finding_of(&data, "signed")["documents"]), [1]);
}

#[test]
fn a_bes_document_signature_under_a_t_frame_fails_the_level() {
    let base = founding(scan_pdf("/BitsPerComponent 1"));
    let mixed = with_document_signatures(&with_dossier_signature(&base, true), &[(1, false)]);
    let (data, exit) = preflight_of(&mixed, false);
    assert_eq!(exit, PREFLIGHT_FAILED_EXIT, "{data:#}");
    assert_eq!(status_of(&data, "signed"), "passed");
    assert_eq!(status_of(&data, "signature_level"), "failed");
    let levels: Vec<&str> = data["signatures"]
        .as_array()
        .expect("signatures")
        .iter()
        .filter_map(|signature| signature["level"].as_str())
        .collect();
    assert!(
        levels.contains(&"xades-t") && levels.contains(&"xades-bes"),
        "{levels:?}"
    );
}

#[test]
fn two_application_forms_fail() {
    // `create` refuses a second form, so retitle the deed after the fact.
    let text = String::from_utf8(founding(scan_pdf("/BitsPerComponent 1"))).expect("UTF-8");
    let bytes = text.replace("A létesítő okirat", FORM_TITLE).into_bytes();
    let (data, exit) = preflight_of(&bytes, true);
    assert_eq!(exit, PREFLIGHT_FAILED_EXIT);
    assert_eq!(status_of(&data, "single_form"), "failed");
    assert_eq!(
        indexes(&finding_of(&data, "single_form")["documents"]),
        [0, 1]
    );
}

#[test]
fn an_icc_colour_scan_is_not_black_and_white() {
    let bytes = founding(
        b"%PDF-1.4\n3 0 obj << /Type /Page /MediaBox [0 0 595 842] >> endobj\n\
          4 0 obj << /Subtype /Image /Width 2480 /Height 3508 /BitsPerComponent 8 \
          /ColorSpace [/ICCBased 5 0 R] >>\nstream\nx\nendstream endobj\n\
          5 0 obj << /N 3 /Length 1 >>\nstream\nx\nendstream endobj\n"
            .to_vec(),
    );
    let (data, _) = preflight_of(&bytes, true);
    assert_eq!(status_of(&data, "scan_black_and_white"), "warning");
    assert_eq!(
        indexes(&finding_of(&data, "scan_black_and_white")["documents"]),
        [1]
    );
}

#[test]
fn undetermined_scans_never_pass() {
    // No MediaBox, and a colour space that does not say: nothing determined.
    let silent = b"%PDF-1.5\n4 0 obj << /Subtype /Image /Width 2480 /Height 3508 \
        /BitsPerComponent 8 /ColorSpace /CS0 >>\nstream\nx\nendstream endobj\n"
        .to_vec();
    let (data, exit) = preflight_of(&founding(silent.clone()), true);
    assert_eq!(exit, 0);
    for code in ["scan_resolution", "scan_black_and_white"] {
        assert_eq!(status_of(&data, code), "not_performed", "{code}");
        assert_eq!(indexes(&finding_of(&data, code)["undetermined"]), [1]);
    }

    // Next to a determined, compliant scan the silent one is a warning.
    let bytes = founding_with(vec![
        document(FORM_TITLE, b"<form/>", Some("text/xml")),
        document("A létesítő okirat", &scan_pdf("/BitsPerComponent 1"), None),
        document("A létesítő okirat", &silent, None),
    ]);
    let (data, exit) = preflight_of(&bytes, true);
    assert_eq!(exit, 0);
    for code in ["scan_resolution", "scan_black_and_white"] {
        let finding = finding_of(&data, code);
        assert_eq!(finding["status"], "warning", "{code}");
        assert!(indexes(&finding["documents"]).is_empty(), "{code}");
        assert_eq!(indexes(&finding["undetermined"]), [2], "{code}");
    }
}

#[test]
fn a_damaged_pdf_is_not_performed_on_the_scan_rules_and_fails_decoding() {
    let base = founding(scan_pdf("/BitsPerComponent 1"));
    let text = String::from_utf8(base).expect("UTF-8");
    // Declare a size the payload does not decode to.
    let declared = format!("sizeValue=\"{}\"", scan_pdf("/BitsPerComponent 1").len());
    let bytes = text.replacen(&declared, "sizeValue=\"7\"", 1).into_bytes();
    assert_ne!(bytes, text.as_bytes(), "the size was rewritten");
    let (data, exit) = preflight_of(&bytes, true);
    assert_eq!(exit, PREFLIGHT_FAILED_EXIT, "{data:#}");
    assert_eq!(status_of(&data, "documents_decode"), "failed");
    assert_eq!(
        indexes(&finding_of(&data, "documents_decode")["documents"]),
        [1]
    );
    for code in ["scan_resolution", "scan_black_and_white"] {
        assert_eq!(status_of(&data, code), "not_performed", "{code}");
        assert_eq!(indexes(&finding_of(&data, code)["undetermined"]), [1]);
    }
    assert_eq!(status_of(&data, "scan_blank_pages"), "not_performed");
}

#[test]
fn sizes_over_the_recommendations_warn() {
    let bytes = founding(scan_pdf("/BitsPerComponent 1"));
    let limits = Limits::default();
    let dossier = openszigno_core::parse(&bytes, &limits).expect("parses");
    let mut findings = Vec::new();
    size_and_scan_findings(&dossier, MAX_EMAIL_SUBMISSION_BYTES, &limits, &mut findings);
    let dossier_size = findings
        .iter()
        .find(|f| f.code == "dossier_size")
        .expect("found");
    assert_eq!(dossier_size.status, Status::Warning);

    // A declared size over 25 MB: the payload no longer matches, which also
    // fails decoding, but the size rule reads the declaration.
    let text = String::from_utf8(bytes).expect("UTF-8");
    let declared = format!("sizeValue=\"{}\"", scan_pdf("/BitsPerComponent 1").len());
    let big = text.replacen(&declared, "sizeValue=\"26000000\"", 1);
    let (data, _) = preflight_of(big.as_bytes(), true);
    assert_eq!(status_of(&data, "document_size"), "warning");
    assert_eq!(
        indexes(&finding_of(&data, "document_size")["documents"]),
        [1]
    );
}

/// Re-encode a UTF-8 dossier as ISO-8859-2, for the Hungarian letters it uses.
fn latin2(text: &str) -> Vec<u8> {
    let table = [
        ('á', 0xE1),
        ('é', 0xE9),
        ('í', 0xED),
        ('ó', 0xF3),
        ('ö', 0xF6),
        ('ő', 0xF5),
        ('ú', 0xFA),
        ('ü', 0xFC),
        ('ű', 0xFB),
        ('Á', 0xC1),
        ('É', 0xC9),
        ('Í', 0xCD),
        ('Ó', 0xD3),
        ('Ö', 0xD6),
        ('Ő', 0xD5),
        ('Ú', 0xDA),
        ('Ü', 0xDC),
        ('Ű', 0xDB),
    ];
    text.replace("encoding=\"UTF-8\"", "encoding=\"ISO-8859-2\"")
        .chars()
        .map(|c| {
            if c.is_ascii() {
                c as u8
            } else {
                table
                    .iter()
                    .find(|(letter, _)| *letter == c)
                    .map(|(_, byte)| *byte)
                    .unwrap_or_else(|| panic!("no ISO-8859-2 byte for {c}"))
            }
        })
        .collect()
}

#[test]
fn an_iso_8859_2_dossier_is_re_read_for_its_documents_id() {
    let utf8 = String::from_utf8(founding(scan_pdf("/BitsPerComponent 1"))).expect("UTF-8");
    let bytes = latin2(&utf8);
    let (data, _) = preflight_of(&bytes, true);
    assert_eq!(status_of(&data, "documents_id"), "passed", "{data:#}");
    assert_eq!(status_of(&data, "procedure_title"), "passed");

    let wrong = latin2(&utf8.replace("\"Object0\"", "\"Object1\""));
    let (data, exit) = preflight_of(&wrong, true);
    assert_eq!(exit, PREFLIGHT_FAILED_EXIT);
    assert_eq!(status_of(&data, "documents_id"), "failed");
}

#[test]
fn documents_id_is_not_performed_when_the_xml_cannot_be_re_read() {
    let bytes = founding(scan_pdf("/BitsPerComponent 1"));
    let tight = Limits {
        max_input_bytes: 16,
        ..Limits::default()
    };
    assert!(matches!(documents_id(&bytes, &tight), DocumentsId::Unread));
    assert!(matches!(
        documents_id(b"<es:Dossier xmlns:es=\"urn:x\"/>", &Limits::default()),
        DocumentsId::Missing
    ));
}
