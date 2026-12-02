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
    let spec = DossierSpec {
        title: "Bejegyzési kérelem".to_owned(),
        created: "2026-12-02T10:00:00Z".to_owned(),
        documents: vec![
            document(FORM_TITLE, b"<form/>", Some("text/xml")),
            document("A létesítő okirat", &deed, None),
        ],
        encryption: None,
    };
    let profile = Profile {
        schema: Schema::Y2026,
        company: Company::default(),
        ack_email: None,
    };
    openszigno_author::build_cegeljaras(
        &spec,
        &profile,
        &[Some("xml".to_owned()), Some("pdf".to_owned())],
        &Limits::default(),
    )
    .expect("the synthetic dossier builds")
    .bytes
}

/// Insert a dossier-level signature shape, with or without a signature
/// timestamp, just before the closing root tag.
fn with_dossier_signature(bytes: &[u8], timestamped: bool) -> Vec<u8> {
    let text = String::from_utf8(bytes.to_vec()).expect("UTF-8");
    let unsigned = if timestamped {
        "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>\
         <xades:SignatureTimeStamp/></xades:UnsignedSignatureProperties>\
         </xades:UnsignedProperties>"
    } else {
        ""
    };
    let signature = format!(
        "<ds:Signature Id=\"s0\"><ds:SignedInfo/><ds:SignatureValue/><ds:Object>\
         <xades:QualifyingProperties xmlns:xades=\"{XADES}\" Target=\"#s0\">\
         <xades:SignedProperties><xades:SignedSignatureProperties>\
         <xades:SigningTime>2026-12-02T10:00:00Z</xades:SigningTime>\
         </xades:SignedSignatureProperties></xades:SignedProperties>{unsigned}\
         </xades:QualifyingProperties></ds:Object></ds:Signature>\n"
    );
    text.replace("</es:Dossier>", &format!("{signature}</es:Dossier>"))
        .into_bytes()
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
    data["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["code"] == code)
        .and_then(|finding| finding["status"].as_str())
        .unwrap_or_else(|| panic!("no {code} finding"))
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
    assert_eq!(status_of(&data, "scan_resolution"), "not_applicable");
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
