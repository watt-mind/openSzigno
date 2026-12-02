//! `preflight --cegeljaras`: check a dossier against the company court's
//! technical conditions before it is submitted.
//!
//! Every finding is structural. A signature is classified by the XAdES
//! elements it carries (is there a signature timestamp?), never by checking
//! one: that is `verify`'s job, and a `passed` here says nothing about
//! whether any signature holds or whether the court will accept the filing.
//! Document titles never reach the output; a finding names documents by
//! index.

mod pdf;

use openszigno_author::cegeljaras::{FORM_MEDIA_TYPE, FORM_TITLE, PROCEDURE_TITLES, Schema};
use openszigno_core::{
    DecodeOutcome, Dossier, Limits, ParseOptions, SignaturePlacement, SignatureSummary,
};
use serde::Serialize;
use serde_json::json;

use crate::args::PreflightArgs;
use crate::commands::dossier_warnings;
use crate::input::{load, valid_input};
use crate::response::{CliResult, Success};
use crate::sanitize;

/// The exit status of a preflight run that completed with a failed finding.
pub(crate) const PREFLIGHT_FAILED_EXIT: u8 = 8;

/// The largest dossier an e-mail submission may carry.
const MAX_EMAIL_SUBMISSION_BYTES: u64 = 100 * 1000 * 1000;
/// The size above which the court recommends splitting a scan.
const RECOMMENDED_DOCUMENT_BYTES: u64 = 25 * 1000 * 1000;
/// The input cap for this command: above the e-mail limit, so a dossier
/// that breaks it is still read and reported rather than refused unread.
const MAX_PREFLIGHT_INPUT_BYTES: u64 = 128 * 1024 * 1024;
/// The scan resolution the court asks for, and the tolerance a real scan's
/// rounding and page size leave around it.
const SCAN_DPI: u32 = 300;
const SCAN_DPI_TOLERANCE: u32 = 30;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Passed,
    Failed,
    /// A recommendation is not met; the court may still accept it.
    Warning,
    /// The dossier is not signed yet and `--before-signing` said so.
    Pending,
    /// Nothing to check, for example no PDF in the dossier.
    NotApplicable,
    /// This command cannot check it; the detail says what can.
    NotPerformed,
}

#[derive(Debug, Serialize)]
struct Finding {
    code: &'static str,
    status: Status,
    detail: String,
    /// The documents the finding is about, by index, when it is about some.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    documents: Vec<usize>,
}

fn finding(code: &'static str, status: Status, detail: impl Into<String>) -> Finding {
    Finding {
        code,
        status,
        detail: detail.into(),
        documents: Vec::new(),
    }
}

fn about(mut finding: Finding, documents: Vec<usize>) -> Finding {
    finding.documents = documents;
    finding
}

/// A signature's XAdES level, from the elements it carries.
fn level(signature: &SignatureSummary) -> &'static str {
    if signature.xades_namespace.is_none() {
        return "xmldsig";
    }
    let evidence = &signature.evidence;
    if evidence.signature_timestamps == 0 {
        return if signature
            .xades_properties
            .iter()
            .any(|name| name == "SignaturePolicyIdentifier")
        {
            "xades-epes"
        } else {
            "xades-bes"
        };
    }
    if evidence.archive_timestamps > 0 {
        "xades-a"
    } else if evidence.certificates > 0 && evidence.crls + evidence.ocsp_responses > 0 {
        "xades-lt"
    } else {
        "xades-t"
    }
}

fn at_least_t(level: &str) -> bool {
    matches!(level, "xades-t" | "xades-lt" | "xades-a")
}

/// The `Id` of the `Documents` element, read from the raw XML. The structural
/// parser has already accepted the input, so this second read is over XML
/// known to be bounded and DOCTYPE-free; a non-UTF-8 dossier is not re-read.
fn documents_id(bytes: &[u8]) -> Option<Option<String>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let tree = openszigno_core::roxmltree::Document::parse(text).ok()?;
    let documents = tree
        .root_element()
        .children()
        .find(|node| node.is_element() && node.tag_name().name() == "Documents")?;
    Some(documents.attribute("Id").map(str::to_owned))
}

fn schema_findings(dossier: &Dossier, bytes: &[u8], findings: &mut Vec<Finding>) -> Option<Schema> {
    let schema = Schema::from_namespace(&dossier.namespace);
    findings.push(match schema {
        Some(schema) => finding(
            "cegeljaras_schema",
            Status::Passed,
            format!(
                "the dossier is written against e-cegeljaras{}.xsd",
                schema.year()
            ),
        ),
        None => finding(
            "cegeljaras_schema",
            Status::Failed,
            "the dossier is not in the 2023 or 2026 e-cégeljárás namespace, the only \
             ones the court accepts",
        ),
    });
    findings.push(if PROCEDURE_TITLES.contains(&dossier.title.as_str()) {
        finding(
            "procedure_title",
            Status::Passed,
            "the title is a procedure kind",
        )
    } else {
        finding(
            "procedure_title",
            Status::Failed,
            "the dossier title is not one of the six procedure kinds the schema lists",
        )
    });
    findings.push(match documents_id(bytes) {
        Some(Some(id)) if id == "Object0" => finding(
            "documents_id",
            Status::Passed,
            "Documents carries Id=\"Object0\"",
        ),
        Some(_) => finding(
            "documents_id",
            Status::Failed,
            "the schema fixes Documents/@Id to \"Object0\"",
        ),
        None => finding(
            "documents_id",
            Status::NotPerformed,
            "the dossier is not UTF-8, so Documents/@Id was not re-read",
        ),
    });
    schema
}

fn document_findings(dossier: &Dossier, schema: Option<Schema>, findings: &mut Vec<Finding>) {
    let documents = &dossier.documents;
    findings.push(if documents.is_empty() {
        finding(
            "has_documents",
            Status::Failed,
            "the dossier holds no document",
        )
    } else {
        finding(
            "has_documents",
            Status::Passed,
            format!("{} document(s)", documents.len()),
        )
    });
    let forms: Vec<usize> = documents
        .iter()
        .filter(|document| document.title == FORM_TITLE)
        .map(|document| document.index)
        .collect();
    findings.push(match forms.len() {
        0 if matches!(dossier.title.as_str(), "Egyéb beadvány" | "Hiánypótlás") => finding(
            "single_form",
            Status::NotApplicable,
            "no application form, which this procedure kind does not need",
        ),
        0 => finding(
            "single_form",
            Status::Warning,
            format!("no document is titled \"{FORM_TITLE}\"; a registration request carries one"),
        ),
        1 => about(
            finding(
                "single_form",
                Status::Passed,
                "exactly one application form",
            ),
            forms.clone(),
        ),
        _ => about(
            finding(
                "single_form",
                Status::Failed,
                "more than one document is titled as the application form",
            ),
            forms.clone(),
        ),
    });
    let wrong_form_type: Vec<usize> = documents
        .iter()
        .filter(|document| document.title == FORM_TITLE)
        .filter(|document| {
            !document
                .mime_type
                .essence()
                .eq_ignore_ascii_case(FORM_MEDIA_TYPE)
        })
        .map(|document| document.index)
        .collect();
    findings.push(if forms.is_empty() {
        finding(
            "form_media_type",
            Status::NotApplicable,
            "no application form",
        )
    } else if wrong_form_type.is_empty() {
        finding(
            "form_media_type",
            Status::Passed,
            "the form is declared text/xml",
        )
    } else {
        about(
            finding(
                "form_media_type",
                Status::Failed,
                "the application form must be declared text/xml",
            ),
            wrong_form_type,
        )
    });
    let unknown_roles: Vec<usize> = match schema {
        Some(schema) => documents
            .iter()
            .filter(|document| !schema.is_role_title(&document.title))
            .map(|document| document.index)
            .collect(),
        None => Vec::new(),
    };
    findings.push(match schema {
        None => finding(
            "document_roles",
            Status::NotPerformed,
            "the role list depends on the schema, which is not a court one",
        ),
        Some(_) if unknown_roles.is_empty() => finding(
            "document_roles",
            Status::Passed,
            "every document title is an attachment role of the schema",
        ),
        Some(_) => about(
            finding(
                "document_roles",
                Status::Failed,
                "these document titles match no attachment role of the schema",
            ),
            unknown_roles,
        ),
    });
    let off_list: Vec<usize> = documents
        .iter()
        .filter(|document| document.title != FORM_TITLE)
        .filter(|document| {
            !openszigno_author::cegeljaras::is_allowed_media_type(&document.mime_type.essence())
        })
        .map(|document| document.index)
        .collect();
    findings.push(if off_list.is_empty() {
        finding(
            "media_types",
            Status::Passed,
            "every attachment is text/plain, PDF, es3, dosszie or ASiC",
        )
    } else {
        about(
            finding(
                "media_types",
                Status::Failed,
                "these attachments have a media type the technical conditions do not accept",
            ),
            off_list,
        )
    });
    let no_extension: Vec<usize> = documents
        .iter()
        .filter(|document| document.mime_type.extension.is_none())
        .map(|document| document.index)
        .collect();
    findings.push(if no_extension.is_empty() {
        finding(
            "extension_declared",
            Status::Passed,
            "every document declares an extension",
        )
    } else {
        about(
            finding(
                "extension_declared",
                Status::Failed,
                "the schema requires MIME-Type/@extension, which these documents lack",
            ),
            no_extension,
        )
    });
}

#[derive(Serialize)]
struct SignatureLevel {
    index: usize,
    placement: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    document_index: Option<usize>,
    level: &'static str,
}

fn signature_findings(
    dossier: &Dossier,
    before_signing: bool,
    findings: &mut Vec<Finding>,
) -> Vec<SignatureLevel> {
    let judged: Vec<SignatureLevel> = dossier
        .signatures
        .iter()
        .enumerate()
        .filter(|(_, signature)| {
            matches!(
                signature.placement,
                SignaturePlacement::Dossier | SignaturePlacement::Document
            )
        })
        .map(|(index, signature)| SignatureLevel {
            index,
            placement: signature.placement.as_str(),
            document_index: signature.document_index,
            level: level(signature),
        })
        .collect();
    if judged.is_empty() {
        let (status, detail) = if before_signing {
            (
                Status::Pending,
                "not signed yet; sign the whole dossier, or every document, with a qualified \
                 signature",
            )
        } else {
            (
                Status::Failed,
                "the dossier carries no signature; the court accepts only a signed one",
            )
        };
        findings.push(finding("signed", status, detail));
        findings.push(finding(
            "signature_level",
            if before_signing {
                Status::Pending
            } else {
                Status::Failed
            },
            "no signature to classify; at least XAdES-T is required",
        ));
        findings.push(finding(
            "ocsp_checkable",
            Status::NotApplicable,
            "no signature yet",
        ));
        return judged;
    }
    let frame = judged
        .iter()
        .any(|signature| signature.placement == "dossier");
    let unsigned: Vec<usize> = dossier
        .documents
        .iter()
        .filter(|document| {
            !judged
                .iter()
                .any(|signature| signature.document_index == Some(document.index))
        })
        .map(|document| document.index)
        .collect();
    findings.push(if frame {
        finding(
            "signed",
            Status::Passed,
            "a signature covers the whole dossier",
        )
    } else if unsigned.is_empty() {
        finding(
            "signed",
            Status::Passed,
            "every document carries its own signature",
        )
    } else {
        about(
            finding(
                "signed",
                Status::Failed,
                "no dossier signature, and these documents carry none of their own",
            ),
            unsigned,
        )
    });
    let below_t: Vec<usize> = judged
        .iter()
        .filter(|signature| !at_least_t(signature.level))
        .map(|signature| signature.index)
        .collect();
    findings.push(if below_t.is_empty() {
        finding(
            "signature_level",
            Status::Passed,
            "every signature carries a signature timestamp (XAdES-T or higher); its \
             validity was not checked",
        )
    } else {
        finding(
            "signature_level",
            Status::Failed,
            format!(
                "signature(s) {} carry no signature timestamp; the court requires at least \
                 XAdES-T",
                below_t
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    });
    findings.push(finding(
        "ocsp_checkable",
        Status::NotPerformed,
        "OCSP reachability of the signing certificate is a verify question: run verify --online",
    ));
    judged
}

#[derive(Serialize)]
struct DocumentReport {
    index: usize,
    media_type: String,
    bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pdf: Option<pdf::PdfFacts>,
}

fn size_and_scan_findings(
    dossier: &Dossier,
    input_bytes: u64,
    limits: &Limits,
    findings: &mut Vec<Finding>,
) -> Vec<DocumentReport> {
    findings.push(if input_bytes >= MAX_EMAIL_SUBMISSION_BYTES {
        finding(
            "dossier_size",
            Status::Warning,
            format!("{input_bytes} bytes: an e-mail submission must stay under 100 MB"),
        )
    } else {
        finding(
            "dossier_size",
            Status::Passed,
            format!("{input_bytes} bytes, under the 100 MB e-mail submission limit"),
        )
    });
    let mut reports = Vec::new();
    let mut oversized = Vec::new();
    let mut low_resolution = Vec::new();
    let mut not_black_and_white = Vec::new();
    let mut unreadable = Vec::new();
    let mut scans = 0usize;
    for document in &dossier.documents {
        let essence = document.mime_type.essence().to_ascii_lowercase();
        let size = document.source_size;
        if size.is_some_and(|size| size > RECOMMENDED_DOCUMENT_BYTES) {
            oversized.push(document.index);
        }
        let mut facts = None;
        if essence == "application/pdf" {
            match dossier.decode_document(document.index, limits) {
                Ok(DecodeOutcome::Decoded(decoded)) => facts = pdf::inspect(&decoded.bytes),
                _ => unreadable.push(document.index),
            }
        }
        if let Some(facts) = &facts
            && facts.images > 0
        {
            scans += 1;
            if facts
                .dpi
                .is_some_and(|dpi| dpi.abs_diff(SCAN_DPI) > SCAN_DPI_TOLERANCE)
            {
                low_resolution.push(document.index);
            }
            if matches!(facts.colour, pdf::Palette::Colour | pdf::Palette::Grayscale) {
                not_black_and_white.push(document.index);
            }
        }
        reports.push(DocumentReport {
            index: document.index,
            media_type: essence,
            bytes: size,
            pdf: facts,
        });
    }
    findings.push(if oversized.is_empty() {
        finding("document_size", Status::Passed, "no document is over 25 MB")
    } else {
        about(
            finding(
                "document_size",
                Status::Warning,
                "these documents are over the 25 MB the court recommends",
            ),
            oversized,
        )
    });
    let scan_status = |bad: &[usize]| match (scans, bad.is_empty()) {
        (0, _) => Status::NotApplicable,
        (_, true) => Status::Passed,
        (_, false) => Status::Warning,
    };
    findings.push(about(
        finding(
            "scan_resolution",
            scan_status(&low_resolution),
            "scanned PDFs should be 300 dpi (estimated from the largest image and the first \
             page size)",
        ),
        low_resolution,
    ));
    findings.push(about(
        finding(
            "scan_black_and_white",
            scan_status(&not_black_and_white),
            "scanned PDFs should be black and white",
        ),
        not_black_and_white,
    ));
    findings.push(about(
        finding(
            "scan_blank_pages",
            Status::NotPerformed,
            "blank pages are not detected; check the page counts reported per document",
        ),
        unreadable,
    ));
    reports
}

pub(crate) fn preflight(args: &PreflightArgs) -> CliResult {
    let limits = Limits {
        max_input_bytes: MAX_PREFLIGHT_INPUT_BYTES,
        ..Limits::default()
    };
    let options = ParseOptions::with_limits(limits.clone());
    let (bytes, dossier) = load(&args.file, &options)?;
    run(&bytes, &dossier, args.before_signing, &limits)
}

fn run(bytes: &[u8], dossier: &Dossier, before_signing: bool, limits: &Limits) -> CliResult {
    let mut findings = Vec::new();
    let schema = schema_findings(dossier, bytes, &mut findings);
    document_findings(dossier, schema, &mut findings);
    let signatures = signature_findings(dossier, before_signing, &mut findings);
    let documents = size_and_scan_findings(dossier, bytes.len() as u64, limits, &mut findings);
    let count = |status: Status| findings.iter().filter(|f| f.status == status).count();
    let (failed, warnings, pending) = (
        count(Status::Failed),
        count(Status::Warning),
        count(Status::Pending),
    );
    let status = if failed > 0 {
        "failed"
    } else if pending > 0 {
        "pending_signature"
    } else {
        "passed"
    };
    let mut data = json!({
        "profile": "cegeljaras",
        "schema": schema.map(Schema::year),
        "status": status,
        "summary": { "failed": failed, "warnings": warnings, "pending": pending },
        "findings": findings,
        "signatures": signatures,
        "documents": documents,
        "notice": "structural checks only: no signature was verified, and court acceptance is not implied",
    });
    sanitize::data(&mut data);
    Ok(Success {
        input: valid_input(bytes.len()),
        data,
        warnings: dossier_warnings(dossier),
        payload: None,
        exit: if failed > 0 { PREFLIGHT_FAILED_EXIT } else { 0 },
    })
}

#[cfg(test)]
mod tests;
