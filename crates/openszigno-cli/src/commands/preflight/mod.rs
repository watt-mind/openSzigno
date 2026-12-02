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
    DecodeOutcome, Dossier, ErrorCode, Limits, ParseOptions, SignaturePlacement, SignatureSummary,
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
    /// The documents whose value this finding needs could not be determined,
    /// so the finding is not `passed` for them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    undetermined: Vec<usize>,
}

fn finding(code: &'static str, status: Status, detail: impl Into<String>) -> Finding {
    Finding {
        code,
        status,
        detail: detail.into(),
        documents: Vec::new(),
        undetermined: Vec::new(),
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

/// What a second read of the raw XML says about the `Documents` element.
enum DocumentsId {
    /// The re-read failed; the structural parser accepted the same bytes, so
    /// this should not happen.
    Unread,
    /// No `Documents` element directly under the root.
    Missing,
    /// The `Documents` element and its `Id`, if it has one.
    Found(Option<String>),
}

/// The `Id` of the `Documents` element, read again from the raw XML through
/// the same bounded decoder the structural parser uses, so a dossier
/// declared ISO-8859-2 is re-read like a UTF-8 one.
fn documents_id(bytes: &[u8], limits: &Limits) -> DocumentsId {
    let Ok(source) = openszigno_core::XmlSource::decode(bytes, limits) else {
        return DocumentsId::Unread;
    };
    let Ok(tree) = source.parse_tree(limits) else {
        return DocumentsId::Unread;
    };
    let root = tree.root_element();
    let namespace = root.tag_name().namespace();
    match root.children().find(|node| {
        node.is_element()
            && node.tag_name().name() == "Documents"
            && node.tag_name().namespace() == namespace
    }) {
        Some(documents) => DocumentsId::Found(documents.attribute("Id").map(str::to_owned)),
        None => DocumentsId::Missing,
    }
}

fn schema_findings(
    dossier: &Dossier,
    bytes: &[u8],
    limits: &Limits,
    findings: &mut Vec<Finding>,
) -> Option<Schema> {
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
    findings.push(match documents_id(bytes, limits) {
        DocumentsId::Found(Some(id)) if id == "Object0" => finding(
            "documents_id",
            Status::Passed,
            "Documents carries Id=\"Object0\"",
        ),
        DocumentsId::Found(_) => finding(
            "documents_id",
            Status::Failed,
            "the schema fixes Documents/@Id to \"Object0\"",
        ),
        DocumentsId::Missing => finding(
            "documents_id",
            Status::Failed,
            "no Documents element directly under the root, where the schema requires it",
        ),
        DocumentsId::Unread => finding(
            "documents_id",
            Status::NotPerformed,
            "the dossier XML could not be read a second time, so Documents/@Id was not checked",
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
    // A dossier signature covers the documents only when it references the
    // Documents element ("#Object0") or the whole document (an empty URI).
    let frames: Vec<&SignatureSummary> = dossier
        .signatures
        .iter()
        .filter(|signature| signature.placement == SignaturePlacement::Dossier)
        .collect();
    let frame = frames.iter().any(|signature| {
        signature
            .reference_uris
            .iter()
            .any(|uri| uri == "#Object0" || uri.is_empty())
    });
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
    } else if !frames.is_empty() {
        about(
            finding(
                "signed",
                Status::Failed,
                "the dossier signature does not reference Documents (#Object0); these documents \
                 carry no signature of their own",
            ),
            unsigned,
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
    /// The declared `SourceSize`, or the decoded length when none is
    /// declared; `None` when neither is known.
    bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pdf: Option<pdf::PdfFacts>,
}

/// The details of a [`Tally`] finding, one per outcome.
struct Details {
    passed: &'static str,
    missed: &'static str,
    not_applicable: &'static str,
    undetermined: &'static str,
}

/// One heuristic rule over a set of documents, sorted into three buckets.
#[derive(Default)]
struct Tally {
    /// Documents the rule looked at.
    checked: usize,
    /// Documents that miss the recommendation.
    missed: Vec<usize>,
    /// Documents whose value could not be determined.
    undetermined: Vec<usize>,
}

impl Tally {
    /// A warning-only finding: never `passed` for an undetermined document,
    /// `not_performed` when nothing could be determined at all.
    fn finding(self, code: &'static str, details: &Details) -> Finding {
        let determined = self.checked - self.undetermined.len();
        let (status, detail) = if self.checked == 0 {
            (Status::NotApplicable, details.not_applicable)
        } else if !self.missed.is_empty() {
            (Status::Warning, details.missed)
        } else if self.undetermined.is_empty() {
            (Status::Passed, details.passed)
        } else if determined == 0 {
            (Status::NotPerformed, details.undetermined)
        } else {
            (Status::Warning, details.undetermined)
        };
        Finding {
            code,
            status,
            detail: detail.to_owned(),
            documents: self.missed,
            undetermined: self.undetermined,
        }
    }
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
    let mut size = Tally::default();
    let mut resolution = Tally::default();
    let mut colour = Tally::default();
    let mut corrupt = Vec::new();
    let mut size_mismatch = false;
    let mut undecodable = Vec::new();
    for document in &dossier.documents {
        let essence = document.mime_type.essence().to_ascii_lowercase();
        let decoded = match dossier.decode_document(document.index, limits) {
            Ok(DecodeOutcome::Decoded(decoded)) => Some(decoded.bytes),
            Ok(DecodeOutcome::Unsupported(_)) => {
                undecodable.push(document.index);
                None
            }
            Err(error) => {
                size_mismatch |= error.code() == ErrorCode::SourceSizeMismatch;
                corrupt.push(document.index);
                None
            }
        };
        let bytes = document
            .source_size
            .or_else(|| decoded.as_ref().map(|bytes| bytes.len() as u64));
        size.checked += 1;
        match bytes {
            Some(bytes) if bytes > RECOMMENDED_DOCUMENT_BYTES => size.missed.push(document.index),
            Some(_) => {}
            None => size.undetermined.push(document.index),
        }
        let facts = if essence == "application/pdf" {
            let facts = decoded.as_deref().and_then(pdf::inspect);
            if facts.is_none() {
                // Undecoded or not a PDF at all: it may be a scan, so neither
                // scan rule can say it passed.
                for tally in [&mut resolution, &mut colour] {
                    tally.checked += 1;
                    tally.undetermined.push(document.index);
                }
            }
            facts
        } else {
            None
        };
        if let Some(facts) = &facts
            && facts.images > 0
        {
            resolution.checked += 1;
            match facts.dpi {
                Some(dpi) if dpi.abs_diff(SCAN_DPI) > SCAN_DPI_TOLERANCE => {
                    resolution.missed.push(document.index);
                }
                Some(_) => {}
                None => resolution.undetermined.push(document.index),
            }
            colour.checked += 1;
            match facts.colour {
                pdf::Palette::Colour | pdf::Palette::Grayscale => {
                    colour.missed.push(document.index);
                }
                pdf::Palette::BlackAndWhite => {}
                pdf::Palette::Unknown => colour.undetermined.push(document.index),
            }
        }
        reports.push(DocumentReport {
            index: document.index,
            media_type: essence,
            bytes,
            pdf: facts,
        });
    }
    findings.push(if !corrupt.is_empty() {
        about(
            finding(
                "documents_decode",
                Status::Failed,
                if size_mismatch {
                    "these documents do not decode, or decode to a size other than the declared one"
                } else {
                    "these documents do not decode: their payload is damaged"
                },
            ),
            corrupt,
        )
    } else if !undecodable.is_empty() {
        about(
            finding(
                "documents_decode",
                Status::NotPerformed,
                "these documents are encrypted or use a transform this command does not reverse",
            ),
            undecodable,
        )
    } else {
        finding(
            "documents_decode",
            Status::Passed,
            "every document decodes, to its declared size where one is declared",
        )
    });
    findings.push(size.finding(
        "document_size",
        &Details {
            passed: "no document is over 25 MB",
            missed: "these documents are over the 25 MB the court recommends",
            not_applicable: "no document",
            undetermined: "the size of these documents is neither declared nor decodable",
        },
    ));
    let rule = "scanned PDFs should be 300 dpi (estimated from the largest image and the first \
                page size)";
    findings.push(resolution.finding(
        "scan_resolution",
        &Details {
            passed: rule,
            missed: rule,
            not_applicable: "no scanned PDF",
            undetermined: "the resolution of these PDFs could not be determined (unreadable, or \
                           page size not found)",
        },
    ));
    let rule = "scanned PDFs should be black and white";
    findings.push(colour.finding(
        "scan_black_and_white",
        &Details {
            passed: rule,
            missed: rule,
            not_applicable: "no scanned PDF",
            undetermined: "the colour of these PDFs could not be determined (unreadable, or \
                           images do not say)",
        },
    ));
    findings.push(finding(
        "scan_blank_pages",
        Status::NotPerformed,
        "blank pages are not detected; each readable PDF reports the page objects it shows",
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
    let schema = schema_findings(dossier, bytes, limits, &mut findings);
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
