//! The Hungarian company-registration (e-cégeljárás) dossier profile.
//!
//! The company court accepts an e-dossier written in its own namespace and
//! schema, `e-cegeljaras2023.xsd` or `e-cegeljaras2026.xsd`, published at
//! `https://www.e-cegjegyzek.hu/schema/<year>/e-cegeljaras<year>.xsd`. The
//! two differ from the default e-Szignó profile in what they constrain:
//!
//! - the dossier `Title` is one of six procedure kinds ([`PROCEDURE_TITLES`]);
//! - `Documents/@Id` is fixed to `Object0` ([`DOCUMENTS_ID`]);
//! - every document `Title` must match one of 194 attachment-role patterns,
//!   the first of which is the application form ([`FORM_TITLE`]);
//! - `MIME-Type/@extension` is required;
//! - the profile may name the company: its form or registration number, its
//!   name and its seat.
//!
//! The authority's technical conditions add: at most one application form,
//! titled exactly [`FORM_TITLE`] and declared `text/xml`, and attachments only
//! of the media types [`is_allowed_media_type`] accepts.
//!
//! The role patterns and the company-form names are reproduced here as
//! interoperability data, verbatim from the two published schemas (the files
//! `roles-2023.txt` and `roles-2026.txt`, one pattern per line, in schema
//! order). The schemas themselves are not vendored.

mod pattern;

use crate::error::{Error, ErrorCode};

/// Which published schema a dossier is written against.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Schema {
    /// `e-cegeljaras2023.xsd`.
    Y2023,
    /// `e-cegeljaras2026.xsd`.
    Y2026,
}

impl Schema {
    /// The schema for a year, when one is published for it.
    pub const fn from_year(year: u16) -> Option<Self> {
        match year {
            2023 => Some(Self::Y2023),
            2026 => Some(Self::Y2026),
            _ => None,
        }
    }

    pub const fn year(self) -> u16 {
        match self {
            Self::Y2023 => 2023,
            Self::Y2026 => 2026,
        }
    }

    /// The target namespace of the schema, which is the namespace of every
    /// dossier element.
    pub const fn namespace(self) -> &'static str {
        match self {
            Self::Y2023 => "http://www.e-cegjegyzek.hu/2023/e-cegeljaras#",
            Self::Y2026 => "http://www.e-cegjegyzek.hu/2026/e-cegeljaras#",
        }
    }

    /// The schema whose namespace is `namespace`, if it is one of these.
    pub fn from_namespace(namespace: &str) -> Option<Self> {
        [Self::Y2023, Self::Y2026]
            .into_iter()
            .find(|schema| schema.namespace() == namespace)
    }

    fn role_source(self) -> &'static str {
        match self {
            Self::Y2023 => include_str!("roles-2023.txt"),
            Self::Y2026 => include_str!("roles-2026.txt"),
        }
    }

    /// The attachment-role patterns of the schema, in schema order.
    pub fn role_patterns(self) -> impl Iterator<Item = &'static str> {
        self.role_source().lines().filter(|line| !line.is_empty())
    }

    /// Whether `title` is a document title the schema accepts: it matches one
    /// of the role patterns as a whole, under XSD pattern semantics.
    pub fn is_role_title(self, title: &str) -> bool {
        self.role_patterns()
            .any(|source| pattern::matches(source, title).unwrap_or(false))
    }

    /// The `Cégforma` value the schema enumerates for a company-form code.
    pub fn company_form(self, code: u8) -> Option<&'static str> {
        let form_17 = match self {
            Self::Y2023 => "17 - Külföldi vállalkozás magyarországi fióktelepe",
            Self::Y2026 => "17 - Külföldi vállalkozás magyarországi fióktelepe / Sportfióktelep",
        };
        Some(match code {
            1 => "1 - Vállalat",
            2 => "2 - Szövetkezet",
            3 => "3 - Közkereseti társaság",
            6 => "6 - Betéti társaság",
            7 => "7 - Egyesülés",
            8 => "8 - Közös vállalat",
            9 => "9 - Korlátolt felelősségű társaság",
            10 => "10 - Részvénytársaság",
            11 => "11 - Egyéni cég",
            12 => "12 - Külföldiek magyarországi közvetlen kereskedelmi képviselete",
            13 => "13 - Oktatói munkaközösség",
            14 => "14 - Közhasznú társaság",
            15 => "15 - Erdőbirtokossági társulat",
            16 => "16 - Vízgazdálkodási társulat",
            17 => form_17,
            18 => "18 - Végrehajtói iroda",
            19 => "19 - Európai gazdasági egyesülés",
            20 => "20 - Európai részvénytársaság",
            21 => "21 - Közjegyzői iroda",
            22 => "22 - Külföldi székhelyű európai gazdasági egyesülés magyarországi telephelye",
            23 => "23 - Európai szövetkezet",
            _ => return None,
        })
    }
}

/// The six procedure kinds a dossier `Title` may name, in schema order.
pub const PROCEDURE_TITLES: [&str; 6] = [
    "Bejegyzési kérelem",
    "Ismételt bejegyzési kérelem",
    "Változás bejegyzési kérelem",
    "Névfoglalási kérelem",
    "Egyéb beadvány",
    "Hiánypótlás",
];

/// The one title the application form (formanyomtatvány) must carry.
pub const FORM_TITLE: &str = "A kérelem formanyomtatványa";

/// The media type the application form must be declared with.
pub const FORM_MEDIA_TYPE: &str = "text/xml";

/// The fixed `Id` of the `Documents` element.
pub const DOCUMENTS_ID: &str = "Object0";

/// The media types the technical conditions accept for an attachment:
/// plain text, PDF, an e-Szignó dossier (`es3` or `dosszie`), and ASiC
/// containers. The application form's `text/xml` is accepted only for the
/// form, which [`check_documents`] enforces separately.
const ALLOWED_MEDIA_TYPES: &[&str] = &[
    "application/nldossier2",
    "application/pdf",
    "application/vnd.eszigno3+xml",
    "application/vnd.etsi.asic-e+zip",
    "application/vnd.etsi.asic-s+zip",
    "text/plain",
];

/// Whether an attachment of this `type/subtype` is one the technical
/// conditions accept. Case-insensitive, as media types are.
pub fn is_allowed_media_type(essence: &str) -> bool {
    ALLOWED_MEDIA_TYPES
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(essence))
}

/// Whether `value` is a company registration number (cégjegyzékszám) in the
/// shape the schema's pattern requires: `CC-FF-NNNNNN`, court `01`-`20`,
/// company form `00`-`23`.
pub fn is_registration_number(value: &str) -> bool {
    let bytes = value.as_bytes();
    let digits = |range: std::ops::Range<usize>| bytes[range].iter().all(u8::is_ascii_digit);
    if bytes.len() != 12 || bytes[2] != b'-' || bytes[5] != b'-' {
        return false;
    }
    if !(digits(0..2) && digits(3..5) && digits(6..12)) {
        return false;
    }
    let court = (bytes[0] - b'0') * 10 + (bytes[1] - b'0');
    let form = (bytes[3] - b'0') * 10 + (bytes[4] - b'0');
    (1..=20).contains(&court) && form <= 23
}

/// The company the dossier is about, as the profile may name it.
#[derive(Clone, Debug, Default)]
pub struct Company {
    /// A company-form code from the schema's enumeration (9 is a Kft.).
    /// Mutually exclusive with `registration_number`, as in the schema.
    pub form: Option<u8>,
    /// The registration number of an existing company.
    pub registration_number: Option<String>,
    /// The company's name, at most 255 characters.
    pub name: Option<String>,
    /// The company's seat, at most 255 characters.
    pub seat: Option<String>,
}

/// Everything that makes a dossier an e-cégeljárás one.
#[derive(Clone, Debug)]
pub struct Profile {
    pub schema: Schema,
    pub company: Company,
    /// The `AckEmail` the court's acknowledgement is sent to.
    pub ack_email: Option<String>,
}

/// The `Cégforma` value, when the company names a form, checked.
pub(crate) fn company_form_value(profile: &Profile) -> Result<Option<&'static str>, Error> {
    profile
        .company
        .form
        .map(|code| {
            profile.schema.company_form(code).ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidCegeljarasProfile,
                    format!(
                        "company form {code} is not in the {} schema's enumeration",
                        profile.schema.year()
                    ),
                )
            })
        })
        .transpose()
}

/// Check the dossier-level fields of an e-cégeljárás profile.
pub(crate) fn check_profile(title: &str, profile: &Profile) -> Result<(), Error> {
    let invalid = |message: String| Error::new(ErrorCode::InvalidCegeljarasProfile, message);
    if !PROCEDURE_TITLES.contains(&title) {
        return Err(invalid(format!(
            "an e-cégeljárás dossier title must be one of the procedure kinds: {}",
            PROCEDURE_TITLES.join(", ")
        )));
    }
    let company = &profile.company;
    if company.form.is_some() && company.registration_number.is_some() {
        return Err(invalid(
            "the schema allows a company form or a registration number, not both".to_owned(),
        ));
    }
    company_form_value(profile)?;
    if let Some(number) = &company.registration_number
        && !is_registration_number(number)
    {
        return Err(invalid(
            "a registration number must look like 01-09-123456".to_owned(),
        ));
    }
    for (field, value) in [("name", &company.name), ("seat", &company.seat)] {
        if let Some(value) = value
            && (value.trim().is_empty()
                || value.chars().count() > 255
                || value.chars().any(char::is_control))
        {
            return Err(invalid(format!(
                "the company {field} must be 1 to 255 characters with no control character"
            )));
        }
    }
    if let Some(email) = &profile.ack_email
        && !is_ack_email(email)
    {
        return Err(invalid(
            "the acknowledgement e-mail address is not one the schema accepts".to_owned(),
        ));
    }
    Ok(())
}

/// The schema's `AckEmail` pattern, `[^@]+@[^.]+\..+`, plus no whitespace or
/// control character, which an address never holds.
fn is_ack_email(value: &str) -> bool {
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) || value.len() > 254 {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    let Some((head, tail)) = domain.split_once('.') else {
        return false;
    };
    !local.is_empty() && !head.is_empty() && !head.contains('@') && !tail.is_empty()
}

/// One document as the e-cégeljárás rules see it.
pub(crate) struct DocumentFacts<'a> {
    pub index: usize,
    pub title: &'a str,
    pub essence: String,
    pub has_extension: bool,
}

/// Check every document against the schema and the technical conditions:
/// a role title, a declared extension, the media-type whitelist, and at most
/// one application form, declared `text/xml`.
pub(crate) fn check_documents(
    schema: Schema,
    documents: &[DocumentFacts<'_>],
) -> Result<(), Error> {
    let mut forms = 0usize;
    for document in documents {
        let index = document.index;
        if !document.has_extension {
            return Err(Error::new(
                ErrorCode::InvalidCegeljarasDocument,
                format!(
                    "document {index} declares no file extension, which the schema requires; \
                     give the input file one"
                ),
            ));
        }
        if document.title == FORM_TITLE {
            forms += 1;
            if forms > 1 {
                return Err(Error::new(
                    ErrorCode::InvalidCegeljarasDocument,
                    "a dossier may hold only one application form",
                ));
            }
            if !document.essence.eq_ignore_ascii_case(FORM_MEDIA_TYPE) {
                return Err(Error::new(
                    ErrorCode::InvalidCegeljarasDocument,
                    format!(
                        "document {index} is the application form and must be {FORM_MEDIA_TYPE}"
                    ),
                ));
            }
            continue;
        }
        if !schema.is_role_title(document.title) {
            return Err(Error::new(
                ErrorCode::InvalidCegeljarasDocument,
                format!(
                    "document {index} title is not one of the attachment roles the {} \
                     schema lists",
                    schema.year()
                ),
            ));
        }
        if !is_allowed_media_type(&document.essence) {
            return Err(Error::new(
                ErrorCode::InvalidCegeljarasDocument,
                format!(
                    "document {index} is {}, which the technical conditions do not accept; \
                     use text/plain, application/pdf, an es3 or dosszie dossier, or an ASiC \
                     container",
                    document.essence
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
