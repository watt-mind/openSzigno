use super::*;

/// The literal title a pattern describes: group parentheses dropped, an
/// escaped character kept, and an optional `( - .*)?` suffix left out.
fn literal_title(pattern: &str) -> String {
    let pattern = pattern.strip_suffix("( - .*)?").unwrap_or(pattern);
    let mut out = String::new();
    let mut chars = pattern.chars();
    while let Some(character) = chars.next() {
        match character {
            '(' | ')' => {}
            '\\' => out.extend(chars.next()),
            other => out.push(other),
        }
    }
    out
}

#[test]
fn both_schemas_publish_194_parsable_roles_with_the_form_first() {
    for schema in [Schema::Y2023, Schema::Y2026] {
        let roles: Vec<&str> = schema.role_patterns().collect();
        assert_eq!(roles.len(), 194, "{schema:?}");
        assert_eq!(roles[0], FORM_TITLE);
        for role in &roles {
            let title = literal_title(role);
            assert_eq!(
                pattern::matches(role, &title),
                Ok(true),
                "{schema:?}: the literal title of {role} must match it"
            );
            assert!(schema.is_role_title(&title));
        }
    }
}

#[test]
fn the_two_schemas_differ_only_in_the_foreign_branch_roles() {
    let old: Vec<&str> = Schema::Y2023.role_patterns().collect();
    let new: Vec<&str> = Schema::Y2026.role_patterns().collect();
    let differing: Vec<usize> = (0..old.len()).filter(|&i| old[i] != new[i]).collect();
    assert_eq!(differing, vec![134, 135]);
}

#[test]
fn common_kft_founding_roles_are_accepted() {
    for title in [
        "A létesítő okirat",
        "A jogi képviselő meghatalmazása, illetve képviseleti jogának igazolása",
        "Az összeférhetetlenségre is kiterjedő elfogadó nyilatkozat",
        "A székhelyhasználat jogszerűségéről szóló legalább teljes bizonyító erejű magánokirat",
        "Ügyvéd, vagy kamarai jogtanácsos által ellenjegyzett aláírás-minta",
        "Hiteles cégaláírási nyilatkozat - Minta Ügyvezető",
    ] {
        assert!(Schema::Y2026.is_role_title(title), "{title}");
    }
    for title in ["Alapító okirat.pdf", "Egyéb", "a létesítő okirat"] {
        assert!(!Schema::Y2026.is_role_title(title), "{title}");
    }
}

#[test]
fn a_schema_round_trips_through_its_year_and_namespace() {
    for schema in [Schema::Y2023, Schema::Y2026] {
        assert_eq!(Schema::from_year(schema.year()), Some(schema));
        assert_eq!(Schema::from_namespace(schema.namespace()), Some(schema));
    }
    assert_eq!(Schema::from_year(2014), None);
    assert_eq!(
        Schema::from_namespace("http://www.e-cegjegyzek.hu/2014/e-cegeljaras#"),
        None
    );
}

#[test]
fn company_forms_follow_each_schema() {
    assert_eq!(
        Schema::Y2026.company_form(9),
        Some("9 - Korlátolt felelősségű társaság")
    );
    assert_ne!(
        Schema::Y2023.company_form(17),
        Schema::Y2026.company_form(17)
    );
    for missing in [0, 4, 5, 24] {
        assert_eq!(Schema::Y2026.company_form(missing), None, "{missing}");
    }
}

#[test]
fn registration_numbers_follow_the_schema_pattern() {
    for valid in ["01-09-123456", "20-23-000000", "13-00-999999"] {
        assert!(is_registration_number(valid), "{valid}");
    }
    for invalid in [
        "00-09-123456",
        "21-09-123456",
        "01-24-123456",
        "01-09-12345",
        "01/09/123456",
        "Cg.01-09-123456",
    ] {
        assert!(!is_registration_number(invalid), "{invalid}");
    }
}

#[test]
fn the_media_type_whitelist_is_the_technical_conditions_one() {
    for allowed in [
        "application/pdf",
        "TEXT/PLAIN",
        "application/vnd.eszigno3+xml",
        "application/nldossier2",
        "application/vnd.etsi.asic-e+zip",
    ] {
        assert!(is_allowed_media_type(allowed), "{allowed}");
    }
    for refused in ["text/xml", "image/jpeg", "application/msword"] {
        assert!(!is_allowed_media_type(refused), "{refused}");
    }
}

fn profile() -> Profile {
    Profile {
        schema: Schema::Y2026,
        company: Company::default(),
        ack_email: None,
    }
}

#[test]
fn the_dossier_title_must_be_a_procedure_kind() {
    assert!(check_profile("Bejegyzési kérelem", &profile()).is_ok());
    let error = check_profile("Kft alapítás", &profile()).expect_err("not a procedure");
    assert_eq!(error.code(), ErrorCode::InvalidCegeljarasProfile);
}

#[test]
fn the_company_fields_are_checked() {
    let mut both = profile();
    both.company.form = Some(9);
    both.company.registration_number = Some("01-09-123456".to_owned());
    assert!(check_profile("Bejegyzési kérelem", &both).is_err());

    let mut bad_form = profile();
    bad_form.company.form = Some(4);
    assert!(check_profile("Bejegyzési kérelem", &bad_form).is_err());

    let mut long_name = profile();
    long_name.company.name = Some("x".repeat(256));
    assert!(check_profile("Bejegyzési kérelem", &long_name).is_err());

    let mut email = profile();
    email.ack_email = Some("iroda@pelda.hu".to_owned());
    assert!(check_profile("Bejegyzési kérelem", &email).is_ok());
    for invalid in ["iroda", "iroda@pelda", "@pelda.hu", "a b@pelda.hu"] {
        email.ack_email = Some(invalid.to_owned());
        assert!(
            check_profile("Bejegyzési kérelem", &email).is_err(),
            "{invalid}"
        );
    }
}

fn facts<'a>(index: usize, title: &'a str, essence: &str) -> DocumentFacts<'a> {
    DocumentFacts {
        index,
        title,
        essence: essence.to_owned(),
        has_extension: true,
    }
}

#[test]
fn one_text_xml_form_and_whitelisted_roles_pass() {
    let documents = [
        facts(0, FORM_TITLE, "text/xml"),
        facts(1, "A létesítő okirat", "application/pdf"),
    ];
    assert!(check_documents(Schema::Y2026, &documents).is_ok());
}

#[test]
fn a_second_form_a_wrong_form_type_or_a_stray_type_is_refused() {
    let cases: [&[DocumentFacts<'_>]; 5] = [
        &[
            facts(0, FORM_TITLE, "text/xml"),
            facts(1, FORM_TITLE, "text/xml"),
        ],
        &[facts(0, FORM_TITLE, "application/pdf")],
        &[facts(0, "A létesítő okirat", "image/jpeg")],
        &[facts(0, "A létesítő okirat", "text/xml")],
        &[facts(0, "Alapító okirat", "application/pdf")],
    ];
    for documents in cases {
        let error = check_documents(Schema::Y2026, documents).expect_err("refused");
        assert_eq!(error.code(), ErrorCode::InvalidCegeljarasDocument);
    }
    let mut bare = facts(0, "A létesítő okirat", "application/pdf");
    bare.has_extension = false;
    assert!(check_documents(Schema::Y2026, &[bare]).is_err());
}
