//! The command line itself: the `clap` types for every command, and the
//! shared plumbing that turns their common flags into parse options.

use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand};
use openszigno_core::{KNOWN_COMPATIBLE_NAMESPACES, Limits, ParseOptions};
use openszigno_verify::{format_rfc3339, parse_rfc3339};

/// Nesting levels `--max-depth` can never exceed, whatever the caller asks
/// for. A flag must not be able to disable a bound.
pub(crate) const MAX_NESTING_DEPTH: u32 = 8;

#[derive(Debug, Parser)]
#[command(
    name = "openszigno",
    version,
    about = "Inspect, extract, and verify Microsec e-Szigno dossiers",
    long_about = "Inspect, extract, and verify Microsec e-Szigno dossiers. `verify` checks XMLDSig/XAdES signatures, certificate paths, and revocation against trust material you supply; it never judges legal authenticity."
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Identify a dossier and summarize its capabilities.
    Inspect(InputArgs),
    /// List documents and signature/timestamp presence.
    List(InputArgs),
    /// Extract supported document payloads without overwriting files.
    Extract(ExtractArgs),
    /// Apply strict structural checks (not cryptographic verification).
    ValidateStructure(InputArgs),
    /// Check a dossier against a filing authority's technical conditions
    /// before it is submitted. Structural only; it verifies nothing.
    Preflight(PreflightArgs),
    /// Verify XMLDSig/XAdES signatures, certificate paths, and revocation.
    Verify(VerifyArgs),
    /// Build a new, unsigned dossier from files on disk.
    Create(CreateArgs),
    /// Write a signed copy of a dossier. It verifies nothing.
    Sign(SignArgs),
    /// Write a copy of a dossier carrying a container timestamp. It verifies
    /// nothing.
    Timestamp(TimestampArgs),
    /// Obtain and store the tokens a remote CSC signing service needs.
    Csc(CscArgs),
    /// Print the agent skill (SKILL.md) that teaches an AI agent this CLI.
    Skill,
}

/// A validation time from `--at`, kept in both the shape the report needs and
/// the shape the clock needs.
#[derive(Clone, Debug)]
pub(crate) struct ValidationTime {
    pub(crate) text: String,
    pub(crate) unix: i64,
}

/// Parse `--at` during command-line parsing, so an unusable value is a usage
/// error (exit 2) rather than a half-run verification.
fn parse_validation_time(value: &str) -> Result<ValidationTime, String> {
    parse_rfc3339(value)
        .map(|unix| ValidationTime {
            text: value.to_owned(),
            unix,
        })
        .ok_or_else(|| "expected an RFC 3339 timestamp".to_owned())
}

#[derive(Clone, Debug, Args)]
pub(crate) struct VerifyArgs {
    /// Input .es3 dossier, or `-` to read it from standard input.
    pub(crate) file: PathBuf,
    /// Emit one stable JSON object on stdout.
    #[arg(long)]
    pub(crate) json: bool,
    /// Also accept a dossier whose root Dossier element is in this namespace,
    /// in addition to the known-compatible ones. Repeatable.
    #[arg(long = "allow-namespace", value_name = "URI")]
    pub(crate) allow_namespace: Vec<String>,
    /// Directory holding trust anchors (`anchors/`) and optional extra CA
    /// certificates (`intermediates/`), as PEM or DER. Without it every chain
    /// check is `unknown`.
    #[arg(long = "trust-store", value_name = "DIR")]
    pub(crate) trust_store: Option<PathBuf>,
    /// ETSI TS 119 612 trusted list to take trust anchors from, as XML.
    /// Repeatable. Its anchors join the `--trust-store` ones, each reported
    /// with its origin, and only these can make a chain `qualified`.
    #[arg(long = "trust-list", value_name = "FILE")]
    pub(crate) trust_list: Vec<PathBuf>,
    /// Certificate, PEM or DER, that must have signed every `--trust-list`.
    /// Obtain it out of band: for the EU list of trusted lists, from the
    /// Official Journal. Without it, and without `--lotl`, the lists are read
    /// but reported as unverified, which caps the verdict at `indeterminate`.
    #[arg(long = "trust-list-signer", value_name = "CERT")]
    pub(crate) trust_list_signer: Option<PathBuf>,
    /// EU list of trusted lists (XML). Its `PointersToOtherTSL` entries name
    /// the signing certificates of the national lists, so one out-of-band
    /// certificate — the LOTL's, passed as `--trust-list-signer` — bootstraps
    /// the verification of every `--trust-list`. The LOTL contributes no trust
    /// anchors of its own.
    #[arg(long = "lotl", value_name = "FILE")]
    pub(crate) lotl: Option<PathBuf>,
    /// Directory of CRLs (`crls/`) and OCSP responses (`ocsp/`) to check
    /// revocation against, in addition to the signature's own
    /// `xades:RevocationValues`. Nothing is ever fetched.
    #[arg(long = "revocation-store", value_name = "DIR")]
    pub(crate) revocation_store: Option<PathBuf>,
    /// Do not check revocation at all. Documented as producing at most
    /// `indeterminate`: a signature whose certificate might have been revoked
    /// is not one this tool will call valid.
    #[arg(long = "no-revocation", conflicts_with_all = ["online", "online_cache", "online_proxy", "online_allow_private"])]
    pub(crate) no_revocation: bool,
    /// Fetch revocation data the offline material does not cover, from the CRL
    /// distribution points and AIA OCSP responders the certificates themselves
    /// publish. This is the only thing that makes openszigno touch the
    /// network, and it never contacts a URL that did not come out of a
    /// certificate. Timeouts, size caps and a refusal to follow a redirect to
    /// another host are fixed; everything fetched is checked by exactly the
    /// same rules as offline material, so `--online` can only add data, never
    /// relax a rule.
    #[arg(long = "online")]
    pub(crate) online: bool,
    /// Write everything `--online` fetched into this directory, laid out like
    /// a `--revocation-store`, so a later offline run reproduces this result.
    #[arg(long = "online-cache", value_name = "DIR", requires = "online")]
    pub(crate) online_cache: Option<PathBuf>,
    /// Permit `--online` to contact loopback, private (RFC 1918), link-local
    /// and unique-local addresses, and the host name `localhost`. Refused by
    /// default: the URL comes out of a certificate the caller has not yet
    /// established trust in, so without this flag a dossier cannot point the
    /// verifier at a service on the machine or the network it runs on. Give it
    /// only for an internal CA that really does publish there.
    #[arg(long = "online-allow-private", requires = "online")]
    pub(crate) online_allow_private: bool,
    /// Route `--online` fetches through this proxy. Without it no proxy is
    /// used at all — in particular, none from `HTTP_PROXY` or its relatives,
    /// which are deliberately ignored.
    #[arg(long = "online-proxy", value_name = "URL", requires = "online")]
    pub(crate) online_proxy: Option<String>,
    /// Validation time as an RFC 3339 timestamp. Overrides everything: without
    /// it, a signature whose timestamp fully verified is validated at that
    /// token's genTime, and otherwise at the current time.
    #[arg(long, value_name = "TIME", value_parser = parse_validation_time)]
    pub(crate) at: Option<ValidationTime>,
    /// Admit SHA-1 digests and RSA-SHA1 signature methods for diagnosis only.
    /// The verdict is capped at `indeterminate` and no failed check can become
    /// a passed one. MD5, HMAC, DSA, and RSA keys below 2048 bits stay refused.
    #[arg(long = "allow-legacy-algorithms")]
    pub(crate) allow_legacy_algorithms: bool,
}

impl VerifyArgs {
    pub(crate) fn parse_options(&self) -> ParseOptions {
        parse_options(&self.allow_namespace)
    }
}

/// A creation date from `--created`, already normalised to the RFC 3339 UTC
/// seconds form the dossier is written with.
#[derive(Clone, Debug)]
pub(crate) struct CreationDate(pub(crate) String);

/// Parse `--created` during command-line parsing, so an unusable value is a
/// usage error (exit 2) rather than a half-written dossier.
fn parse_creation_date(value: &str) -> Result<CreationDate, String> {
    parse_rfc3339(value)
        .map(|unix| CreationDate(format_rfc3339(unix)))
        .ok_or_else(|| "expected an RFC 3339 timestamp".to_owned())
}

#[derive(Clone, Debug, Args)]
pub(crate) struct CreateArgs {
    /// The dossier to write. An existing file is never overwritten.
    #[arg(short, long, value_name = "FILE")]
    pub(crate) output: PathBuf,
    /// The dossier's own title.
    #[arg(long, value_name = "TITLE")]
    pub(crate) title: String,
    /// A document to place in the dossier, as `PATH`, `PATH::TITLE`, or
    /// `PATH::TITLE::TYPE/SUBTYPE`. The title defaults to the file's
    /// basename and the media type to the one registered for its extension.
    /// Repeatable; documents are written in the order given.
    #[arg(long = "document", value_name = "PATH[::TITLE[::MIME]]")]
    pub(crate) document: Vec<String>,
    /// Store every `--document` payload as `zip -> base64` instead of
    /// `base64`. Embedded dossiers are always stored as `base64`.
    #[arg(long)]
    pub(crate) zip: bool,
    /// An existing dossier to embed as one document. It is parsed first, and
    /// is titled `<stem>.dosszie` so that the reader treats it as an
    /// embedded dossier. Repeatable; embedded dossiers follow the
    /// `--document` list. Not available with `--cegeljaras`, whose role
    /// titles carry no extension: give an embedded dossier there as
    /// `--document FILE.es3::ROLE`.
    #[arg(long = "embed", value_name = "FILE", conflicts_with = "cegeljaras")]
    pub(crate) embed: Vec<PathBuf>,
    /// Encrypt every `--document` payload for this recipient certificate,
    /// PEM or DER, as CMS EnvelopedData: AES-256-CBC content encryption with
    /// a fresh key per document, wrapped for each recipient with RSAES-OAEP
    /// and SHA-256. Repeatable; any one recipient's private key reads the
    /// document back. Embedded dossiers are never encrypted. Encrypting
    /// makes the output depend on a random source, so two runs differ.
    #[arg(long = "encrypt-for", value_name = "CERT")]
    pub(crate) encrypt_for: Vec<PathBuf>,
    /// Wrap the content-encryption key with RSAES-PKCS1-v1_5 instead of
    /// RSAES-OAEP, for a reader that cannot do OAEP. Its padding is the one
    /// the Bleichenbacher/Marvin attack is about; prefer the default.
    #[arg(long = "legacy-key-transport", requires = "encrypt_for")]
    pub(crate) legacy_key_transport: bool,
    /// The creation date to write, as an RFC 3339 timestamp, normalised to
    /// UTC seconds. Without it the current time is used, which makes the
    /// output depend on the clock.
    #[arg(long, value_name = "TIME", value_parser = parse_creation_date)]
    pub(crate) created: Option<CreationDate>,
    /// Emit one stable JSON object on stdout.
    #[arg(long)]
    pub(crate) json: bool,
    /// Also accept an `--embed` dossier whose root Dossier element is in this
    /// namespace, in addition to the known-compatible ones. Repeatable.
    #[arg(long = "allow-namespace", value_name = "URI")]
    pub(crate) allow_namespace: Vec<String>,
    #[command(flatten)]
    pub(crate) cegeljaras: CegeljarasArgs,
}

/// The e-cégeljárás (Hungarian company-registration) profile of `create`.
#[derive(Clone, Debug, Args)]
pub(crate) struct CegeljarasArgs {
    /// Write a company-registration e-dossier against the court's
    /// `e-cegeljaras<YEAR>.xsd` (2023 or 2026): the court's namespace,
    /// `Documents Id="Object0"`, a `--title` that is one of the six
    /// procedure kinds (for a founding, `Bejegyzési kérelem`), document
    /// titles that are attachment roles from the schema, a declared
    /// extension taken from each input file, and only the media types the
    /// technical conditions accept. The dossier is unsigned: sign it with a
    /// qualified signature and a timestamp before submitting it.
    #[arg(long = "cegeljaras", value_name = "YEAR", value_parser = parse_schema_year)]
    pub(crate) cegeljaras: Option<u16>,
    /// The application form (formanyomtatvány) XML. It is written first,
    /// titled exactly `A kérelem formanyomtatványa` and declared `text/xml`,
    /// as the technical conditions require. At most one.
    #[arg(long = "form", value_name = "FILE", requires = "cegeljaras")]
    pub(crate) form: Option<PathBuf>,
    /// The company form code from the schema's enumeration, written as
    /// `Cégforma` (9 is a korlátolt felelősségű társaság).
    #[arg(
        long = "company-form",
        value_name = "CODE",
        requires = "cegeljaras",
        conflicts_with = "company_registration_number"
    )]
    pub(crate) company_form: Option<u8>,
    /// The registration number of an existing company, `CC-FF-NNNNNN`,
    /// written as `Cégjegyzékszám`.
    #[arg(
        long = "company-registration-number",
        value_name = "NUMBER",
        requires = "cegeljaras"
    )]
    pub(crate) company_registration_number: Option<String>,
    /// The company's name, written as `Cégnév`.
    #[arg(long = "company-name", value_name = "NAME", requires = "cegeljaras")]
    pub(crate) company_name: Option<String>,
    /// The company's seat, written as `Cégszékhely`.
    #[arg(long = "company-seat", value_name = "ADDRESS", requires = "cegeljaras")]
    pub(crate) company_seat: Option<String>,
    /// The address the court's electronic acknowledgement goes to, written
    /// as the dossier's `AckEmail`.
    #[arg(long = "ack-email", value_name = "ADDRESS", requires = "cegeljaras")]
    pub(crate) ack_email: Option<String>,
}

/// Parse `--cegeljaras` during command-line parsing.
fn parse_schema_year(value: &str) -> Result<u16, String> {
    value
        .parse::<u16>()
        .ok()
        .filter(|year| openszigno_author::cegeljaras::Schema::from_year(*year).is_some())
        .ok_or_else(|| "expected 2023 or 2026, the published e-cégeljárás schemas".to_owned())
}

impl CreateArgs {
    pub(crate) fn parse_options(&self) -> ParseOptions {
        parse_options(&self.allow_namespace)
    }
}

/// A signing time from `--signing-time`, normalised to the RFC 3339 UTC
/// seconds form `xades:SigningTime` is written with.
#[derive(Clone, Debug)]
pub(crate) struct SigningTime(pub(crate) String);

/// Parse `--signing-time` during command-line parsing, so an unusable value is
/// a usage error (exit 2) rather than a half-written signature.
fn parse_signing_time(value: &str) -> Result<SigningTime, String> {
    parse_rfc3339(value)
        .map(|unix| SigningTime(format_rfc3339(unix)))
        .ok_or_else(|| "expected an RFC 3339 timestamp".to_owned())
}

/// What a signature covers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Scope {
    /// One signature per selected document, covering that document's profile
    /// and its payload.
    #[default]
    Document,
    /// One signature on the dossier, covering its profile and every document.
    Dossier,
}

/// The group `--online-allow-private` and `--online-proxy` attach to: a run
/// only touches the network for a timestamp authority or for a CSC service, so
/// the two transport flags are meaningless without one of them.
#[derive(Clone, Debug, Args)]
#[command(group(ArgGroup::new("sign_network").args(["tsa", "csc"]).multiple(true)))]
pub(crate) struct SignArgs {
    /// Input .es3 dossier, or `-` to read it from standard input.
    pub(crate) file: PathBuf,
    /// The signed dossier to write. An existing file is never overwritten.
    #[arg(short, long, value_name = "FILE")]
    pub(crate) output: PathBuf,
    /// The signing key: PKCS#8, DER or PEM, plain or passphrase-protected,
    /// RSA or NIST P-256. The key is read from the file and never from the
    /// command line. Mutually exclusive with --csc.
    #[arg(long, value_name = "FILE", required_unless_present = "csc")]
    pub(crate) key: Option<PathBuf>,
    /// The certificate belonging to `--key`, PEM or DER. It may be omitted
    /// when the key file is PEM and carries the certificate too. Without one
    /// nothing binds the signature to a certificate.
    #[arg(long, value_name = "FILE", conflicts_with = "csc")]
    pub(crate) cert: Option<PathBuf>,
    /// Sign through a Cloud Signature Consortium API v2 service instead of a
    /// local key: only the digest of the canonicalised ds:SignedInfo leaves
    /// this machine, and a remote qualified certificate signs it. The file is
    /// a small TOML table holding the service URL and a bearer token obtained
    /// out of band; see docs/remote-signing.md. Mutually exclusive with --key
    /// and --cert.
    #[arg(long = "csc", value_name = "FILE", conflicts_with_all = ["key", "passphrase_file", "algorithm"])]
    pub(crate) csc: Option<PathBuf>,
    /// The CSC credential to sign with, overriding the configuration file.
    /// Without one the service must offer exactly one credential.
    #[arg(long = "csc-credential", value_name = "ID", requires = "csc")]
    pub(crate) csc_credential: Option<String>,
    /// Read the passphrase of an encrypted `--key` from this file, one
    /// trailing newline stripped. It takes precedence over the environment
    /// variable OPENSZIGNO_DECRYPT_PASSPHRASE. A passphrase is never taken
    /// from the command line.
    #[arg(long = "passphrase-file", value_name = "FILE")]
    pub(crate) passphrase_file: Option<PathBuf>,
    /// A certificate to place in xades:CertificateValues, so a verifier can
    /// build the signer's path without a store of its own. Repeatable; a PEM
    /// bundle may hold several.
    #[arg(long, value_name = "FILE")]
    pub(crate) chain: Vec<PathBuf>,
    /// What the signature covers: one signature per document, or one over the
    /// whole dossier.
    #[arg(long, value_enum, default_value_t = Scope::Document)]
    pub(crate) scope: Scope,
    /// Sign only this document, named by its object_ref (the ds:Object Id its
    /// DocumentProfile OBJREF points at) or as `#<index>` in source order.
    /// Repeatable. Without it every document is signed.
    #[arg(long = "document", value_name = "SELECTOR")]
    pub(crate) document: Vec<String>,
    /// Ask this RFC 3161 timestamp authority for a token over each signature
    /// value, and embed it as a xades:SignatureTimeStamp. This is the only
    /// thing that makes `sign` touch the network, and the destination rules,
    /// timeouts and size caps are the ones `verify --online` uses.
    #[arg(long, value_name = "URL")]
    pub(crate) tsa: Option<String>,
    /// A timestamp authority certificate to place in xades:CertificateValues,
    /// so a verifier can build the token's path too. Repeatable.
    #[arg(long = "tsa-cert", value_name = "FILE")]
    pub(crate) tsa_cert: Vec<PathBuf>,
    /// The xades:SigningTime to write, as an RFC 3339 timestamp, normalised to
    /// UTC seconds. Without it the current time is used, which makes the
    /// output depend on the clock.
    #[arg(long = "signing-time", value_name = "TIME", value_parser = parse_signing_time)]
    pub(crate) signing_time: Option<SigningTime>,
    /// The signature algorithm: rsa-sha256 (the default for an RSA key, and
    /// what Hungarian e-akta verifiers universally accept), rsa-pss-sha256, or
    /// ecdsa-p256-sha256 (the default for a P-256 key). Not accepted with
    /// --csc, where the credential's own key/algo list decides.
    #[arg(long, value_name = "NAME")]
    pub(crate) algorithm: Option<String>,
    /// Permit `--tsa` and `--csc` to contact loopback, private (RFC 1918),
    /// link-local and unique-local addresses, and the host name `localhost`,
    /// and permit a plain `http` CSC service. Refused by default, exactly as
    /// it is for `verify --online`.
    #[arg(long = "online-allow-private", requires = "sign_network")]
    pub(crate) online_allow_private: bool,
    /// Route the `--tsa` and `--csc` requests through this proxy. Without it
    /// no proxy is used at all, and none is taken from the environment.
    #[arg(long = "online-proxy", value_name = "URL", requires = "sign_network")]
    pub(crate) online_proxy: Option<String>,
    /// Never wait for a browser. A `--csc` credential whose authorisation mode
    /// is `oauth2` needs an authorization round bound to the hashes being
    /// signed; without this flag `sign` prints the URL and waits on a loopback
    /// listener, and with it the run stops with `csc_authorization_required`
    /// before the dossier is touched.
    #[arg(long = "no-interactive", requires = "csc")]
    pub(crate) no_interactive: bool,
    /// Emit one stable JSON object on stdout.
    #[arg(long)]
    pub(crate) json: bool,
    /// Also accept a dossier whose root Dossier element is in this namespace,
    /// in addition to the known-compatible ones. Repeatable.
    #[arg(long = "allow-namespace", value_name = "URI")]
    pub(crate) allow_namespace: Vec<String>,
}

impl SignArgs {
    pub(crate) fn parse_options(&self) -> ParseOptions {
        parse_options(&self.allow_namespace)
    }

    pub(crate) fn scope_is_dossier(&self) -> bool {
        self.scope == Scope::Dossier
    }
}

#[derive(Debug, Args)]
pub(crate) struct CscArgs {
    #[command(subcommand)]
    pub(crate) command: CscCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CscCommand {
    /// Run the OAuth 2.0 login a CSC service needs and store the tokens.
    Login(CscLoginArgs),
}

#[derive(Clone, Debug, Args)]
pub(crate) struct CscLoginArgs {
    /// The same TOML configuration `sign --csc` takes. The token this run
    /// obtains is written to the file its `access_token_file` names, which is
    /// therefore required here.
    pub(crate) config: PathBuf,
    /// Report this credential's authorisation mode after logging in, so the
    /// run says whether signing with it will need a second, interactive
    /// authorization round. Overrides `credential_id` in the configuration.
    #[arg(long = "credential", value_name = "ID")]
    pub(crate) credential: Option<String>,
    /// Hand the authorization URL to the platform's browser opener as well as
    /// printing it. Off by default: opening a browser is an action on your
    /// machine, and a printed URL is not.
    #[arg(long)]
    pub(crate) open: bool,
    /// Emit one stable JSON object on stdout.
    #[arg(long)]
    pub(crate) json: bool,
    /// Permit the exchange to contact loopback, private (RFC 1918),
    /// link-local and unique-local addresses, and to use a plain `http`
    /// service. Refused by default, exactly as it is for `verify --online`.
    #[arg(long = "online-allow-private")]
    pub(crate) online_allow_private: bool,
    /// Route the requests through this proxy. Without it no proxy is used at
    /// all, and none is taken from the environment.
    #[arg(long = "online-proxy", value_name = "URL")]
    pub(crate) online_proxy: Option<String>,
}

#[derive(Clone, Debug, Args)]
pub(crate) struct TimestampArgs {
    /// Input .es3 dossier, or `-` to read it from standard input.
    pub(crate) file: PathBuf,
    /// The timestamped dossier to write. An existing file is never
    /// overwritten.
    #[arg(short, long, value_name = "FILE")]
    pub(crate) output: PathBuf,
    /// Ask this RFC 3161 timestamp authority for a token over the elements
    /// the es:TimeStamp includes. This is the only thing that makes
    /// `timestamp` touch the network, and the destination rules, timeouts and
    /// size caps are the ones `verify --online` uses.
    #[arg(long, value_name = "URL")]
    pub(crate) tsa: String,
    /// What the timestamp covers: the whole dossier, or one selected document
    /// each.
    #[arg(long, value_enum, default_value_t = Scope::Dossier)]
    pub(crate) scope: Scope,
    /// Timestamp only this document, named by its object_ref (the ds:Object Id
    /// its DocumentProfile OBJREF points at) or as `#<index>` in source order.
    /// Repeatable. Without it every document is timestamped. Meaningless for
    /// the default dossier scope.
    #[arg(long = "document", value_name = "SELECTOR")]
    pub(crate) document: Vec<String>,
    /// A timestamp authority certificate to write nowhere: it is read only so
    /// this run can refuse a token it could not later be given a path for.
    /// Repeatable.
    #[arg(long = "tsa-cert", value_name = "FILE")]
    pub(crate) tsa_cert: Vec<PathBuf>,
    /// Permit `--tsa` to contact loopback, private (RFC 1918), link-local and
    /// unique-local addresses, and the host name `localhost`. Refused by
    /// default, exactly as it is for `verify --online`.
    #[arg(long = "online-allow-private")]
    pub(crate) online_allow_private: bool,
    /// Route the `--tsa` request through this proxy. Without it no proxy is
    /// used at all, and none is taken from the environment.
    #[arg(long = "online-proxy", value_name = "URL")]
    pub(crate) online_proxy: Option<String>,
    /// Emit one stable JSON object on stdout.
    #[arg(long)]
    pub(crate) json: bool,
    /// Also accept a dossier whose root Dossier element is in this namespace,
    /// in addition to the known-compatible ones. Repeatable.
    #[arg(long = "allow-namespace", value_name = "URI")]
    pub(crate) allow_namespace: Vec<String>,
}

impl TimestampArgs {
    pub(crate) fn parse_options(&self) -> ParseOptions {
        parse_options(&self.allow_namespace)
    }

    pub(crate) fn scope_is_dossier(&self) -> bool {
        self.scope == Scope::Dossier
    }
}

#[derive(Clone, Debug, Args)]
pub(crate) struct InputArgs {
    /// Input .es3 dossier, or `-` to read it from standard input.
    pub(crate) file: PathBuf,
    /// Emit one stable JSON object on stdout.
    #[arg(long)]
    pub(crate) json: bool,
    /// Also accept a dossier whose root Dossier element is in this namespace,
    /// in addition to the known-compatible ones. Repeatable.
    #[arg(long = "allow-namespace", value_name = "URI")]
    pub(crate) allow_namespace: Vec<String>,
}

#[derive(Clone, Debug, Args)]
pub(crate) struct PreflightArgs {
    /// Input .es3 dossier, or `-` to read it from standard input.
    pub(crate) file: PathBuf,
    /// Check against the Hungarian company court's (e-cégeljárás) technical
    /// conditions: the 2023/2026 schema, attachment roles, one `text/xml`
    /// application form, the media-type whitelist, a signature over the
    /// dossier or every document at XAdES-T or higher, and size and scan
    /// recommendations. The only profile so far, so it is required.
    #[arg(long, required = true)]
    pub(crate) cegeljaras: bool,
    /// The dossier is not signed yet: report a missing signature as
    /// `pending` rather than `failed`, to check what `create` wrote before
    /// the lawyer signs it.
    #[arg(long = "before-signing")]
    pub(crate) before_signing: bool,
    /// Emit one stable JSON object on stdout.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Clone, Debug, Args)]
pub(crate) struct ExtractArgs {
    /// Input .es3 dossier, or `-` to read it from standard input.
    pub(crate) file: PathBuf,
    /// Destination directory. Existing files are never overwritten.
    #[arg(
        short,
        long,
        required_unless_present = "stdout",
        conflicts_with = "stdout"
    )]
    pub(crate) output: Option<PathBuf>,
    /// Emit one stable JSON object on stdout.
    #[arg(long, conflicts_with = "stdout")]
    pub(crate) json: bool,
    /// Also accept a dossier whose root Dossier element is in this namespace,
    /// in addition to the known-compatible ones. Repeatable.
    #[arg(long = "allow-namespace", value_name = "URI")]
    pub(crate) allow_namespace: Vec<String>,
    /// Extract only this document, named by its `object_ref` (the ds:Object Id
    /// its DocumentProfile OBJREF points at) or as `#<index>` in source order.
    /// Repeatable. Selectors never reach into an embedded dossier.
    #[arg(long = "document", value_name = "SELECTOR")]
    pub(crate) document: Vec<String>,
    /// Write the selected document's raw payload bytes to standard output and
    /// nothing else. Requires exactly one resolved, decodable document.
    #[arg(long = "stdout")]
    pub(crate) stdout: bool,
    /// Write embedded dossiers as raw payload files without expanding them.
    #[arg(long)]
    pub(crate) no_recursive: bool,
    /// Nesting levels of embedded dossiers to expand; values above 8 are
    /// clamped to 8.
    #[arg(long, value_name = "N", default_value_t = 3)]
    pub(crate) max_depth: u32,
    /// Decrypt encrypted documents with this RSA private key: PKCS#8, DER or
    /// PEM, plain or passphrase-protected. The key is read from the file and
    /// never from the command line. Without it, encrypted documents stay
    /// skipped.
    #[arg(long = "decrypt-key", value_name = "FILE")]
    pub(crate) decrypt_key: Option<PathBuf>,
    /// The certificate belonging to `--decrypt-key`, PEM or DER. It is what
    /// makes a CMS recipient recognisable; it may be omitted when the key
    /// file is PEM and carries the certificate alongside the key.
    #[arg(long = "decrypt-cert", value_name = "FILE", requires = "decrypt_key")]
    pub(crate) decrypt_cert: Option<PathBuf>,
    /// Read the passphrase of an encrypted `--decrypt-key` from this file, one
    /// trailing newline stripped. It takes precedence over the environment
    /// variable OPENSZIGNO_DECRYPT_PASSPHRASE. A passphrase is never taken
    /// from the command line.
    #[arg(
        long = "decrypt-passphrase-file",
        value_name = "FILE",
        requires = "decrypt_key"
    )]
    pub(crate) decrypt_passphrase_file: Option<PathBuf>,
    /// Also decrypt documents whose content encryption is DES-EDE3-CBC. That
    /// cipher is weak and is refused by default; it exists because it is what
    /// the Microsec reference tool encrypted with by default.
    #[arg(long = "allow-legacy-ciphers", requires = "decrypt_key")]
    pub(crate) allow_legacy_ciphers: bool,
}

impl InputArgs {
    pub(crate) fn parse_options(&self) -> ParseOptions {
        parse_options(&self.allow_namespace)
    }
}

impl ExtractArgs {
    pub(crate) fn parse_options(&self) -> ParseOptions {
        parse_options(&self.allow_namespace)
    }
}

/// The known-compatible namespaces plus whatever the caller allowed. The
/// allow-list is additive: a flag can widen it but never narrow it away from
/// the documented default.
fn parse_options(allowed: &[String]) -> ParseOptions {
    let mut namespaces: Vec<String> = KNOWN_COMPATIBLE_NAMESPACES
        .iter()
        .map(|namespace| (*namespace).to_owned())
        .collect();
    for namespace in allowed {
        if !namespaces.iter().any(|known| known == namespace) {
            namespaces.push(namespace.clone());
        }
    }
    ParseOptions {
        limits: Limits::default(),
        allowed_namespaces: namespaces,
    }
}
