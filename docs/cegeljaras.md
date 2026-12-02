# Company-registration e-dossiers (e-cégeljárás)

A Hungarian company-registration filing (cégbejegyzési kérelem) is submitted
to the company court as an e-dossier (e-akta) written against the court's own
schema. `openszigno create --cegeljaras YEAR` writes that dossier, unsigned.
The filing lawyer then signs it and submits it.

This page is the workflow. Every flag, code and JSON field is specified in
[architecture.md](architecture.md#the-e-cégeljárás-profile).

## What the court requires

From the court's technical conditions ("Technikai feltételek",
ceginformaciosszolgalat.kormany.hu, read on 2026-12-02) and the published
schemas:

- The dossier is written against `e-cegeljaras2023.xsd` or
  `e-cegeljaras2026.xsd`
  (`https://www.e-cegjegyzek.hu/schema/<year>/e-cegeljaras<year>.xsd`, namespace
  `http://www.e-cegjegyzek.hu/<year>/e-cegeljaras#`).
- It holds at least one document, and is signed: one signature over the whole
  dossier, or one on every document.
- Every signature is at least XAdES-T (a signature timestamp is present;
  XAdES-BES and -EPES are refused), with a certificate whose status can be
  checked over OCSP.
- At most one application form (formanyomtatvány), titled exactly
  `A kérelem formanyomtatványa` and declared `text/xml`.
- Attachments are plain text, PDF, an e-Szignó dossier (`es3` or `dosszie`),
  or an ASiC container.
- Payment proofs are attached as an e-dossier. A Kft. founding needs none: it
  is free of duty and its publication is free.
- Scans should be 300 dpi black-and-white PDF with no blank pages, 25 MB or
  less each; an e-mail submission must stay under 100 MB.

The schema adds what `create` enforces on top: the dossier title is one of six
procedure kinds, `Documents/@Id` is `Object0`, every document title matches
one of the schema's 194 attachment roles, and every document declares a file
extension.

## Step 1: build the unsigned dossier

```sh
openszigno create --output alapitas.es3 --cegeljaras 2026 \
  --title "Bejegyzési kérelem" \
  --form kerelem.xml \
  --document "alapito-okirat.pdf::A létesítő okirat" \
  --document "meghatalmazas.pdf::A jogi képviselő meghatalmazása, illetve képviseleti jogának igazolása" \
  --document "elfogado.pdf::Az összeférhetetlenségre is kiterjedő elfogadó nyilatkozat" \
  --document "alairas-minta.pdf::Ügyvéd, vagy kamarai jogtanácsos által ellenjegyzett aláírás-minta" \
  --company-form 9 --company-name "Minta Kft." \
  --json
```

- `--form` adds the application form with the one title and media type the
  court accepts. A second form is refused.
- Each `--document` title must be an attachment role from the schema,
  written as the schema's pattern matches it: a role's parenthesised words
  are a group in the pattern, so `A közgyűlés jegyzőkönyve (kivonata)` is
  written `A közgyűlés jegyzőkönyve kivonata`. Two roles take a free suffix
  after ` - `, for example `Hiteles cégaláírási nyilatkozat - Minta Ügyvezető`.
- The declared extension comes from the input file's name, since a role title
  carries none.
- A refused run writes nothing and says which document and why, by index.

Two limits come from the rest of the tool, not the court: a title must still
be one `extract` can write as a filename, so the handful of roles that hold a
`/` or run past 240 bytes are refused; and `--embed` is not available here
(give an embedded dossier as `--document FILE.es3::ROLE`).

Check it before it is signed:

```sh
openszigno preflight alapitas.es3 --cegeljaras --before-signing
```

Every court rule `preflight` can see is checked; the signature findings read
`pending` until the dossier is signed.

## Step 2: sign it in e-Szignó

`create` writes no signature, and `openszigno sign` does not yet produce what
the court requires of a lawyer's filing: it cannot reach a qualified signature
on a smart card (PKCS#11 support is planned), and the signature profile it
writes follows the default e-Szignó schema rather than the court's. Until
then:

1. Open the dossier in Microsec e-Szignó.
2. Sign the whole dossier with the lawyer's own qualified signature, with a
   signature timestamp, so the signature is at least XAdES-T.
3. Save it, and submit it as usual.

## Step 3: check it before submitting

Run `openszigno preflight alapitas-signed.es3 --cegeljaras` on the signed
dossier: it fails (exit 8) on a missing signature or one below XAdES-T, or
a document that does not decode to its declared size, and warns on sizes
and scans that miss the court's recommendations (300 dpi, black and white,
25 MB). A scan it cannot read well enough to judge is reported as
undetermined, never as passed; check those by hand. It classifies a signature by its elements and checks
none of it. `openszigno inspect` and `list` read the signed dossier without
any extra flag, since the 2023 and 2026 namespaces are known.
`openszigno verify` judges the signature against trust material you supply;
see [trust.md](trust.md).
None of these, and nothing else in openSzigno, decides whether the court will
accept a filing.
