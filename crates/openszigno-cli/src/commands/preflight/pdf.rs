//! Cheap, heuristic facts about a PDF, for the scan rules the company court
//! states: 300 dpi, black and white, no blank pages.
//!
//! Nothing here parses PDF properly. It scans the bytes for the few
//! uncompressed tokens that answer the question: page objects, the first
//! `MediaBox`, and the dictionaries of image XObjects. An image XObject is a
//! stream, and a stream is never inside an object stream, so its dictionary
//! is always readable in the clear; page objects and `MediaBox` may be
//! compressed away, in which case the answer is "unknown", never a guess.
//! Every fact feeds a warning, never a failure.

use serde::Serialize;

/// The colour of the scanned images, from their dictionaries.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Palette {
    /// Every image is one bit per pixel, an image mask, or CCITT/JBIG2 coded.
    BlackAndWhite,
    /// At least one image is a multi-bit grey image, none is in colour.
    Grayscale,
    /// At least one image is in a colour space with more than one component.
    Colour,
    /// Not every image says, and none of those that do is grey or colour:
    /// the colour could not be determined.
    Unknown,
}

/// What the heuristics found in one PDF.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct PdfFacts {
    /// Page objects counted in the clear; `None` when none is visible, which
    /// means they sit in compressed object streams.
    pub(crate) pages: Option<usize>,
    /// Image XObjects found.
    pub(crate) images: usize,
    /// The resolution of the largest image across the first page's long
    /// edge, when both are known.
    pub(crate) dpi: Option<u32>,
    pub(crate) colour: Palette,
}

/// The most image dictionaries looked at; a scan has one per page.
const MAX_IMAGES: usize = 4096;

fn is_delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace() || b"/<>[]()%".contains(&byte)
}

fn skip_whitespace(bytes: &[u8], mut at: usize) -> usize {
    while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    at
}

/// Every position just after `/Key` followed by optional whitespace and
/// `/Value`, where neither name runs on into a longer one.
fn name_pairs(bytes: &[u8], key: &[u8], value: &[u8]) -> Vec<usize> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(offset) = find(&bytes[from..], key) {
        let start = from + offset;
        from = start + key.len();
        if bytes.get(from).is_some_and(|byte| !is_delimiter(*byte)) {
            continue;
        }
        let at = skip_whitespace(bytes, from);
        if bytes[at..].starts_with(value)
            && bytes
                .get(at + value.len())
                .is_none_or(|byte| is_delimiter(*byte))
        {
            found.push(at + value.len());
        }
    }
    found
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

/// The number after `/Key` in `dictionary`, if it is a plain integer.
fn integer_after(dictionary: &[u8], key: &[u8]) -> Option<u64> {
    let start = find(dictionary, key)? + key.len();
    let at = skip_whitespace(dictionary, start);
    let digits: Vec<u8> = dictionary[at..]
        .iter()
        .copied()
        .take_while(u8::is_ascii_digit)
        .take(9)
        .collect();
    std::str::from_utf8(&digits).ok()?.parse().ok()
}

/// The first `MediaBox` as its long edge in points.
fn media_long_edge(bytes: &[u8]) -> Option<f64> {
    let start = find(bytes, b"/MediaBox")? + b"/MediaBox".len();
    let at = skip_whitespace(bytes, start);
    if bytes.get(at) != Some(&b'[') {
        return None;
    }
    let end = at + find(&bytes[at..], b"]")?;
    let numbers: Vec<f64> = std::str::from_utf8(&bytes[at + 1..end])
        .ok()?
        .split_ascii_whitespace()
        .filter_map(|token| token.parse().ok())
        .collect();
    let [x0, y0, x1, y1] = numbers[..] else {
        return None;
    };
    let edge = (x1 - x0).abs().max((y1 - y0).abs());
    (edge > 0.0).then_some(edge)
}

#[derive(Default)]
struct Image {
    long_edge: Option<u64>,
    colour: Option<Palette>,
}

/// The dictionary of indirect object `number generation`: the text between
/// its `obj` keyword and its `stream` keyword (or `endobj`).
fn object_dictionary(bytes: &[u8], number: u64, generation: u64) -> Option<&[u8]> {
    let header = format!("{number} {generation} obj");
    let header = header.as_bytes();
    let mut from = 0;
    while let Some(offset) = find(&bytes[from..], header) {
        let start = from + offset;
        from = start + header.len();
        if start > 0 && !is_delimiter(bytes[start - 1]) {
            continue;
        }
        let rest = &bytes[from..];
        let stop = [find(rest, b"stream"), find(rest, b"endobj")]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(rest.len());
        return Some(&rest[..stop]);
    }
    None
}

/// The colour an `/ICCBased` colour space stands for, from the `/N`
/// (component count) of the ICC stream it refers to: 1 is grey, 3 RGB,
/// 4 CMYK. `None` when the reference or its stream cannot be read.
fn icc_based(dictionary: &[u8], bytes: &[u8]) -> Option<Palette> {
    let start = find(dictionary, b"/ICCBased")? + b"/ICCBased".len();
    let mut tokens = dictionary[start..]
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|token| !token.is_empty());
    let number = std::str::from_utf8(tokens.next()?).ok()?.parse().ok()?;
    let generation = std::str::from_utf8(tokens.next()?).ok()?.parse().ok()?;
    if !tokens.next()?.starts_with(b"R") {
        return None;
    }
    match integer_after(object_dictionary(bytes, number, generation)?, b"/N")? {
        1 => Some(Palette::Grayscale),
        3 | 4 => Some(Palette::Colour),
        _ => None,
    }
}

/// Read one image XObject dictionary: the text between the start of its
/// object and its `stream` keyword. `bytes` is the whole PDF, for the ICC
/// stream an `/ICCBased` colour space refers to.
fn image(dictionary: &[u8], bytes: &[u8]) -> Image {
    let has = |token: &[u8]| find(dictionary, token).is_some();
    let width = integer_after(dictionary, b"/Width");
    let height = integer_after(dictionary, b"/Height");
    let bits = integer_after(dictionary, b"/BitsPerComponent");
    let colour = if has(b"/ImageMask true")
        || has(b"/CCITTFaxDecode")
        || has(b"/JBIG2Decode")
        || bits == Some(1)
    {
        Some(Palette::BlackAndWhite)
    } else if has(b"/ICCBased") {
        icc_based(dictionary, bytes)
    } else if has(b"/DeviceRGB") || has(b"/DeviceCMYK") || has(b"/CalRGB") || has(b"/Indexed") {
        Some(Palette::Colour)
    } else if has(b"/DeviceGray") || has(b"/CalGray") {
        Some(Palette::Grayscale)
    } else {
        None
    };
    Image {
        long_edge: width.zip(height).map(|(w, h)| w.max(h)),
        colour,
    }
}

/// Look at one PDF. Returns `None` when the bytes do not start like a PDF.
pub(crate) fn inspect(bytes: &[u8]) -> Option<PdfFacts> {
    if !bytes.starts_with(b"%PDF-") {
        return None;
    }
    let pages = name_pairs(bytes, b"/Type", b"/Page").len();
    let mut images = Vec::new();
    for end in name_pairs(bytes, b"/Subtype", b"/Image")
        .into_iter()
        .take(MAX_IMAGES)
    {
        let start = rfind(&bytes[..end], b" obj").unwrap_or(0);
        let stop = find(&bytes[end..], b"stream").map_or(bytes.len(), |at| end + at);
        images.push(image(&bytes[start..stop], bytes));
    }
    let page_edge = media_long_edge(bytes);
    let image_edge = images.iter().filter_map(|image| image.long_edge).max();
    let dpi = page_edge
        .zip(image_edge)
        .map(|(page, image)| (image as f64 / (page / 72.0)).round() as u32);
    // One grey or colour image settles it; otherwise a single image that does
    // not say leaves the whole document undetermined, never black and white.
    let colours: Vec<Option<Palette>> = images.iter().map(|image| image.colour).collect();
    let colour = if colours.contains(&Some(Palette::Colour)) {
        Palette::Colour
    } else if colours.contains(&Some(Palette::Grayscale)) {
        Palette::Grayscale
    } else if colours.is_empty() || colours.contains(&None) {
        Palette::Unknown
    } else {
        Palette::BlackAndWhite
    };
    Some(PdfFacts {
        pages: (pages > 0).then_some(pages),
        images: images.len(),
        dpi,
        colour,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic one-page scan-shaped PDF: an A4 page and one image.
    fn scan(width: u32, height: u32, image_dict: &str) -> Vec<u8> {
        format!(
            "%PDF-1.4\n\
             1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
             2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
             3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] \
             /Resources << /XObject << /Im0 4 0 R >> >> >> endobj\n\
             4 0 obj << /Type /XObject /Subtype /Image /Width {width} /Height {height} \
             {image_dict} /Length 1 >>\nstream\nx\nendstream endobj\n%%EOF\n"
        )
        .into_bytes()
    }

    #[test]
    fn a_300_dpi_black_and_white_scan_is_recognised() {
        let facts = inspect(&scan(
            2480,
            3508,
            "/BitsPerComponent 1 /ColorSpace /DeviceGray",
        ))
        .expect("a PDF");
        assert_eq!(facts.pages, Some(1));
        assert_eq!(facts.images, 1);
        assert_eq!(facts.dpi, Some(300));
        assert_eq!(facts.colour, Palette::BlackAndWhite);
    }

    #[test]
    fn a_colour_or_grey_low_resolution_scan_is_reported_as_such() {
        let colour = inspect(&scan(
            1240,
            1754,
            "/BitsPerComponent 8 /ColorSpace /DeviceRGB",
        ))
        .expect("a PDF");
        assert_eq!(colour.dpi, Some(150));
        assert_eq!(colour.colour, Palette::Colour);
        let grey = inspect(&scan(
            2480,
            3508,
            "/BitsPerComponent 8 /ColorSpace /DeviceGray",
        ))
        .expect("a PDF");
        assert_eq!(grey.colour, Palette::Grayscale);
        let ccitt = inspect(&scan(2480, 3508, "/Filter /CCITTFaxDecode")).expect("a PDF");
        assert_eq!(ccitt.colour, Palette::BlackAndWhite);
    }

    #[test]
    fn a_born_digital_pdf_has_no_images_and_unknown_resolution() {
        let facts = inspect(
            b"%PDF-1.7\n1 0 obj << /Type /Page /MediaBox [0 0 612 792] >> endobj\n\
              2 0 obj << /Type /Pages /Count 1 >> endobj\n",
        )
        .expect("a PDF");
        assert_eq!(facts.pages, Some(1), "/Pages is not a page");
        assert_eq!(facts.images, 0);
        assert_eq!(facts.dpi, None);
        assert_eq!(facts.colour, Palette::Unknown);
    }

    #[test]
    fn an_icc_based_scan_takes_its_colour_from_the_profile_components() {
        let with_icc = |components: u32| {
            let mut bytes = scan(
                2480,
                3508,
                "/BitsPerComponent 8 /ColorSpace [/ICCBased 5 0 R]",
            );
            bytes.extend_from_slice(
                format!(
                    "5 0 obj << /N {components} /Alternate /DeviceRGB /Length 1 >>\n\
                     stream\nx\nendstream endobj\n"
                )
                .as_bytes(),
            );
            inspect(&bytes).expect("a PDF").colour
        };
        assert_eq!(with_icc(3), Palette::Colour);
        assert_eq!(with_icc(4), Palette::Colour);
        assert_eq!(with_icc(1), Palette::Grayscale);
        // The profile stream is missing: undetermined, not black and white.
        let dangling = inspect(&scan(
            2480,
            3508,
            "/BitsPerComponent 8 /ColorSpace [/ICCBased 9 0 R]",
        ))
        .expect("a PDF");
        assert_eq!(dangling.colour, Palette::Unknown);
        // A named or indirect colour space says nothing either.
        let indirect =
            inspect(&scan(2480, 3508, "/BitsPerComponent 8 /ColorSpace 7 0 R")).expect("a PDF");
        assert_eq!(indirect.colour, Palette::Unknown);
    }

    #[test]
    fn one_silent_image_leaves_the_colour_undetermined() {
        let mut bytes = scan(2480, 3508, "/BitsPerComponent 1");
        bytes.extend_from_slice(
            b"6 0 obj << /Type /XObject /Subtype /Image /Width 2480 /Height 3508 \
              /BitsPerComponent 8 /ColorSpace /CS0 /Length 1 >>\nstream\nx\nendstream endobj\n",
        );
        assert_eq!(inspect(&bytes).expect("a PDF").colour, Palette::Unknown);
    }

    #[test]
    fn a_scan_without_a_media_box_has_no_resolution() {
        let facts = inspect(
            b"%PDF-1.5\n4 0 obj << /Type /XObject /Subtype /Image /Width 2480 /Height 3508 \
              /BitsPerComponent 1 /Length 1 >>\nstream\nx\nendstream endobj\n",
        )
        .expect("a PDF");
        assert_eq!(facts.images, 1);
        assert_eq!(facts.dpi, None);
        assert_eq!(facts.colour, Palette::BlackAndWhite);
    }

    #[test]
    fn compressed_page_objects_leave_the_count_unknown() {
        let facts =
            inspect(b"%PDF-1.5\n1 0 obj << /Type /ObjStm /N 3 >> stream\n...").expect("a PDF");
        assert_eq!(facts.pages, None);
        assert!(inspect(b"not a pdf").is_none());
    }
}
