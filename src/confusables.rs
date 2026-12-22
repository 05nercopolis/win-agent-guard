//! Unicode NFKC + UTS-39 confusable skeleton mapping for Latin, Cyrillic, Greek, Armenian,
//! Cherokee, Small Caps, IPA, Latin Extended, and mathematical alphanumeric lookalikes.

use unicode_normalization::UnicodeNormalization;

/// Returns `true` for invisible Unicode format, zero-width, variation-selector, and tag chars.
#[must_use]
pub const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

const fn is_devanagari(ch: char) -> bool {
    matches!(ch, '\u{0900}'..='\u{097F}' | '\u{A8E0}'..='\u{A8FF}')
}

const fn is_latin_combining_mark(ch: char) -> bool {
    matches!(
        ch,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

const fn map_uts39_confusable(ch: char) -> Option<&'static str> {
    match ch {
        'Æ' | 'æ' => Some("ae"),
        'Œ' | 'œ' => Some("oe"),
        'ß' | 'ẞ' => Some("ss"),
        'Ĳ' | 'ĳ' => Some("ij"),
        'А' | 'а' | 'Α' | 'α' | 'Ꭺ' | 'ᴀ' | 'ɑ' | 'ɒ' | 'ɐ' => Some("a"),
        'В' | 'в' | 'Β' | 'β' | 'Ꮟ' | 'Ᏼ' | 'ʙ' | 'ɓ' | 'ƀ' | 'Ƃ' | 'ƃ' => Some("b"),
        'С' | 'с' | 'Ϲ' | 'ϲ' | 'Ҫ' | 'ҫ' | 'Ꮯ' | 'ᴄ' | 'ƈ' | 'ȼ' => Some("c"),
        'Ԁ' | 'ԁ' | 'Ꭰ' | 'Ձ' | 'ᴅ' | 'Đ' | 'đ' | 'Ɖ' | 'ɖ' | 'ɗ' | 'ð' => Some("d"),
        'Е' | 'е' | 'Ё' | 'ё' | 'Є' | 'є' | 'Ҽ' | 'ҽ' | 'Ҿ' | 'ҿ' | 'Ε' | 'ε' | 'Ꭼ' | 'ե' | 'ᴇ'
        | 'ə' | 'ɛ' | 'ɇ' => Some("e"),
        'Ғ' | 'ғ' | 'ꜰ' | 'ƒ' => Some("f"),
        'ɡ' | 'ɢ' | 'Ꮐ' | 'ց' | 'Ց' | 'ɠ' | 'ǥ' => Some("g"),
        'Н' | 'н' | 'Һ' | 'һ' | 'Η' | 'η' | 'Ꮋ' | 'հ' | 'Հ' | 'ʜ' | 'Ħ' | 'ħ' | 'ɦ' => {
            Some("h")
        }
        'І' | 'і' | 'Ї' | 'ї' | 'Ӏ' | 'ӏ' | 'Ι' | 'ι' | 'ı' | 'Ꭵ' | 'ɪ' | 'ɩ' => {
            Some("i")
        }
        'Ј' | 'ј' | 'Ꮷ' | 'ᴊ' | 'ʝ' => Some("j"),
        'К' | 'к' | 'Қ' | 'қ' | 'Ҝ' | 'ҝ' | 'Κ' | 'κ' | 'ϰ' | 'Ꮶ' | 'ᴋ' | 'ƙ' => {
            Some("k")
        }
        'Ꮮ' | 'Լ' | 'ʟ' | 'Ł' | 'ł' | 'ɭ' | 'ɫ' | 'ƚ' => Some("l"),
        'М' | 'м' | 'Μ' | 'μ' | 'Ꮇ' | 'ᴍ' | 'ɱ' => Some("m"),
        'Ν' | 'Ꮔ' | 'ո' | 'ɴ' | 'ɲ' | 'ɳ' | 'ƞ' => Some("n"),
        'О' | 'о' | 'Ө' | 'ө' | 'Ο' | 'ο' | 'Ꭴ' | 'օ' | 'Օ' | 'ᴏ' | 'Ø' | 'ø' | 'ɵ' => {
            Some("o")
        }
        'Р' | 'р' | 'Ҏ' | 'ҏ' | 'Ρ' | 'ρ' | 'ϱ' | 'Ꮲ' | 'ք' | 'Ք' | 'ᴘ' | 'ƥ' => {
            Some("p")
        }
        'Ԛ' | 'ԛ' | 'գ' | 'Գ' | 'դ' | 'Դ' | 'ꞯ' | 'ʠ' => Some("q"),
        'Г' | 'г' | 'Ꭱ' | 'ʀ' | 'ɾ' | 'ɽ' => Some("r"),
        'Ѕ' | 'ѕ' | 'ſ' | 'Ꮥ' | 'Տ' | 'ꜱ' | 'ʂ' => Some("s"),
        'Т' | 'т' | 'Ҭ' | 'ҭ' | 'Τ' | 'τ' | 'Ꭲ' | 'ᴛ' | 'Ŧ' | 'ŧ' | 'ʈ' | 'ƭ' => {
            Some("t")
        }
        'ս' | 'Ս' | 'ᴜ' | 'ʊ' | 'ʉ' => Some("u"),
        'ν' | 'Ѵ' | 'ѵ' | 'Ꮩ' | 'վ' | 'ᴠ' | 'ʋ' => Some("v"),
        'Ԝ' | 'ԝ' | 'Ꮃ' | 'ա' | 'ᴡ' => Some("w"),
        'Х' | 'х' | 'Ҳ' | 'ҳ' | 'Ӽ' | 'ӽ' | 'Χ' | 'χ' => Some("x"),
        'У' | 'у' | 'Ү' | 'ү' | 'Ұ' | 'ұ' | 'Υ' | 'υ' | 'ʏ' | 'ƴ' => Some("y"),
        'Ζ' | 'ζ' | 'Ꮓ' | 'ᴢ' | 'ʐ' | 'ʑ' | 'ƶ' => Some("z"),
        '\u{2018}' | '\u{2019}' | '\u{02BC}' => Some("'"),
        '\u{201C}' | '\u{201D}' => Some("\""),
        '\u{2010}'..='\u{2015}' | '\u{2212}' => Some("-"),
        _ => None,
    }
}

/// Normalizes text via Unicode NFKC, strips invisible/zero-width/variation characters, strips
/// non-Devanagari combining diacritics, applies the UTS-39 confusable skeleton, and lowercases.
///
/// Devanagari characters and vowel/combining marks are preserved verbatim so Hindi action words
/// match intact.
#[must_use]
pub fn fold_lookalikes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.nfkc() {
        if is_invisible_format(ch) {
            continue;
        }
        if is_devanagari(ch) {
            out.push(ch);
            continue;
        }
        for decomposed in ch.to_string().nfd() {
            if is_invisible_format(decomposed) || is_latin_combining_mark(decomposed) {
                continue;
            }
            if let Some(mapped) = map_uts39_confusable(decomposed) {
                out.push_str(mapped);
            } else {
                for lower in decomposed.to_lowercase() {
                    out.push(lower);
                }
            }
        }
    }
    out
}
