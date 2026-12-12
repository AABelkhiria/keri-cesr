//! Canonical CESR material for arbitrary byte strings.
//!
//! keripy's `Texter`: any bytes, such as a sealed ESSR payload, under one of the six `TexDex` codes.

use std::fmt;

use crate::{
    CesrError,
    bytes::utf8_text,
    code::{CodeFamily, DerivationCode},
    matter::{ParsedMaterial, QualifiedMaterial},
};

/// Validated byte string encoded as CESR qualified material.
///
/// ```
/// use keri_cesr::{CesrError, texter::ByteText};
///
/// # fn main() -> Result<(), CesrError> {
/// let text = ByteText::new(b"hi")?;
/// assert_eq!(text.qb64()?, "5BABAGhp");
/// assert_eq!(ByteText::from_qb64(&text.qb64()?)?.raw(), b"hi");
/// # Ok(())
/// # }
/// ```
pub struct ByteText {
    material: QualifiedMaterial,
}

/// One byte-text value parsed from the front of a qb64 or qb2 stream.
#[derive(Debug)]
pub struct ParsedByteText {
    value: ByteText,
    consumed: usize,
}

impl fmt::Debug for ByteText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ByteText")
            .field("code", &self.code())
            .field("raw_length", &self.raw().len())
            .finish_non_exhaustive()
    }
}

impl PartialEq for ByteText {
    fn eq(&self, other: &Self) -> bool {
        self.code() == other.code() && self.raw() == other.raw()
    }
}

impl Eq for ByteText {}

impl ParsedByteText {
    /// Returns the parsed byte text.
    #[must_use]
    pub const fn value(&self) -> &ByteText {
        &self.value
    }

    /// Returns the number of input bytes or characters consumed.
    #[must_use]
    pub const fn consumed(&self) -> usize {
        self.consumed
    }

    /// Separates the parsed value from its consumed input length.
    #[must_use]
    pub fn into_parts(self) -> (ByteText, usize) {
        (self.value, self.consumed)
    }
}

impl ByteText {
    /// Encodes `raw` with the smallest byte-text code for its length.
    ///
    /// # Errors
    ///
    /// Returns a typed error when `raw` exceeds the shared material bound.
    pub fn new(raw: &[u8]) -> Result<Self, CesrError> {
        Self::from_raw(DerivationCode::BYTES_LEAD_0, raw)
    }

    /// Encodes `raw` with a byte-text code normalized to its lead size; a large code stays large.
    ///
    /// # Errors
    ///
    /// Returns [`CesrError::InvalidByteTextCode`] for another code family, or a material error.
    pub fn from_raw(code: DerivationCode, raw: &[u8]) -> Result<Self, CesrError> {
        validate_code(code)?;
        Ok(Self {
            material: QualifiedMaterial::new(code, raw)?,
        })
    }

    /// Parses one byte-text value from the beginning of `input`.
    ///
    /// # Errors
    ///
    /// Returns a typed material error or [`CesrError::InvalidByteTextCode`].
    pub fn parse_qb64(input: &str) -> Result<ParsedByteText, CesrError> {
        Self::from_parsed_material(QualifiedMaterial::parse_qb64(input)?)
    }

    /// Parses exactly one byte-text value.
    ///
    /// # Errors
    ///
    /// Returns any error from [`Self::parse_qb64`] and rejects trailing characters.
    pub fn from_qb64(input: &str) -> Result<Self, CesrError> {
        let parsed = Self::parse_qb64(input)?;
        reject_trailing("byte text qualified Base64", input.len(), parsed.consumed)?;
        Ok(parsed.value)
    }

    /// Parses one UTF-8 byte-text value from the beginning of a byte stream.
    ///
    /// # Errors
    ///
    /// Returns a typed UTF-8 or byte-text material error.
    pub fn parse_qb64_bytes(input: &[u8]) -> Result<ParsedByteText, CesrError> {
        Self::parse_qb64(utf8_text(input)?)
    }

    /// Parses exactly one UTF-8 byte-text value from bytes.
    ///
    /// # Errors
    ///
    /// Returns any error from [`Self::parse_qb64_bytes`] and rejects trailing bytes.
    pub fn from_qb64_bytes(input: &[u8]) -> Result<Self, CesrError> {
        let parsed = Self::parse_qb64_bytes(input)?;
        reject_trailing("byte text qualified Base64 bytes", input.len(), parsed.consumed)?;
        Ok(parsed.value)
    }

    /// Parses one qualified-binary (`qb2`) byte-text value from the beginning of `input`.
    ///
    /// # Errors
    ///
    /// Returns a typed material error or [`CesrError::InvalidByteTextCode`].
    pub fn parse_qb2(input: &[u8]) -> Result<ParsedByteText, CesrError> {
        Self::from_parsed_material(QualifiedMaterial::parse_qb2(input)?)
    }

    /// Parses exactly one qualified-binary (`qb2`) byte-text value.
    ///
    /// # Errors
    ///
    /// Returns any error from [`Self::parse_qb2`] and rejects trailing bytes.
    pub fn from_qb2(input: &[u8]) -> Result<Self, CesrError> {
        let parsed = Self::parse_qb2(input)?;
        reject_trailing("byte text qualified binary", input.len(), parsed.consumed)?;
        Ok(parsed.value)
    }

    /// Returns the normalized byte-text code.
    #[must_use]
    pub const fn code(&self) -> DerivationCode {
        self.material.code()
    }

    /// Returns the bytes.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        self.material.raw()
    }

    /// Encodes the value as qualified Base64 (`qb64`).
    ///
    /// # Errors
    ///
    /// Returns a typed error if a shared material invariant is violated.
    pub fn qb64(&self) -> Result<String, CesrError> {
        self.material.qb64()
    }

    /// Encodes the value as UTF-8 qualified-Base64 bytes.
    ///
    /// # Errors
    ///
    /// Returns a typed error if a shared material invariant is violated.
    pub fn qb64_bytes(&self) -> Result<Vec<u8>, CesrError> {
        self.material.qb64_bytes()
    }

    /// Encodes the value as qualified binary (`qb2`).
    ///
    /// # Errors
    ///
    /// Returns a typed error if a shared material invariant is violated.
    pub fn qb2(&self) -> Result<Vec<u8>, CesrError> {
        self.material.qb2()
    }

    fn from_parsed_material(parsed: ParsedMaterial) -> Result<ParsedByteText, CesrError> {
        let (material, consumed) = parsed.into_parts();
        validate_code(material.code())?;
        Ok(ParsedByteText {
            value: Self { material },
            consumed,
        })
    }
}

fn validate_code(code: DerivationCode) -> Result<(), CesrError> {
    if code.belongs_to(CodeFamily::Bytes) {
        Ok(())
    } else {
        Err(CesrError::InvalidByteTextCode { code: code.as_str() })
    }
}

fn reject_trailing(context: &'static str, input_length: usize, consumed: usize) -> Result<(), CesrError> {
    let trailing = input_length
        .checked_sub(consumed)
        .ok_or(CesrError::LengthOverflow { context })?;
    if trailing == 0 {
        Ok(())
    } else {
        Err(CesrError::TrailingMaterial {
            context,
            length: trailing,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::ByteText;
    use crate::{CesrError, code::DerivationCode};

    #[test]
    fn lengths_select_the_lead_size_code() -> Result<(), CesrError> {
        for (raw, code) in [
            (&b""[..], DerivationCode::BYTES_LEAD_0),
            (b"a", DerivationCode::BYTES_LEAD_2),
            (b"ab", DerivationCode::BYTES_LEAD_1),
            (b"abc", DerivationCode::BYTES_LEAD_0),
        ] {
            let text = ByteText::new(raw)?;
            assert_eq!(text.code(), code);
            assert_eq!(ByteText::from_qb64(&text.qb64()?)?, text);
            assert_eq!(ByteText::from_qb2(&text.qb2()?)?, text);
        }
        let big = ByteText::new(&[7_u8; 64 * 64 * 3])?;
        assert_eq!(big.code(), DerivationCode::BYTES_BIG_LEAD_0);
        assert_eq!(ByteText::from_qb64(&big.qb64()?)?.raw(), big.raw());
        Ok(())
    }

    #[test]
    fn other_codes_and_trailing_input_are_refused() -> Result<(), CesrError> {
        assert!(matches!(
            ByteText::from_raw(DerivationCode::BASE64_TEXT_LEAD_0, b"abc"),
            Err(CesrError::InvalidByteTextCode { code: "4A" })
        ));
        assert!(matches!(
            ByteText::from_qb64("4AABAAAA"),
            Err(CesrError::InvalidByteTextCode { code: "4A" })
        ));
        let text = ByteText::new(b"abc")?.qb64()?;
        let parsed = ByteText::parse_qb64(&format!("{text}-ZAB"))?;
        assert_eq!(parsed.consumed(), text.len());
        assert!(matches!(
            ByteText::from_qb64(&format!("{text}-ZAB")),
            Err(CesrError::TrailingMaterial { .. })
        ));
        Ok(())
    }
}
