//! The payload-type tag that opens a sealed ESSR payload.
//!
//! keripy's `PayloadTyper`: a three-letter type under `Tag3` code `X`, e.g. `XSCS`.

use std::{fmt, str::FromStr};

use crate::{
    CesrError,
    base64::{decode_url_safe_bounded, encode_url_safe},
    bytes::utf8_text,
};

/// Hard code of a three-character tag.
const TAG3: &str = "X";

/// Characters in a qb64 payload-type tag.
pub const PAYLOAD_TYPE_QB64_SIZE: usize = 4;

/// Bytes in a qb2 payload-type tag.
pub const PAYLOAD_TYPE_QB2_SIZE: usize = 3;

/// Type of a sealed ESSR payload.
///
/// ```
/// use keri_cesr::{CesrError, payload::PayloadType};
///
/// # fn main() -> Result<(), CesrError> {
/// assert_eq!(PayloadType::Scs.qb64(), "XSCS");
/// assert_eq!(PayloadType::from_qb64("XSCS")?, PayloadType::Scs);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PayloadType {
    /// `HOP`.
    Hop,
    /// `RFI`.
    Rfi,
    /// `RFA`.
    Rfa,
    /// `RFD`.
    Rfd,
    /// `SCS`, the type keripy gives forwarded messages.
    Scs,
}

impl PayloadType {
    /// Every payload type, in keripy's order.
    pub const ALL: [Self; 5] = [Self::Hop, Self::Rfi, Self::Rfa, Self::Rfd, Self::Scs];

    /// The three-letter type.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hop => "HOP",
            Self::Rfi => "RFI",
            Self::Rfa => "RFA",
            Self::Rfd => "RFD",
            Self::Scs => "SCS",
        }
    }

    /// Encodes the tag as qualified Base64 (`qb64`).
    #[must_use]
    pub fn qb64(self) -> String {
        format!("{TAG3}{}", self.as_str())
    }

    /// Encodes the tag as qualified binary (`qb2`).
    ///
    /// # Errors
    ///
    /// Returns a typed error only if the private tag table is not Base64.
    pub fn qb2(self) -> Result<Vec<u8>, CesrError> {
        decode_url_safe_bounded(&self.qb64(), PAYLOAD_TYPE_QB2_SIZE)
    }

    /// Parses one tag from the beginning of `input`, which may carry more material.
    ///
    /// # Errors
    ///
    /// Returns [`CesrError::Truncated`] for fewer than four characters and
    /// [`CesrError::InvalidPayloadType`] for any other code or type.
    pub fn parse_qb64(input: &str) -> Result<Self, CesrError> {
        let tag = input.get(..PAYLOAD_TYPE_QB64_SIZE).ok_or(CesrError::Truncated {
            context: "payload-type tag",
            needed: PAYLOAD_TYPE_QB64_SIZE,
            available: input.len(),
        })?;
        let value = tag.strip_prefix(TAG3).ok_or(CesrError::InvalidPayloadType)?;
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == value)
            .ok_or(CesrError::InvalidPayloadType)
    }

    /// Parses exactly one qb64 tag.
    ///
    /// # Errors
    ///
    /// Returns any error from [`Self::parse_qb64`] and rejects trailing characters.
    pub fn from_qb64(input: &str) -> Result<Self, CesrError> {
        let tag = Self::parse_qb64(input)?;
        reject_trailing("payload-type tag", input.len(), PAYLOAD_TYPE_QB64_SIZE)?;
        Ok(tag)
    }

    /// Parses one UTF-8 qb64 tag from the beginning of a byte stream.
    ///
    /// # Errors
    ///
    /// Returns a typed UTF-8 error or any error from [`Self::parse_qb64`].
    pub fn parse_qb64_bytes(input: &[u8]) -> Result<Self, CesrError> {
        let head = input.get(..PAYLOAD_TYPE_QB64_SIZE).ok_or(CesrError::Truncated {
            context: "payload-type tag",
            needed: PAYLOAD_TYPE_QB64_SIZE,
            available: input.len(),
        })?;
        Self::parse_qb64(utf8_text(head)?)
    }

    /// Parses one qb2 tag from the beginning of `input`, which may carry more material.
    ///
    /// # Errors
    ///
    /// Returns [`CesrError::Truncated`] for fewer than three bytes and
    /// [`CesrError::InvalidPayloadType`] for any other code or type.
    pub fn parse_qb2(input: &[u8]) -> Result<Self, CesrError> {
        let head = input.get(..PAYLOAD_TYPE_QB2_SIZE).ok_or(CesrError::Truncated {
            context: "payload-type tag",
            needed: PAYLOAD_TYPE_QB2_SIZE,
            available: input.len(),
        })?;
        Self::parse_qb64(&encode_url_safe(head))
    }
}

impl FromStr for PayloadType {
    type Err = CesrError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::from_qb64(input)
    }
}

impl fmt::Display for PayloadType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

fn reject_trailing(context: &'static str, input_length: usize, consumed: usize) -> Result<(), CesrError> {
    match input_length.checked_sub(consumed) {
        Some(0) => Ok(()),
        Some(length) => Err(CesrError::TrailingMaterial { context, length }),
        None => Err(CesrError::LengthOverflow { context }),
    }
}

#[cfg(test)]
mod tests {
    use super::PayloadType;
    use crate::CesrError;

    #[test]
    fn every_type_round_trips() -> Result<(), CesrError> {
        for kind in PayloadType::ALL {
            assert_eq!(PayloadType::from_qb64(&kind.qb64())?, kind);
            assert_eq!(PayloadType::parse_qb2(&kind.qb2()?)?, kind);
            assert_eq!(PayloadType::parse_qb64_bytes(kind.qb64().as_bytes())?, kind);
        }
        Ok(())
    }

    #[test]
    fn unknown_tags_and_short_input_are_refused() {
        assert!(matches!(
            PayloadType::from_qb64("XABC"),
            Err(CesrError::InvalidPayloadType)
        ));
        assert!(matches!(
            PayloadType::from_qb64("YSCS"),
            Err(CesrError::InvalidPayloadType)
        ));
        assert!(matches!(
            PayloadType::from_qb64("XSC"),
            Err(CesrError::Truncated { .. })
        ));
        assert!(matches!(
            PayloadType::from_qb64("XSCSB"),
            Err(CesrError::TrailingMaterial { length: 1, .. })
        ));
        assert!(matches!(PayloadType::parse_qb64("XSCSBAAA"), Ok(PayloadType::Scs)));
    }
}
