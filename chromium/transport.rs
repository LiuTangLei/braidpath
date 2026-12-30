//! QUIC v1 parameters for the dedicated H3 endpoint. Quinn owns the windows,
//! stream limits, idle timeout and CIDs. Preserve its randomized encoding and
//! reserved parameter. Only handle options unavailable through TransportConfig.
use bytes::{Buf, BufMut, BytesMut};
use quinn_proto::{
    TransportError, TransportErrorCode, VarInt, coding::Codec,
    transport_parameters::TransportParameters,
};

const VERSION_INFORMATION: u64 = 0x11;
const MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
const MIN_ACK_DELAY: u64 = 0xff04de1b;

fn next<'a>(src: &mut &'a [u8]) -> Option<(u64, &'a [u8])> {
    let id = VarInt::decode(src).ok()?.into_inner();
    let n = usize::try_from(VarInt::decode(src).ok()?.into_inner()).ok()?;
    let value = src.get(..n)?;
    src.advance(n);
    Some((id, value))
}

pub(crate) fn client_parameters(params: &TransportParameters) -> Option<Vec<u8>> {
    let mut raw = BytesMut::with_capacity(128);
    params.write(&mut raw);
    encode(&raw)
}

fn encode(mut src: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len() + 14);
    while !src.is_empty() {
        let start = src;
        let (id, mut value) = next(&mut src)?;
        match id {
            // The client doesn't negotiate the ACK Frequency extension.
            MIN_ACK_DELAY => continue,
            // Quinn caps its advertised value at u16::MAX. Chrome uses 65536.
            // Both accept every frame fitting the actual 1472-byte UDP limit.
            MAX_DATAGRAM_FRAME_SIZE if VarInt::decode(&mut value).ok()?.into_inner() == 65535 => {
                out.extend_from_slice(&[MAX_DATAGRAM_FRAME_SIZE as u8, 4]);
                VarInt::from_u32(65536).encode(&mut out);
            }
            // Never send the same transport parameter twice.
            VERSION_INFORMATION => return None,
            _ => out.extend_from_slice(&start[..start.len() - src.len()]),
        }
    }
    // RFC 9368 §3. Only v1 is supported. Exercise version negotiation with
    // a fresh reserved version as described in RFC 9000 §15.
    out.extend_from_slice(&[VERSION_INFORMATION as u8, 12]);
    out.put_u32(1);
    out.put_u32(1);
    out.put_u32((rand::random::<u32>() & 0xf0f0f0f0) | 0x0a0a0a0a);
    Some(out)
}

// Quinn does not negotiate a different version for this endpoint. Absence
// of version information is legal. A conflicting chosen version is not.
pub(crate) fn check_version(mut src: &[u8]) -> Result<(), TransportError> {
    let invalid = TransportErrorCode::TRANSPORT_PARAMETER_ERROR;
    let mut seen = false;
    while !src.is_empty() {
        let (id, value) = next(&mut src).ok_or(invalid)?;
        if id != VERSION_INFORMATION {
            continue;
        }
        if seen
            || value.len() < 4
            || !value.len().is_multiple_of(4)
            || value.as_chunks::<4>().0.contains(&[0; 4])
        {
            return Err(invalid.into());
        }
        seen = true;
        if value[..4] != 1u32.to_be_bytes() {
            // Quinn 0.11 has no named constant for VERSION_NEGOTIATION_ERROR.
            let code = TransportErrorCode::decode(&mut &[0x11u8][..]).expect("one-byte error code");
            return Err(code.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_advertise_v1_and_supported_options() {
        let mut input = vec![15, 0, 32, 4, 0x80, 0, 0xff, 0xff];
        VarInt::from_u32(MIN_ACK_DELAY as u32).encode(&mut input);
        input.extend_from_slice(&[2, 0x43, 0xe8]);
        let params =
            TransportParameters::read(quinn_proto::Side::Server, &mut input.as_slice()).unwrap();
        let encoded = client_parameters(&params).unwrap();
        let mut src = &encoded[..];
        let mut found = 0;
        while !src.is_empty() {
            let (id, mut value) = next(&mut src).unwrap();
            match id {
                VERSION_INFORMATION => {
                    assert_eq!(value.len(), 12);
                    assert_eq!(value.get_u32(), 1);
                    assert_eq!(value.get_u32(), 1);
                    assert_eq!(value.get_u32() & 0x0f0f0f0f, 0x0a0a0a0a);
                    found += 1;
                }
                MAX_DATAGRAM_FRAME_SIZE => {
                    assert_eq!(VarInt::decode(&mut value).unwrap().into_inner(), 65536);
                    found += 1;
                }
                MIN_ACK_DELAY => panic!("ACK frequency is not negotiated"),
                _ => {}
            }
        }
        assert_eq!(found, 2);
    }

    #[test]
    fn reject_malformed_and_conflicting_peer_versions() {
        let v1 = [17, 4, 0, 0, 0, 1];
        assert!(check_version(&[]).is_ok());
        assert!(check_version(&v1).is_ok());
        for bad in [
            &[17, 4, 1][..],
            &[17, 0],
            &[17, 4, 0, 0, 0, 0],
            &[17, 5, 0, 0, 0, 1, 0],
            &[v1, v1].concat(),
        ] {
            assert_eq!(
                check_version(bad).unwrap_err().code,
                TransportErrorCode::TRANSPORT_PARAMETER_ERROR
            );
        }
        assert_eq!(
            u64::from(check_version(&[17, 4, 0, 0, 0, 2]).unwrap_err().code),
            0x11
        );
    }
}
