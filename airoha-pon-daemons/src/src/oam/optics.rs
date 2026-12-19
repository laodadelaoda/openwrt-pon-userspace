// SPDX-License-Identifier: GPL-2.0-only

//! Read the raw frontend telemetry through the existing xpon Generic Netlink ABI.

use std::io;
use std::mem::size_of;
use std::ffi::c_void;
use std::os::raw::{c_int, c_long};

const AF_NETLINK: c_int = 16;
const SOCK_RAW: c_int = 3;
const SOCK_CLOEXEC: c_int = 0x80000;
const NETLINK_GENERIC: c_int = 16;
const SOL_SOCKET: c_int = 1;
const SO_RCVTIMEO: c_int = 20;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const XPON_CMD_GET_STATUS: u8 = 3;
const XPON_VERSION: u8 = 1;
const XPON_ATTR_IFINDEX: u16 = 1;
const XPON_ATTR_FRONTEND: u16 = 5;

const FRONTEND_ERROR: u16 = 1;
const FRONTEND_TX_GATE_ENABLED: u16 = 3;
const FRONTEND_TEMPERATURE_8472: u16 = 4;
const FRONTEND_VOLTAGE_8472: u16 = 5;
const FRONTEND_TX_BIAS_8472: u16 = 6;
const FRONTEND_TX_POWER_8472: u16 = 7;
const FRONTEND_RX_POWER_8472: u16 = 8;

#[repr(C)]
struct SockAddrNl {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

#[repr(C)]
struct TimeVal {
    tv_sec: c_long,
    tv_usec: c_long,
}

extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, address: *const c_void, length: u32) -> c_int;
    fn sendto(
        fd: c_int,
        buffer: *const c_void,
        length: usize,
        flags: c_int,
        address: *const c_void,
        address_length: u32,
    ) -> isize;
    fn recv(fd: c_int, buffer: *mut c_void, length: usize, flags: c_int) -> isize;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        option: c_int,
        value: *const c_void,
        length: u32,
    ) -> c_int;
    fn close(fd: c_int) -> c_int;
}

struct NetlinkSocket(c_int);

impl Drop for NetlinkSocket {
    fn drop(&mut self) {
        unsafe {
            close(self.0);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RawOptics {
    pub temperature: i16,
    pub voltage: u16,
    pub tx_bias: u16,
    pub tx_power: u16,
    pub rx_power: u16,
    pub tx_gate_enabled: bool,
}

impl NetlinkSocket {
    fn open() -> io::Result<Self> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = Self(fd);
        let local = SockAddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0,
            groups: 0,
        };
        let bound = unsafe {
            bind(
                socket.0,
                &local as *const _ as *const c_void,
                size_of::<SockAddrNl>() as u32,
            )
        };
        if bound < 0 {
            return Err(io::Error::last_os_error());
        }

        // Keep a failed/missing provider from stalling the synchronous OAM loop.
        let timeout = TimeVal {
            tv_sec: 0,
            tv_usec: 250_000,
        };
        let configured = unsafe {
            setsockopt(
                socket.0,
                SOL_SOCKET,
                SO_RCVTIMEO,
                &timeout as *const _ as *const c_void,
                size_of::<TimeVal>() as u32,
            )
        };
        if configured < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(socket)
    }

    fn request(
        &self,
        message_type: u16,
        command: u8,
        version: u8,
        attributes: &[(u16, &[u8])],
    ) -> io::Result<Vec<u8>> {
        let sequence = 1u32;
        let mut message = vec![0u8; 20];
        message[4..6].copy_from_slice(&message_type.to_ne_bytes());
        message[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
        message[8..12].copy_from_slice(&sequence.to_ne_bytes());
        message[16] = command;
        message[17] = version;
        for (kind, value) in attributes {
            append_attr(&mut message, *kind, value);
        }
        let message_len = message.len() as u32;
        message[..4].copy_from_slice(&message_len.to_ne_bytes());

        let kernel = SockAddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0,
            groups: 0,
        };
        let sent = unsafe {
            sendto(
                self.0,
                message.as_ptr() as *const c_void,
                message.len(),
                0,
                &kernel as *const _ as *const c_void,
                size_of::<SockAddrNl>() as u32,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut buffer = vec![0u8; 8192];
        loop {
            let received =
                unsafe { recv(self.0, buffer.as_mut_ptr() as *mut c_void, buffer.len(), 0) };
            if received < 0 {
                return Err(io::Error::last_os_error());
            }
            let received = received as usize;
            let mut offset = 0;
            while offset + 16 <= received {
                let length =
                    u32::from_ne_bytes(buffer[offset..offset + 4].try_into().unwrap()) as usize;
                let kind = u16::from_ne_bytes(buffer[offset + 4..offset + 6].try_into().unwrap());
                let reply_sequence =
                    u32::from_ne_bytes(buffer[offset + 8..offset + 12].try_into().unwrap());
                if length < 16 || offset + length > received {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid netlink message length",
                    ));
                }
                if reply_sequence == sequence {
                    if kind == NLMSG_ERROR {
                        if length < 20 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "truncated netlink error",
                            ));
                        }
                        let error = i32::from_ne_bytes(
                            buffer[offset + 16..offset + 20].try_into().unwrap(),
                        );
                        if error == 0 {
                            return Ok(Vec::new());
                        }
                        return Err(io::Error::from_raw_os_error(-error));
                    }
                    if length < 20 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated generic netlink reply",
                        ));
                    }
                    return Ok(buffer[offset + 20..offset + length].to_vec());
                }
                offset += align4(length);
            }
        }
    }

    fn family_id(&self) -> io::Result<u16> {
        let mut name = b"xpon\0".to_vec();
        let payload = self.request(
            GENL_ID_CTRL,
            CTRL_CMD_GETFAMILY,
            1,
            &[(CTRL_ATTR_FAMILY_NAME, &name)],
        )?;
        for (kind, value) in attributes(&payload)? {
            if kind == CTRL_ATTR_FAMILY_ID && value.len() == 2 {
                return Ok(u16::from_ne_bytes(value.try_into().unwrap()));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "generic netlink family xpon was not found",
        ))
    }
}

/*
 * SFF-8472 has no magic invalid sentinel in these five numeric fields.
 * Data_Not_Ready is a separate A2 byte-110 flag, which the current xpon
 * Netlink ABI does not export. Here we can reject provider read errors and a
 * closed TX gate (TX power is invalid while disabled), but must preserve zero
 * and every other 16-bit raw value rather than inventing sentinel rules.
 */
pub(super) fn read_raw_optics(ifindex: u32) -> io::Result<RawOptics> {
    let socket = NetlinkSocket::open()?;
    let family = socket.family_id()?;
    let payload = socket.request(
        family,
        XPON_CMD_GET_STATUS,
        XPON_VERSION,
        &[(XPON_ATTR_IFINDEX, &ifindex.to_ne_bytes())],
    )?;
    let frontend = attributes(&payload)?
        .into_iter()
        .find(|(kind, _)| *kind == XPON_ATTR_FRONTEND)
        .map(|(_, value)| value)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "xpon status has no frontend group")
        })?;
    decode_frontend(frontend)
}

fn decode_frontend(payload: &[u8]) -> io::Result<RawOptics> {
    let mut provider_error = None;
    let mut tx_gate_enabled = None;
    let mut temperature = None;
    let mut voltage = None;
    let mut tx_bias = None;
    let mut tx_power = None;
    let mut rx_power = None;

    for (kind, data) in attributes(payload)? {
        match kind {
            FRONTEND_ERROR if data.len() == 4 => {
                provider_error = Some(i32::from_ne_bytes(data.try_into().unwrap()));
            }
            FRONTEND_TX_GATE_ENABLED if data.len() == 1 && data[0] <= 1 => {
                tx_gate_enabled = Some(data[0] != 0);
            }
            FRONTEND_TEMPERATURE_8472 if data.len() == 4 => {
                let value = i32::from_ne_bytes(data.try_into().unwrap());
                temperature = Some(i16::try_from(value).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid raw optics temperature")
                })?);
            }
            FRONTEND_VOLTAGE_8472 if data.len() == 4 => {
                voltage = Some(u16::try_from(u32::from_ne_bytes(data.try_into().unwrap())).map_err(
                    |_| io::Error::new(io::ErrorKind::InvalidData, "invalid raw optics voltage"),
                )?);
            }
            FRONTEND_TX_BIAS_8472 if data.len() == 4 => {
                tx_bias = Some(u16::try_from(u32::from_ne_bytes(data.try_into().unwrap())).map_err(
                    |_| io::Error::new(io::ErrorKind::InvalidData, "invalid raw optics TX bias"),
                )?);
            }
            FRONTEND_TX_POWER_8472 if data.len() == 4 => {
                tx_power = Some(u16::try_from(u32::from_ne_bytes(data.try_into().unwrap())).map_err(
                    |_| io::Error::new(io::ErrorKind::InvalidData, "invalid raw optics TX power"),
                )?);
            }
            FRONTEND_RX_POWER_8472 if data.len() == 4 => {
                rx_power = Some(u16::try_from(u32::from_ne_bytes(data.try_into().unwrap())).map_err(
                    |_| io::Error::new(io::ErrorKind::InvalidData, "invalid raw optics RX power"),
                )?);
            }
            _ => {}
        }
    }

    let error = provider_error.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "xpon frontend error attribute is missing")
    })?;
    if error != 0 {
        return Err(io::Error::from_raw_os_error(if error < 0 { -error } else { error }));
    }

    Ok(RawOptics {
        temperature: temperature.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "raw optics temperature is missing")
        })?,
        voltage: voltage.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "raw optics voltage is missing")
        })?,
        tx_bias: tx_bias.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "raw optics TX bias is missing")
        })?,
        tx_power: tx_power.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "raw optics TX power is missing")
        })?,
        rx_power: rx_power.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "raw optics RX power is missing")
        })?,
        tx_gate_enabled: tx_gate_enabled.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "TX gate status is missing")
        })?,
    })
}

fn append_attr(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let length = 4 + value.len();
    message.extend_from_slice(&(length as u16).to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(value);
    message.resize(align4(message.len()), 0);
}

fn attributes(payload: &[u8]) -> io::Result<Vec<(u16, &[u8])>> {
    let mut result = Vec::new();
    let mut offset = 0;
    while offset < payload.len() {
        if payload.len() - offset < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink attribute",
            ));
        }
        let length = u16::from_ne_bytes([payload[offset], payload[offset + 1]]) as usize;
        let kind = u16::from_ne_bytes([payload[offset + 2], payload[offset + 3]]) & 0x3fff;
        if length < 4 || offset + length > payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid netlink attribute length",
            ));
        }
        result.push((kind, &payload[offset + 4..offset + length]));
        offset += align4(length);
    }
    Ok(result)
}

fn align4(length: usize) -> usize {
    (length + 3) & !3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontend_decoder_preserves_raw_sff8472_values() {
        let mut payload = Vec::new();
        append_attr(&mut payload, FRONTEND_ERROR, &0i32.to_ne_bytes());
        append_attr(&mut payload, FRONTEND_TX_GATE_ENABLED, &[1]);
        append_attr(&mut payload, FRONTEND_TEMPERATURE_8472, &(-128i32).to_ne_bytes());
        append_attr(&mut payload, FRONTEND_VOLTAGE_8472, &0x8081u32.to_ne_bytes());
        append_attr(&mut payload, FRONTEND_TX_BIAS_8472, &0x1234u32.to_ne_bytes());
        append_attr(&mut payload, FRONTEND_TX_POWER_8472, &0x5678u32.to_ne_bytes());
        append_attr(&mut payload, FRONTEND_RX_POWER_8472, &0x9abcu32.to_ne_bytes());

        let optics = decode_frontend(&payload).unwrap();

        assert_eq!(optics.temperature, -128);
        assert_eq!(optics.voltage, 0x8081);
        assert_eq!(optics.tx_bias, 0x1234);
        assert_eq!(optics.tx_power, 0x5678);
        assert_eq!(optics.rx_power, 0x9abc);
        assert!(optics.tx_gate_enabled);
    }

    #[test]
    fn frontend_decoder_rejects_provider_read_errors() {
        let mut payload = Vec::new();
        append_attr(&mut payload, FRONTEND_ERROR, &(-5i32).to_ne_bytes());

        assert!(decode_frontend(&payload).is_err());
    }
}
