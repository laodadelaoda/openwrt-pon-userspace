// SPDX-License-Identifier: GPL-2.0-only

use super::config::{fixed_width_right, OamConfig};
use crate::wire::{Reader, Writer};

const INFO_TYPE_ORGANIZATION_SPECIFIC: u8 = 0xfe;

const OPCODE_GET_REQUEST: u8 = 0x01;
const OPCODE_GET_RESPONSE: u8 = 0x02;
const OPCODE_SET_REQUEST: u8 = 0x03;
const OPCODE_SET_RESPONSE: u8 = 0x04;
const OPCODE_AUTHENTICATION: u8 = 0x05;

const AUTH_REQUEST: u8 = 0x01;
const AUTH_RESPONSE: u8 = 0x02;
const AUTH_SUCCESS: u8 = 0x03;
const AUTH_FAILURE: u8 = 0x04;
const AUTH_TYPE_LOID_PASSWORD: u8 = 0x01;
const AUTH_TYPE_NAK: u8 = 0x02;

const OBJECT_BRANCH: u8 = 0x37;
const OBJECT_LEAF_PORT: u16 = 0x0001;
const OBJECT_LEAF_LLID: u16 = 0x0003;
const OBJECT_LEAF_PONIF: u16 = 0x0004;
const STANDARD_ATTRIBUTE: u8 = 0x07;
const STANDARD_ACTION: u8 = 0x09;
const EXTENDED_ATTRIBUTE: u8 = 0xc7;
const EXTENDED_ACTION: u8 = 0xc9;

const LEAF_ONU_SN: u16 = 0x0001;
const LEAF_OPTICAL_DIAG: u16 = 0x0005;
const LEAF_ONU_CAPABILITIES_3: u16 = 0x000c;
const LEAF_VLAN: u16 = 0x0021;

// Captured from Nokia XG-040G-MD: IPv6Supported=0, remaining fields=0x0001.
const ONU_CAPABILITIES_3: [u8; 3] = [0x00, 0x00, 0x01];

const RESULT_OK: u8 = 0x80;
const BAD_PARAMETERS: u8 = 0x86;
const NO_RESOURCE: u8 = 0x87;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DiscoveryState {
    PassiveWait,
    Offered,
    Operational,
}

#[derive(Clone, Copy, Debug)]
struct Object {
    branch: u8,
    leaf: u16,
    index: u32,
    encoded_len: usize,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub discovery_state: &'static str,
    pub selected_version: Option<u8>,
    pub authentication: &'static str,
    pub authentication_failure: Option<u8>,
    pub get_requests: u64,
    pub set_requests: u64,
    pub unsupported_requests: u64,
    pub vlan_object: Option<u32>,
    pub vlan_mode: Option<u8>,
    pub vlan_ids: Vec<u16>,
    pub multicast_vlan_map: Vec<(u16, u16)>,
    pub multicast_config_status: &'static str,
}

#[derive(Debug)]
pub struct OrgOutcome {
    pub response: Option<Vec<u8>>,
    pub events: Vec<String>,
}

struct VariableOutcome {
    response: Vec<u8>,
    events: Vec<String>,
}

pub struct CtcSession {
    state: DiscoveryState,
    selected_version: Option<u8>,
    authentication: &'static str,
    authentication_failure: Option<u8>,
    get_requests: u64,
    set_requests: u64,
    unsupported_requests: u64,
    vlan_object: Option<u32>,
    vlan_ids: Vec<u16>,
    vlan_mode: Option<u8>,
    multicast_vlan_map: Vec<(u16, u16)>,
    multicast_config_status: &'static str,
}

impl CtcSession {
    pub fn new() -> Self {
        Self {
            state: DiscoveryState::PassiveWait,
            selected_version: None,
            authentication: "not-requested",
            authentication_failure: None,
            get_requests: 0,
            set_requests: 0,
            unsupported_requests: 0,
            vlan_object: None,
            vlan_ids: Vec::new(),
            vlan_mode: None,
            multicast_vlan_map: Vec::new(),
            multicast_config_status: "not-configured",
        }
    }

    /// CTC discovery uses an organization-specific Information TLV whose length includes its header.
    pub fn handle_information_tlv(
        &mut self,
        tlv: &[u8],
        config: &OamConfig,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        if tlv.len() < 7 || tlv[0] != INFO_TYPE_ORGANIZATION_SPECIFIC {
            return Err("CTC information TLV is truncated");
        }
        let length = tlv[1] as usize;
        if length < 7 || length > tlv.len() || (length - 7) % 4 != 0 {
            return Err("CTC information TLV has an invalid length");
        }

        // Organization-specific Information TLVs are scoped by their OUI.
        // Ignore other vendors' extensions without disturbing CTC discovery.
        if tlv[2..5] != config.ctc_oui {
            return Ok(None);
        }
        // The standard defines ExtSupport values 0 and 1. Reserved values
        // are ignored rather than treated as a malformed CTC discovery frame.
        if tlv[5] > 1 {
            return Ok(None);
        }

        let has_version_list = length > 7;
        if has_version_list {
            // A version list is meaningful only when the sender advertises
            // extended OAM support. Version is an octet (0x00..=0xff), not
            // a field that must always be zero. Each list entry carries its
            // own OUI, which need not equal the outer TLV OUI.
            if tlv[5] == 0 {
                return Ok(None);
            }
            self.state = DiscoveryState::Offered;
            self.selected_version = None;
            let mut response = Writer::with_capacity(7 + config.ctc_versions.len() * 4);
            response.u8(INFO_TYPE_ORGANIZATION_SPECIFIC);
            response.u8((7 + config.ctc_versions.len() * 4) as u8);
            response.bytes(&config.ctc_oui);
            response.u8(1);
            response.u8(0);
            for version in &config.ctc_versions {
                response.bytes(&config.ctc_oui);
                response.u8(*version);
            }
            return Ok(Some(response.into_vec()));
        }

        if self.state == DiscoveryState::Offered
            && tlv[5] == 1
            && config.ctc_versions.contains(&tlv[6])
        {
            self.state = DiscoveryState::Operational;
            self.selected_version = Some(tlv[6]);
            return Ok(Some(vec![
                INFO_TYPE_ORGANIZATION_SPECIFIC,
                7,
                config.ctc_oui[0],
                config.ctc_oui[1],
                config.ctc_oui[2],
                1,
                tlv[6],
            ]));
        }

        if self.state == DiscoveryState::Operational && Some(tlv[6]) == self.selected_version {
            return Ok(Some(vec![
                INFO_TYPE_ORGANIZATION_SPECIFIC,
                7,
                config.ctc_oui[0],
                config.ctc_oui[1],
                config.ctc_oui[2],
                1,
                tlv[6],
            ]));
        }

        self.state = DiscoveryState::PassiveWait;
        self.selected_version = None;
        Ok(Some(vec![
            INFO_TYPE_ORGANIZATION_SPECIFIC,
            7,
            config.ctc_oui[0],
            config.ctc_oui[1],
            config.ctc_oui[2],
            0,
            tlv[6],
        ]))
    }

    pub fn handle_organization_pdu(
        &mut self,
        payload: &[u8],
        config: &OamConfig,
        source_mac: [u8; 6],
    ) -> Result<OrgOutcome, &'static str> {
        if payload.len() < 4 {
            return Err("CTC organization PDU is truncated");
        }
        if payload[..3] != config.ctc_oui {
            return Err("CTC organization PDU has an unexpected OUI");
        }
        if self.state != DiscoveryState::Operational {
            return Err("CTC organization PDU arrived before version negotiation");
        }

        match payload[3] {
            OPCODE_AUTHENTICATION => self.handle_authentication(&payload[4..], config),
            OPCODE_GET_REQUEST => {
                self.get_requests += 1;
                let outcome = self.handle_get(&payload[4..], config, source_mac)?;
                Ok(OrgOutcome {
                    response: Some(with_org_header(
                        config.ctc_oui,
                        OPCODE_GET_RESPONSE,
                        outcome.response,
                    )),
                    events: outcome.events,
                })
            }
            OPCODE_SET_REQUEST => {
                self.set_requests += 1;
                let outcome = self.handle_set(&payload[4..])?;
                Ok(OrgOutcome {
                    response: Some(with_org_header(
                        config.ctc_oui,
                        OPCODE_SET_RESPONSE,
                        outcome.response,
                    )),
                    events: outcome.events,
                })
            }
            opcode => {
                self.unsupported_requests += 1;
                Ok(OrgOutcome {
                    response: None,
                    events: vec![format!("CTC opcode=0x{opcode:02x} result=unsupported")],
                })
            }
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            discovery_state: match self.state {
                DiscoveryState::PassiveWait => "passive-wait",
                DiscoveryState::Offered => "version-offered",
                DiscoveryState::Operational => "operational",
            },
            selected_version: self.selected_version,
            authentication: self.authentication,
            authentication_failure: self.authentication_failure,
            get_requests: self.get_requests,
            set_requests: self.set_requests,
            unsupported_requests: self.unsupported_requests,
            vlan_object: self.vlan_object,
            vlan_mode: self.vlan_mode,
            vlan_ids: self.vlan_ids.clone(),
            multicast_vlan_map: self.multicast_vlan_map.clone(),
            multicast_config_status: self.multicast_config_status,
        }
    }

    fn handle_authentication(
        &mut self,
        data: &[u8],
        config: &OamConfig,
    ) -> Result<OrgOutcome, &'static str> {
        if data.len() < 3 {
            return Err("CTC authentication message is truncated");
        }
        let code = data[0];
        let length = u16::from_be_bytes([data[1], data[2]]) as usize;

        match code {
            // The legacy upstream format uses 0x0101 as a special request
            // length for LOID/password authentication, with an implicit type.
            // Keep the three-byte header bound; do not index a missing body.
            AUTH_REQUEST if length == 0x0101 => {
                self.authentication = "pending";
                self.authentication_failure = None;

                let mut response = Writer::new();
                response.u8(AUTH_RESPONSE);
                response.be16(0x0025);
                response.u8(AUTH_TYPE_LOID_PASSWORD);
                response.bytes(&fixed_width_right(&config.loid, 24));
                response.bytes(&fixed_width_right(&config.loid_password, 12));
                Ok(OrgOutcome {
                    response: Some(with_org_header(
                        config.ctc_oui,
                        OPCODE_AUTHENTICATION,
                        response.into_vec(),
                    )),
                    events: vec!["CTC authentication request type=1 (legacy length 0x0101)".to_owned()],
                })
            }
            AUTH_REQUEST if length == 1 && data.len() == 4 => {
                let auth_type = data[3];
                self.authentication = "pending";
                self.authentication_failure = None;

                let mut response = Writer::new();
                response.u8(AUTH_RESPONSE);
                if auth_type == AUTH_TYPE_LOID_PASSWORD {
                    response.be16(0x0025);
                    response.u8(AUTH_TYPE_LOID_PASSWORD);
                    // Both fixed-width credentials are NUL-padded on the left.
                    response.bytes(&fixed_width_right(&config.loid, 24));
                    response.bytes(&fixed_width_right(&config.loid_password, 12));
                } else {
                    response.be16(2);
                    response.u8(AUTH_TYPE_NAK);
                    response.u8(AUTH_TYPE_LOID_PASSWORD);
                }
                Ok(OrgOutcome {
                    response: Some(with_org_header(
                        config.ctc_oui,
                        OPCODE_AUTHENTICATION,
                        response.into_vec(),
                    )),
                    events: vec![format!("CTC authentication request type={auth_type}")],
                })
            }
            // Upstream accepted SUCCESS/FAILURE irrespective of the legacy
            // length encoding. Retain that wire compatibility while requiring
            // the complete fixed header before reading any optional reason byte.
            AUTH_SUCCESS => {
                self.authentication = "accepted";
                self.authentication_failure = None;
                Ok(OrgOutcome {
                    response: None,
                    events: vec!["CTC authentication accepted".to_owned()],
                })
            }
            AUTH_FAILURE => {
                let reason = data.get(3).copied();
                self.authentication = "rejected";
                self.authentication_failure = reason;
                let event = match reason {
                    Some(reason) => format!("CTC authentication rejected reason=0x{reason:02x}"),
                    None => "CTC authentication rejected".to_owned(),
                };
                Ok(OrgOutcome {
                    response: None,
                    events: vec![event],
                })
            }
            _ => Err("CTC authentication message has an invalid code, length, or value"),
        }
    }

    fn handle_get(
        &mut self,
        data: &[u8],
        config: &OamConfig,
        _source_mac: [u8; 6],
    ) -> Result<VariableOutcome, &'static str> {
        let mut offset = 0;
        let mut object = None;
        let mut object_written = false;
        let mut response = Writer::new();
        let mut events = Vec::new();

        while offset < data.len() {
            let branch = data[offset];
            if branch == 0 {
                if data[offset..].iter().any(|byte| *byte != 0) {
                    return Err("CTC padding contains non-zero data");
                }
                break;
            }
            if branch == OBJECT_BRANCH {
                let parsed = parse_object(&data[offset..])?;
                offset += parsed.encoded_len;
                object = Some(parsed);
                object_written = false;
                continue;
            }
            if !is_attribute_or_action(branch) || offset + 3 > data.len() {
                return Err("CTC GET request contains an invalid branch");
            }

            let leaf = u16::from_be_bytes([data[offset + 1], data[offset + 2]]);
            let (query_value, consumed) = if branch == EXTENDED_ATTRIBUTE
                && matches!(leaf, 0x0041 | 0x0044 | 0x0081)
            {
                let (value, consumed) = parse_variable_container(&data[offset..])?;
                (Some(value), consumed)
            } else {
                (None, 3)
            };
            let get_value = |current_object| match (branch, leaf, current_object, query_value) {
                // GB/T 37083-2018 B.2.4: AlarmAdminState GET is keyed by the
                // same six-byte AlarmID + AlarmConfig VariableContainer as SET.
                (EXTENDED_ATTRIBUTE, 0x0081, current_object, Some(value)) => {
                    if valid_alarm_admin_state(current_object, value) {
                        Err(NO_RESOURCE)
                    } else {
                        Err(BAD_PARAMETERS)
                    }
                }
                (EXTENDED_ATTRIBUTE, 0x0041, Some(port), Some(value))
                    if object_is_port(Some(port)) =>
                {
                    if value == [0x03] { Err(NO_RESOURCE) } else { Err(BAD_PARAMETERS) }
                }
                (EXTENDED_ATTRIBUTE, 0x0044, None, Some(value)) => {
                    if !valid_multicast_control_container(value, true) {
                        Err(BAD_PARAMETERS)
                    } else if !onu_ipv6_supported() && multicast_control_requires_ipv6(value) {
                        Err(BAD_PARAMETERS)
                    } else {
                        Err(NO_RESOURCE)
                    }
                }
                _ if query_value.is_some() => Err(BAD_PARAMETERS),
                _ => self.get_value(branch, leaf, current_object, config),
            };

            // A Port-set object (slot 1, all user ports) and the Extended Get
            // all-ports selector are requests over a collection, not a physical
            // Port instance. Return one independently scoped result per port.
            let expand_ports = object.is_some_and(|item|
                object_is_port_collection(item) || object_is_all_ports(item));
            if expand_ports {
                for port_number in 1..=config.ge_ports {
                    let port = Object {
                        branch: OBJECT_BRANCH,
                        leaf: OBJECT_LEAF_PORT,
                        index: 0x0100_0000 | u32::from(port_number),
                        encoded_len: 8,
                    };
                    let value = get_value(Some(port));
                    match value {
                        Ok(value) => {
                            events.push(format_variable_event(
                                "GET", Some(port), branch, leaf, value.len(), RESULT_OK, None,
                            ));
                            encode_object(&mut response, port);
                            encode_data_tlv(&mut response, branch, leaf, &value);
                        }
                        Err(code) => {
                            events.push(format_variable_event(
                                "GET", Some(port), branch, leaf, 0, code, None,
                            ));
                            encode_object(&mut response, port);
                            encode_result_tlv(&mut response, branch, leaf, code);
                        }
                    }
                }
            } else {
                let value = get_value(object);
                if object.is_some() && !object_written {
                    encode_object(&mut response, object.expect("object was checked"));
                    object_written = true;
                }
                match value {
                    Ok(value) => {
                        events.push(format_variable_event(
                            "GET", object, branch, leaf, value.len(), RESULT_OK, None,
                        ));
                        encode_data_tlv(&mut response, branch, leaf, &value);
                    }
                    Err(code) => {
                        events.push(format_variable_event(
                            "GET", object, branch, leaf, 0, code, None,
                        ));
                        // Keep the standardized 0x87 response while recording why DDMI is unavailable.
                        if branch == EXTENDED_ATTRIBUTE && leaf == LEAF_OPTICAL_DIAG {
                            if let Some(reason) = config.active_optical_diagnostics_unavailable_reason.as_deref() {
                                events.push(format!("CTC DDMI GET unavailable: {reason}"));
                            }
                        }
                        encode_result_tlv(&mut response, branch, leaf, code);
                    }
                }
            }
            offset += consumed;
        }
        response.u8(0);
        Ok(VariableOutcome {
            response: response.into_vec(),
            events,
        })
    }

    fn handle_set(&mut self, data: &[u8]) -> Result<VariableOutcome, &'static str> {
        let mut offset = 0;
        let mut object = None;
        let mut object_written = false;
        let mut response = Writer::new();
        let mut events = Vec::new();

        while offset < data.len() {
            let branch = data[offset];
            if branch == 0 {
                if data[offset..].iter().any(|byte| *byte != 0) {
                    return Err("CTC SET padding contains non-zero data");
                }
                break;
            }
            if branch == OBJECT_BRANCH {
                let parsed = parse_object(&data[offset..])?;
                offset += parsed.encoded_len;
                object = Some(parsed);
                object_written = false;
                continue;
            }
            if !is_attribute_or_action(branch) || offset + 3 > data.len() {
                return Err("CTC SET request contains an invalid branch");
            }

            let leaf = u16::from_be_bytes([data[offset + 1], data[offset + 2]]);
            let (first_value, first_consumed) = parse_variable_container(&data[offset..])?;
            let mut value = first_value.to_vec();
            let mut segment_lengths = vec![first_value.len()];
            offset += first_consumed;

            // Consecutive VariableContainers with the same Branch/Leaf form one
            // logical value. Preserve segment boundaries as well as bytes because
            // PerformanceMonitoringDataCurrent is defined as exactly 128/128/40.
            while offset + 3 <= data.len()
                && data[offset] == branch
                && u16::from_be_bytes([data[offset + 1], data[offset + 2]]) == leaf
            {
                let (segment, consumed) = parse_variable_container(&data[offset..])?;
                segment_lengths.push(segment.len());
                value.extend_from_slice(segment);
                offset += consumed;
            }

            let result = if branch == EXTENDED_ATTRIBUTE
                && leaf == 0x00b2
                && segment_lengths.as_slice() != &[128, 128, 40]
            {
                BAD_PARAMETERS
            } else {
                self.set_value(branch, leaf, object, &value)
            };
            events.push(format_variable_event(
                "SET",
                object,
                branch,
                leaf,
                value.len(),
                result,
                Some(&value),
            ));
            if object.is_some() && !object_written {
                encode_object(&mut response, object.expect("object was checked"));
                object_written = true;
            }
            encode_result_tlv(&mut response, branch, leaf, result);
        }
        response.u8(0);
        Ok(VariableOutcome {
            response: response.into_vec(),
            events,
        })
    }

    fn get_value(
        &self, branch: u8, leaf: u16, object: Option<Object>, config: &OamConfig,
    ) -> Result<Vec<u8>, u8> {
        match (branch, leaf) {
            (EXTENDED_ATTRIBUTE, LEAF_ONU_SN) if object.is_none() =>
                config.active_serial_number.map(|serial| serial.to_vec()).ok_or(NO_RESOURCE),
            (EXTENDED_ATTRIBUTE, LEAF_OPTICAL_DIAG) if object.is_none() =>
                config.active_optical_diagnostics.map(|value| value.to_vec()).ok_or(NO_RESOURCE),
            (EXTENDED_ATTRIBUTE, LEAF_ONU_CAPABILITIES_3) if object.is_none() =>
                Ok(ONU_CAPABILITIES_3.to_vec()),
            (EXTENDED_ATTRIBUTE, 0x0002) if object.is_none() =>
                Ok(config.software_version.clone()),
            (EXTENDED_ATTRIBUTE, 0x0003) if object.is_none() =>
                Ok(config.chipset_id.to_vec()),
            (EXTENDED_ATTRIBUTE, LEAF_VLAN) if object_is_port(object) => Err(NO_RESOURCE),
            (STANDARD_ATTRIBUTE, 0x0139 | 0x013a) if object.is_none() => Err(NO_RESOURCE),
            (EXTENDED_ATTRIBUTE, 0x0007) if object.is_none() => Err(NO_RESOURCE),
            (EXTENDED_ATTRIBUTE, 0x0004
                | 0x0043 | 0x0044 | 0x0046 | 0x0047) if object.is_none() => Err(NO_RESOURCE),
            (EXTENDED_ATTRIBUTE, 0x0017 | 0x0042 | 0x0045) if object_is_port(object) => Err(NO_RESOURCE),
            (EXTENDED_ATTRIBUTE, 0x0041) if object_is_port(object) => Err(NO_RESOURCE),
            (EXTENDED_ATTRIBUTE, 0x00b1 | 0x00b2 | 0x00b3)
                if object_is_port(object) || object_is_ponif(object) => Err(NO_RESOURCE),
            _ => Err(BAD_PARAMETERS),
        }
    }

    fn set_value(&mut self, branch: u8, leaf: u16, object: Option<Object>, value: &[u8]) -> u8 {
        match (branch, leaf) {
            (STANDARD_ATTRIBUTE, 0x013a) if object.is_none() => {
                if value.len() != 4 { return BAD_PARAMETERS; }
                let mode = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                if !(2..=3).contains(&mode) { return BAD_PARAMETERS; }
                NO_RESOURCE
            }
            // Profile A ONU MAC Aging Time is a global four-byte value; zero disables aging.
            // A valid request remains unavailable until an EPON MAC aging backend exists.
            (EXTENDED_ATTRIBUTE, 0x00a4) if object.is_none() => {
                if value.len() == 4 { NO_RESOURCE } else { BAD_PARAMETERS }
            }
            // GB/T 37083-2018 B.29/B.30: validate the VLAN mode-specific
            // VariableContainer before reporting backend availability. Transparent
            // mode is already the active default; other valid modes need a backend.
            (EXTENDED_ATTRIBUTE, LEAF_VLAN) if object_is_port(object) => {
                if !valid_vlan_configuration(value) {
                    BAD_PARAMETERS
                } else if value == [0x00] {
                    RESULT_OK
                } else {
                    NO_RESOURCE
                }
            },
            // GB/T 37083-2018 Table 10 defines PortLoopDetect on Port objects.
            // Its four-byte state is 0x00000001 (disabled) or 0x00000002 (enabled).
            (EXTENDED_ATTRIBUTE, 0x0017) if object_is_port(object) => {
                if valid_u32_enum(value, &[1, 2]) { NO_RESOURCE } else { BAD_PARAMETERS }
            },
            (EXTENDED_ATTRIBUTE, 0x0041) if object_is_port(object) => {
                if !valid_multicast_vlan_operation(value) { return BAD_PARAMETERS; }
                let action = value[0];
                let vlans = value[1..].chunks_exact(2)
                    .map(|entry| u16::from_be_bytes([entry[0], entry[1]]));
                match action {
                    0x00 => self.vlan_ids.retain(|vlan| !vlans.clone().any(|item| item == *vlan)),
                    0x01 => {
                        for vlan in vlans {
                            if !self.vlan_ids.contains(&vlan) { self.vlan_ids.push(vlan); }
                        }
                    }
                    0x02 => self.vlan_ids.clear(),
                    _ => return BAD_PARAMETERS,
                }
                self.vlan_object = object.map(|item| item.index);
                self.multicast_config_status = "pending-backend";
                NO_RESOURCE
            }
            (EXTENDED_ATTRIBUTE, 0x0044) if object.is_none() => {
                if !valid_multicast_control_container(value, false) {
                    BAD_PARAMETERS
                } else if !onu_ipv6_supported() && multicast_control_requires_ipv6(value) {
                    BAD_PARAMETERS
                } else {
                    NO_RESOURCE
                }
            }
            // GB/T 37083-2018 Table 10 defines MulticastTagOper on Port objects.
            (EXTENDED_ATTRIBUTE, 0x0042) if object_is_port(object) => {
                if !valid_multicast_tag_operation(value) { return BAD_PARAMETERS; }
                self.vlan_object = object.map(|item| item.index);
                self.vlan_mode = Some(value[0]);
                self.multicast_vlan_map.clear();
                if value[0] == 0x02 {
                    self.multicast_vlan_map.extend(value[2..].chunks_exact(4).map(|entry| (
                        u16::from_be_bytes([entry[0], entry[1]]),
                        u16::from_be_bytes([entry[2], entry[3]]),
                    )));
                }
                self.multicast_config_status = "pending-backend";
                NO_RESOURCE
            }
            // GB/T 37083-2018 Table 10 defines GroupNumMax on Port objects.
            // The one-byte field has no narrower enumerated range in the table.
            (EXTENDED_ATTRIBUTE, 0x0045) if object_is_port(object) => {
                if value.len() == 1 { NO_RESOURCE } else { BAD_PARAMETERS }
            }
            (EXTENDED_ATTRIBUTE, 0x0043) if object.is_none() => {
                if value.len() == 1 && value[0] <= 1 { NO_RESOURCE } else { BAD_PARAMETERS }
            }
            // aFastLeaveAdminState is a read-only ONU attribute (Table 10).
            (EXTENDED_ATTRIBUTE, 0x0047) if object.is_none() => BAD_PARAMETERS,
            (EXTENDED_ATTRIBUTE, 0x00b1)
                if object_is_port(object) || object_is_ponif(object) => {
                    if valid_performance_monitoring_status(value) { NO_RESOURCE } else { BAD_PARAMETERS }
                }
            // AlarmAdminState carries a six-byte AlarmID + AlarmConfig value.
            // Table 31 determines the object scope for each AlarmID: ONU alarms
            // use no instance TLV; PONIF and Ethernet-port alarms use their respective instances.
            (EXTENDED_ATTRIBUTE, 0x0081) => {
                if valid_alarm_admin_state(object, value) { NO_RESOURCE } else { BAD_PARAMETERS }
            }
            // GB/T 37083-2018 B.65: three consecutive VariableContainers
            // (128 + 128 + 40 bytes) form the 296-byte current-counter value.
            // A valid all-zero reset has no EPON counter-reset backend yet.
            (EXTENDED_ATTRIBUTE, 0x00b2)
                if object_is_port(object) || object_is_ponif(object) => {
                    if value.len() == 296 && value.iter().all(|byte| *byte == 0) {
                        NO_RESOURCE
                    } else {
                        BAD_PARAMETERS
                    }
                }
            // Historical counters (0x00b3) are GET-only.
            (EXTENDED_ATTRIBUTE, 0x00b3)
                if object_is_port(object) || object_is_ponif(object) => BAD_PARAMETERS,
            (EXTENDED_ACTION, 0x0001) if object.is_none() => NO_RESOURCE,
            (EXTENDED_ACTION, 0x0048) if object.is_none() => {
                if valid_u32_enum(value, &[1, 2]) { NO_RESOURCE } else { BAD_PARAMETERS }
            }
            _ => { self.unsupported_requests += 1; BAD_PARAMETERS }
        }
    }
}

fn with_org_header(oui: [u8; 3], opcode: u8, data: Vec<u8>) -> Vec<u8> {
    let mut payload = Writer::with_capacity(4 + data.len());
    payload.bytes(&oui);
    payload.u8(opcode);
    payload.bytes(&data);
    payload.into_vec()
}

fn valid_vlan_id(value: &[u8]) -> bool {
    if value.len() != 2 {
        return false;
    }
    let vlan = u16::from_be_bytes([value[0], value[1]]);
    (1..=4094).contains(&vlan)
}

fn valid_multicast_vlan_operation(value: &[u8]) -> bool {
    let Some(action) = value.first().copied() else {
        return false;
    };
    match action {
        // Delete or add one or more VLAN IDs.
        0x00 | 0x01 => {
            if value.len() < 3 || (value.len() - 1) % 2 != 0 {
                return false;
            }
            let count = (value.len() - 1) / 2;
            count <= 4 && value[1..].chunks_exact(2).all(valid_vlan_id)
        }
        // Clear all multicast VLANs on this port.
        0x02 => value.len() == 1,
        // Listing is a GET operation, not a SET operation.
        _ => false,
    }
}

fn valid_multicast_tag_operation(value: &[u8]) -> bool {
    let Some(tag_mode) = value.first().copied() else {
        return false;
    };
    match tag_mode {
        // Preserve the existing VLAN tag behavior or strip the tag.
        0x00 | 0x01 => value.len() == 1,
        // Explicit multicast VLAN to IPTV user VLAN mappings.
        0x02 => {
            if value.len() < 2 {
                return false;
            }
            let count = value[1] as usize;
            count <= 8
                && value.len() == 2 + count * 4
                && value[2..].chunks_exact(4).all(|entry| {
                    valid_vlan_id(&entry[..2]) && valid_vlan_id(&entry[2..])
                })
        }
        _ => false,
    }
}

fn valid_u32_enum(value: &[u8], allowed: &[u32]) -> bool {
    if value.len() != 4 {
        return false;
    }
    let raw = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
    allowed.contains(&raw)
}

fn valid_performance_monitoring_status(value: &[u8]) -> bool {
    if value.len() != 6 {
        return false;
    }
    let status = u16::from_be_bytes([value[0], value[1]]);
    // GB/T 37083-2018 B.64 defines the four-byte period and a 900-second
    // default, but does not specify a minimum or maximum period.
    matches!(status, 0x0001 | 0x0002)
}

fn valid_alarm_admin_state(object: Option<Object>, value: &[u8]) -> bool {
    if value.len() != 6 {
        return false;
    }
    let alarm_id = u16::from_be_bytes([value[0], value[1]]);
    let alarm_config = u32::from_be_bytes([value[2], value[3], value[4], value[5]]);
    if !matches!(alarm_config, 0x0000_0001 | 0x0000_0002) {
        return false;
    }

    match alarm_id {
        // GB/T 37083-2018 Table 31: ONU alarm IDs; 0x0008 is reserved.
        0x0001..=0x000d if alarm_id != 0x0008 => object.is_none(),
        // Table 31: PON interface alarm and performance threshold IDs.
        0x0101..=0x0134 => object_is_ponif(object),
        // Table 31: Ethernet UNI Port alarm IDs, 0x0301..=0x0327.
        0x0301..=0x0327 => object_is_port(object),
        _ => false,
    }
}

fn onu_ipv6_supported() -> bool {
    ONU_CAPABILITIES_3[0] == 0x01
}

fn multicast_control_requires_ipv6(value: &[u8]) -> bool {
    // ControlType 0x04/0x05 carry the IPv6/MLD forms; 0x00..0x03 are IPv4 forms.
    matches!(value.get(1), Some(0x04 | 0x05))
}

fn valid_multicast_control_container(value: &[u8], allow_query: bool) -> bool {
    if value.is_empty() {
        return false;
    }
    let action = value[0];
    if allow_query {
        if action != 0x03 {
            return false;
        }
    } else if action == 0x02 {
        return value.len() == 1;
    } else if action != 0x00 && action != 0x01 {
        return false;
    }
    if value.len() < 3 {
        return false;
    }
    let control_type = value[1];
    let count = value[2] as usize;
    let entry_size = match control_type {
        0x00 | 0x01 | 0x03 => 10,
        0x02 => 12,
        0x04 => 20,
        0x05 => 24,
        _ => return false,
    };
    if value.len() != 3 + count * entry_size {
        return false;
    }
    if action != 0x03 && count == 0 {
        return false;
    }

    value[3..].chunks_exact(entry_size).all(|entry| {
        match control_type {
            0x00 => entry[2..4] == [0, 0],
            0x01 | 0x04 => valid_vlan_id(&entry[2..4]),
            0x03 => valid_vlan_id(&entry[2..4]) && entry[4..6] == [0, 0],
            0x02 | 0x05 => true,
            _ => false,
        }
    })
}


fn valid_vlan_configuration(value: &[u8]) -> bool {
    let Some(mode) = value.first().copied() else {
        return false;
    };

    match mode {
        0x00 => value.len() == 1,
        0x01 => value.len() == 5,
        0x02 => value.len() >= 5 && (value.len() - 5) % 8 == 0,
        0x03 => {
            if value.len() < 7 {
                return false;
            }
            let table_count = u16::from_be_bytes([value[5], value[6]]) as usize;
            let mut offset = 7usize;
            for _ in 0..table_count {
                if offset + 2 > value.len() {
                    return false;
                }
                let aggregated_count =
                    u16::from_be_bytes([value[offset], value[offset + 1]]) as usize;
                offset += 2;
                let table_len = 4usize.saturating_add(aggregated_count.saturating_mul(4));
                let Some(end) = offset.checked_add(table_len) else {
                    return false;
                };
                if end > value.len() {
                    return false;
                }
                offset = end;
            }
            offset == value.len()
        }
        0x04 => value.len() >= 5 && (value.len() - 5) % 4 == 0,
        _ => false,
    }
}


fn parse_variable_container(data: &[u8]) -> Result<(&[u8], usize), &'static str> {
    if data.len() < 4 { return Err("CTC SET VariableContainer header is truncated"); }
    if !is_attribute_or_action(data[0]) { return Err("CTC SET VariableContainer has an invalid branch"); }
    let width = if data[3] == 0 { 128 } else { data[3] as usize };
    let end = 4usize.checked_add(width).ok_or("CTC SET VariableContainer length overflow")?;
    if data.len() < end { return Err("CTC SET VariableContainer value is truncated"); }
    Ok((&data[4..end], end))
}

fn valid_object_index(leaf: u16, index: u32) -> bool {
    match leaf {
        OBJECT_LEAF_PORT => {
            index == 0xffff_ffff
                || ((index >> 24) == 0x01
                    && (index & 0x00ff_0000) == 0
                    && matches!(index & 0xffff, 1..=255 | 0xffff))
        },
        OBJECT_LEAF_LLID => index <= 0x0000_ffff,
        OBJECT_LEAF_PONIF => index <= 1,
        _ => false,
    }
}

fn object_is_port(object: Option<Object>) -> bool {
    object.is_some_and(|object| object.leaf == OBJECT_LEAF_PORT
        && object.index != 0xffff_ffff
        && valid_object_index(object.leaf, object.index))
}

fn object_is_port_collection(object: Object) -> bool {
    object.leaf == OBJECT_LEAF_PORT && object.index == 0x0100_ffff
}

fn object_is_all_ports(object: Object) -> bool {
    object.leaf == OBJECT_LEAF_PORT && object.index == 0xffff_ffff
}

fn object_is_ponif(object: Option<Object>) -> bool {
    object.is_some_and(|object| object.leaf == OBJECT_LEAF_PONIF
        && valid_object_index(object.leaf, object.index))
}

fn parse_object(data: &[u8]) -> Result<Object, &'static str> {
    let mut reader = Reader::new(data);
    let branch = reader.u8().ok_or("CTC object TLV is truncated")?;
    let leaf = reader.be16().ok_or("CTC object TLV is truncated")?;
    let width = reader.u8().ok_or("CTC object TLV is truncated")?;
    if branch != OBJECT_BRANCH || width != 4 {
        return Err("CTC object TLV must use branch 0x37 and a four-byte index");
    }
    let index = reader.be32().ok_or("CTC object TLV is truncated")?;
    if !valid_object_index(leaf, index) {
        return Err("CTC object TLV has a reserved object type or invalid instance index");
    }
    Ok(Object { branch, leaf, index, encoded_len: reader.offset() })
}

fn encode_object(output: &mut Writer, object: Object) {
    output.u8(OBJECT_BRANCH);
    output.be16(object.leaf);
    output.u8(4);
    output.be32(object.index);
}

fn encode_data_tlv(output: &mut Writer, branch: u8, leaf: u16, value: &[u8]) {
    for chunk in value.chunks(128) {
        output.u8(branch);
        output.be16(leaf);
        output.u8(if chunk.len() == 128 {
            0
        } else {
            chunk.len() as u8
        });
        output.bytes(chunk);
    }
}

fn encode_result_tlv(output: &mut Writer, branch: u8, leaf: u16, result: u8) {
    output.u8(branch);
    output.be16(leaf);
    output.u8(result);
}

fn format_variable_event(
    operation: &str,
    object: Option<Object>,
    branch: u8,
    leaf: u16,
    value_length: usize,
    result: u8,
    value: Option<&[u8]>,
) -> String {
    /*
     * Branch, leaf, and object instance select the CTC node handler. The bounded
     * event ring retains Set payloads for node implementation and payload decoding.
     */
    let object = object
        .map(|object| {
            format!(
                "0x{:02x}:0x{:04x}:0x{:08x}",
                object.branch, object.leaf, object.index
            )
        })
        .unwrap_or_else(|| "global".to_owned());
    let value = value.map(hex_bytes).unwrap_or_default();

    format!(
        "CTC {operation} object={object} branch=0x{branch:02x} leaf=0x{leaf:04x} \
         length={value_length} result=0x{result:02x} value={value}"
    )
}

fn hex_bytes(value: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn is_attribute_or_action(branch: u8) -> bool {
    matches!(
        branch,
        STANDARD_ATTRIBUTE | STANDARD_ACTION | EXTENDED_ATTRIBUTE | EXTENDED_ACTION
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctc_version_negotiation_selects_a_locally_supported_advertised_version() {
        let mut session = CtcSession::new();
        let config = OamConfig::default();
        let offer = [
            INFO_TYPE_ORGANIZATION_SPECIFIC, 15,
            0x11, 0x11, 0x11, 1, 0,
            0x11, 0x11, 0x11, 0x21,
            0x11, 0x11, 0x11, 0x30,
        ];

        let response = session.handle_information_tlv(&offer, &config)
            .expect("valid CTC version offer")
            .expect("CTC response");
        assert_eq!(response[5], 1);
        assert_eq!(response[6], 0);
        assert_eq!(session.snapshot().discovery_state, "version-offered");

        let selection = [
            INFO_TYPE_ORGANIZATION_SPECIFIC, 7,
            0x11, 0x11, 0x11, 1, 0x30,
        ];
        session.handle_information_tlv(&selection, &config)
            .expect("valid CTC version selection");
        assert_eq!(session.snapshot().discovery_state, "operational");
        assert_eq!(session.snapshot().selected_version, Some(0x30));
    }

    #[test]
    fn ctc_version_list_accepts_full_version_octet_and_per_entry_oui() {
        let mut session = CtcSession::new();
        let config = OamConfig::default();

        // Version 0x30 is valid in the outer Version field. The advertised
        // list may contain entries for other OUIs; the ONU responds with its
        // own OUI/version list rather than rejecting the entire TLV.
        let offer = [
            INFO_TYPE_ORGANIZATION_SPECIFIC, 11,
            0x11, 0x11, 0x11, 1, 0x30,
            0x22, 0x22, 0x22, 0x30,
        ];
        let response = session.handle_information_tlv(&offer, &config)
            .expect("valid CTC version list")
            .expect("CTC discovery response");
        assert_eq!(response[5], 1);
        assert_eq!(response[6], 0);
        assert_eq!(session.snapshot().discovery_state, "version-offered");

        // Reserved ExtSupport values are ignored, not fatal to OAM processing.
        let reserved_support = [
            INFO_TYPE_ORGANIZATION_SPECIFIC, 7,
            0x11, 0x11, 0x11, 2, 0,
        ];
        assert!(session.handle_information_tlv(&reserved_support, &config)
            .expect("reserved ExtSupport is ignored").is_none());
    }

    #[test]
    fn captured_olt_version_frames_3_6_9_are_parsed_without_false_selection() {
        let config = OamConfig::default();
        let frames: &[&[u8]] = &[
            // Frame 3: Version 0x30; five OUI-Version entries; two pad bytes.
            &[0xfe, 0x1b, 0x11, 0x11, 0x11, 0x01, 0x30,
              0x11, 0x11, 0x11, 0x30, 0x11, 0x11, 0x11, 0x21,
              0x11, 0x11, 0x11, 0x20, 0x11, 0x11, 0x11, 0x13,
              0x11, 0x11, 0x11, 0x01, 0x00, 0x00],
            // Frame 6: Version 0x30; one OUI-Version entry; two pad bytes.
            &[0xfe, 0x0b, 0x11, 0x11, 0x11, 0x01, 0x30,
              0x11, 0x11, 0x11, 0x30, 0x00, 0x00],
            // Frame 9: Version 0x21; one OUI-Version entry; two pad bytes.
            &[0xfe, 0x0b, 0x11, 0x11, 0x11, 0x01, 0x21,
              0x11, 0x11, 0x11, 0x21, 0x00, 0x00],
        ];

        for (index, frame) in frames.iter().enumerate() {
            let mut session = CtcSession::new();
            let response = session.handle_information_tlv(frame, &config)
                .unwrap_or_else(|error| panic!("capture frame {}: {error}", [3, 6, 9][index]))
                .expect("OLT version-list advertisement must receive an ONU response");
            assert_eq!(response[0], INFO_TYPE_ORGANIZATION_SPECIFIC);
            assert_eq!(response[1] as usize, response.len());
            assert_eq!(response[5], 1);
            assert_eq!(response[6], 0);
            assert_eq!(session.snapshot().discovery_state, "version-offered");
            assert_eq!(session.snapshot().selected_version, None);
        }
    }

    #[test]
    fn ignores_foreign_oui_without_disturbing_ctc_discovery() {
        let mut session = CtcSession::new();
        let config = OamConfig::default();

        let ctc_offer = [
            INFO_TYPE_ORGANIZATION_SPECIFIC,
            11,
            0x11, 0x11, 0x11,
            1, 0,
            0x11, 0x11, 0x11, 0x30,
        ];
        assert!(session
            .handle_information_tlv(&ctc_offer, &config)
            .unwrap()
            .is_some());
        assert_eq!(session.snapshot().discovery_state, "version-offered");

        let foreign_selection = [
            INFO_TYPE_ORGANIZATION_SPECIFIC,
            7,
            0x22, 0x22, 0x22,
            1, 0x30,
        ];
        assert_eq!(
            session
                .handle_information_tlv(&foreign_selection, &config)
                .unwrap(),
            None
        );
        assert_eq!(session.snapshot().discovery_state, "version-offered");
        assert_eq!(session.snapshot().selected_version, None);
    }

    #[test]
    fn valid_vlan_set_is_not_acknowledged_without_a_data_path_backend() {
        let mut session = CtcSession::new();
        let request = [
            OBJECT_BRANCH, 0, 1, 4, 1, 0, 0, 1,
            EXTENDED_ATTRIBUTE, 0, 0x21, 5, 0x01, 0, 0, 0, 1, 0,
        ];
        let outcome = session.handle_set(&request).expect("well-formed VLAN SET");
        assert_eq!(outcome.events.len(), 1);
        assert!(outcome.events[0].contains("result=0x87"));
        assert_eq!(session.snapshot().vlan_object, None);
        assert_eq!(session.snapshot().vlan_mode, None);
        assert!(session.snapshot().vlan_ids.is_empty());
    }

    #[test]
    fn valid_multicast_vlan_and_tag_operations_are_retained_as_pending_intent() {
        let mut session = CtcSession::new();
        let port = Some(Object {
            branch: OBJECT_BRANCH,
            leaf: OBJECT_LEAF_PORT,
            index: 0x0100_0001,
            encoded_len: 8,
        });

        assert_eq!(
            session.set_value(EXTENDED_ATTRIBUTE, 0x0041, port, &[0x01, 0x00, 0x2f]),
            NO_RESOURCE
        );
        let snapshot = session.snapshot();
        assert_eq!(snapshot.vlan_object, Some(0x0100_0001));
        assert_eq!(snapshot.vlan_ids, vec![47]);
        assert_eq!(snapshot.multicast_config_status, "pending-backend");

        assert_eq!(
            session.set_value(
                EXTENDED_ATTRIBUTE,
                0x0042,
                port,
                &[0x02, 0x01, 0x00, 0x2f, 0x00, 0x2d],
            ),
            NO_RESOURCE
        );
        let snapshot = session.snapshot();
        assert_eq!(snapshot.vlan_mode, Some(0x02));
        assert_eq!(snapshot.multicast_vlan_map, vec![(47, 45)]);
        assert_eq!(snapshot.multicast_config_status, "pending-backend");

        assert_eq!(
            session.set_value(EXTENDED_ATTRIBUTE, 0x0041, port, &[0x00, 0x00, 0x2f]),
            NO_RESOURCE
        );
        assert!(session.snapshot().vlan_ids.is_empty());
    }

    #[test]
    fn action_container_length_does_not_shift_following_variable() {
        let mut session = CtcSession::new();
        let request = [EXTENDED_ACTION, 0, 1, 4, 0xde, 0xad, 0xbe, 0xef, OBJECT_BRANCH, 0, 1, 4, 1, 0, 0, 1, EXTENDED_ATTRIBUTE, 0, 0x21, 1, 0, 0];
        let outcome = session.handle_set(&request).expect("well-formed containers");
        assert_eq!(outcome.events.len(), 2);
        assert!(outcome.events[0].contains("branch=0xc9 leaf=0x0001"));
        assert!(outcome.events[0].contains("length=4 result=0x87"));
        assert!(outcome.events[1].contains("branch=0xc7 leaf=0x0021"));
    }

    #[test]
    fn multiple_object_instances_keep_independent_scope() {
        let mut session = CtcSession::new();
        let request = [
            OBJECT_BRANCH, 0, 1, 4, 1, 0, 0, 1, EXTENDED_ATTRIBUTE, 0, 0x21, 1, 0,
            OBJECT_BRANCH, 0, 4, 4, 0, 0, 0, 0, EXTENDED_ATTRIBUTE, 0, 0xb3, 1, 0, 0,
        ];
        let outcome = session.handle_set(&request).expect("two object instances");
        assert_eq!(outcome.events.len(), 2);
        assert!(outcome.events[0].contains("object=0x37:0x0001:0x01000001"));
        assert!(outcome.events[1].contains("object=0x37:0x0004:0x00000000"));
    }

    #[test]
    fn fec_ability_is_get_only_and_fec_mode_supports_get_set() {
        let mut session = CtcSession::new();
        assert_eq!(session.get_value(STANDARD_ATTRIBUTE, 0x0139, None, &OamConfig::default()), Err(NO_RESOURCE));
        assert_eq!(session.set_value(STANDARD_ATTRIBUTE, 0x0139, None, &[0,0,0,1]), BAD_PARAMETERS);
        assert_eq!(session.get_value(STANDARD_ATTRIBUTE, 0x013a, None, &OamConfig::default()), Err(NO_RESOURCE));
        assert_eq!(session.set_value(STANDARD_ATTRIBUTE, 0x013a, None, &[0,0,0,2]), NO_RESOURCE);
        assert_eq!(session.set_value(STANDARD_ATTRIBUTE, 0x013a, None, &[0,0,0,3]), NO_RESOURCE);
        assert_eq!(session.set_value(STANDARD_ATTRIBUTE, 0x013a, None, &[0,0,0,1]), BAD_PARAMETERS);
        assert_eq!(session.set_value(STANDARD_ATTRIBUTE, 0x013a, None, &[0,0,0,4]), BAD_PARAMETERS);
        assert_eq!(session.set_value(STANDARD_ATTRIBUTE, 0x013a, None, &[0,2]), BAD_PARAMETERS);
    }

    #[test]
    fn set_container_rejects_truncated_and_zero_means_128() {
        assert!(parse_variable_container(&[EXTENDED_ATTRIBUTE, 0, 1]).is_err());
        assert!(parse_variable_container(&[EXTENDED_ATTRIBUTE, 0, 1, 4, 1, 2, 3]).is_err());
        let mut v = vec![EXTENDED_ATTRIBUTE, 0, 1, 0]; v.extend_from_slice(&[0x5a;128]);
        assert_eq!(parse_variable_container(&v).unwrap().0.len(), 128);
    }

    #[test]
    fn object_index_encoding_accepts_only_defined_types_and_ranges() {
        let port = [OBJECT_BRANCH, 0, 1, 4, 1, 0, 0, 1];
        let llid = [OBJECT_BRANCH, 0, 3, 4, 0, 0, 0xff, 0xff];
        let ponif = [OBJECT_BRANCH, 0, 4, 4, 0, 0, 0, 1];
        assert_eq!(parse_object(&port).unwrap().index, 0x01000001);
        assert_eq!(parse_object(&llid).unwrap().index, 0xffff);
        assert_eq!(parse_object(&ponif).unwrap().index, 1);
        assert!(parse_object(&[0x36, 0, 1, 1, 1]).is_err());
        assert!(parse_object(&[OBJECT_BRANCH, 0, 1, 4, 0, 0, 0, 1]).is_err());
        assert!(parse_object(&[OBJECT_BRANCH, 0, 1, 4, 1, 1, 0, 1]).is_err());
        assert!(parse_object(&[OBJECT_BRANCH, 0, 4, 4, 0, 0, 0, 2]).is_err());
        assert!(parse_object(&[OBJECT_BRANCH, 0, 3, 4, 0, 1, 0, 0]).is_err());
    }

    #[test]
    fn consecutive_same_leaf_containers_are_one_segmented_variable_in_object_scope() {
        let mut session = CtcSession::new();
        let request = [
            OBJECT_BRANCH, 0, 1, 4, 1, 0, 0, 1,
            EXTENDED_ATTRIBUTE, 0, 0x21, 1, 0xaa,
            EXTENDED_ATTRIBUTE, 0, 0x21, 1, 0xbb,
            0,
        ];
        let outcome = session.handle_set(&request).expect("segmented variable in object scope");
        assert_eq!(outcome.events.len(), 1);
        assert!(outcome.events[0].contains("object=0x37:0x0001:0x01000001"));
        assert!(outcome.events[0].contains("length=2 result=0x86 value=aabb"));
        assert_eq!(
            outcome.response.iter().filter(|byte| **byte == OBJECT_BRANCH).count(),
            1
        );
    }

    #[test]
    fn alarm_admin_state_uses_table_31_ids_and_object_scopes() {
        let mut session = CtcSession::new();
        let onu_ids = [0x0001u16, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0009, 0x000a, 0x000b, 0x000c, 0x000d];
        for alarm_id in onu_ids {
            let mut value = alarm_id.to_be_bytes().to_vec();
            value.extend_from_slice(&2u32.to_be_bytes());
            assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0081, None, &value), NO_RESOURCE);
            let port = Object { branch: OBJECT_BRANCH, leaf: OBJECT_LEAF_PORT, index: 0x0100_ffff, encoded_len: 8 };
            assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0081, Some(port), &value), BAD_PARAMETERS);
        }

        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0081, None, &[0, 8, 0, 0, 0, 2]), BAD_PARAMETERS);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0081, None, &[0, 2, 0, 0, 0, 3]), BAD_PARAMETERS);

        let ponif = Object { branch: OBJECT_BRANCH, leaf: OBJECT_LEAF_PONIF, index: 0, encoded_len: 8 };
        for alarm_id in [0x0101u16, 0x0114, 0x0115, 0x0134] {
            let mut value = alarm_id.to_be_bytes().to_vec();
            value.extend_from_slice(&1u32.to_be_bytes());
            assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0081, Some(ponif), &value), NO_RESOURCE);
            assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0081, None, &value), BAD_PARAMETERS);
        }
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0081, Some(ponif), &[1, 0x35, 0, 0, 0, 1]), BAD_PARAMETERS);

        let port = Object { branch: OBJECT_BRANCH, leaf: OBJECT_LEAF_PORT, index: 0x0100_ffff, encoded_len: 8 };
        for alarm_id in [0x0301u16, 0x0302, 0x0304, 0x0307, 0x0308, 0x0309, 0x030a, 0x030b, 0x030c, 0x030d, 0x030e, 0x030f, 0x0310, 0x0311, 0x0312, 0x0313, 0x0314, 0x0315, 0x0316, 0x0317, 0x0318, 0x0319, 0x031a, 0x031b, 0x031c, 0x031d, 0x031e, 0x031f, 0x0320, 0x0321, 0x0322, 0x0323, 0x0324, 0x0325, 0x0326, 0x0327] {
            let mut value = alarm_id.to_be_bytes().to_vec();
            value.extend_from_slice(&2u32.to_be_bytes());
            assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0081, Some(port), &value), NO_RESOURCE);
            assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0081, None, &value), BAD_PARAMETERS);
        }
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0081, Some(port), &[0x03, 0x28, 0, 0, 0, 2]), BAD_PARAMETERS);
    }

    #[test]
    fn captured_alarm_admin_state_sets_return_no_resource_without_alarm_backend() {
        let mut session = CtcSession::new();

        // Exact CTC variable PDUs extracted from the OLT capture.
        // AlarmID and AlarmConfig are both big-endian; the VariableContainer
        // width is six bytes. A valid SET cannot be acknowledged until an
        // alarm-administration backend can apply the requested state.
        let requests: [(&[u8], &[u8], &str); 7] = [
            (
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06, 0x00, 0x02, 0, 0, 0, 2, 0],
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0],
                "ONU AlarmID 0x0002",
            ),
            (
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06, 0x00, 0x03, 0, 0, 0, 2, 0],
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0],
                "ONU AlarmID 0x0003",
            ),
            (
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06, 0x00, 0x04, 0, 0, 0, 2, 0],
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0],
                "ONU AlarmID 0x0004",
            ),
            (
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06, 0x00, 0x05, 0, 0, 0, 2, 0],
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0],
                "ONU AlarmID 0x0005",
            ),
            (
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06, 0x00, 0x07, 0, 0, 0, 2, 0],
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0],
                "ONU AlarmID 0x0007",
            ),
            (
                &[
                    OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                    0x01, 0x00, 0xff, 0xff,
                    EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06,
                    0x03, 0x02, 0, 0, 0, 2, 0,
                ],
                &[
                    OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                    0x01, 0x00, 0xff, 0xff,
                    EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0,
                ],
                "Port-set AlarmID 0x0302",
            ),
            (
                &[
                    OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                    0x01, 0x00, 0xff, 0xff,
                    EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06,
                    0x03, 0x04, 0, 0, 0, 2, 0,
                ],
                &[
                    OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                    0x01, 0x00, 0xff, 0xff,
                    EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0,
                ],
                "Port-set AlarmID 0x0304",
            ),
        ];

        for (request, expected, description) in requests {
            let outcome = session
                .handle_set(request)
                .unwrap_or_else(|error| panic!("{description}: {error}"));
            assert_eq!(outcome.response, expected, "{description}");
            assert!(outcome.events.iter().any(|event| event.contains("result=0x87")),
                "{description}: expected a valid-but-unavailable result");
        }
    }

    #[test]
    fn alarm_admin_state_get_uses_the_six_byte_keyed_variable_container() {
        let mut session = CtcSession::new();

        let requests: [(&[u8], &[u8], &str); 7] = [
            (
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06, 0x00, 0x02, 0, 0, 0, 2, 0],
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0],
                "ONU AlarmID 0x0002",
            ),
            (
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06, 0x00, 0x03, 0, 0, 0, 2, 0],
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0],
                "ONU AlarmID 0x0003",
            ),
            (
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06, 0x00, 0x04, 0, 0, 0, 2, 0],
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0],
                "ONU AlarmID 0x0004",
            ),
            (
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06, 0x00, 0x05, 0, 0, 0, 2, 0],
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0],
                "ONU AlarmID 0x0005",
            ),
            (
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06, 0x00, 0x07, 0, 0, 0, 2, 0],
                &[EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0],
                "ONU AlarmID 0x0007",
            ),
            (
                &[
                    OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                    0x01, 0x00, 0xff, 0xff,
                    EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06,
                    0x03, 0x02, 0, 0, 0, 2, 0,
                ],
                &[
                    OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                    0x01, 0x00, 0xff, 0xff,
                    EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0,
                ],
                "Port-set AlarmID 0x0302",
            ),
            (
                &[
                    OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                    0x01, 0x00, 0xff, 0xff,
                    EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06,
                    0x03, 0x04, 0, 0, 0, 2, 0,
                ],
                &[
                    OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                    0x01, 0x00, 0xff, 0xff,
                    EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE, 0,
                ],
                "Port-set AlarmID 0x0304",
            ),
        ];

        let config = OamConfig { ge_ports: 4, ..OamConfig::default() };
        for (request, expected, description) in requests {
            let outcome = session
                .handle_get(request, &config, [0; 6])
                .unwrap_or_else(|error| panic!("{description}: {error}"));
            let expected_response = if description.starts_with("Port-set") {
                let mut expanded = Vec::new();
                for port_number in 1..=4u32 {
                    expanded.extend_from_slice(&[
                        OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                        0x01, 0x00, 0x00, port_number as u8,
                        EXTENDED_ATTRIBUTE, 0x00, 0x81, NO_RESOURCE,
                    ]);
                }
                expanded.push(0);
                expanded
            } else {
                expected.to_vec()
            };
            assert_eq!(outcome.response, expected_response, "{description}");
            assert!(outcome.events.iter().any(|event| event.contains("result=0x87")),
                "{description}: expected a valid-but-unavailable result");
        }

        let malformed = [
            EXTENDED_ATTRIBUTE, 0x00, 0x81, 0x06, 0x00, 0x02, 0, 0, 0, 3, 0,
        ];
        let outcome = session
            .handle_get(&malformed, &OamConfig::default(), [0; 6])
            .expect("well-framed GET with invalid AlarmConfig");
        assert_eq!(
            outcome.response,
            [EXTENDED_ATTRIBUTE, 0x00, 0x81, BAD_PARAMETERS, 0]
        );
    }

    #[test]
    fn onu_mac_aging_time_accepts_the_captured_300_second_value() {
        let mut session = CtcSession::new();
        assert_eq!(
            session.set_value(EXTENDED_ATTRIBUTE, 0x00a4, None, &[0, 0, 1, 0x2c]),
            NO_RESOURCE
        );
        assert_eq!(
            session.set_value(EXTENDED_ATTRIBUTE, 0x00a4, None, &[0, 0, 0, 0]),
            NO_RESOURCE
        );
        assert_eq!(
            session.set_value(EXTENDED_ATTRIBUTE, 0x00a4, None, &[0, 1, 0x2c]),
            BAD_PARAMETERS
        );
        let port = Object {
            branch: OBJECT_BRANCH,
            leaf: OBJECT_LEAF_PORT,
            index: 0x0100_0001,
            encoded_len: 8,
        };
        assert_eq!(
            session.set_value(EXTENDED_ATTRIBUTE, 0x00a4, Some(port), &[0, 0, 1, 0x2c]),
            BAD_PARAMETERS
        );
    }

    #[test]
    fn performance_monitoring_objects_use_standard_scope_and_fail_closed_backend() {
        let session = CtcSession::new();
        let port = Object {
            branch: OBJECT_BRANCH,
            leaf: OBJECT_LEAF_PORT,
            index: 0x0100_0001,
            encoded_len: 8,
        };
        let ponif = Object {
            branch: OBJECT_BRANCH,
            leaf: OBJECT_LEAF_PONIF,
            index: 0,
            encoded_len: 8,
        };
        let llid = Object {
            branch: OBJECT_BRANCH,
            leaf: OBJECT_LEAF_LLID,
            index: 0,
            encoded_len: 8,
        };

        for leaf in [0x00b1, 0x00b2, 0x00b3] {
            assert_eq!(session.get_value(EXTENDED_ATTRIBUTE, leaf, Some(port), &OamConfig::default()), Err(NO_RESOURCE));
            assert_eq!(session.get_value(EXTENDED_ATTRIBUTE, leaf, Some(ponif), &OamConfig::default()), Err(NO_RESOURCE));
            assert_eq!(session.get_value(EXTENDED_ATTRIBUTE, leaf, Some(llid), &OamConfig::default()), Err(BAD_PARAMETERS));
        }

        let mut session = CtcSession::new();
        for object in [port, ponif] {
            assert_eq!(
                session.set_value(EXTENDED_ATTRIBUTE, 0x00b1, Some(object), &[0, 2, 0, 0, 3, 0x84]),
                NO_RESOURCE
            );
            assert_eq!(
                session.set_value(EXTENDED_ATTRIBUTE, 0x00b1, Some(object), &[0, 3, 0, 0, 3, 0x84]),
                BAD_PARAMETERS
            );
            assert_eq!(
                session.set_value(EXTENDED_ATTRIBUTE, 0x00b2, Some(object), &[0; 296]),
                NO_RESOURCE,
                "296-byte all-zero current-counter reset is valid but has no EPON backend"
            );
            for invalid_len in [0usize, 1, 39, 40, 127, 128, 129, 255, 256, 257, 295, 297] {
                assert_eq!(
                    session.set_value(EXTENDED_ATTRIBUTE, 0x00b2, Some(object), &vec![0; invalid_len]),
                    BAD_PARAMETERS,
                    "invalid current-counter reset length: {invalid_len}"
                );
            }
            let mut nonzero_reset = [0u8; 296];
            nonzero_reset[0] = 1;
            assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x00b2, Some(object), &nonzero_reset), BAD_PARAMETERS);
            nonzero_reset.fill(0);
            nonzero_reset[255] = 1;
            assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x00b2, Some(object), &nonzero_reset), BAD_PARAMETERS);
            nonzero_reset.fill(0);
            nonzero_reset[295] = 1;
            assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x00b2, Some(object), &nonzero_reset), BAD_PARAMETERS);
            assert_eq!(
                session.set_value(EXTENDED_ATTRIBUTE, 0x00b3, Some(object), &[]),
                BAD_PARAMETERS,
                "historical counters are GET-only"
            );
        }
    }

    #[test]
    fn performance_monitoring_reset_reassembles_b65_128_128_40_segments() {
        let mut session = CtcSession::new();
        let mut request = vec![
            OBJECT_BRANCH, 0, OBJECT_LEAF_PONIF as u8, 4, 0, 0, 0, 0,
            EXTENDED_ATTRIBUTE, 0, 0xb2, 0,
        ];
        request.extend_from_slice(&[0; 128]);
        request.extend_from_slice(&[EXTENDED_ATTRIBUTE, 0, 0xb2, 0]);
        request.extend_from_slice(&[0; 128]);
        request.extend_from_slice(&[EXTENDED_ATTRIBUTE, 0, 0xb2, 40]);
        request.extend_from_slice(&[0; 40]);
        request.push(0);

        let outcome = session.handle_set(&request).expect("three B.65 containers");
        assert_eq!(outcome.events.len(), 1);
        assert!(outcome.events[0].contains("length=296 result=0x87"));
        assert_eq!(
            outcome.response,
            [
                OBJECT_BRANCH, 0, OBJECT_LEAF_PONIF as u8, 4, 0, 0, 0, 0,
                EXTENDED_ATTRIBUTE, 0, 0xb2, NO_RESOURCE, 0,
            ]
        );
    }

    #[test]
    fn performance_monitoring_reset_rejects_incomplete_duplicate_truncated_and_nonzero_segments() {
        let make_request = |segments: &[(usize, Vec<u8>)]| {
            let mut request = vec![
                OBJECT_BRANCH, 0, OBJECT_LEAF_PONIF as u8, 4, 0, 0, 0, 0,
            ];
            for (declared_width, value) in segments {
                request.extend_from_slice(&[
                    EXTENDED_ATTRIBUTE, 0, 0xb2,
                    if *declared_width == 128 { 0 } else { *declared_width as u8 },
                ]);
                request.extend_from_slice(value);
            }
            request.push(0);
            request
        };
        let expected_bad_parameters = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PONIF as u8, 4, 0, 0, 0, 0,
            EXTENDED_ATTRIBUTE, 0, 0xb2, BAD_PARAMETERS, 0,
        ];

        let missing_final = make_request(&[
            (128, vec![0; 128]),
            (128, vec![0; 128]),
        ]);
        let missing_middle = make_request(&[
            (128, vec![0; 128]),
            (40, vec![0; 40]),
        ]);
        let duplicate_extra = make_request(&[
            (128, vec![0; 128]),
            (128, vec![0; 128]),
            (128, vec![0; 128]),
            (40, vec![0; 40]),
        ]);
        // The total length alone is insufficient: B.65 requires this exact
        // segmentation, not arbitrary chunks that happen to add up to 296.
        let wrong_boundaries = make_request(&[
            (100, vec![0; 100]),
            (100, vec![0; 100]),
            (96, vec![0; 96]),
        ]);

        let mut session = CtcSession::new();
        for (request, label) in [
            (missing_final, "missing 40-byte final segment"),
            (missing_middle, "missing one 128-byte segment"),
            (duplicate_extra, "extra duplicate 128-byte segment"),
            (wrong_boundaries, "296 bytes with non-standard segment boundaries"),
        ] {
            let outcome = session.handle_set(&request).expect(label);
            assert_eq!(outcome.response, expected_bad_parameters, "{label}");
            assert!(outcome.events[0].contains("result=0x86"), "{label}");
        }

        let truncated = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PONIF as u8, 4, 0, 0, 0, 0,
            EXTENDED_ATTRIBUTE, 0, 0xb2, 0,
        ];
        let mut truncated = truncated.to_vec();
        truncated.extend_from_slice(&[0; 128]);
        truncated.extend_from_slice(&[EXTENDED_ATTRIBUTE, 0, 0xb2, 40]);
        truncated.extend_from_slice(&[0; 39]);
        // Do not append the PDU terminator: it would become the 40th value byte.
        assert!(
            session.handle_set(&truncated).is_err(),
            "a 40-byte segment truncated to 39 bytes must fail framing"
        );

        for nonzero_offset in [0usize, 128, 256] {
            let mut segments = vec![
                (128, vec![0; 128]),
                (128, vec![0; 128]),
                (40, vec![0; 40]),
            ];
            match nonzero_offset {
                0 => segments[0].1[0] = 1,
                128 => segments[1].1[0] = 1,
                256 => segments[2].1[0] = 1,
                _ => unreachable!(),
            }
            let request = make_request(&segments);
            let outcome = session.handle_set(&request).expect("well-framed nonzero reset");
            assert_eq!(outcome.response, expected_bad_parameters,
                "nonzero byte in segment starting at {nonzero_offset}");
        }
    }

    #[test]
    fn performance_monitoring_status_validates_width_and_enum_without_inventing_period_bounds() {
        assert!(valid_performance_monitoring_status(&[0, 2, 0, 0, 3, 0x84]));
        assert!(valid_performance_monitoring_status(&[0, 1, 0, 0, 3, 0x84]));
        assert!(valid_performance_monitoring_status(&[0, 2, 0, 0, 3, 0x83]));
        assert!(valid_performance_monitoring_status(&[0, 2, 0, 0, 0, 0]));
        assert!(!valid_performance_monitoring_status(&[0, 3, 0, 0, 3, 0x84]));
        assert!(!valid_performance_monitoring_status(&[0, 2, 0, 0, 3]));
        assert!(!valid_performance_monitoring_status(&[0, 2, 0, 0, 3, 0x84, 0]));
    }

    #[test]
    fn performance_monitoring_responses_echo_object_and_encode_result_in_length() {
        let object_tlv = [OBJECT_BRANCH, 0, OBJECT_LEAF_PONIF as u8, 4, 0, 0, 0, 0];
        let get_request = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PONIF as u8, 4, 0, 0, 0, 0,
            EXTENDED_ATTRIBUTE, 0, 0xb1, 0,
        ];
        let set_request = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PONIF as u8, 4, 0, 0, 0, 0,
            EXTENDED_ATTRIBUTE, 0, 0xb1, 6, 0, 2, 0, 0, 3, 0x84, 0,
        ];
        let expected_response = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PONIF as u8, 4, 0, 0, 0, 0,
            EXTENDED_ATTRIBUTE, 0, 0xb1, NO_RESOURCE, 0,
        ];

        let mut session = CtcSession::new();
        let get = session.handle_get(&get_request, &OamConfig::default(), [0; 6]).unwrap();
        assert_eq!(get.response, expected_response);

        let set = session.handle_set(&set_request).unwrap();
        assert_eq!(set.response, expected_response);
        assert_eq!(object_tlv.len(), 8);
    }


    #[test]
    fn onu_capabilities_3_reports_captured_ipv6_support_and_gates_ipv6_multicast() {
        let mut session = CtcSession::new();
        let config = OamConfig::default();

        let capabilities = session
            .handle_get(
                &[EXTENDED_ATTRIBUTE, 0x00, LEAF_ONU_CAPABILITIES_3 as u8, 0],
                &config,
                [0; 6],
            )
            .expect("valid ONUCapabilities-3 GET");
        assert_eq!(
            capabilities.response,
            [EXTENDED_ATTRIBUTE, 0x00, LEAF_ONU_CAPABILITIES_3 as u8, 3, 0x00, 0x00, 0x01, 0],
        );

        let port = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 1,
        ];
        let wrong_scope = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 1,
            EXTENDED_ATTRIBUTE, 0, LEAF_ONU_CAPABILITIES_3 as u8, 0,
        ];
        let invalid_scope = session
            .handle_get(&wrong_scope, &config, [0; 6])
            .expect("well-formed GET with invalid object scope");
        assert_eq!(
            invalid_scope.response,
            [
                port.as_slice(),
                &[EXTENDED_ATTRIBUTE, 0, LEAF_ONU_CAPABILITIES_3 as u8, BAD_PARAMETERS],
                &[0],
            ].concat(),
        );

        // ControlType 0x00 is IPv4 and remains a valid request; backend is absent.
        let ipv4_get = [
            EXTENDED_ATTRIBUTE, 0, 0x44, 3, 0x03, 0x00, 0x00, 0,
        ];
        let ipv4 = session.handle_get(&ipv4_get, &config, [0; 6]).unwrap();
        assert_eq!(ipv4.response, [EXTENDED_ATTRIBUTE, 0, 0x44, NO_RESOURCE, 0]);

        // ControlType 0x04/0x05 are IPv6/MLD forms and are rejected by IPv6Supported=0.
        let ipv6_get = [
            EXTENDED_ATTRIBUTE, 0, 0x44, 3, 0x03, 0x04, 0x00, 0,
        ];
        let ipv6 = session.handle_get(&ipv6_get, &config, [0; 6]).unwrap();
        assert_eq!(ipv6.response, [EXTENDED_ATTRIBUTE, 0, 0x44, BAD_PARAMETERS, 0]);

        // The same capability check applies to SET, after validating the full container.
        let ipv4_set = [
            EXTENDED_ATTRIBUTE, 0, 0x44, 13,
            0x00, 0x00, 0x01,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0,
        ];
        let ipv4_set_result = session.handle_set(&ipv4_set).unwrap();
        assert_eq!(
            ipv4_set_result.response,
            [EXTENDED_ATTRIBUTE, 0, 0x44, NO_RESOURCE, 0],
        );

        let ipv6_set = [
            EXTENDED_ATTRIBUTE, 0, 0x44, 23,
            0x00, 0x04, 0x01,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0,
        ];
        let ipv6_set_result = session.handle_set(&ipv6_set).unwrap();
        assert_eq!(
            ipv6_set_result.response,
            [EXTENDED_ATTRIBUTE, 0, 0x44, BAD_PARAMETERS, 0],
        );
    }

    #[test]
    fn optical_diagnosis_get_returns_live_ten_byte_ddmi_in_ctc_response() {
        let mut session = CtcSession::new();
        let mut config = OamConfig::default();
        let expected = [0x1e, 0x91, 0x80, 0xab, 0x10, 0xca, 0x57, 0xfa, 0x00, 0x76];
        config.active_optical_diagnostics = Some(expected);

        // CTC c7/0005 is a global attribute: the GET carries no object instance.
        let result = session
            .handle_get(&[EXTENDED_ATTRIBUTE, 0x00, LEAF_OPTICAL_DIAG as u8, 0], &config, [0; 6])
            .expect("valid CTC optical-diagnostics GET");
        assert_eq!(
            result.response,
            [EXTENDED_ATTRIBUTE, 0x00, LEAF_OPTICAL_DIAG as u8, 10,
             0x1e, 0x91, 0x80, 0xab, 0x10, 0xca, 0x57, 0xfa, 0x00, 0x76, 0]
        );

        config.active_optical_diagnostics = None;
        config.active_optical_diagnostics_unavailable_reason =
            Some("frontend calibration is not ready".to_owned());
        let unavailable = session
            .handle_get(&[EXTENDED_ATTRIBUTE, 0x00, LEAF_OPTICAL_DIAG as u8, 0], &config, [0; 6])
            .expect("well-formed GET without valid frontend telemetry");
        assert!(unavailable.events[0].contains("result=0x87"));
        assert!(unavailable.events[1].contains("frontend calibration is not ready"));

        let wrong_object = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PONIF as u8, 4, 0, 0, 0, 0,
            EXTENDED_ATTRIBUTE, 0x00, LEAF_OPTICAL_DIAG as u8, 0,
        ];
        let invalid = session
            .handle_get(&wrong_object, &config, [0; 6])
            .expect("well-formed GET with unsupported object scope");
        assert!(invalid.events[0].contains("result=0x86"));
    }

    #[test]
    fn onu_serial_get_uses_only_the_active_kernel_identity() {
        let session = CtcSession::new();
        let mut config = OamConfig::default();
        config.active_serial_number = Some(*b"OWRT1234");
        assert_eq!(
            session.get_value(EXTENDED_ATTRIBUTE, LEAF_ONU_SN, None, &config).unwrap(),
            b"OWRT1234"
        );

        config.active_serial_number = None;
        assert_eq!(
            session.get_value(EXTENDED_ATTRIBUTE, LEAF_ONU_SN, None, &config),
            Err(NO_RESOURCE)
        );
    }

    #[test]
    fn authentication_preserves_standard_and_legacy_upstream_wire_forms() {
        let mut session = CtcSession::new();
        let mut config = OamConfig::default();
        config.loid = b"ABC".to_vec();
        config.loid_password = b"PW".to_vec();

        // Standard one-byte request form.
        let result = session.handle_authentication(
            &[AUTH_REQUEST, 0, 1, AUTH_TYPE_LOID_PASSWORD],
            &config,
        ).expect("standard LOID/password request");
        let response = result.response.expect("authentication response");
        assert_eq!(&response[4..8], &[AUTH_RESPONSE, 0, 0x25, AUTH_TYPE_LOID_PASSWORD]);
        assert_eq!(&response[8..29], &[0; 21]);
        assert_eq!(&response[29..32], b"ABC");
        assert_eq!(&response[32..42], &[0; 10]);
        assert_eq!(&response[42..44], b"PW");

        // Legacy upstream form: 0x0101 implies LOID/password type.
        let legacy = session.handle_authentication(&[AUTH_REQUEST, 0x01, 0x01], &config)
            .expect("legacy 0x0101 request without an out-of-bounds read");
        assert_eq!(&legacy.response.unwrap()[4..8], &[AUTH_RESPONSE, 0, 0x25, AUTH_TYPE_LOID_PASSWORD]);

        // SUCCESS/FAILURE retain upstream acceptance semantics, while absent
        // optional failure data is handled without indexing beyond the slice.
        assert_eq!(session.handle_authentication(&[AUTH_SUCCESS, 0, 1, 0], &config)
            .unwrap().response, None);
        assert_eq!(session.snapshot().authentication, "accepted");
        assert_eq!(session.handle_authentication(&[AUTH_FAILURE, 0, 0], &config)
            .unwrap().response, None);
        assert_eq!(session.snapshot().authentication, "rejected");
        assert_eq!(session.snapshot().authentication_failure, None);
        assert_eq!(session.handle_authentication(&[AUTH_FAILURE, 0, 1, 4], &config)
            .unwrap().response, None);
        assert_eq!(session.snapshot().authentication_failure, Some(4));

        assert!(session.handle_authentication(&[AUTH_REQUEST, 0, 1], &config).is_err());
        assert!(session.handle_authentication(&[AUTH_REQUEST, 0, 2, AUTH_TYPE_LOID_PASSWORD], &config).is_err());
        assert!(session.handle_authentication(&[AUTH_REQUEST, 1], &config).is_err());
    }

    #[test]
    fn multicast_vlan_operations_validate_action_and_vlan_list() {
        assert!(valid_multicast_vlan_operation(&[0x00, 0, 45]));
        assert!(valid_multicast_vlan_operation(&[0x01, 0, 47, 0, 48]));
        assert!(valid_multicast_vlan_operation(&[0x02]));
        assert!(!valid_multicast_vlan_operation(&[]));
        assert!(!valid_multicast_vlan_operation(&[0x00]));
        assert!(!valid_multicast_vlan_operation(&[0x01, 0, 0]));
        assert!(!valid_multicast_vlan_operation(&[0x03]));
        assert!(!valid_multicast_vlan_operation(&[0x01, 0x0f, 0xff]));
        assert!(!valid_multicast_vlan_operation(&[0x01, 0, 45, 0, 46, 0, 47, 0, 48, 0, 49]));
    }

    #[test]
    fn fast_leave_attributes_and_action_validate_standard_enums() {
        assert!(valid_u32_enum(&[0, 0, 0, 1], &[1, 2]));
        assert!(valid_u32_enum(&[0, 0, 0, 2], &[1, 2]));
        assert!(!valid_u32_enum(&[0, 0, 0, 3], &[1, 2]));
        assert!(!valid_u32_enum(&[0, 2], &[1, 2]));

        let mut session = CtcSession::new();
        // aFastLeaveAbility is an ONU capability queried by GET, not a SET attribute.
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0046, None, &[0, 0, 0, 1, 0, 0, 0, 0]), BAD_PARAMETERS);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0046, None, &[0, 0, 0, 1]), BAD_PARAMETERS);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0047, None, &[0, 0, 0, 2]), BAD_PARAMETERS);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0047, None, &[0, 0, 0, 3]), BAD_PARAMETERS);
        assert_eq!(session.set_value(EXTENDED_ACTION, 0x0048, None, &[0, 0, 0, 2]), NO_RESOURCE);
        assert_eq!(session.set_value(EXTENDED_ACTION, 0x0048, None, &[0, 0, 0, 3]), BAD_PARAMETERS);
    }

    #[test]
    fn fast_leave_ability_get_is_global_and_unavailable_without_real_sequence() {
        let mut session = CtcSession::new();
        let config = OamConfig::default();

        // B.1.37 defines a global ONU SEQUENCE value (4 + 4*X bytes).
        // The captured GET has no object and no query value. Do not copy the
        // legacy ONU's observed 0x86; this valid GET lacks a real capability
        // source in the current PonWrt stack, so report 0x87.
        let result = session
            .handle_get(
                &[EXTENDED_ATTRIBUTE, 0x00, 0x46, 0x00],
                &config,
                [0; 6],
            )
            .expect("valid global FastLeaveAbility GET");
        assert_eq!(
            result.response,
            [EXTENDED_ATTRIBUTE, 0x00, 0x46, NO_RESOURCE, 0],
        );
        assert!(result.events[0].contains("leaf=0x0046 length=0 result=0x87"));

        // FastLeaveAbility has ONU scope; attaching a Port object is invalid.
        let wrong_scope = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 1,
            EXTENDED_ATTRIBUTE, 0, 0x46, 0, 0,
        ];
        let invalid = session
            .handle_get(&wrong_scope, &config, [0; 6])
            .expect("well-framed GET with invalid FastLeaveAbility scope");
        assert_eq!(
            invalid.response,
            [
                OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 1,
                EXTENDED_ATTRIBUTE, 0, 0x46, BAD_PARAMETERS, 0,
            ],
        );
    }

    #[test]
    fn multicast_vlan_list_get_is_port_scoped_and_validates_action() {
        let mut session = CtcSession::new();
        let config = OamConfig::default();
        let port = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 1,
        ];

        // B.1.32: Action 0x03 lists this Port's multicast VLANs.
        // No captured OLT GET is known; this locks the standard parser path
        // without treating the request as observed deployment traffic.
        let request = [
            port.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0x41, 1, 0x03, 0],
        ].concat();
        let result = session
            .handle_get(&request, &config, [0; 6])
            .expect("valid Port-scoped multicast VLAN list GET");
        assert_eq!(
            result.response,
            [
                port.as_slice(),
                &[EXTENDED_ATTRIBUTE, 0, 0x41, NO_RESOURCE, 0],
            ].concat(),
        );

        let invalid_action = [
            port.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0x41, 1, 0x01, 0],
        ].concat();
        let invalid = session
            .handle_get(&invalid_action, &config, [0; 6])
            .expect("well-framed GET with non-list action");
        assert_eq!(
            invalid.response,
            [
                port.as_slice(),
                &[EXTENDED_ATTRIBUTE, 0, 0x41, BAD_PARAMETERS, 0],
            ].concat(),
        );

        let wrong_scope = [EXTENDED_ATTRIBUTE, 0, 0x41, 1, 0x03, 0];
        let invalid = session
            .handle_get(&wrong_scope, &config, [0; 6])
            .expect("well-framed GET without required Port object");
        assert_eq!(
            invalid.response,
            [EXTENDED_ATTRIBUTE, 0, 0x41, BAD_PARAMETERS, 0],
        );
    }

    #[test]
    fn multicast_control_get_query_consumes_its_variable_container() {
        let mut session = CtcSession::new();
        let config = OamConfig::default();
        let get_control = [EXTENDED_ATTRIBUTE, 0, 0x44, 3, 0x03, 0x01, 0x00, 0];
        let result = session.handle_get(&get_control, &config, [0; 6])
            .expect("valid multicast-control GET query");
        assert_eq!(result.events.len(), 1);
        assert!(result.events[0].contains("leaf=0x0044 length=0 result=0x87"));

        let invalid_action = [EXTENDED_ATTRIBUTE, 0, 0x44, 1, 0x02, 0];
        let result = session.handle_get(&invalid_action, &config, [0; 6])
            .expect("well-formed container with invalid GET action");
        assert!(result.events[0].contains("result=0x86"));
    }

    #[test]
    fn multicast_control_set_actions_are_validated_before_backend_check() {
        let mut session = CtcSession::new();
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0044, None, &[0x02]), NO_RESOURCE);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0044, None, &[0x03, 0x01, 0]), BAD_PARAMETERS);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0044, None, &[0x01, 0x01, 0]), BAD_PARAMETERS);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0044, None, &[0x01, 0x06, 1]), BAD_PARAMETERS);
    }

    #[test]
    fn multicast_control_validates_action_type_count_and_entry_layout() {
        let mac_entry = [0, 1, 0, 47, 0x01, 0x00, 0x5e, 0, 0, 1];
        let mut add = vec![0x01, 0x01, 0x01];
        add.extend_from_slice(&mac_entry);
        assert!(valid_multicast_control_container(&add, false));
        assert!(!valid_multicast_control_container(&add, true));

        assert!(valid_multicast_control_container(&[0x02], false));
        assert!(!valid_multicast_control_container(&[0x02, 0], false));
        assert!(!valid_multicast_control_container(&[0x01, 0x01, 0], false));
        assert!(!valid_multicast_control_container(&[0x01, 0x06, 1], false));

        let mut query = vec![0x03, 0x01, 0x00];
        assert!(valid_multicast_control_container(&query, true));
        assert!(!valid_multicast_control_container(&query, false));
        query[0] = 0x00;
        assert!(!valid_multicast_control_container(&query, false));
    }

    #[test]
    fn multicast_tag_operation_validates_fixed_and_mapping_formats() {
        assert!(valid_multicast_tag_operation(&[0x00]));
        assert!(valid_multicast_tag_operation(&[0x01]));
        assert!(valid_multicast_tag_operation(&[0x02, 1, 0, 47, 0, 45]));
        assert!(valid_multicast_tag_operation(&[0x02, 0]));
        assert!(!valid_multicast_tag_operation(&[]));
        assert!(!valid_multicast_tag_operation(&[0x00, 1]));
        assert!(!valid_multicast_tag_operation(&[0x02, 1, 0, 47]));
        assert!(!valid_multicast_tag_operation(&[0x02, 1, 0x0f, 0xff, 0, 45]));
        assert!(!valid_multicast_tag_operation(&[0x02, 9]));
    }

    #[test]
    fn password_is_left_padded_and_multicast_vlan_attribute_is_recognized() {
        let mut session = CtcSession::new();
        let mut config = OamConfig::default();
        config.loid = b"ABC".to_vec();
        config.loid_password = b"PW".to_vec();

        let result = session.handle_authentication(
            &[AUTH_REQUEST, 0, 1, AUTH_TYPE_LOID_PASSWORD],
            &config,
        ).expect("valid authentication request");
        let response = result.response.unwrap();
        assert_eq!(&response[8..29], &[0; 21]);
        assert_eq!(&response[29..32], b"ABC");
        assert_eq!(&response[32..42], &[0; 10]);
        assert_eq!(&response[42..44], b"PW");

        assert_eq!(
            session.set_value(
                EXTENDED_ATTRIBUTE,
                0x0041,
                Some(Object { branch: OBJECT_BRANCH, leaf: OBJECT_LEAF_PORT, index: 0x01000001, encoded_len: 8 }),
                &[0x01, 0, 47],
            ),
            NO_RESOURCE
        );
    }

    #[test]
    fn consecutive_same_leaf_set_segments_are_reassembled() {
        let mut session = CtcSession::new();
        let request = [
            EXTENDED_ATTRIBUTE, 0, 0x22, 2, 0xaa, 0xbb,
            EXTENDED_ATTRIBUTE, 0, 0x22, 3, 0xcc, 0xdd, 0xee,
            0,
        ];

        let outcome = session.handle_set(&request).expect("two segments of one variable");
        assert_eq!(outcome.events.len(), 1);
        assert!(outcome.events[0].contains("length=5 result=0x86 value=aabbccddee"));
    }

    #[test]
    fn port_collection_and_extended_all_ports_get_expand_to_individual_instances() {
        let mut session = CtcSession::new();
        let config = OamConfig { ge_ports: 4, ..OamConfig::default() };

        for index in [0x0100_ffffu32, 0xffff_ffffu32] {
            let request = [
                OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                (index >> 24) as u8, (index >> 16) as u8,
                (index >> 8) as u8, index as u8,
                EXTENDED_ATTRIBUTE, 0x00, 0x17, 0x00,
                0x00,
            ];
            let mut expected = Vec::new();
            for port_number in 1..=4u32 {
                expected.extend_from_slice(&[
                    OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                    0x01, 0x00, 0x00, port_number as u8,
                    EXTENDED_ATTRIBUTE, 0x00, 0x17, NO_RESOURCE,
                ]);
            }
            expected.push(0);

            let outcome = session
                .handle_get(&request, &config, [0; 6])
                .expect("valid Port collection GET");
            assert_eq!(outcome.response, expected, "selector {index:#010x}");
            assert_eq!(outcome.events.len(), 4);
            for (position, event) in outcome.events.iter().enumerate() {
                assert!(event.contains(&format!("object=0x37:0x0001:0x010000{:02x}", position + 1)));
                assert!(event.contains("result=0x87"));
            }
        }

        // 0xffffffff is an Extended Get selector only; it is not a SET object.
        let invalid_set = [
            OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
            0xff, 0xff, 0xff, 0xff,
            EXTENDED_ATTRIBUTE, 0x00, 0x17, 0x04, 0, 0, 0, 2, 0,
        ];
        let set = session.handle_set(&invalid_set).expect("well-framed all-ports SET");
        assert_eq!(
            set.response,
            [
                OBJECT_BRANCH, 0x00, OBJECT_LEAF_PORT as u8, 0x04,
                0xff, 0xff, 0xff, 0xff,
                EXTENDED_ATTRIBUTE, 0x00, 0x17, BAD_PARAMETERS, 0,
            ]
        );
    }

    #[test]
    fn port_scoped_attributes_get_requires_and_echoes_each_port_instance() {
        let mut session = CtcSession::new();
        let port = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 1,
        ];
        for leaf in [0x0017u16, 0x0042, 0x0045] {
            let request = [
                port.as_slice(),
                &[EXTENDED_ATTRIBUTE, (leaf >> 8) as u8, leaf as u8],
                &[0],
            ].concat();
            let expected = [
                port.as_slice(),
                &[EXTENDED_ATTRIBUTE, (leaf >> 8) as u8, leaf as u8, NO_RESOURCE],
                &[0],
            ].concat();
            let response = session.handle_get(&request, &OamConfig::default(), [0; 6]).unwrap();
            assert_eq!(response.response, expected, "Port-scoped GET leaf {leaf:#06x}");
            let global_request = [EXTENDED_ATTRIBUTE, (leaf >> 8) as u8, leaf as u8, 0];
            let global = session.handle_get(&global_request, &OamConfig::default(), [0; 6]).unwrap();
            assert_eq!(global.response, [EXTENDED_ATTRIBUTE, (leaf >> 8) as u8, leaf as u8, BAD_PARAMETERS, 0],
                "ONU/global GET must be rejected for Port-scoped leaf {leaf:#06x}");
        }
    }

    #[test]
    fn port_scoped_loop_multicast_tag_and_group_limit_attributes_validate_instances() {
        let mut session = CtcSession::new();
        let port = Object {
            branch: OBJECT_BRANCH,
            leaf: OBJECT_LEAF_PORT,
            index: 0x01000001,
            encoded_len: 8,
        };
        let other_port = Object { index: 0x01000002, ..port };

        for value in [&[0, 0, 0, 1][..], &[0, 0, 0, 2][..]] {
            assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0017, Some(port), value), NO_RESOURCE);
        }
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0017, Some(port), &[0, 0]), BAD_PARAMETERS);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0017, None, &[0, 0, 0, 2]), BAD_PARAMETERS);

        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0042, Some(port), &[0x00]), NO_RESOURCE);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0042, Some(port), &[0x01]), NO_RESOURCE);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0042, Some(port), &[]), BAD_PARAMETERS);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0042, None, &[0x00]), BAD_PARAMETERS);

        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0045, Some(port), &[0xff]), NO_RESOURCE);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0045, Some(port), &[]), BAD_PARAMETERS);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, 0x0045, None, &[0xff]), BAD_PARAMETERS);

        // The second Port instance is independently echoed by the response path.
        let request = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 2,
            EXTENDED_ATTRIBUTE, 0, 0x17, 4, 0, 0, 0, 2, 0,
        ];
        let expected = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 2,
            EXTENDED_ATTRIBUTE, 0, 0x17, NO_RESOURCE, 0,
        ];
        let response = session.handle_set(&request).unwrap();
        assert_eq!(response.response, expected);
        assert_eq!(other_port.index, 0x01000002);
    }


    #[test]
    fn captured_port_attributes_keep_port1_and_port2_scopes_independent() {
        let mut session = CtcSession::new();

        for index in [1u32, 2u32] {
            let object = [
                OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4,
                1, 0, 0, index as u8,
            ];

            for (leaf, value) in [
                (0x0017u16, &[0, 0, 0, 1][..]),
                (0x0042u16, &[0x00][..]),
                (0x0045u16, &[0x04][..]),
            ] {
                let get_request = [
                    object.as_slice(),
                    &[EXTENDED_ATTRIBUTE, (leaf >> 8) as u8, leaf as u8, 0],
                ].concat();
                let get_expected = [
                    object.as_slice(),
                    &[EXTENDED_ATTRIBUTE, (leaf >> 8) as u8, leaf as u8, NO_RESOURCE, 0],
                ].concat();
                let get = session
                    .handle_get(&get_request, &OamConfig::default(), [0; 6])
                    .expect("valid Port-scoped GET");
                assert_eq!(get.response, get_expected, "GET Port {index}, leaf {leaf:#06x}");

                let set_request = [
                    object.as_slice(),
                    &[EXTENDED_ATTRIBUTE, (leaf >> 8) as u8, leaf as u8, value.len() as u8],
                    value,
                    &[0],
                ].concat();
                let set_expected = [
                    object.as_slice(),
                    &[EXTENDED_ATTRIBUTE, (leaf >> 8) as u8, leaf as u8, NO_RESOURCE, 0],
                ].concat();
                let set = session
                    .handle_set(&set_request)
                    .expect("valid Port-scoped SET");
                assert_eq!(set.response, set_expected, "SET Port {index}, leaf {leaf:#06x}");
            }
        }

        // A single PDU alternating Port 1 and Port 2 must preserve each
        // object's scope and response order without leaking the previous index.
        let port1 = [OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 1];
        let port2 = [OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 2];
        let request = [
            port1.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0x17],
            port2.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0x42],
            port1.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0x45],
            &[0],
        ].concat();
        let expected = [
            port1.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0x17, NO_RESOURCE],
            port2.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0x42, NO_RESOURCE],
            port1.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0x45, NO_RESOURCE],
            &[0],
        ].concat();
        let response = session
            .handle_get(&request, &OamConfig::default(), [0; 6])
            .expect("valid alternating multi-port GET");
        assert_eq!(response.response, expected);
    }

    #[test]
    fn performance_monitoring_status_validates_wire_width_state_and_period() {
        assert!(valid_performance_monitoring_status(&[0x00, 0x01, 0x00, 0x00, 0x03, 0x84]));
        assert!(valid_performance_monitoring_status(&[0x00, 0x02, 0x00, 0x00, 0x07, 0x08]));
        assert!(!valid_performance_monitoring_status(&[0x00, 0x00, 0x00, 0x00, 0x03, 0x84]));
        assert!(!valid_performance_monitoring_status(&[0x00, 0x03, 0x00, 0x00, 0x03, 0x84]));
        assert!(valid_performance_monitoring_status(&[0x00, 0x02, 0x00, 0x00, 0x03, 0x83]));
        assert!(!valid_performance_monitoring_status(&[0x00, 0x02, 0x00, 0x00, 0x03]));
        assert!(!valid_performance_monitoring_status(&[0x00, 0x02, 0x00, 0x00, 0x03, 0x84, 0x00]));

        let mut session = CtcSession::new();
        let port = Some(Object {
            branch: OBJECT_BRANCH,
            leaf: OBJECT_LEAF_PORT,
            index: 0x01000001,
            encoded_len: 8,
        });
        assert_eq!(
            session.set_value(EXTENDED_ATTRIBUTE, 0x00b1, port, &[0x00, 0x02, 0x00, 0x00, 0x03, 0x84]),
            NO_RESOURCE
        );
        assert_eq!(
            session.set_value(EXTENDED_ATTRIBUTE, 0x00b1, port, &[0x00, 0x03, 0x00, 0x00, 0x03, 0x84]),
            BAD_PARAMETERS
        );
        assert_eq!(
            session.set_value(EXTENDED_ATTRIBUTE, 0x00b2, port, &[0; 296]),
            NO_RESOURCE
        );
        assert_eq!(
            session.set_value(EXTENDED_ATTRIBUTE, 0x00b2, port, &[0; 128]),
            BAD_PARAMETERS
        );
        assert_eq!(
            session.set_value(EXTENDED_ATTRIBUTE, 0x00b3, port, &[0; 128]),
            BAD_PARAMETERS
        );
    }

    #[test]
    fn get_and_set_responses_echo_each_object_instance_in_request_order() {
        let port = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 1,
        ];
        let ponif = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PONIF as u8, 4, 0, 0, 0, 0,
        ];
        let get_request = [
            port.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0xb2],
            ponif.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0xb3],
            &[0],
        ].concat();
        let set_request = [
            port.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0xb2, 1, 0],
            ponif.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0xb3, 1, 0],
            &[0],
        ].concat();

        let expected_get = [
            port.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0xb2, NO_RESOURCE],
            ponif.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0xb3, NO_RESOURCE],
            &[0],
        ].concat();
        let expected_set = [
            port.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0xb2, BAD_PARAMETERS],
            ponif.as_slice(),
            &[EXTENDED_ATTRIBUTE, 0, 0xb3, BAD_PARAMETERS],
            &[0],
        ].concat();

        let mut session = CtcSession::new();
        let get = session.handle_get(&get_request, &OamConfig::default(), [0; 6])
            .expect("valid multi-object GET");
        assert_eq!(get.response, expected_get);

        let set = session.handle_set(&set_request)
            .expect("valid multi-object SET");
        assert_eq!(set.response, expected_set);
    }

    #[test]
    fn unsupported_set_records_the_exact_leaf_and_result() {
        let mut session = CtcSession::new();
        let request = [EXTENDED_ATTRIBUTE, 0x00, 0x22, 0x01, 0x00, 0x00];

        let outcome = session.handle_set(&request).expect("well-formed SET");

        assert_eq!(outcome.events.len(), 1);
        assert_eq!(
            outcome.events[0],
            "CTC SET object=global branch=0xc7 leaf=0x0022 length=1 result=0x86 value=00"
        );
        assert_eq!(session.unsupported_requests, 1);
    }

    #[test]
    fn captured_firmware_and_chip_id_gets_use_existing_configuration() {
        let mut session = CtcSession::new();
        let mut config = OamConfig::default();
        config.software_version = b"OpenWrt".to_vec();
        config.chipset_id = [0x00, 0x00, 0x75, 0x81, 0x00, 0x00, 0x00, 0x00];

        let firmware = session
            .handle_get(&[EXTENDED_ATTRIBUTE, 0x00, 0x02, 0], &config, [0; 6])
            .expect("valid firmware GET");
        assert_eq!(
            firmware.response,
            [EXTENDED_ATTRIBUTE, 0x00, 0x02, 7, b'O', b'p', b'e', b'n', b'W', b'r', b't', 0]
        );

        let chip_id = session
            .handle_get(&[EXTENDED_ATTRIBUTE, 0x00, 0x03, 0], &config, [0; 6])
            .expect("valid chip ID GET");
        assert_eq!(
            chip_id.response,
            [EXTENDED_ATTRIBUTE, 0x00, 0x03, 8, 0x00, 0x00, 0x75, 0x81, 0x00, 0x00, 0x00, 0x00, 0]
        );

        let port = Some(Object {
            branch: OBJECT_BRANCH, leaf: OBJECT_LEAF_PORT, index: 0x0100_0001, encoded_len: 8,
        });
        assert_eq!(session.get_value(EXTENDED_ATTRIBUTE, 0x0002, port, &config), Err(BAD_PARAMETERS));
        assert_eq!(session.get_value(EXTENDED_ATTRIBUTE, 0x0003, port, &config), Err(BAD_PARAMETERS));
    }



    #[test]
    fn onu_capabilities_2_get_reports_unavailable_without_runtime_capability_source() {
        let mut session = CtcSession::new();
        let result = session
            .handle_get(
                &[EXTENDED_ATTRIBUTE, 0x00, 0x07, 0],
                &OamConfig::default(),
                [0; 6],
            )
            .expect("well-formed ONUCapabilities-2 GET");

        // The captured VariableContainer length byte (0x0f) is framing,
        // not part of the 15-byte attribute value. Until a trustworthy
        // runtime capability source is available, do not synthesize a value.
        assert_eq!(
            result.response,
            [EXTENDED_ATTRIBUTE, 0x00, 0x07, NO_RESOURCE, 0]
        );
    }

    #[test]
    fn port_vlan_configuration_validates_mode_specific_structure() {
        assert!(valid_vlan_configuration(&[0x00]));
        assert!(!valid_vlan_configuration(&[0x01]));
        assert!(valid_vlan_configuration(&[0x01, 0, 0, 0, 1]));
        assert!(valid_vlan_configuration(&[0x02, 0, 0, 0, 1]));
        assert!(!valid_vlan_configuration(&[0x02, 0, 0, 0, 1, 0]));
        assert!(valid_vlan_configuration(&[0x04, 0, 0, 0, 1, 0, 0, 0, 2]));
        assert!(!valid_vlan_configuration(&[0x05]));
        assert!(valid_vlan_configuration(&[
            0x03, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3,
        ]));
        assert!(!valid_vlan_configuration(&[
            0x03, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 2,
        ]));

        let mut session = CtcSession::new();
        let port = Some(Object {
            branch: OBJECT_BRANCH,
            leaf: OBJECT_LEAF_PORT,
            index: 0x0100_0001,
            encoded_len: 8,
        });
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, LEAF_VLAN, port, &[0x00]), RESULT_OK);
        let request = [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 1,
            EXTENDED_ATTRIBUTE, 0, LEAF_VLAN as u8, 1, 0x00, 0,
        ];
        let response = session.handle_set(&request).expect("captured transparent VLAN SET");
        assert_eq!(response.response, [
            OBJECT_BRANCH, 0, OBJECT_LEAF_PORT as u8, 4, 1, 0, 0, 1,
            EXTENDED_ATTRIBUTE, 0, LEAF_VLAN as u8, RESULT_OK, 0,
        ]);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, LEAF_VLAN, port, &[0x01]), BAD_PARAMETERS);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, LEAF_VLAN, port, &[0x01, 0, 0, 0, 1]), NO_RESOURCE);
        assert_eq!(session.set_value(EXTENDED_ATTRIBUTE, LEAF_VLAN, port, &[0x05]), BAD_PARAMETERS);
    }

}
