# CTC extended OAM audit — GB/T 37083-2018

Status: source audit only. This document does not claim that the listed attributes are implemented or that any request is safe to acknowledge with success.

Target: Nokia XG-040G-MD (Airoha AN7581), CTC OAM version 0x30.
Implementation under review: `airoha-pon-daemons/src/src/oam/ctc.rs`.

## Protocol requirements confirmed from the supplied standard

- Clause 7.6.4.1 / Table 8 defines four distinct branches: 0x07 StandardAttribute, 0x09 StandardAction, 0xc7 ExtendedAttribute, and 0xc9 ExtendedAction.
- Clause 7.6.4.3 requires Profile A, Profile B, or both. If both are supported, the profile is selected according to the version negotiated during extended OAM discovery.
- Clause 7.6.3 specifies that an object instance index scopes the subsequent variable descriptors/containers until another instance index/object or the end of the data field.
- Clauses 7.9 and 7.10 require SET responses to report each object/attribute/action result separately. A SET response VariableContainer has no Value field.
- Clause 8.14.1 explicitly identifies PerformanceMonitoringStatus as 0xc7/0x00b1 and PerformanceMonitoringHistoryData as 0xc7/0x00b3. It also distinguishes PerformanceMonitoringCurrentData at 0xc7/0x00b2.

## Device log cross-reference

The following are grounded in the captured device events and the supplied standard. A name is stated only where the standard text directly confirms it.

| Observed branch/leaf | Standard evidence | Audit conclusion |
|---|---|---|
| 0xc7/0x00b1 (two SETs) | Clause 8.14.1 names PerformanceMonitoringStatus; Appendix B.66 | Standard performance-monitoring attribute. Exact SET value semantics still require B.66 decoding. |
| 0xc7/0x00b3 (repeated GET) | Clause 8.14.1 names PerformanceMonitoringHistoryData; Appendix B.68 | Standard performance-history attribute, not an arbitrary unsupported leaf. Exact request/response encoding still requires B.68 decoding. |
| 0xc7/0x0081 (seven SETs) | Table 9 reserves 0x0081–0x009f as common Profile A/B reserved space | Do not map this to AlarmAdminState without contrary normative evidence. Previous informal mapping was incorrect. |
| 0xc7/0x00a4 (one SET) | Table 9 places 0x00a1–0x00af in ONU other functions | Exact attribute is not identified by the inspected table text. Do not infer it from the number alone. |
| 0x07/0x013a (one SET) | Table 10 and Appendix B.1.6 identify aFECmode | Standard attribute; four-byte value. Defined values are 1 (unknown/initializing), 2 (enabled/activate FEC in SET), 3 (disabled/deactivate FEC in SET). Hardware/application semantics must be checked before accepting SET. |
| 0xc7/0x0042 | Table 10 identifies MulticastTagOper | Port object; GET/SET. Appendix B encoding and supported multicast-tag behavior must be implemented before acknowledging SET. |
| 0xc7/0x0043 | Table 10 identifies MulticastSwitch | ONU object; GET/SET. Appendix B encoding and actual multicast datapath integration must be implemented before acknowledging SET. |
| 0xc7/0x0045 | Table 10 identifies GroupNumMax | Port object; GET/SET. Appendix B encoding and supported capacity must be verified. |
| 0xc7/0x0017 | Table 10 identifies PortLoopDetect | Port object; GET/SET. Must not be accepted without implementing the defined port loop-detection behavior. |
| 0xc9/0x0048 | Table 10 lists the fast-leave administrative control action family | Action branch, not an ordinary attribute. Confirm the exact Appendix B action name/format before implementation. |
| 0xc7/0x0005 | Table 10 marks OpticalTransceiverDiagnosis as required; Appendix B.1.10 defines a 10-byte value | Current NO_RESOURCE response needs review against actual DDMI availability and the standard response-code rules. Do not fabricate measurements. |
| 0xc7/0x0046 | Table 10 identifies aFastLeaveAbility | ONU object; GET. Current BAD_PARAMETERS response needs review against the required capability response. |

## Current implementation gaps

The current handler accepts only CTC extended attribute 0xc7/0x0021 for SET. GET rejects all branches except 0xc7. Consequently the standard 0x07/0x013a request cannot be serviced by the current dispatcher. Other attributes are not implemented.

The current SET parser special-cases 0xc9/0x0001, but there is no general action dispatcher for 0xc9 actions. Do not extend that special case to other action leaves without their normative encoding.

The current VLAN state stores only one object. The standard's object-scoping rules permit multiple object instances in one request; state and response handling must preserve object identity per operation. The existing VLAN GET always reports transparent mode rather than the stored configuration, so it is not a round-trip representation of the current SET state.

The `unsupported_requests` counter is incremented by the SET fallback path, but it does not distinguish unsupported attributes from malformed values or execution failures. Any metrics change should preserve compatibility of the existing status interface or be versioned.

## Safe implementation order

1. Implement a typed parser/dispatcher for all four branches and preserve object context per variable operation.
2. Implement standard GET/SET response encoding and error mapping from clause 7.6.5.
3. Add attributes only after Appendix B format, object scope, allowed operations, and device capability have been checked.
4. For multicast attributes, connect successful management operations to the actual Linux/driver data path. A successful OAM SET alone is not proof of VLAN or multicast forwarding.
5. Add unit tests for each wire encoding and invalid-length/value case. Run Rust tests and compile before any device deployment.

## Explicit non-claims

- No claim that all 16 SET requests should succeed.
- No claim that OAM multicast configuration currently programs VLAN 45/47 or IGMP hardware state.
- No claim that the current AN7581 driver exposes an EPON multicast hardware-flow API.
- No Rust tests, compilation, firmware build, or real-device validation are recorded by this audit.
