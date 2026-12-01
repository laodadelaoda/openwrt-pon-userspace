# CTC extended OAM audit — GB/T 37083-2018

Status: source audit plus implementation record. Only the two GET attributes explicitly listed below are currently backed by live device interfaces; this document does not claim a successful firmware build or hardware validation.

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
| 0xc7/0x0005 | Table 10 marks OpticalTransceiverDiagnosis as required; Appendix B.1.10 defines a 10-byte value | GET now reads the driver's raw SFF-8472 telemetry through xPON Generic Netlink and encodes Temperature, Voltage, TX Bias, TX Power, RX Power as five big-endian words. Missing/error/unready diagnostics return 0x87. |
| 0xc7/0x0046 | Table 10 identifies aFastLeaveAbility | ONU object; GET. Recognized but currently returns 0x87 because no verified runtime capability source is wired in; SET remains read-only/unsupported. |

## Implementation status on `ctc-oam-standard-audit`

The parser and dispatcher have been revised as follows:

- Extended SET variables, including 0xc9 Action variables, are parsed uniformly as Branch + Leaf + VariableWidth + Value. A zero VariableWidth encodes 128 octets. No action leaf is allowed to bypass its container boundary.
- The object-instance TLV is accepted only as branch 0x37 with a four-byte index. Defined object types are Port (0x0001), LLID (0x0003), and PONIF (0x0004); ONU attributes use the no-instance form specified by 7.6.2. Port, LLID, and PONIF index ranges are checked before dispatch.
- The current object scope is retained across consecutive variables and reset only when another valid object-instance TLV is encountered. Response encoding emits each object scope once and preserves per-variable results.
- GET 0xc7/0x0001 returns only the active serial number read from the driver's `xpon/active_serial_number` sysfs attribute. It does not synthesize a serial from vendor ID and MAC.
- GET 0xc7/0x0005 returns the ten raw SFF-8472 words only when the driver's xPON Generic Netlink frontend diagnostics report no error, the EN7572 driver's calibration-ready state, and all five values within their 16-bit ranges. The byte order is Temperature, Voltage, TX Bias, TX Power, RX Power, each big-endian.
- Other recognized attributes without a verified live source return 0x87. Static UCI defaults are not presented as live hardware state.
- SET 0x07/0x013a validates the four-byte FEC SET enumeration (2 or 3; 1 is the unknown/initializing status value), then returns 0x87 because the EPON driver has no callable FEC mode control. VLAN and multicast SETs likewise return 0x87 because there is no verified EPON VLAN/multicast programming API. No SET path returns 0x80 without a real backend operation.
- Unknown leaves and invalid SET enum values return the existing bad-parameter response (0x86). Malformed container lengths and invalid object-instance TLVs are rejected before a response is built.

## Linux and driver interface audit

The driver source was checked in `laodadelaoda/openwrt-pon-drivers`:

- `airoha-xpon-diagnostics.c` obtains DDMI through `airoha_pon_frontend_get_diagnostics()` and exports the raw 8472 values in the `xpon` Generic Netlink `GET_STATUS` frontend group. The shared `airoha-ponctl` netlink module now exposes this raw status to the OAM daemon; the CLI's existing engineering-unit conversion remains unchanged.
- `airoha-xpon-control.c` exposes a `data_path` sysfs control, but `airoha-xpon-ploam.c` applies that mapping only for XG-PON O5 GEM/T-CONT flows. It is not an EPON IPTV VLAN mapping API.
- `airoha-xpon-epon.c` configures EPON through the LLID registration path (`airoha_eth_pon_configure_epon()`). No equivalent EPON VLAN/multicast flow replacement interface was found.
- The OAM package Build/Prepare stages the shared `airoha-ponctl` source under a target-local sibling directory and rewrites only the build-tree path dependency; the source-tree Cargo manifest remains relative to the repository layout.
- EPON FEC register definitions and counters are present for diagnostics, but no callable EPON FEC mode SET API is exposed. Therefore FEC SET remains fail-closed.

## Unit tests and validation

The Rust tests now cover:

- Action VariableContainer alignment and following-variable boundaries.
- Multiple variables within one object and transitions between Port and PONIF objects.
- Object branch, width, object type, and instance-index ranges.
- VariableWidth truncation and the zero-means-128 rule.
- FEC four-byte length and SET enumeration values 2/3 (rejecting status value 1).
- Active ONU serial number and ten-byte optical diagnosis encoding.
- Rejection of missing/unready/out-of-range optical diagnostics.

A focused GitHub Actions workflow runs tests for both `airoha-ponctl` and `airoha-pon-daemons`. A successful workflow run is required before merge. Source-level changes do not constitute a firmware build or real-device validation.
