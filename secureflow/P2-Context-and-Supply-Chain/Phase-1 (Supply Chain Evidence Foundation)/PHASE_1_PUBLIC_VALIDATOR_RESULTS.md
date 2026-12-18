# Public validator results

| Format                                | Tool and observed result                                                                                                                                                                |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CycloneDX customer import 1.5 and 1.6 | Bundled strict schema validation via `cyclonedx-python-lib==7.6.2`, both passed round-trip.                                                                                             |
| Native CycloneDX export 1.7           | Public CycloneDX 1.7 schema with Python `jsonschema==4.25.1`. Passed schema validation, versioned package/dependency references and input-hash checks.                                  |
| OpenVEX 0.2.0                         | `vexctl` **0.4.4** (Windows/amd64) ran `vexctl merge <synthetic artifact>`; emitted statuses matched all four cases. Existing import parser also accepted the resulting local examples. |
| CSAF 2.0                              | Pinned OASIS conformance schema and `jsonschema==4.25.1` Draft202012Validator. All four synthetic statuses passed.                                                                      |

Statuses were `affected`, `not_affected`, `fixed` and `under_investigation`. The checks invoked the archived formatter/import functions with synthetic scoped data, then `validator_for(schema)(schema).validate(document)` and the pinned CLI as appropriate. Schema validation and parsing establish interchange for the tested cases. Publication authority is separately exercised by live local negative/positive regressions.

[CSAF schema](https://docs.oasis-open.org/csaf/csaf/v2.0/os/schemas/csaf_json_schema.json) · [CycloneDX 1.7 schema](https://cyclonedx.org/schema/bom-1.7.schema.json) · [vexctl release](https://github.com/openvex/vexctl/releases/tag/v0.4.4) · [Output and tool/schema digests](PHASE_1_EVIDENCE/validator.log) · [Native schema output](PHASE_1_EVIDENCE/validator-native.log)
