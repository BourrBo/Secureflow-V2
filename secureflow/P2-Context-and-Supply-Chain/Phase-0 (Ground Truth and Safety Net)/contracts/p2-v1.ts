export interface ProjectScope {
  readonly tenant_id: string;
  readonly project_id: number;
}

export type AssetKind =
  "repository" | "package" | "image" | "infrastructure" | "endpoint" | "application";

export interface GraphNode {
  readonly id: string;
  readonly kind: AssetKind;
  readonly label: string;
  readonly identity: string;
  readonly evidence_refs: readonly string[];
}

export interface GraphEdge extends ProjectScope {
  readonly edge_id: string;
  readonly source_asset_id: string;
  readonly target_asset_id: string;
  readonly relationship_type: string;
  readonly evidence_type: string;
  readonly evidence_ref: string;
  readonly scan_id: number;
  readonly evidence_level: "DECLARED" | "PARSED" | "INFERRED" | "VALIDATED";
  readonly evidence_origin?: "customer" | "trivy" | "unknown";
  readonly extractor_version: string;
  readonly observed_at: string;
}

type StatusByScanner = {
  sast: "SOURCE_TO_SINK" | "NO_PATH_IN_SUPPORTED_ANALYSIS" | "UNKNOWN" | "NOT_SUPPORTED";
  sca:
    | "PRESENT"
    | "REFERENCED"
    | "REACHABLE"
    | "NOT_REACHED_BY_ANALYSIS"
    | "UNKNOWN"
    | "NOT_SUPPORTED";
  iac: "DECLARED_PUBLIC" | "CONNECTED_BY_CONFIG" | "PRIVATE_BY_CONFIG" | "UNKNOWN";
  secrets: "PRESENT" | "MASKED" | "CUSTOMER_VALIDATED" | "UNKNOWN";
  dast: "REPRODUCED" | "NOT_REPRODUCED_IN_TEST" | "NEEDS_REVIEW" | "UNKNOWN";
  container: "IMAGE_COMPONENT_PRESENT" | "DEPLOYED_AS" | "RUNTIME_EVIDENCE_AVAILABLE" | "UNKNOWN";
};

type ScannerStatus = {
  [Scanner in keyof StatusByScanner]: {
    readonly scanner: Scanner;
    readonly status: StatusByScanner[Scanner];
  };
}[keyof StatusByScanner];

export type Reachability = ProjectScope &
  ScannerStatus & {
    readonly finding_id: number;
    readonly engine: string | null;
    readonly engine_version: string | null;
    readonly language: string | null;
    readonly evidence_ref: string | null;
    readonly limitations: readonly string[];
  };

export interface Endpoint extends ProjectScope {
  readonly endpoint_id: string;
  readonly spec_id: string;
  readonly service: string;
  readonly method: string;
  readonly path: string;
  readonly auth_state: "UNKNOWN" | "REQUIRED" | "PUBLIC";
  readonly coverage_status:
    | "NOT_TESTED"
    | "TESTED"
    | "PARTIALLY_TESTED"
    | "BLOCKED_BY_AUTHENTICATION"
    | "EXCLUDED_BY_SCOPE"
    | "TEST_FAILED";
}

export interface ProjectContext extends ProjectScope {
  readonly schema_version: "1.0";
  readonly edges: readonly GraphEdge[];
  readonly reachability: readonly Reachability[];
  readonly endpoints: readonly Endpoint[];
}
