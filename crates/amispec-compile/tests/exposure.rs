//! Exposure conformance suite (Task 0005 V1–V3, V5 compile-side):
//! golden trees, zero-footprint invariant and compile/decompile round-trip.
//!
//! Golden regeneration: `AMISPEC_UPDATE_GOLDENS=1 cargo test -p amispec-compile`.

use amispec_compile::{
    CompileError, GeneratedFile, Options, PassportIndex, PassportSummary, compile, decompile_dir,
};
use amispec_schema::parse_topology;
use std::path::{Path, PathBuf};

fn goldens_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("goldens")
}

/// Deterministic golden rendering of a compiled tree.
fn render_tree(files: &[GeneratedFile]) -> String {
    let mut out = String::new();
    for f in files {
        out.push_str(&format!("=== {} ===\n", f.relative_path));
        out.push_str(&f.contents);
        if !f.contents.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

fn check_golden(name: &str, actual: &str) {
    let path = goldens_dir().join(name);
    if std::env::var("AMISPEC_UPDATE_GOLDENS").is_ok() {
        std::fs::create_dir_all(goldens_dir()).unwrap();
        std::fs::write(&path, actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("missing golden {name} ({e}); run with AMISPEC_UPDATE_GOLDENS=1")
    });
    assert_eq!(
        expected, actual,
        "golden drift for {name}; regenerate with AMISPEC_UPDATE_GOLDENS=1 if intentional"
    );
}

fn passports() -> PassportIndex {
    let raw = r#"
apiVersion: catalog.amispec.io/v1
kind: ComponentPassport
metadata: { id: stateless-app, publisher: test-org, title: App, description: Test fixture, version: "1.0.0", passportRev: 1, category: application, archetype: stateless-app }
workload:
  engine: k8s-deployment
  priorityClass: stateless-web
  container:
    image: docker.io/library/busybox:stable
    imageDigest: 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
interfaces:
  egressDefaultMode: graph-only
  endpoints:
    - { name: web, protocol: http, containerPort: 8080, role: ui, defaultScope: public }
    - { name: admin, protocol: http, containerPort: 9090, role: management, defaultScope: protected }
    - { name: mqtt, protocol: tcp, containerPort: 1883, role: datastore, defaultScope: public }
  provides: []
  requires: {}
"#;
    let mut idx = PassportIndex::new();
    idx.insert(PassportSummary::from_passport_yaml(raw).unwrap());
    idx
}

/// V3 topology: TLS + protected + OIDC + CORS + rate limit + subdomain,
/// hostname apex and an L4 exposure.
const V3_TOPOLOGY: &str = r#"
apiVersion: topology.amispec.io/v1
kind: TopologyBlueprint
metadata: { publisher: test-org, projectId: exposure-demo, organization: example-org }
clusters:
  - id: local
    name: Demo
    domain: example.io
    security: { sopsRecipients: [age1abc123] }
    cni: { engine: cilium-ebpf, clusterMeshId: 1 }
    nodes:
      - id: n1
        role: control-plane-worker
        pricingTier: standard-node
        hardware: { cpuCores: 2, memoryMb: 4096, disks: [] }
    loadBalancers:
      - id: main-l7
        layer: l7-gateway
        provider: cilium-envoy
        tls: letsencrypt-http01
        vipReachability: l2-announce
      - id: mqtt-l4
        layer: l4-balancer
        provider: cilium-l4-bgp
        forwardingMode: ebpf-dsr-maglev
        floatingIpRef: fip-01
        proxyProtocolV2: true
        vipReachability: l2-announce
    components:
      - id: web
        passport: test-org/stateless-app
        version: "1.0.0"
        passportRev: 1
        zone: dmz-public
        topology: { mode: standalone, replicas: 2 }
        resources: { cpuCores: 1, memoryMb: 256 }
        expose:
          - endpoint: web
            viaBalancer: main-l7
            scope: public
            hostname: example.io
            pathPrefix: /api/v2
            securityPolicy: { corsAllowedOrigins: ["https://app.example.io"], rateLimitRps: 500 }
          - endpoint: admin
            viaBalancer: main-l7
            scope: protected
            subdomain: admin
            securityPolicy: { clientAuth: oidc }
          - endpoint: mqtt
            viaBalancer: mqtt-l4
            scope: public
      - id: keycloak
        passport: test-org/stateless-app
        version: "1.0.0"
        passportRev: 1
        topology: { mode: standalone }
        resources: { cpuCores: 1, memoryMb: 256 }
    bindings:
      - { from: keycloak, to: web, type: oidc-protection }
"#;

/// V1 topology: balancer declared but nothing exposed.
const ZERO_TOPOLOGY: &str = r#"
apiVersion: topology.amispec.io/v1
kind: TopologyBlueprint
metadata: { publisher: test-org, projectId: headless, organization: example-org }
clusters:
  - id: local
    name: Demo
    domain: example.io
    security: { sopsRecipients: [age1abc123] }
    cni: { engine: cilium-ebpf, clusterMeshId: 1 }
    nodes:
      - id: n1
        role: control-plane-worker
        pricingTier: standard-node
        hardware: { cpuCores: 2, memoryMb: 4096, disks: [] }
    loadBalancers:
      - { id: main-l7, layer: l7-gateway, provider: cilium-envoy }
    components:
      - id: web
        passport: test-org/stateless-app
        version: "1.0.0"
        passportRev: 1
        topology: { mode: standalone }
        resources: { cpuCores: 1, memoryMb: 256 }
    bindings: []
"#;

fn compile_yaml(yaml: &str) -> amispec_compile::CompileResult {
    let topo = parse_topology(yaml).expect("parse");
    compile(&topo, &passports(), &Options::dry()).expect("compile")
}

#[test]
fn golden_v3_exposure_tree() {
    let out = compile_yaml(V3_TOPOLOGY);
    check_golden("v3-exposure-tree.golden", &render_tree(&out.files));
}

#[test]
fn golden_zero_exposure_tree() {
    let out = compile_yaml(ZERO_TOPOLOGY);
    check_golden("zero-exposure-tree.golden", &render_tree(&out.files));
}

#[test]
fn v1_zero_balancing_objects() {
    let out = compile_yaml(ZERO_TOPOLOGY);
    for f in &out.files {
        for kind in [
            "GatewayClass",
            "Gateway",
            "HTTPRoute",
            "Ingress",
            "HelmChartConfig",
            "HelmRelease",
            "ClusterIssuer",
            "Certificate",
            "CiliumLoadBalancerIPPool",
        ] {
            assert!(
                !f.contents.contains(&format!("kind: {kind}")),
                "V1 violated: {kind} in {}",
                f.relative_path
            );
        }
    }
}

#[test]
fn v2_route_contract() {
    let out = compile_yaml(V3_TOPOLOGY);
    let render = render_tree(&out.files);
    let routes = out
        .files
        .iter()
        .find(|f| f.relative_path.ends_with("05-applications/routes.yaml"))
        .expect("routes.yaml")
        .contents
        .clone();
    // real controller, resolved parentRefs, contract port (not 80)
    assert!(render.contains("controllerName: io.cilium/gateway-controller"));
    assert!(render.contains("kind: HTTPRoute"));
    assert!(render.contains("port: 8080"));
    assert!(render.contains("port: 9090"));
    assert!(
        !routes.contains("port: 80\n"),
        "hardcoded backend port 80 must be gone:\n{routes}"
    );
    // subdomain expansion + hostname as-is
    assert!(render.contains("admin.example.io"));
    assert!(render.contains("example.io"));
    // L4 exposure becomes a LoadBalancer Service with DSR annotations
    assert!(render.contains("kind: CiliumLoadBalancerIPPool"));
    assert!(render.contains("service.cilium.io/lb-mode"));
    assert!(render.contains("dsr"));
}

#[test]
fn v3_tls_and_policy_artifacts() {
    let out = compile_yaml(V3_TOPOLOGY);
    let render = render_tree(&out.files);
    // cert-manager chain + issuer + certificates
    assert!(render.contains("kind: HelmRelease"));
    assert!(render.contains("cert-manager"));
    assert!(render.contains("kind: ClusterIssuer"));
    assert!(render.contains("kind: Certificate"));
    // stage 06 guard for scope: protected
    assert!(render.contains("kind: CiliumNetworkPolicy"));
    assert!(render.contains("edge-guard"));
    // CORS filter on the public route
    assert!(render.contains("Access-Control-Allow-Origin"));
}

#[test]
fn v3_roundtrip_restores_all_exposure_fields() {
    let topo = parse_topology(V3_TOPOLOGY).unwrap();
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("exposure-roundtrip");
    let _ = std::fs::remove_dir_all(&out);
    compile(
        &topo,
        &passports(),
        &Options {
            out_dir: out.clone(),
            provenance: true,
            dry_run: false,
            adapter_dir: None,
        },
    )
    .unwrap();
    let report = decompile_dir(&out).expect("decompile");
    let rebuilt = report.topology.expect("topology");
    let cluster = &rebuilt.clusters[0];

    // loadBalancers restored
    let l7 = cluster
        .load_balancers
        .iter()
        .find(|l| l.id == "main-l7")
        .expect("l7");
    assert_eq!(l7.layer, "l7-gateway");
    assert_eq!(l7.provider, "cilium-envoy");
    assert_eq!(l7.tls.as_deref(), Some("letsencrypt-http01"));
    let l4 = cluster
        .load_balancers
        .iter()
        .find(|l| l.id == "mqtt-l4")
        .expect("l4");
    assert_eq!(l4.layer, "l4-balancer");
    assert_eq!(l4.provider, "cilium-l4-bgp");
    assert_eq!(l4.forwarding_mode.as_deref(), Some("ebpf-dsr-maglev"));
    assert_eq!(l4.floating_ip_ref.as_deref(), Some("fip-01"));
    assert_eq!(l4.proxy_protocol_v2, Some(true));

    // expose[] restored on web
    let web = cluster
        .components
        .iter()
        .find(|c| c.id == "web")
        .expect("web");
    assert_eq!(web.expose.len(), 3, "{:?}", web.expose);

    let api = web
        .expose
        .iter()
        .find(|e| e.endpoint == "web" && e.via_balancer.ids().contains(&"main-l7"))
        .expect("api expose");
    assert_eq!(api.hostname.as_deref(), Some("example.io"));
    assert_eq!(api.path_prefix.as_deref(), Some("/api/v2"));
    assert_eq!(api.scope, "public");
    let sp = api.security_policy.as_ref().expect("securityPolicy");
    assert_eq!(
        sp.cors_allowed_origins.as_deref(),
        Some(&["https://app.example.io".to_string()][..])
    );
    assert_eq!(sp.rate_limit_rps, Some(500));

    let admin = web
        .expose
        .iter()
        .find(|e| e.endpoint == "admin")
        .expect("admin expose");
    assert_eq!(admin.via_balancer.ids(), vec!["main-l7"]);
    assert_eq!(admin.subdomain.as_deref(), Some("admin"));
    assert_eq!(admin.scope, "protected");
    let sp = admin.security_policy.as_ref().expect("admin policy");
    assert_eq!(sp.client_auth.as_deref(), Some("oidc"));

    let l4e = web
        .expose
        .iter()
        .find(|e| e.via_balancer.ids().contains(&"mqtt-l4"))
        .expect("l4 expose");
    assert!(l4e.hostname.is_none() && l4e.subdomain.is_none());
}

#[test]
fn every_namespaced_object_declares_a_namespace() {
    // Flux applies with server-side dry-run: a namespaced object without
    // metadata.namespace aborts the whole Kustomization ("namespace not
    // specified"), and an invalid label value aborts it just as hard (these
    // only surface at the API). This is the regression guard for both.
    const NAMESPACED: &[&str] = &[
        "ConfigMap",
        "Secret",
        "Service",
        "Deployment",
        "StatefulSet",
        "Job",
        "PodDisruptionBudget",
        "HorizontalPodAutoscaler",
        "HTTPRoute",
        "Ingress",
        "CiliumNetworkPolicy",
        "Gateway",
        "HelmRelease",
        "HelmRepository",
        "Certificate",
    ];
    let out = compile_yaml(V3_TOPOLOGY);
    for f in &out.files {
        for doc in f.contents.split("\n---\n") {
            let v: serde_yaml::Value = match serde_yaml::from_str(doc) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if let Some(kind) = v.get("kind").and_then(|k| k.as_str()) {
                if NAMESPACED.contains(&kind) {
                    assert!(
                        v.get("metadata")
                            .and_then(|m| m.get("namespace"))
                            .and_then(|n| n.as_str())
                            .is_some(),
                        "{kind} in {} has no metadata.namespace:\n{doc}",
                        f.relative_path
                    );
                }
            }
            // label values must satisfy the Kubernetes label grammar
            if let Some(labels) = v
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.as_mapping())
            {
                for (k, val) in labels {
                    let k = k.as_str().unwrap_or("?");
                    let val = val.as_str().unwrap_or_default();
                    let ok = val.is_empty()
                        || (val
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                            && val
                                .chars()
                                .next()
                                .is_some_and(|c| c.is_ascii_alphanumeric())
                            && val
                                .chars()
                                .last()
                                .is_some_and(|c| c.is_ascii_alphanumeric()));
                    assert!(ok, "invalid label {k}={val} in {}:\n{doc}", f.relative_path);
                }
            }
        }
    }
}

#[test]
fn listeners_attach_only_declared_namespaces() {
    // Security invariant: the edge Gateway must not accept routes from
    // arbitrary namespaces (`from: All` is a content-hijack hole with our
    // wildcard certs). Attachment is limited to the namespaces the
    // balancer's exposures actually live in.
    let out = compile_yaml(V3_TOPOLOGY);
    let render = render_tree(&out.files);
    assert!(
        !render.contains("\"from\": \"All\""),
        "from: All is forbidden"
    );
    assert!(
        render.contains("from: Selector"),
        "selector-based attachment"
    );
    assert!(
        render.contains("kubernetes.io/metadata.name"),
        "namespace-name selector (works for any namespace incl. default)"
    );
    // V3 topology routes live in zone dmz-public — exactly one allowed value
    assert!(render.contains("dmz-public"), "declared zone allowed");
    assert!(
        !render.contains("sandbox"),
        "undeclared namespaces never allowed"
    );
}

#[test]
fn gateway_nodeport_path_is_closed() {
    // Security invariant: reachability must match the declared model —
    // no accidental `<node>:<nodePort>` entry for gateway/L4 services.
    let out = compile_yaml(V3_TOPOLOGY);
    let render = render_tree(&out.files);
    assert!(
        render.contains("allocateLoadBalancerNodePorts: false"),
        "gateway + L4 services must not allocate NodePorts"
    );
    assert!(render.contains("kind: CiliumGatewayClassConfig"));
    assert!(
        render.contains("parametersRef"),
        "GatewayClass references the config"
    );
    // The CGCC CRD must ship with the tree: the Cilium chart installs no CRDs
    // and cilium-operator skips this one — without it Flux dry-run aborts the
    // whole kustomization with "no matches for kind".
    assert!(
        render.contains("name: ciliumgatewayclassconfigs.cilium.io"),
        "vendored CiliumGatewayClassConfig CRD present"
    );
}

#[test]
fn vendored_crd_emitted_once_across_balancers() {
    // The vendored CRD is a cluster-level prerequisite — N L7 balancers must
    // not produce N copies (duplicate-apply noise / inventory conflicts).
    let yaml = V3_TOPOLOGY
        .replace(
            "      - id: mqtt-l4",
            "      - id: standby-l7\n        layer: l7-gateway\n        provider: cilium-envoy\n        tls: letsencrypt-http01\n      - id: mqtt-l4",
        )
        .replace(
            "          - endpoint: mqtt",
            "          - endpoint: web\n            viaBalancer: standby-l7\n            scope: public\n            subdomain: api2\n          - endpoint: mqtt",
        );
    let out = compile_yaml(&yaml);
    let render = render_tree(&out.files);
    assert_eq!(
        render
            .matches("name: ciliumgatewayclassconfigs.cilium.io")
            .count(),
        1,
        "exactly one vendored CRD for two L7 balancers"
    );
    assert!(
        render.contains("name: main-l7-config") && render.contains("name: standby-l7-config"),
        "each balancer keeps its own GatewayClass config object"
    );
}

#[test]
fn vip_reachability_fail_closed_when_undeclared() {
    // Design Doc 0025 §3.11: no VIP announcements without an explicit
    // declaration — absent behaves like `none` plus a warning.
    let yaml = V3_TOPOLOGY
        .replace("        vipReachability: l2-announce\n", "")
        .replace("        vipReachability: l2-announce\n", "");
    let topo = parse_topology(&yaml).expect("parse");
    let out = compile(&topo, &passports(), &Options::dry()).expect("compile");
    let render = render_tree(&out.files);
    assert!(
        !render.contains("CiliumL2AnnouncementPolicy"),
        "undeclared reachability compiles no announcement policy"
    );
    assert!(
        !render.contains("l2announcements"),
        "helm activation must not enable l2announcements either"
    );
    assert!(
        out.warnings
            .iter()
            .any(|w| w.contains("vipReachability is not declared")),
        "fail-closed is reported as a warning: {:?}",
        out.warnings
    );
}

#[test]
fn l2_policy_is_scoped_to_balancer_services() {
    let out = compile_yaml(V3_TOPOLOGY);
    let render = render_tree(&out.files);
    assert!(
        !render.contains("name: amispec-l2"),
        "no cluster-wide policy"
    );
    // L7: the generated gateway Service only.
    assert!(render.contains("name: main-l7-l2"));
    assert!(render.contains("cilium-gateway-main-l7"));
    // L4: only this balancer's endpoint Services.
    assert!(render.contains("name: mqtt-l4-l2"));
    assert!(render.contains("io.kubernetes.service.name"));
    assert!(render.contains("web-mqtt"));
    // The declared mode is recorded for round-trip.
    assert!(render.contains("amispec.io/vip-reachability: l2-announce"));
}

#[test]
fn l2_announce_conflicts_with_upstream_edge() {
    // Origin hiding and LAN ARP announcements contradict each other.
    let yaml = V3_TOPOLOGY.replace(
        "        tls: letsencrypt-http01\n        vipReachability: l2-announce",
        "        tls: letsencrypt-http01\n        upstreamEdge: edge-01\n        vipReachability: l2-announce",
    );
    let topo = parse_topology(&yaml).expect("parse");
    let err = compile(&topo, &passports(), &Options::dry()).expect_err("conflict");
    assert!(
        err.to_string().contains("l2-announce") && err.to_string().contains("upstreamEdge"),
        "conflict error mentions both sides: {err}"
    );
}

#[test]
fn multi_via_compiles_one_route_per_balancer() {
    let yaml = V3_TOPOLOGY
        .replace(
            "      - id: mqtt-l4",
            "      - id: standby-l7\n        layer: l7-gateway\n        provider: cilium-envoy\n        tls: letsencrypt-http01\n        vipReachability: l2-announce\n      - id: mqtt-l4",
        )
        .replace(
            "          - endpoint: admin",
            "          - endpoint: web\n            viaBalancer: [main-l7, standby-l7]\n            scope: public\n            subdomain: ha\n          - endpoint: admin",
        );
    let out = compile_yaml(&yaml);
    let render = render_tree(&out.files);
    assert!(
        render.contains("name: web-web-main-l7") && render.contains("name: web-web-standby-l7"),
        "HA exposure yields one uniquely named route per balancer"
    );
}

#[test]
fn multi_via_on_l4_is_rejected() {
    let yaml = V3_TOPOLOGY.replace(
        "            viaBalancer: mqtt-l4",
        "            viaBalancer: [mqtt-l4, main-l7]",
    );
    let topo = parse_topology(&yaml).expect("parse");
    let err = compile(&topo, &passports(), &Options::dry()).expect_err("L4 multi-via");
    assert!(
        err.to_string().contains("l7-gateway"),
        "error explains the L7-only rule: {err}"
    );
}

#[test]
fn cors_single_origin_emits_and_multi_origin_honestly_skips() {
    // Single origin → enforced header; several origins → a joined
    // Access-Control-Allow-Origin is REJECTED by browsers, so we emit
    // nothing and warn instead of shipping declared-but-broken CORS.
    let single = compile_yaml(&V3_TOPOLOGY.replace(
        "corsAllowedOrigins: [\"https://app.example.io\"]",
        "corsAllowedOrigins: [\"https://one.example.io\"]",
    ));
    let render = render_tree(&single.files);
    assert!(render.contains("Access-Control-Allow-Origin"));
    assert!(render.contains("https://one.example.io"));
    assert!(
        !render.contains("https://one.example.io,"),
        "no joined list"
    );

    let multi = compile_yaml(&V3_TOPOLOGY.replace(
        "corsAllowedOrigins: [\"https://app.example.io\"]",
        "corsAllowedOrigins: [\"https://a.example.io\", \"https://b.example.io\"]",
    ));
    let render = render_tree(&multi.files);
    assert!(
        !render.contains("Access-Control-Allow-Origin"),
        "multi-origin must not emit a broken CORS header"
    );
}

#[test]
fn trust_borders_and_limits_are_marked_declared_not_enforced() {
    // Enforcement honesty: fields that the datapath does not enforce must be
    // impossible to mistake for enforced ones.
    let yaml = V3_TOPOLOGY.replace(
        "tls: letsencrypt-http01",
        "tls: letsencrypt-http01\n        trustedProxySource: cloudflare",
    );
    let out = compile_yaml(&yaml);
    let render = render_tree(&out.files);
    assert!(
        render.contains("DECLARED, NOT ENFORCED"),
        "XFF trust border must be honest"
    );
    assert!(
        out.warnings
            .iter()
            .any(|w| w.contains("DECLARED, not enforced")
                || w.contains("DECLARED")
                || w.contains("not enforced")),
        "trust-border warning expected: {:?}",
        out.warnings
    );
}

#[test]
fn letsencrypt_auto_announces_its_resolution() {
    let out =
        compile_yaml(&V3_TOPOLOGY.replace("tls: letsencrypt-http01", "tls: letsencrypt-auto"));
    assert!(
        out.warnings
            .iter()
            .any(|w| w.contains("letsencrypt-auto") && w.contains("resolved")),
        "auto tls resolution must be visible: {:?}",
        out.warnings
    );
}

#[test]
fn compile_is_byte_deterministic() {
    let a = compile_yaml(V3_TOPOLOGY);
    let b = compile_yaml(V3_TOPOLOGY);
    assert_eq!(render_tree(&a.files), render_tree(&b.files));
}

#[test]
fn v5_unresolved_via_balancer_fails_fast() {
    let yaml = V3_TOPOLOGY.replace("viaBalancer: mqtt-l4", "viaBalancer: ghost");
    let topo = parse_topology(&yaml).unwrap();
    let err = compile(&topo, &passports(), &Options::dry()).unwrap_err();
    assert!(
        matches!(err, CompileError::UnresolvedBalancer { .. }),
        "{err}"
    );
}

#[test]
fn v5_unknown_provider_fails_fast() {
    let yaml = V3_TOPOLOGY.replace("provider: cilium-envoy", "provider: nginx-custom");
    let topo = parse_topology(&yaml).unwrap();
    let err = compile(&topo, &passports(), &Options::dry()).unwrap_err();
    assert!(
        matches!(err, CompileError::ProviderNotImplemented { .. }),
        "{err}"
    );
}

#[test]
fn v5_unresolved_endpoint_fails_fast() {
    let topo = parse_topology(V3_TOPOLOGY).unwrap();
    let err = compile(&topo, &PassportIndex::default(), &Options::dry()).unwrap_err();
    assert!(
        matches!(err, CompileError::UnresolvedEndpoint { .. }),
        "{err}"
    );
}

#[test]
fn l2_policy_selects_single_expose_l4_service_by_its_real_name() {
    // A component with exactly ONE expose gets a Service named after the
    // component (GR B6). The L2 policy must select that name, and the Service
    // must carry the reserved `io.kubernetes.service.name` label — otherwise
    // the policy matches nothing and the VIP is never announced.
    let yaml = r#"
apiVersion: topology.amispec.io/v1
kind: TopologyBlueprint
metadata: { publisher: test-org, projectId: demo, organization: ex }
clusters:
  - id: local
    name: Local
    domain: example.io
    security: { sopsRecipients: [age1abc] }
    cni: { engine: cilium-ebpf, clusterMeshId: 1 }
    nodes:
      - id: n1
        role: control-plane-worker
        hardware: { arch: amd64, cpuCores: 2, memoryMb: 4096, disks: [] }
    loadBalancers:
      - id: tcp-l4
        layer: l4-balancer
        provider: cilium-l4-bgp
        forwardingMode: snat
        floatingIpRef: 65.108.237.150/32
        vipReachability: l2-announce
    components:
      - id: channel
        passport: test-org/stateless-app
        version: "1.0.0"
        passportRev: 1
        topology: { mode: standalone, replicas: 1 }
        resources: { cpuCores: 1, memoryMb: 256 }
        expose:
          - { endpoint: web, viaBalancer: tcp-l4, scope: public }
        bindings: []
    bindings: []
"#;
    fn at<'a>(v: &'a serde_yaml::Value, path: &[&str]) -> Option<&'a serde_yaml::Value> {
        let mut cur = v;
        for key in path {
            cur = cur.get(key)?;
        }
        Some(cur)
    }

    let topo = parse_topology(yaml).expect("parse");
    let out = compile(&topo, &passports(), &Options::dry()).expect("compile");

    let mut services = Vec::new();
    let mut policies = Vec::new();
    for f in &out.files {
        for doc in serde_yaml::Deserializer::from_str(&f.contents) {
            use serde::Deserialize as _;
            let v = serde_yaml::Value::deserialize(doc).unwrap();
            let kind = v.get("kind").and_then(|k| k.as_str()).unwrap_or("");
            if kind == "Service"
                && at(&v, &["spec", "type"]).and_then(|t| t.as_str()) == Some("LoadBalancer")
            {
                services.push(v);
            } else if kind == "CiliumL2AnnouncementPolicy" {
                policies.push(v);
            }
        }
    }
    assert_eq!(services.len(), 1, "one LoadBalancer Service");
    let svc = &services[0];
    assert_eq!(
        at(svc, &["metadata", "name"]).and_then(|n| n.as_str()),
        Some("channel"),
        "single expose keeps the component name"
    );
    assert_eq!(
        at(svc, &["metadata", "labels", "io.kubernetes.service.name"]).and_then(|n| n.as_str()),
        Some("channel"),
        "the Service carries the reserved label the policy selects on"
    );
    assert_eq!(policies.len(), 1, "one L2 policy");
    assert_eq!(
        at(&policies[0], &["metadata", "name"]).and_then(|n| n.as_str()),
        Some("vip-65-108-237-150-32-l2"),
        "the policy belongs to the VIP, not to a balancer"
    );
    assert_eq!(
        at(
            &policies[0],
            &[
                "spec",
                "serviceSelector",
                "matchLabels",
                "io.kubernetes.service.name"
            ]
        )
        .and_then(|n| n.as_str()),
        Some("channel"),
        "policy names the real Service"
    );
    assert_eq!(
        at(
            &policies[0],
            &[
                "spec",
                "serviceSelector",
                "matchLabels",
                "io.kubernetes.service.namespace"
            ]
        )
        .and_then(|n| n.as_str()),
        Some("default"),
        "and pins its namespace"
    );

    let render = render_tree(&out.files);
    assert!(
        render.contains("blocks:"),
        "CIDR form populates the IP pool"
    );
    assert!(
        !render.contains("cidrs:"),
        "the pool CRD has no `cidrs` field"
    );
    assert!(
        render.contains("65.108.237.150/32"),
        "the VIP CIDR is emitted"
    );
}

#[test]
fn l7_gateway_vip_pool_is_emitted_for_a_cidr_floating_ip_ref() {
    // Symmetry with L4: a CIDR floatingIpRef on the L7 balancer materializes a
    // CiliumLoadBalancerIPPool selecting the generated gateway Service, so the
    // gateway address is declarative. A bare name emits no pool (Day-2).
    let base = r#"
apiVersion: topology.amispec.io/v1
kind: TopologyBlueprint
metadata: { publisher: test-org, projectId: demo, organization: ex }
clusters:
  - id: local
    name: Local
    domain: example.io
    security: { sopsRecipients: [age1abc] }
    cni: { engine: cilium-ebpf, clusterMeshId: 1 }
    nodes:
      - id: n1
        role: control-plane-worker
        hardware: { arch: amd64, cpuCores: 2, memoryMb: 4096, disks: [] }
    loadBalancers:
      - id: console-l7
        layer: l7-gateway
        provider: cilium-envoy
        tls: letsencrypt-http01
        vipReachability: l2-announce
FLOATING
    components:
      - id: console
        passport: test-org/stateless-app
        version: "1.0.0"
        passportRev: 1
        topology: { mode: standalone, replicas: 1 }
        resources: { cpuCores: 1, memoryMb: 256 }
        expose:
          - { endpoint: web, viaBalancer: console-l7, scope: public, hostname: console.example.io }
        bindings: []
    bindings: []
"#;
    let with_cidr = base.replace("FLOATING", "        floatingIpRef: 65.108.237.150/32");
    let topo = parse_topology(&with_cidr).expect("parse");
    let out = compile(&topo, &passports(), &Options::dry()).expect("compile");
    let render = render_tree(&out.files);
    assert!(
        render.contains("kind: CiliumLoadBalancerIPPool"),
        "the gateway VIP pool is materialized"
    );
    assert!(
        render.contains("65.108.237.150/32"),
        "pool carries the CIDR"
    );
    assert!(
        render.contains("cilium-gateway-console-l7"),
        "pool selects the generated gateway Service"
    );
    assert!(
        render.contains("blocks:"),
        "the CRD takes `blocks`, not `cidrs`"
    );
    assert!(
        render.contains("type: IPAddress"),
        "the Gateway requests the VIP explicitly"
    );

    let bare = base.replace("FLOATING", "        floatingIpRef: fip-01");
    let topo = parse_topology(&bare).expect("parse");
    let out = compile(&topo, &passports(), &Options::dry()).expect("compile");
    let render = render_tree(&out.files);
    assert!(
        !render.contains("kind: CiliumLoadBalancerIPPool"),
        "a bare name stays a Day-2 concern (no pool)"
    );
}

/// Passports of the platform-like fixture: the stateless app (console) plus a
/// channel server with two TCP endpoints.
fn platform_passports() -> PassportIndex {
    let mut idx = passports();
    let raw = r#"
apiVersion: catalog.amispec.io/v1
kind: ComponentPassport
metadata: { id: channel-server, publisher: test-org, title: Channel, description: Test fixture, version: "1.0.0", passportRev: 1, category: gateway, archetype: stateful-service }
workload:
  engine: k8s-deployment
  priorityClass: system-critical
  container:
    image: ghcr.io/test-org/channel:1.0.0
    imageDigest: 'sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
interfaces:
  egressDefaultMode: graph-only
  endpoints:
    - { name: api, protocol: tcp, tlsMode: self-signed-upstream, containerPort: 8443, role: management, defaultScope: public }
    - { name: zenoh, protocol: tcp, tlsMode: self-signed-upstream, containerPort: 17447, role: event-stream, defaultScope: public }
  provides: []
  requires: {}
"#;
    idx.insert(PassportSummary::from_passport_yaml(raw).unwrap());
    idx
}

/// Design Doc 0040: console (Gateway) and the channel (two L4 Services) on ONE
/// VIP. `CHANNEL_REACH` / `CHANNEL_EXPOSE` are replaced per test.
const SHARED_VIP_TOPOLOGY: &str = r#"
apiVersion: topology.amispec.io/v1
kind: TopologyBlueprint
metadata: { publisher: test-org, projectId: platform, organization: ex }
clusters:
  - id: cluster-0
    name: Platform
    domain: amiterra.io
    security: { sopsRecipients: [age1abc] }
    cni: { engine: cilium-ebpf, clusterMeshId: 1 }
    nodes:
      - id: n1
        role: control-plane-worker
        hardware: { arch: amd64, cpuCores: 2, memoryMb: 4096, disks: [] }
    loadBalancers:
      - id: edge
        layer: l7-gateway
        provider: cilium-envoy
        tls: letsencrypt-http01
        floatingIpRef: 65.108.237.150/32
        vipReachability: l2-announce
      - id: channel
        layer: l4-balancer
        provider: cilium-l4-bgp
        forwardingMode: ebpf-dsr-maglev
        floatingIpRef: 65.108.237.150/32
        CHANNEL_REACH
    components:
      - id: console
        passport: test-org/stateless-app
        version: "1.0.0"
        passportRev: 1
        zone: dmz
        topology: { mode: standalone, replicas: 1 }
        resources: { cpuCores: 1, memoryMb: 256 }
        expose:
          - { endpoint: web, viaBalancer: edge, scope: public, hostname: console.amiterra.io }
      - id: channel
        passport: test-org/channel-server
        version: "1.0.0"
        passportRev: 1
        zone: dmz
        topology: { mode: standalone, replicas: 1 }
        resources: { cpuCores: 1, memoryMb: 256 }
        expose:
CHANNEL_EXPOSE
        bindings: []
    bindings: []
"#;

const CHANNEL_EXPOSE_BOTH: &str = "          - { endpoint: api, viaBalancer: channel, scope: public }\n          - { endpoint: zenoh, viaBalancer: channel, scope: public }";

fn shared_vip_topology(channel_reach: &str, channel_expose: &str) -> String {
    SHARED_VIP_TOPOLOGY
        .replace("CHANNEL_REACH", channel_reach)
        .replace("CHANNEL_EXPOSE", channel_expose)
}

fn docs_of(out: &amispec_compile::CompileResult, kind: &str) -> Vec<serde_yaml::Value> {
    let mut docs = Vec::new();
    for f in &out.files {
        for doc in serde_yaml::Deserializer::from_str(&f.contents) {
            use serde::Deserialize as _;
            let v = serde_yaml::Value::deserialize(doc).unwrap();
            if v.get("kind").and_then(|k| k.as_str()) == Some(kind) {
                docs.push(v);
            }
        }
    }
    docs
}

/// Path lookup that indexes sequences by their decimal position.
fn get_path<'a>(v: &'a serde_yaml::Value, path: &[&str]) -> Option<&'a serde_yaml::Value> {
    let mut cur = v;
    for key in path {
        cur = match cur {
            serde_yaml::Value::Sequence(seq) => seq.get(key.parse::<usize>().ok()?)?,
            _ => cur.get(key)?,
        };
    }
    Some(cur)
}

fn str_at<'a>(v: &'a serde_yaml::Value, path: &[&str]) -> Option<&'a str> {
    get_path(v, path).and_then(|v| v.as_str())
}

fn selector_values<'a>(pool: &'a serde_yaml::Value, key: &str) -> Vec<&'a str> {
    get_path(pool, &["spec", "serviceSelector", "matchExpressions"])
        .and_then(|v| v.as_sequence())
        .and_then(|exprs| {
            exprs
                .iter()
                .find(|e| e.get("key").and_then(|k| k.as_str()) == Some(key))
        })
        .and_then(|e| e.get("values"))
        .and_then(|v| v.as_sequence())
        .map(|values| values.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default()
}

#[test]
fn shared_vip_compiles_one_pool_one_l2_policy_and_sharing_annotations() {
    let yaml = shared_vip_topology("vipReachability: l2-announce", CHANNEL_EXPOSE_BOTH);
    let topo = parse_topology(&yaml).expect("parse");
    let out = compile(&topo, &platform_passports(), &Options::dry()).expect("compile");

    // One pool for the VIP — two pools with one CIDR would be `Conflicting`.
    let pools = docs_of(&out, "CiliumLoadBalancerIPPool");
    assert_eq!(pools.len(), 1, "one pool per VIP");
    let pool = &pools[0];
    assert_eq!(
        str_at(pool, &["metadata", "name"]),
        Some("vip-65-108-237-150-32")
    );
    assert_eq!(
        str_at(pool, &["spec", "blocks", "0", "cidr"]),
        Some("65.108.237.150/32")
    );
    assert_eq!(
        selector_values(pool, "io.kubernetes.service.name"),
        vec!["channel-api", "channel-zenoh", "cilium-gateway-edge"]
    );
    assert_eq!(
        selector_values(pool, "io.kubernetes.service.namespace"),
        vec!["dmz", "flux-system"]
    );

    // L4 Services join the sharing group, request the address and close NodePorts.
    let lb_services: Vec<serde_yaml::Value> = docs_of(&out, "Service")
        .into_iter()
        .filter(|s| str_at(s, &["spec", "type"]) == Some("LoadBalancer"))
        .collect();
    assert_eq!(lb_services.len(), 2, "two L4 Services");
    for svc in &lb_services {
        assert_eq!(
            str_at(
                svc,
                &["metadata", "annotations", "lbipam.cilium.io/sharing-key"]
            ),
            Some("vip-65-108-237-150-32")
        );
        assert_eq!(
            str_at(svc, &["metadata", "annotations", "lbipam.cilium.io/ips"]),
            Some("65.108.237.150")
        );
        assert_eq!(
            str_at(
                svc,
                &[
                    "metadata",
                    "annotations",
                    "lbipam.cilium.io/sharing-cross-namespace"
                ]
            ),
            Some("flux-system")
        );
        assert_eq!(
            get_path(svc, &["spec", "allocateLoadBalancerNodePorts"]).and_then(|v| v.as_bool()),
            Some(false)
        );
    }

    // Gateway: explicit address + sharing group through infrastructure annotations.
    let gateways = docs_of(&out, "Gateway");
    assert_eq!(gateways.len(), 1);
    let gw = &gateways[0];
    assert_eq!(
        str_at(gw, &["spec", "addresses", "0", "type"]),
        Some("IPAddress")
    );
    assert_eq!(
        str_at(gw, &["spec", "addresses", "0", "value"]),
        Some("65.108.237.150")
    );
    let infra = get_path(gw, &["spec", "infrastructure", "annotations"]).expect("annotations");
    assert_eq!(
        str_at(infra, &["lbipam.cilium.io/sharing-key"]),
        Some("vip-65-108-237-150-32")
    );
    assert_eq!(
        str_at(infra, &["lbipam.cilium.io/sharing-cross-namespace"]),
        Some("dmz")
    );
    assert!(
        get_path(infra, &["lbipam.cilium.io/ips"]).is_none(),
        "the address comes from spec.addresses"
    );

    // Exactly one L2 policy for the VIP, selecting exactly one Service.
    let policies = docs_of(&out, "CiliumL2AnnouncementPolicy");
    assert_eq!(policies.len(), 1, "one policy per VIP");
    assert_eq!(
        str_at(&policies[0], &["metadata", "name"]),
        Some("vip-65-108-237-150-32-l2")
    );
    assert_eq!(
        str_at(
            &policies[0],
            &[
                "spec",
                "serviceSelector",
                "matchLabels",
                "io.kubernetes.service.name"
            ]
        ),
        Some("channel-api")
    );
    assert_eq!(
        str_at(
            &policies[0],
            &[
                "spec",
                "serviceSelector",
                "matchLabels",
                "io.kubernetes.service.namespace"
            ]
        ),
        Some("dmz")
    );

    let render = render_tree(&out.files);
    assert!(
        !render.contains("cidrs:"),
        "the pool CRD has no `cidrs` field"
    );
}

#[test]
fn shared_vip_rejects_a_port_conflict() {
    // The Gateway publishes 80/443; an HTTP endpoint on the L4 balancer takes
    // Service port 80 as well — LB IPAM would give it another address.
    let yaml = shared_vip_topology(
        "vipReachability: l2-announce",
        "          - { endpoint: web, viaBalancer: channel, scope: public }",
    )
    .replace(
        "passport: test-org/channel-server",
        "passport: test-org/stateless-app",
    );
    let topo = parse_topology(&yaml).expect("parse");
    let err = compile(&topo, &platform_passports(), &Options::dry())
        .expect_err("a port conflict must fail the compile");
    let msg = err.to_string();
    assert!(msg.contains("port 80"), "{msg}");
    assert!(msg.contains("cilium-gateway-edge"), "{msg}");
}

#[test]
fn shared_vip_rejects_mixed_reachability() {
    let yaml = shared_vip_topology(
        "vipReachability: none",
        "          - { endpoint: api, viaBalancer: channel, scope: public }",
    );
    let topo = parse_topology(&yaml).expect("parse");
    let err = compile(&topo, &platform_passports(), &Options::dry())
        .expect_err("one VIP has one reachability model");
    let msg = err.to_string();
    assert!(msg.contains("different vipReachability"), "{msg}");
    assert!(msg.contains("channel=none"), "{msg}");
    assert!(msg.contains("edge=l2-announce"), "{msg}");
}

#[test]
fn shared_vip_roundtrip_restores_both_balancers() {
    let yaml = shared_vip_topology("vipReachability: l2-announce", CHANNEL_EXPOSE_BOTH);
    let topo = parse_topology(&yaml).expect("parse");
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("exposure-shared-vip-roundtrip");
    let _ = std::fs::remove_dir_all(&out);
    compile(
        &topo,
        &platform_passports(),
        &Options {
            out_dir: out.clone(),
            provenance: true,
            dry_run: false,
            adapter_dir: None,
        },
    )
    .unwrap();
    let report = decompile_dir(&out).expect("decompile");
    let rebuilt = report.topology.expect("topology");
    let cluster = &rebuilt.clusters[0];

    let ids: Vec<&str> = cluster
        .load_balancers
        .iter()
        .map(|l| l.id.as_str())
        .collect();
    assert_eq!(ids, vec!["channel", "edge"], "pools are not balancers");
    for id in ["edge", "channel"] {
        let lb = cluster
            .load_balancers
            .iter()
            .find(|l| l.id == id)
            .expect(id);
        assert_eq!(
            lb.floating_ip_ref.as_deref(),
            Some("65.108.237.150/32"),
            "{id}"
        );
        assert_eq!(
            lb.vip_reachability,
            Some(amispec_schema::VipReachability::L2Announce),
            "{id}"
        );
    }
    let channel = cluster
        .load_balancers
        .iter()
        .find(|l| l.id == "channel")
        .expect("channel");
    assert_eq!(channel.provider, "cilium-l4-bgp");
    assert_eq!(channel.forwarding_mode.as_deref(), Some("ebpf-dsr-maglev"));
    let comp = cluster
        .components
        .iter()
        .find(|c| c.id == "channel")
        .expect("channel component");
    assert_eq!(comp.expose.len(), 2, "{:?}", comp.expose);
}

#[test]
fn l7_gateway_rejects_a_non_http_endpoint() {
    // The channel's TCP endpoint on an L7 gateway must fail fast instead of
    // compiling into an HTTPRoute on a TCP port.
    let yaml = shared_vip_topology(
        "vipReachability: l2-announce",
        "          - { endpoint: zenoh, viaBalancer: edge, scope: public, hostname: pool-1.amiterra.io }",
    );
    let topo = parse_topology(&yaml).expect("parse");
    let err = compile(&topo, &platform_passports(), &Options::dry())
        .expect_err("a TCP endpoint on an L7 gateway must fail the compile");
    let msg = err.to_string();
    assert!(msg.contains("protocol `tcp`"), "{msg}");
    assert!(msg.contains("tlsMode `self-signed-upstream`"), "{msg}");
    assert!(msg.contains("l4-balancer"), "{msg}");
}

#[test]
fn separate_vips_compile_one_pool_and_one_policy_each() {
    // Design Doc 0040 direction: console and channel on different VIPs, so the
    // channel can own port 443 without sharing it with the console.
    let yaml = shared_vip_topology("vipReachability: l2-announce", CHANNEL_EXPOSE_BOTH).replace(
        "        forwardingMode: ebpf-dsr-maglev\n        floatingIpRef: 65.108.237.150/32",
        "        forwardingMode: ebpf-dsr-maglev\n        floatingIpRef: 65.108.237.151/32",
    );
    let topo = parse_topology(&yaml).expect("parse");
    let out = compile(&topo, &platform_passports(), &Options::dry()).expect("compile");

    let mut pools = docs_of(&out, "CiliumLoadBalancerIPPool");
    pools.sort_by_key(|p| {
        str_at(p, &["metadata", "name"])
            .unwrap_or_default()
            .to_string()
    });
    assert_eq!(pools.len(), 2, "one pool per VIP");
    assert_eq!(
        str_at(&pools[0], &["metadata", "name"]),
        Some("vip-65-108-237-150-32")
    );
    assert_eq!(
        selector_values(&pools[0], "io.kubernetes.service.name"),
        vec!["cilium-gateway-edge"]
    );
    assert_eq!(
        selector_values(&pools[0], "io.kubernetes.service.namespace"),
        vec!["flux-system"]
    );
    assert_eq!(
        str_at(&pools[1], &["metadata", "name"]),
        Some("vip-65-108-237-151-32")
    );
    assert_eq!(
        selector_values(&pools[1], "io.kubernetes.service.name"),
        vec!["channel-api", "channel-zenoh"]
    );
    assert_eq!(
        selector_values(&pools[1], "io.kubernetes.service.namespace"),
        vec!["dmz"]
    );

    let mut policies = docs_of(&out, "CiliumL2AnnouncementPolicy");
    policies.sort_by_key(|p| {
        str_at(p, &["metadata", "name"])
            .unwrap_or_default()
            .to_string()
    });
    assert_eq!(policies.len(), 2, "one L2 policy per VIP");
    assert_eq!(
        str_at(
            &policies[0],
            &[
                "spec",
                "serviceSelector",
                "matchLabels",
                "io.kubernetes.service.name"
            ]
        ),
        Some("cilium-gateway-edge")
    );
    assert_eq!(
        str_at(
            &policies[1],
            &[
                "spec",
                "serviceSelector",
                "matchLabels",
                "io.kubernetes.service.name"
            ]
        ),
        Some("channel-api")
    );

    // The channel's Services share only among themselves: one namespace, so
    // no cross-namespace opt-in, and they request their own address.
    for svc in docs_of(&out, "Service") {
        if str_at(&svc, &["spec", "type"]) != Some("LoadBalancer") {
            continue;
        }
        assert_eq!(
            str_at(
                &svc,
                &["metadata", "annotations", "lbipam.cilium.io/sharing-key"]
            ),
            Some("vip-65-108-237-151-32")
        );
        assert_eq!(
            str_at(&svc, &["metadata", "annotations", "lbipam.cilium.io/ips"]),
            Some("65.108.237.151")
        );
        assert!(
            get_path(
                &svc,
                &[
                    "metadata",
                    "annotations",
                    "lbipam.cilium.io/sharing-cross-namespace"
                ]
            )
            .is_none()
        );
    }

    let gateways = docs_of(&out, "Gateway");
    assert_eq!(
        str_at(&gateways[0], &["spec", "addresses", "0", "value"]),
        Some("65.108.237.150")
    );
    let infra =
        get_path(&gateways[0], &["spec", "infrastructure", "annotations"]).expect("annotations");
    assert_eq!(
        str_at(infra, &["lbipam.cilium.io/sharing-key"]),
        Some("vip-65-108-237-150-32")
    );
    assert!(get_path(infra, &["lbipam.cilium.io/sharing-cross-namespace"]).is_none());
}
