//! L4 balancers: `cilium-l4-bgp` (Cilium DSR/Maglev + IP pool) and
//! `k3s-servicelb` (klipper-lb emergency path).
//!
//! L4 exposure entries carry no HTTP fields — the materialized route is a
//! `Service type: LoadBalancer`. A CIDR `floatingIpRef` is compiled into the
//! cluster-level VIP pool with IP sharing and L2 announcements (Design Doc
//! 0040); a bare name or an absent reference keeps the Day-2 prereq checklist
//! and its warning (Design Doc 0025 §3).

use super::cilium_envoy::edge_guard_policies;
use super::registry::{BalancerMaterializer, Materialized};
use super::*;
use crate::CompileError;
use amispec_schema::LoadBalancer;
use serde_json::{Map, Value, json};

/// Service identity (GR B6): named after the component when it exposes exactly
/// one endpoint, `<component>-<endpoint>` otherwise. Shared by the Service
/// builder and the L2 announcement policy so the two cannot diverge.
pub(crate) fn l4_service_name(component_id: &str, endpoint: &str, exposure_count: usize) -> String {
    if exposure_count == 1 {
        component_id.to_string()
    } else {
        format!("{component_id}-{endpoint}")
    }
}

/// Service port of an L4 exposure: the conventional port per endpoint
/// protocol (http → 80, https → 443), else the backend port. `targetPort` is
/// always the container port.
pub(crate) fn l4_service_port(ex: &ResolvedExposure<'_>) -> u16 {
    match ex.backend_protocol.as_str() {
        "http" => 80,
        "https" => 443,
        _ => ex.backend_port,
    }
}

pub struct CiliumL4Bgp;
pub struct K3sServiceLb;

/// Cilium Service annotations for DSR + Maglev (`forwardingMode`).
fn forwarding_annotations(ctx: &MaterializeCtx<'_>) -> Map<String, Value> {
    let mut ann = Map::new();
    match ctx
        .lb
        .forwarding_mode
        .as_deref()
        .unwrap_or("ebpf-dsr-maglev")
    {
        "ebpf-dsr-maglev" => {
            ann.insert("service.cilium.io/lb-mode".into(), json!("dsr"));
            ann.insert("service.cilium.io/lb-algorithm".into(), json!("maglev"));
        }
        _ => {
            ann.insert("service.cilium.io/lb-mode".into(), json!("snat"));
        }
    }
    if ctx.lb.proxy_protocol_v2.unwrap_or(false) {
        ann.insert("service.cilium.io/lb-proxy-protocol".into(), json!("v2"));
    }
    ann
}

impl BalancerMaterializer for CiliumL4Bgp {
    fn activate(&self, ctx: &MaterializeCtx<'_>) -> Result<Activation, CompileError> {
        let mut act = Activation::default();
        let labels = lb_labels(&ctx.cluster.id, ctx.lb, STAGE_OPS, ctx.provenance);
        let annotations = lb_annotations(ctx.lb, ctx.provenance, &ctx.resolved_tls());

        if ctx.vip.is_some() {
            // A CIDR `floatingIpRef` is compiled as the cluster-level VIP pool
            // together with its reachability (Design Doc 0040) — no Day-2
            // placeholder and no prereq checklist.
            return Ok(act);
        }

        // Day-2 path: a placeholder pool bound to this balancer's Services.
        // Address blocks come from host configuration (`floatingIpRef`,
        // Design Doc 0022) — emitted without blocks plus a prereq checklist.
        let mut pool_spec = Map::new();
        pool_spec.insert(
            "serviceSelector".into(),
            json!({
                "matchLabels": { LABEL_LB_ID: ctx.lb.id }
            }),
        );
        act.objects.push(json!({
            "apiVersion": "cilium.io/v2",
            "kind": "CiliumLoadBalancerIPPool",
            "metadata": {
                "name": ctx.lb.id,
                "labels": Value::Object(labels.clone()),
                "annotations": Value::Object(annotations.clone()),
            },
            "spec": Value::Object(pool_spec),
        }));

        let mut data = Map::new();
        data.insert(
            "floatingIpRef".into(),
            json!(ctx.lb.floating_ip_ref.clone().unwrap_or_default()),
        );
        data.insert(
            "forwardingMode".into(),
            json!(ctx.lb.forwarding_mode.clone().unwrap_or_default()),
        );
        data.insert(
            "checklist".into(),
            json!(
                "- populate CiliumLoadBalancerIPPool address blocks from floatingIpRef \
                 via Day-2 node inventory (Design Doc 0022)\n\
                 - configure BGP peering on nodes (Design Doc 0022)\n\
                 - confirm Proxy Protocol v2 termination at the upstream path when enabled"
            ),
        );
        act.objects.push(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": format!("{}-l4-prereqs", ctx.lb.id),
                "namespace": GATEWAY_NAMESPACE,
                "labels": Value::Object(labels.clone()),
                "annotations": Value::Object(annotations.clone()),
            },
            "data": data,
        }));

        act.warnings.push(format!(
            "balancer `{}`: L4 network prereqs (floatingIpRef `{}`, BGP) are not \
             applied automatically — see {}-l4-prereqs checklist",
            ctx.lb.id,
            ctx.lb.floating_ip_ref.clone().unwrap_or_default(),
            ctx.lb.id
        ));
        Ok(act)
    }

    fn routes(&self, ctx: &MaterializeCtx<'_>) -> Result<Materialized, CompileError> {
        l4_services(ctx, false)
    }

    fn edge_policies(&self, ctx: &MaterializeCtx<'_>) -> Result<Materialized, CompileError> {
        edge_guard_policies(ctx, "cilium-l4-bgp")
    }

    fn validate(&self, lb: &LoadBalancer) -> Result<(), CompileError> {
        if lb.layer != "l4-balancer" {
            return Err(CompileError::ProviderLayerMismatch {
                provider: lb.provider.clone(),
                layer: lb.layer.clone(),
                lb_id: lb.id.clone(),
            });
        }
        Ok(())
    }

    fn vip_services(&self, ctx: &MaterializeCtx<'_>) -> Vec<VipService> {
        ctx.exposures
            .iter()
            .map(|ex| VipService {
                namespace: ex
                    .component
                    .zone
                    .clone()
                    .unwrap_or_else(|| "default".into()),
                name: l4_service_name(
                    &ex.component.id,
                    &ex.expose.endpoint,
                    ex.component_exposure_count,
                ),
                ports: vec![l4_service_port(ex)],
            })
            .collect()
    }
}

impl BalancerMaterializer for K3sServiceLb {
    fn activate(&self, _ctx: &MaterializeCtx<'_>) -> Result<Activation, CompileError> {
        // Emergency path: no in-cluster activation objects (klipper-lb is
        // provided by k3s when servicelb is enabled).
        Ok(Activation::default())
    }

    fn routes(&self, ctx: &MaterializeCtx<'_>) -> Result<Materialized, CompileError> {
        let mut out = l4_services(ctx, true)?;
        out.warnings.push(format!(
            "balancer `{}`: k3s-servicelb (klipper-lb) leaves the headless \
             baseline AND requires ServiceLB to be enabled — the `ami init` \
             baseline disables it, so LoadBalancer IPs stay <pending> until it \
             is re-enabled; emergency/lab path only",
            ctx.lb.id
        ));
        Ok(out)
    }

    fn edge_policies(&self, ctx: &MaterializeCtx<'_>) -> Result<Materialized, CompileError> {
        edge_guard_policies(ctx, "k3s-servicelb")
    }

    fn validate(&self, lb: &LoadBalancer) -> Result<(), CompileError> {
        if lb.layer != "l4-balancer" {
            return Err(CompileError::ProviderLayerMismatch {
                provider: lb.provider.clone(),
                layer: lb.layer.clone(),
                lb_id: lb.id.clone(),
            });
        }
        Ok(())
    }
}

/// L4 route = `Service type: LoadBalancer` per exposure entry.
fn l4_services(
    ctx: &MaterializeCtx<'_>,
    headless_exit: bool,
) -> Result<Materialized, CompileError> {
    let mut out = Materialized::empty();
    for ex in &ctx.exposures {
        let mut labels = route_labels(ex, STAGE_APPS, ctx.provenance);
        if ctx.provenance {
            labels.insert(LABEL_LB_LAYER.into(), json!("l4-balancer"));
            if headless_exit {
                labels.insert(LABEL_HEADLESS_BASE_EXIT.into(), json!("true"));
            }
        }
        let namespace = ex
            .component
            .zone
            .clone()
            .unwrap_or_else(|| "default".into());
        let mut annotations = route_annotations(ex, ctx.provenance);
        // Balancer provenance lives on the Service itself: pools are
        // cluster-level (Design Doc 0040), so the Service is what `decompile`
        // reads to restore the balancer.
        for (k, v) in lb_annotations(ctx.lb, ctx.provenance, &ctx.resolved_tls()) {
            annotations.insert(k, v);
        }
        for (k, v) in forwarding_annotations(ctx) {
            annotations.insert(k, v);
        }
        if let Some(vip) = &ctx.vip {
            for (k, v) in vip.sharing_annotations(&namespace) {
                annotations.insert(k, v);
            }
        }
        if headless_exit && ctx.provenance {
            annotations.insert(LABEL_HEADLESS_BASE_EXIT.into(), json!("true"));
        }

        let mut spec = Map::new();
        spec.insert("type".into(), json!("LoadBalancer"));
        if !headless_exit {
            // The VIP story must not be bypassable through <node>:<nodePort>
            // on every node (Design Doc 0025, zero-step security review).
            spec.insert("allocateLoadBalancerNodePorts".into(), json!(false));
        }
        spec.insert(
            "selector".into(),
            json!({ "app.kubernetes.io/name": ex.component.id.clone() }),
        );
        spec.insert(
            "ports".into(),
            json!([{
                "name": ex.backend_protocol,
                "port": l4_service_port(ex),
                "targetPort": ex.backend_port,
                "protocol": "TCP",
            }]),
        );

        let svc_name = l4_service_name(
            &ex.component.id,
            &ex.expose.endpoint,
            ex.component_exposure_count,
        );
        // The L2 announcement policy selects these Services by this reserved
        // key — without the label the policy matches nothing and the VIP is
        // never announced (Design Doc 0025 §3.11).
        labels.insert("io.kubernetes.service.name".into(), json!(svc_name));
        out.objects.push(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": svc_name,
                "namespace": namespace,
                "labels": Value::Object(labels),
                "annotations": Value::Object(annotations),
            },
            "spec": Value::Object(spec),
        }));
    }
    Ok(out)
}
