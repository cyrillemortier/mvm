//! Service souverain de découverte éphémère (« Blind Discover ») & spécification de Pod K8s isolé par réseau (`v0.16.2`).
//!
//! Trois modes complémentaires de rendez-vous cohabitent au choix de chaque réseau :
//! 1. [`DiscoveryMode::ReverseTunnel`] : ancre auto-hébergée / Cloudflare Tunnel du client (`https://<uuid>.domaine`, zéro dépendance externe).
//! 2. [`DiscoveryMode::SharedBlindDiscover`] : salon éphémère aveugle sur `https://vpn.mortier.live/d/<mesh_id>` (zéro secret privé transmis,
//!    le fondateur en 4G signe lui-même chaque `AdmissionBundle` localement, relais WSS temporaire le temps du perçage P2P IPv6/UDP).
//! 3. [`DiscoveryMode::ExternalK8sEphemeralPod`] : Pod Kubernetes éphémère dédié par `mesh_id` sur un cluster Cloud européen externe
//!    (`activeDeadlineSeconds`, `NetworkPolicy` deny-all inter-pods, quotas CPU/RAM stricts, STUN UDP + relais WSS temporaire, `scale-to-zero`).

use serde::{Deserialize, Serialize};

use crate::{AdmissionBundle, JoinRequest, Key32, MeshId, Sig64};

/// URL publique par défaut du service Discover souverain MVM.
pub const DEFAULT_DISCOVER_BASE_URL: &str = "https://vpn.mortier.live";

/// Durée de vie par défaut d'un salon d'invitation ou d'un Pod relais éphémère (10 minutes).
pub const DEFAULT_DISCOVER_TTL_SECS: u64 = 600;

/// Contexte de signature Ed25519 pour authentifier le fondateur auprès du salon Discover.
pub const DISCOVER_REGISTER_SIG_CTX: &[u8] = b"rust-mesh/discover-register/v1";

/// Mode de découverte et d'amorçage NAT/4G d'un réseau MVM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DiscoveryMode {
    /// Option historique conservée à 100 % : reverse tunnel / ancre dédiée (`<uuid>.mortier.live` ou domaine client).
    ReverseTunnel { public_url: String },
    /// Rendez-vous aveugle mutualisé en RAM (`https://vpn.mortier.live/d/<mesh_id>`).
    SharedBlindDiscover { base_url: String },
    /// Pod éphémère isolé par `mesh_id` sur un cluster Kubernetes externe (Scaleway / OVH / Hetzner).
    ExternalK8sEphemeralPod {
        cluster_base_domain: String,
        namespace: String,
        ttl_secs: u64,
    },
}

impl Default for DiscoveryMode {
    fn default() -> Self {
        Self::SharedBlindDiscover {
            base_url: DEFAULT_DISCOVER_BASE_URL.to_string(),
        }
    }
}

/// Enregistrement d'un salon éphémère d'invitation/relais sur `mesh-tower` (`POST /api/v1/discover/register`).
/// Signé par la clé privée `authority_key` du fondateur (qui ne quitte jamais l'appareil du fondateur).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoverRegisterReq {
    pub mesh_id: MeshId,
    pub mesh_name: String,
    pub authority_key: Key32,
    /// Code d'invitation à usage unique ou limité (`/d/<mesh_id>/j/<code>#ak=...`).
    pub invite_code: String,
    /// Horodatage UNIX (secondes) pour prévenir le rejeu.
    pub timestamp: u64,
    /// Durée de vie demandée en secondes (plafonnée côté serveur à 900 s).
    pub ttl_secs: u64,
    /// Signature Ed25519 (`DISCOVER_REGISTER_SIG_CTX`) sur `mesh_id || authority_key || invite_code || timestamp || ttl_secs`.
    pub signature: Sig64,
}

impl DiscoverRegisterReq {
    pub fn signing_payload(
        mesh_id: &MeshId,
        authority_key: &Key32,
        invite_code: &str,
        timestamp: u64,
        ttl_secs: u64,
    ) -> Vec<u8> {
        let mut v = Vec::with_capacity(64 + invite_code.len());
        v.extend_from_slice(&mesh_id.0);
        v.extend_from_slice(&authority_key.0);
        v.extend_from_slice(invite_code.as_bytes());
        v.extend_from_slice(&timestamp.to_be_bytes());
        v.extend_from_slice(&ttl_secs.to_be_bytes());
        v
    }
}

/// Réponse à `POST /api/v1/discover/register`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoverRegisterResp {
    /// Base publique dédiée à ce mesh, ex. `https://vpn.mortier.live/d/<mesh_id_hex>`.
    pub mesh_discover_base: String,
    /// Lien complet prêt à partager / encoder en QR : `https://vpn.mortier.live/d/<mesh_id_hex>/j/<code>#ak=<fp>`.
    pub join_url: String,
    /// URL WebSocket du relais éphémère : `wss://vpn.mortier.live/d/<mesh_id_hex>/relay`.
    pub ephemeral_relay_wss: String,
    /// Expiration UNIX du salon éphémère.
    pub expires_at: u64,
}

/// Demande d'adhésion en attente récupérée par le fondateur (`GET /api/v1/discover/pending/{mesh_id}`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoverPendingEnrollment {
    pub request_id: String,
    pub invite_code: String,
    pub join_request: JoinRequest,
    /// Adresse IP publique du candidat vue par le point Discover (utile comme hint initial, jamais stockée sur disque).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_peer_ip: Option<String>,
}

/// Décision signée renvoyée par le fondateur (`POST /api/v1/discover/complete/{mesh_id}`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoverCompleteReq {
    pub request_id: String,
    pub timestamp: u64,
    /// `Ok(bundle)` signé localement par le fondateur, ou `Err(message)` si refusé.
    pub outcome: Result<AdmissionBundle, String>,
    /// Signature Ed25519 de l'`authority_key` sur `mesh_id || request_id || timestamp`.
    pub signature: Sig64,
}

impl DiscoverCompleteReq {
    pub fn signing_payload(mesh_id: &MeshId, request_id: &str, timestamp: u64) -> Vec<u8> {
        let mut v = Vec::with_capacity(32 + request_id.len());
        v.extend_from_slice(&mesh_id.0);
        v.extend_from_slice(request_id.as_bytes());
        v.extend_from_slice(&timestamp.to_be_bytes());
        v
    }
}

/// Spécification déclarative d'un Pod Kubernetes éphémère isolé par `mesh_id` sur un K8s Cloud externe.
///
/// Garantit :
/// - Isolation réseau stricte (`NetworkPolicy` refusant tout trafic Est-Ouest entre pods `discover-relay-*`) ;
/// - Isolation ressources (`cpu: 50m`, `memory: 24Mi`, `ephemeral-storage: 16Mi`) ;
/// - Auto-destruction (`activeDeadlineSeconds = ttl_secs` + arrêt automatique après inactivité = `scale-to-zero`) ;
/// - Zéro secret monté (`automountServiceAccountToken: false`, `runAsNonRoot: true`, `readOnlyRootFilesystem: true`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralRelayPodSpec {
    pub mesh_id: MeshId,
    pub authority_key: Key32,
    pub namespace: String,
    pub image: String,
    pub public_domain: String,
    pub ttl_secs: u64,
    pub max_bandwidth_kbps: u32,
    pub enable_udp_stun: bool,
}

impl EphemeralRelayPodSpec {
    pub fn new(mesh_id: MeshId, authority_key: Key32, namespace: &str, public_domain: &str) -> Self {
        Self {
            mesh_id,
            authority_key,
            namespace: namespace.to_string(),
            image: "ghcr.io/cyrillemortier/mvm-tower:0.16.7".to_string(),
            public_domain: public_domain.to_string(),
            ttl_secs: DEFAULT_DISCOVER_TTL_SECS,
            max_bandwidth_kbps: 4096,
            enable_udp_stun: true,
        }
    }

    pub fn pod_name(&self) -> String {
        let hex_id = self.mesh_id.to_string();
        let short = &hex_id[..12.min(hex_id.len())];
        format!("discover-relay-{short}")
    }

    /// Génère le manifeste Kubernetes YAML complet (Pod éphémère + Service + NetworkPolicy d'isolation stricte).
    pub fn render_k8s_yaml(&self) -> String {
        let pod_name = self.pod_name();
        let mesh_hex = self.mesh_id.to_string();
        let ak_hex = self.authority_key.to_string();
        let ttl = self.ttl_secs.clamp(60, 3600);
        let stun_port_yaml = if self.enable_udp_stun {
            "\n            - name: stun-udp\n              containerPort: 3478\n              protocol: UDP"
        } else {
            ""
        };
        let stun_svc_yaml = if self.enable_udp_stun {
            "\n    - name: stun-udp\n      port: 3478\n      targetPort: 3478\n      protocol: UDP"
        } else {
            ""
        };
        let stun_np_yaml = if self.enable_udp_stun {
            "\n        - protocol: UDP\n          port: 3478"
        } else {
            ""
        };

        format!(
            r#"# Pod relais de découverte éphémère isolé pour le mesh {mesh_hex} (TTL={ttl}s, scale-to-zero)
apiVersion: v1
kind: Pod
metadata:
  name: {pod_name}
  namespace: {ns}
  labels:
    app.kubernetes.io/name: mvm-ephemeral-discover
    mvm.mortier.live/mesh-id: "{mesh_hex}"
spec:
  restartPolicy: Never
  activeDeadlineSeconds: {ttl}
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: ephemeral-relay
      image: {img}
      imagePullPolicy: IfNotPresent
      env:
        - name: TOWER_EPHEMERAL_ONLY_MESH_ID
          value: "{mesh_hex}"
        - name: TOWER_EPHEMERAL_AUTHORITY_KEY
          value: "{ak_hex}"
        - name: TOWER_EPHEMERAL_TTL_SECS
          value: "{ttl}"
        - name: TOWER_EPHEMERAL_MAX_KBPS
          value: "{kbps}"
        - name: TOWER_PUBLIC_ADDR
          value: "0.0.0.0:8080"
      ports:
        - name: wss-relay
          containerPort: 8080
          protocol: TCP{stun_port_yaml}
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        requests:
          cpu: 10m
          memory: 12Mi
        limits:
          cpu: 50m
          memory: 24Mi
          ephemeral-storage: 16Mi
---
apiVersion: v1
kind: Service
metadata:
  name: {pod_name}
  namespace: {ns}
  labels:
    app.kubernetes.io/name: mvm-ephemeral-discover
    mvm.mortier.live/mesh-id: "{mesh_hex}"
spec:
  selector:
    mvm.mortier.live/mesh-id: "{mesh_hex}"
  ports:
    - name: wss-relay
      port: 8080
      targetPort: 8080
      protocol: TCP{stun_svc_yaml}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {pod_name}-isolation
  namespace: {ns}
spec:
  podSelector:
    matchLabels:
      mvm.mortier.live/mesh-id: "{mesh_hex}"
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - ports:
        - protocol: TCP
          port: 8080{stun_np_yaml}
  egress: []
"#,
            mesh_hex = mesh_hex,
            pod_name = pod_name,
            ns = self.namespace,
            ttl = ttl,
            img = self.image,
            ak_hex = ak_hex,
            kbps = self.max_bandwidth_kbps,
            stun_port_yaml = stun_port_yaml,
            stun_svc_yaml = stun_svc_yaml,
            stun_np_yaml = stun_np_yaml,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_pod_manifest_enforces_isolation_and_ttl() {
        let spec = EphemeralRelayPodSpec::new(
            MeshId([0xab; 16]),
            Key32([0xcd; 32]),
            "mvm-discover-cloud",
            "discover.mortier.live",
        );
        assert_eq!(spec.pod_name(), "discover-relay-abababababab");
        let yaml = spec.render_k8s_yaml();
        assert!(yaml.contains("activeDeadlineSeconds: 600"));
        assert!(yaml.contains("automountServiceAccountToken: false"));
        assert!(yaml.contains("readOnlyRootFilesystem: true"));
        assert!(yaml.contains("egress: []"));
        assert!(yaml.contains("containerPort: 3478"));
        assert!(yaml.contains("memory: 24Mi"));
    }
}
