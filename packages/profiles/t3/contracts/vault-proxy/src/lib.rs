use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

wit_bindgen::generate!({
    world: "vault-proxy",
    path: "wit/vault-proxy.wit",
});

const POLICY_MAP: &str = "vault_policies";
const AUDIT_MAP: &str = "vault_audit_head";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialPolicy {
    pub credential_id: String,
    pub placeholder: String,
    pub allowed_hosts: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
    pub block_delete: bool,
    pub read_only: bool,
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct ProxyExecuteRequest {
    pub credential_id: String,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub actor_did: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct ProxyExecuteResponse {
    pub allowed: bool,
    pub status: u16,
    pub body: String,
    pub deny_reason: Option<String>,
    pub audit_hash: String,
    pub signature_hex: String,
}

fn extract_host(url: &str) -> Option<String> {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host_port = without_scheme.split('/').next()?;
    let host = host_port.split(':').next()?;
    Some(host.to_ascii_lowercase())
}

fn extract_path(url: &str) -> String {
    if let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    {
        if let Some(idx) = rest.find('/') {
            return rest[idx..].split('?').next().unwrap_or("/").to_string();
        }
    }
    "/".to_string()
}

fn evaluate_policy(policy: &CredentialPolicy, req: &ProxyExecuteRequest) -> Result<(), String> {
    let method = req.method.to_ascii_uppercase();

    if policy.block_delete && method == "DELETE" {
        return Err("POLICY_DENIED: DELETE method blocked by least-privilege Read-Only / No-Delete guardrail".into());
    }
    if policy.read_only && method != "GET" && method != "HEAD" {
        return Err(format!("POLICY_DENIED: {method} blocked in READ_ONLY mode"));
    }
    if !policy.allowed_methods.iter().any(|m| m.eq_ignore_ascii_case(&method)) {
        return Err(format!("POLICY_DENIED: HTTP method {method} not in allowlist"));
    }

    let host = extract_host(&req.url).ok_or_else(|| "POLICY_DENIED: Invalid URL host".to_string())?;
    if !policy.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
        return Err(format!("EGRESS_DENIED: Host '{host}' is not in TEE egress allowlist"));
    }

    let path = extract_path(&req.url);
    if !policy.allowed_path_prefixes.is_empty()
        && !policy.allowed_path_prefixes.iter().any(|prefix| path.starts_with(prefix))
    {
        return Err(format!("SCOPE_DENIED: Path '{path}' outside permitted API prefixes"));
    }

    if let Some(exp) = policy.expires_at_ms {
        if req.timestamp_ms > exp {
            return Err("POLICY_DENIED: Credential grant expired".into());
        }
    }

    Ok(())
}

fn append_audit_entry(
    actor_did: &str,
    credential_id: &str,
    method: &str,
    url: &str,
    verdict: &str,
    timestamp_ms: u64,
) -> Result<(String, String), String> {
    let prev_hash = t3n::vault_proxy::kv_store::get(AUDIT_MAP, "head")
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_else(|| "0".repeat(64));

    let payload = serde_json::json!({
        "prev_hash": prev_hash,
        "actor_did": actor_did,
        "credential_id": credential_id,
        "method": method,
        "url": url,
        "verdict": verdict,
        "timestamp_ms": timestamp_ms,
    });
    let payload_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(&payload_bytes);
    let entry_hash = hex::encode(hasher.finalize());

    let sig = t3n::vault_proxy::signing::sign(entry_hash.as_bytes())?;
    t3n::vault_proxy::kv_store::set(AUDIT_MAP, "head", entry_hash.as_bytes())?;

    Ok((entry_hash, hex::encode(sig)))
}

struct VaultProxyContract;

impl Guest for VaultProxyContract {
    fn store_policy(input: Vec<u8>) -> Result<Vec<u8>, String> {
        let policy: CredentialPolicy = serde_json::from_slice(&input).map_err(|e| e.to_string())?;
        let key = format!("policy:{}", policy.credential_id);
        let serialized = serde_json::to_vec(&policy).map_err(|e| e.to_string())?;
        t3n::vault_proxy::kv_store::set(POLICY_MAP, &key, &serialized)?;
        Ok(br#"{"ok":true}"#.to_vec())
    }

    fn proxy_execute(input: Vec<u8>) -> Result<Vec<u8>, String> {
        let req: ProxyExecuteRequest = serde_json::from_slice(&input).map_err(|e| e.to_string())?;
        let policy_key = format!("policy:{}", req.credential_id);
        let raw_policy = t3n::vault_proxy::kv_store::get(POLICY_MAP, &policy_key)
            .ok_or_else(|| format!("Credential policy not found: {}", req.credential_id))?;
        let policy: CredentialPolicy = serde_json::from_slice(&raw_policy).map_err(|e| e.to_string())?;

        if let Err(reason) = evaluate_policy(&policy, &req) {
            let (audit_hash, signature_hex) = append_audit_entry(
                &req.actor_did,
                &req.credential_id,
                &req.method,
                &req.url,
                "DENIED",
                req.timestamp_ms,
            )?;
            let resp = ProxyExecuteResponse {
                allowed: false,
                status: 403,
                body: String::new(),
                deny_reason: Some(reason),
                audit_hash,
                signature_hex,
            };
            return serde_json::to_vec(&resp).map_err(|e| e.to_string());
        }

        let headers = req
            .headers
            .iter()
            .map(|(name, value)| t3n::vault_proxy::http_with_placeholders::HttpHeader {
                name: name.clone(),
                value: value.clone(),
            })
            .collect();

        let upstream_resp = t3n::vault_proxy::http_with_placeholders::send(
            &t3n::vault_proxy::http_with_placeholders::HttpRequest {
                method: req.method.clone(),
                url: req.url.clone(),
                headers,
                body: req.body.as_ref().map(|b| b.as_bytes().to_vec()),
            },
        )?;

        let (audit_hash, signature_hex) = append_audit_entry(
            &req.actor_did,
            &req.credential_id,
            &req.method,
            &req.url,
            "ALLOWED",
            req.timestamp_ms,
        )?;

        let resp = ProxyExecuteResponse {
            allowed: true,
            status: upstream_resp.status,
            body: String::from_utf8_lossy(&upstream_resp.body).to_string(),
            deny_reason: None,
            audit_hash,
            signature_hex,
        };
        serde_json::to_vec(&resp).map_err(|e| e.to_string())
    }

    fn verify_audit_head(_input: Vec<u8>) -> Result<Vec<u8>, String> {
        let head = t3n::vault_proxy::kv_store::get(AUDIT_MAP, "head")
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| "0".repeat(64));
        serde_json::to_vec(&serde_json::json!({ "audit_head": head })).map_err(|e| e.to_string())
    }
}

export!(VaultProxyContract);
