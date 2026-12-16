"""Isolated pre-sign experiment. Never modifies the registry or production workspace."""
import json
import pathlib
import shutil
import subprocess
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent

def run(*args, cwd=ROOT, **kwargs):
    return subprocess.run(args, cwd=cwd, check=True, text=True, **kwargs)

def once(s, old, new):
    assert s.count(old) == 1, f"upstream anchor changed: {old[:100]!r}"
    return s.replace(old, new, 1)

metadata = json.loads(run("cargo", "metadata", "--locked", "--format-version", "1",
                          capture_output=True).stdout)
package, = (p for p in metadata["packages"] if p["name"] == "authkestra-op")
assert package["version"] == "0.16.0"
with tempfile.TemporaryDirectory(prefix="forma-presign-") as work:
    work = pathlib.Path(work)
    upstream = work / "authkestra-op"
    shutil.copytree(pathlib.Path(package["manifest_path"]).parent, upstream)
    fixture = work / "fixture"
    shutil.copytree(ROOT, fixture, ignore=shutil.ignore_patterns("target", "dependency-tree.txt"))
    store = upstream / "src/store.rs"
    s = store.read_text()
    s = once(s, "/// A unified store for all OpenID Provider state.", """/// Experimental token-kind-separated extra claims, calculated before issuance.
#[derive(Default)]
pub struct PreSignClaims {
    pub access: std::collections::HashMap<String, serde_json::Value>,
    pub id: std::collections::HashMap<String, serde_json::Value>,
}

/// Claim provider receives only validated subject, client, and granted scope.
pub type PreSignHook = Arc<dyn Fn(String, String, String) ->
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<PreSignClaims, ()>> + Send>>
    + Send + Sync>;

/// A unified store for all OpenID Provider state.""")
    a = s.index("    /// Handle a custom grant type request during token exchange.")
    s = s[:a] + """    /// Optional async hook for the validated authorization-code grant only.
    async fn pre_sign_claims(&mut self, _subject: &str, _client: &str, _scope: &str)
        -> Result<PreSignClaims, ()> {
        Ok(PreSignClaims::default())
    }

""" + s[a:]
    a = s.index("pub struct CompositeOpStore<")
    b = s.index("\n}", a)
    s = s[:b] + "\n    pre_sign_hook: Option<PreSignHook>," + s[b:]
    a = s.index("OpStore for CompositeOpStore<")
    b = s.index("    async fn record_client_assertion_jti(", a)
    s = s[:b] + """    async fn pre_sign_claims(&mut self, subject: &str, client: &str, scope: &str)
        -> Result<PreSignClaims, ()> {
        match &self.pre_sign_hook {
            Some(hook) => hook(subject.to_owned(), client.to_owned(), scope.to_owned()).await,
            None => Ok(PreSignClaims::default()),
        }
    }

""" + s[b:]
    s = once(s, "dpop_nonces: None,", "dpop_nonces: None,\n            pre_sign_hook: None,")
    assert s.count("dpop_nonces: self.dpop_nonces,") == 2
    s = s.replace("dpop_nonces: self.dpop_nonces,", "dpop_nonces: self.dpop_nonces,\n            pre_sign_hook: self.pre_sign_hook,")
    a = s.index("    pub fn with_dpop_nonces(")
    # Insert before its documentation, rather than breaking doc attribution.
    a = s.rfind("    /// Requires every DPoP proof", 0, a)
    assert a >= 0
    s = s[:a] + """    /// Install the experimental claims hook on this store handle.
    pub fn with_pre_sign_hook(mut self, hook: PreSignHook) -> Self {
        self.pre_sign_hook = Some(hook);
        self
    }

""" + s[a:]
    store.write_text(s)

    token = upstream / "src/handlers/token.rs"
    s = token.read_text()
    a = s.index("pub async fn default_handle_authorization_code<")
    b = s.index("\n///", a)
    grant = s[a:b]
    anchor = "    let access_token = match tokens.issue_access_token("
    grant = once(grant, anchor, """    // Both maps are prepared and validated before the first signature.
    let claims = op_store.pre_sign_claims(
        &auth_code.identity.external_id, &client_id, &auth_code.scope,
    ).await.map_err(|_| TokenErrorResponse {
        error: "server_error".into(), error_description: "Claim enrichment failed".into(),
    })?;
    let mut id_extra = crate::amr_acr::id_token_extra_claims(&auth_code.identity, &sanitized_identity);
    merge_pre_sign_claims(&mut extra, claims.access)?;
    merge_pre_sign_claims(&mut id_extra, claims.id)?;

""" + anchor)
    grant = once(grant, """        let id_extra =
            crate::amr_acr::id_token_extra_claims(&auth_code.identity, &sanitized_identity);
""", "")
    helper = """
// Experimental boundary: engine-owned protocol claims cannot be decorated.
fn merge_pre_sign_claims(
    target: &mut HashMap<String, serde_json::Value>,
    proposed: HashMap<String, serde_json::Value>,
) -> Result<(), TokenErrorResponse> {
    const RESERVED: &[&str] = &["iss", "sub", "aud", "exp", "nbf", "iat", "jti",
        "scope", "client_id", "nonce", "cnf", "identity", "azp", "auth_time",
        "acr", "amr", "at_hash", "c_hash", "s_hash", "sid", "act", "may_act",
        "typ", "token_type", "sub_jwk"];
    if proposed.keys().any(|k| k.is_empty() || RESERVED.contains(&k.as_str()) || target.contains_key(k)) {
        return Err(TokenErrorResponse {
            error: "server_error".into(), error_description: "Protected or duplicate claim".into(),
        });
    }
    target.extend(proposed);
    Ok(())
}
"""
    s = s[:a] + grant + helper + s[b:]
    token.write_text(s)

    protocol = fixture / "tests/protocol.rs"
    s = protocol.read_text()
    s = once(s, "        let clients = MemoryStore::<ClientRegistration>::new();", """        Self::new_with_hook(issuer, redirect, None).await
    }

    async fn new_with_hook(issuer: &str, redirect: &str, hook: Option<authkestra_op::store::PreSignHook>) -> Self {
        let clients = MemoryStore::<ClientRegistration>::new();""")
    s = once(s, "        let config = OpConfig {", """        let store = match hook {
            Some(hook) => store.with_pre_sign_hook(hook),
            None => store,
        };
        let config = OpConfig {""")
    s += """
#[tokio::test]
async fn presign_hook_runs_only_after_validation_and_keeps_token_kinds_separate() {
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
    use authkestra_op::store::{PreSignClaims, PreSignHook};
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let hook: PreSignHook = Arc::new(move |subject, client, scope| {
        let count = count.clone();
        Box::pin(async move {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            assert_eq!(subject, "synthetic-user");
            assert_eq!(client, CLIENT);
            assert_eq!(scope, "openid profile");
            Ok(PreSignClaims {
                access: HashMap::from([("membership".into(), json!("gold"))]),
                id: HashMap::from([("display_tier".into(), json!("gold"))]),
            })
        })
    });
    let mut f = Fixture::new_with_hook(ISSUER, REDIRECT, Some(hook)).await;
    let wrong = f.code().await;
    rejected(f.exchange(&wrong, CLIENT, REDIRECT, Some("incorrect-verifier")).await);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let code = f.code().await;
    let response = f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await.ok().expect("valid exchange");
    let access = verify_claims(&f.tokens, &response.access_token);
    let id = verify_claims(&f.tokens, response.id_token.as_ref().unwrap());
    assert_eq!(access["membership"], "gold");
    assert!(access.get("display_tier").is_none());
    assert_eq!(id["display_tier"], "gold");
    assert!(id.get("membership").is_none());
    assert_eq!(id["nonce"], NONCE);
    assert_eq!(access["sub"], "synthetic-user");
    assert_eq!(access["client_id"], CLIENT);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    rejected(f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn presign_hook_errors_and_reserved_claim_collisions_fail_closed() {
    use std::sync::Arc;
    use authkestra_op::store::{PreSignClaims, PreSignHook};
    for reserved in [None, Some("iss"), Some("cnf"), Some("nonce"), Some("amr"), Some("client_id")] {
        let hook: PreSignHook = Arc::new(move |_, _, _| Box::pin(async move {
            let Some(name) = reserved else { return Err(()); };
            Ok(PreSignClaims {
                access: HashMap::from([("membership".into(), json!("gold"))]),
                id: HashMap::from([(name.into(), json!("forbidden"))]),
            })
        }));
        let mut f = Fixture::new_with_hook(ISSUER, REDIRECT, Some(hook)).await;
        let code = f.code().await;
        let result = f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await;
        assert_eq!(result.err().expect("must not return tokens").error, "server_error");
        rejected(f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await);
    }
}
"""
    protocol.write_text(s)
    before = tomllib.loads((fixture / "Cargo.lock").read_text())
    # Resolve only the source override; all registry dependency identities/checksums must stay pinned.
    config = f'patch.crates-io.authkestra-op.path="{upstream}"'
    run("cargo", "--config", config, "metadata", "--offline", "--format-version", "1",
        cwd=fixture, stdout=subprocess.DEVNULL)
    after = tomllib.loads((fixture / "Cargo.lock").read_text())
    def registry(lock):
        return sorted((p["name"], p["version"], p.get("source"), p.get("checksum"))
                      for p in lock["package"] if p["name"] != "authkestra-op")
    assert registry(before) == registry(after), "unexpected dependency resolution drift"
    run("cargo", "--config", config, "test", "--offline", "--locked", cwd=fixture)
