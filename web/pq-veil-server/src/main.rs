mod schema;
mod state;

use std::io::Cursor;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use image::{ImageFormat, RgbImage as ImgRgb};
use pq_veil_core::error::PqVeilError;
use pq_veil_core::hash::digest_to_hex;
use pq_veil_core::identity::Role;
use pq_veil_core::image::RgbImage;
use pq_veil_core::layout::{ImageLayout, LeafAuthKind, QuadPath, RegionMask};
use pq_veil_core::lch::{LchKeyPair, LchParams};
use pq_veil_core::ops::apply_edit;
use pq_veil_core::protocol::{
    create_edit_bundle, derive_img_id, sanitize_edit, sign_auth, EditStep, EditorRule,
    RegionPolicy, VerificationVerdict,
};
use pq_veil_core::tree::ContentTree;
use pq_veil_zk::hierfold::folding::{
    prove_hierfold, verify_hierfold, HierFoldConfig, HierFoldProof,
};
use pq_veil_zk::rp_hash::RpContentTree;
use serde_json::json;
use tower_http::cors::CorsLayer;
use tower_http::services::ServeDir;

use crate::schema::{
    CreateOfflineBundleRequest, CreateOfflineBundleResponse, FaultInjection, ImageDetailResponse,
    ImageSummaryDto, IssueIdentityRequest, IssuedIdentityResponse, LeafCellDto, ProofPayload,
    SanitizeSubmitRequest, SanitizeSubmitResponse, SignAuthRequest, StepSummaryDto,
    StoredImageRecord, VerifyMode, VerifyRequest, VerifyResponse, VersionedEditBundle,
    SCHEMA_VERSION,
};
use crate::state::{unix_now, AppState, StoredIdentity};

type SharedState = Arc<AppState>;

#[tokio::main]
async fn main() {
    let state = Arc::new(AppState::new_with_demo_identities());

    // Locate frontend directory relative to workspace root or current working dir
    let frontend_dir = resolve_frontend_dir();
    println!("PQ-VEIL Web Platform (schema v{SCHEMA_VERSION})");
    println!("Frontend directory: {}", frontend_dir.display());

    let api_router = Router::new()
        .route("/status", get(api_status))
        .route("/sample-image", get(api_sample_image))
        .route("/identities", get(api_list_identities))
        .route("/identities/issue", post(api_issue_identity))
        .route("/images", get(api_list_images))
        .route("/images/:img_id", get(api_get_image))
        .route("/auth/sign", post(api_sign_auth))
        .route("/offline/create-bundle", post(api_create_offline_bundle))
        .route("/sanitizer/submit", post(api_sanitizer_submit))
        .route("/verifier/verify", post(api_verifier_verify))
        .route("/verifier/cache/clear", post(api_clear_cache));

    let app = Router::new()
        .nest("/api/v1", api_router)
        .fallback_service(ServeDir::new(frontend_dir))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    println!("Listening on http://{addr}");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(listener, app).await.expect("server error");
}

fn resolve_frontend_dir() -> PathBuf {
    let candidates = [
        PathBuf::from("web/frontend"),
        PathBuf::from("PQ-VEIL/web/frontend"),
        PathBuf::from("../frontend"),
    ];
    for c in candidates {
        if c.exists() {
            return c;
        }
    }
    PathBuf::from("web/frontend")
}

fn api_err(status: StatusCode, code: &str, message: impl Into<String>) -> axum::response::Response {
    (
        status,
        Json(json!({
            "schema_version": SCHEMA_VERSION,
            "error": true,
            "error_code": code,
            "message": message.into(),
        })),
    )
        .into_response()
}

fn error_code_of(e: &PqVeilError) -> &'static str {
    match e {
        PqVeilError::InvalidDimensions(_) => "INVALID_DIMENSIONS",
        PqVeilError::InvalidLayout(_) => "INVALID_LAYOUT",
        PqVeilError::InvalidPath(_) => "INVALID_PATH",
        PqVeilError::LeafOutOfBounds { .. } => "LEAF_OUT_OF_BOUNDS",
        PqVeilError::BlockSizeMismatch { .. } => "BLOCK_SIZE_MISMATCH",
        PqVeilError::UnauthorizedLeafEdit { .. } => "UNAUTHORIZED_LEAF_EDIT",
        PqVeilError::UnauthorizedPixelWrite { .. } => "UNAUTHORIZED_PIXEL_WRITE",
        PqVeilError::InvalidOpParams(_) => "INVALID_OP_PARAMS",
        PqVeilError::InvalidProof => "INVALID_PROOF",
        PqVeilError::CryptoError(_) => "CRYPTO_ERROR",
        PqVeilError::InvalidSignature => "INVALID_SIGNATURE",
        PqVeilError::InvalidIdentity(_) => "INVALID_IDENTITY",
        PqVeilError::LchNormExceeded { .. } => "LCH_NORM_EXCEEDED",
        PqVeilError::LchError(_) => "LCH_ERROR",
        PqVeilError::PolicyViolation(_) => "POLICY_VIOLATION",
        PqVeilError::BindingMismatch(_) => "BINDING_MISMATCH",
        PqVeilError::AuthRootMismatch => "AUTH_ROOT_MISMATCH",
        PqVeilError::ContentRootMismatch(_) => "CONTENT_ROOT_MISMATCH",
        PqVeilError::IncompleteMaterial(_) => "INCOMPLETE_MATERIAL",
    }
}

fn rgb_to_png_b64(img: &RgbImage) -> Result<String, String> {
    let buf = ImgRgb::from_raw(img.width, img.height, img.data.clone())
        .ok_or_else(|| "failed to construct image buffer".to_string())?;
    let mut png_bytes = Vec::new();
    buf.write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .map_err(|e| format!("PNG encode failed: {e}"))?;
    Ok(format!("data:image/png;base64,{}", B64.encode(&png_bytes)))
}

fn decode_image_b64(input: &str) -> Result<RgbImage, String> {
    let stripped = match input.split_once(',') {
        Some((prefix, rest)) if prefix.starts_with("data:") => rest,
        _ => input,
    };
    let raw = B64
        .decode(stripped.trim())
        .map_err(|e| format!("invalid base64 image: {e}"))?;
    let dyn_img = image::load_from_memory(&raw).map_err(|e| format!("image decode error: {e}"))?;
    let rgb = dyn_img.to_rgb8();
    let (w, h) = rgb.dimensions();
    if w > 1024 || h > 1024 {
        return Err(format!(
            "image {w}x{h} exceeds prototype interactive limit (max 1024x1024)"
        ));
    }
    RgbImage::new(w, h, rgb.into_raw()).map_err(|e| e.to_string())
}

async fn api_status(State(state): State<SharedState>) -> impl IntoResponse {
    let id_count = state.identities.read().unwrap().len();
    let img_count = state.images.read().unwrap().len();
    let cached_count = state.verify_cache.read().unwrap().len();
    Json(json!({
        "schema_version": SCHEMA_VERSION,
        "system": "PQ-VEIL",
        "ca_pk_fingerprint": state.ca_pk_fingerprint(),
        "identities_count": id_count,
        "images_count": img_count,
        "cached_images_count": cached_count,
        "capabilities": {
            "phase1_pqc_auth": true,
            "phase2_zkp_backend": true,
            "phase3_incremental_verify": true
        }
    }))
}

async fn api_clear_cache(State(state): State<SharedState>) -> impl IntoResponse {
    let prev = {
        let mut cache = state.verify_cache.write().unwrap();
        let n = cache.len();
        cache.clear();
        n
    };
    Json(json!({
        "schema_version": SCHEMA_VERSION,
        "cleared_entries": prev,
        "message": format!("已清空 {prev} 条可信子树验证缓存")
    }))
}

/// Generate a crisp 128x128 synthetic medical/ID-card-style sample image for instant testing.
async fn api_sample_image() -> impl IntoResponse {
    let w = 128u32;
    let h = 128u32;
    let img = RgbImage::from_fn(w, h, |x, y| {
        // Background grid + subtle gradient
        let mut r = (24 + (x * 3 / 2) % 80) as u8;
        let mut g = (38 + (y * 3 / 2) % 90) as u8;
        let mut b = (62 + ((x ^ y) % 70)) as u8;

        // Sensitive Zone A (top-left "patient face / avatar" box [16..56, 16..56])
        if (16..56).contains(&x) && (16..56).contains(&y) {
            let dx = x as i32 - 36;
            let dy = y as i32 - 36;
            if dx * dx + dy * dy < 16 * 16 {
                r = (230u32.saturating_sub((x * 2) % 40)) as u8;
                g = (175u32.saturating_sub((y * 2) % 35)) as u8;
                b = 140;
            } else {
                r = 52;
                g = 78;
                b = 110;
            }
        }
        // Sensitive Zone B (bottom-right "ID / license plate" stripe [68..116, 76..112])
        if (68..116).contains(&x) && (76..112).contains(&y) {
            if ((x / 4) + (y / 4)) % 2 == 0 {
                r = 245;
                g = 205;
                b = 65;
            } else {
                r = 35;
                g = 45;
                b = 65;
            }
        }
        // Fine border frame
        if x < 2 || y < 2 || x >= w - 2 || y >= h - 2 {
            r = 100;
            g = 210;
            b = 255;
        }
        [r, g, b]
    })
    .unwrap();

    match rgb_to_png_b64(&img) {
        Ok(png_b64) => Json(json!({
            "schema_version": SCHEMA_VERSION,
            "width": w,
            "height": h,
            "image_b64": png_b64,
            "suggested_rules": [
                { "editor_id": "editor_alice", "rect": { "x0": 12, "y0": 12, "x1": 60, "y1": 60 } },
                { "editor_id": "editor_bob", "rect": { "x0": 64, "y0": 72, "x1": 120, "y1": 116 } }
            ]
        }))
        .into_response(),
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, "ENCODE_ERROR", e),
    }
}

async fn api_list_identities(State(state): State<SharedState>) -> impl IntoResponse {
    let guard = state.identities.read().unwrap();
    let list: Vec<_> = guard.values().map(|id| id.summary()).collect();
    Json(json!({
        "schema_version": SCHEMA_VERSION,
        "ca_pk_fingerprint": state.ca_pk_fingerprint(),
        "identities": list
    }))
}

async fn api_issue_identity(
    State(state): State<SharedState>,
    Json(req): Json<IssueIdentityRequest>,
) -> impl IntoResponse {
    let uid = req.user_id.trim().to_string();
    if uid.is_empty() {
        return api_err(StatusCode::BAD_REQUEST, "INVALID_IDENTITY", "user_id 不能为空");
    }
    {
        let guard = state.identities.read().unwrap();
        if guard.contains_key(&uid) {
            return api_err(
                StatusCode::CONFLICT,
                "IDENTITY_EXISTS",
                format!("身份 '{uid}' 已存在"),
            );
        }
    }

    let (cert, sk) = match state.ca.issue_identity(&uid, req.role, unix_now()) {
        Ok(pair) => pair,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, error_code_of(&e), e.to_string()),
    };

    let stored = StoredIdentity {
        cert,
        sk: sk.clone(),
    };
    let summary = stored.summary();
    state.identities.write().unwrap().insert(uid, stored);

    Json(IssuedIdentityResponse {
        schema_version: SCHEMA_VERSION.into(),
        summary,
        offline_secret_key: sk,
    })
    .into_response()
}

fn summarize_image(rec: &StoredImageRecord, cached_in_verifier: bool) -> ImageSummaryDto {
    let padded_curr = rec
        .current_image
        .pad_to_layout(&rec.auth_cert.layout)
        .unwrap();
    let r_curr = ContentTree::build(rec.auth_cert.img_id, &padded_curr)
        .unwrap()
        .root();
    let union = rec
        .auth_cert
        .policy
        .union_editable_region(&rec.auth_cert.layout)
        .unwrap();

    ImageSummaryDto {
        img_id_hex: rec.img_id_hex.clone(),
        title: rec.title.clone(),
        issuer_id: rec.auth_cert.issuer_cert.user_id.clone(),
        width: rec.orig_image.width,
        height: rec.orig_image.height,
        block_size: rec.auth_cert.layout.block_size,
        depth: rec.auth_cert.layout.depth,
        lch_profile: rec.lch_profile.clone(),
        r_orig_hex: digest_to_hex(&rec.auth_cert.r_orig),
        r_auth_hex: digest_to_hex(&rec.auth_cert.r_auth),
        r_current_hex: digest_to_hex(&r_curr),
        edit_count: rec.steps.len(),
        editable_leaves_count: union.editable_leaf_indices().len(),
        total_leaves_count: rec.auth_cert.layout.num_leaves(),
        sign_elapsed_ms: rec.sign_elapsed_ms,
        cached_in_verifier,
    }
}

async fn api_list_images(State(state): State<SharedState>) -> impl IntoResponse {
    let guard = state.images.read().unwrap();
    let cache = state.verify_cache.read().unwrap();
    let list: Vec<ImageSummaryDto> = guard
        .values()
        .map(|rec| summarize_image(rec, cache.contains(&rec.auth_cert.img_id)))
        .collect();
    Json(json!({
        "schema_version": SCHEMA_VERSION,
        "images": list
    }))
}

async fn api_get_image(
    State(state): State<SharedState>,
    Path(img_id_hex): Path<String>,
) -> impl IntoResponse {
    let guard = state.images.read().unwrap();
    let rec = match guard.get(&img_id_hex) {
        Some(r) => r,
        None => {
            return api_err(
                StatusCode::NOT_FOUND,
                "IMAGE_NOT_FOUND",
                format!("未找到图像 {img_id_hex}"),
            )
        }
    };

    let cached_in_verifier = state
        .verify_cache
        .read()
        .unwrap()
        .contains(&rec.auth_cert.img_id);
    let summary = summarize_image(rec, cached_in_verifier);
    let orig_png_b64 = match rgb_to_png_b64(&rec.orig_image) {
        Ok(s) => s,
        Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "ENCODE_ERROR", e),
    };
    let current_png_b64 = match rgb_to_png_b64(&rec.current_image) {
        Ok(s) => s,
        Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "ENCODE_ERROR", e),
    };

    let union = rec
        .auth_cert
        .policy
        .union_editable_region(&rec.auth_cert.layout)
        .unwrap();
    let mut leaf_map = Vec::with_capacity(union.leaves.len());
    for (idx, kind) in union.leaves.iter().enumerate() {
        let p = QuadPath::from_leaf_index(idx, rec.auth_cert.layout.depth).unwrap();
        let (bx, by) = p.to_leaf_coords();
        let kind_str = match kind {
            LeafAuthKind::Immutable => "immutable",
            LeafAuthKind::FullEditable => "full_editable",
            LeafAuthKind::PartialEditable(_) => "partial_editable",
        };
        leaf_map.push(LeafCellDto {
            leaf_idx: idx,
            bx,
            by,
            kind: kind_str.into(),
        });
    }

    Json(ImageDetailResponse {
        schema_version: SCHEMA_VERSION.into(),
        summary,
        layout: rec.auth_cert.layout.clone(),
        policy_id_hex: digest_to_hex(&rec.auth_cert.policy_id),
        orig_png_b64,
        current_png_b64,
        rules: rec.rules_input.clone(),
        leaf_map,
        steps: rec.step_summaries.clone(),
        auth_cert: rec.auth_cert.clone(),
        current_randomness_leaves: rec.current_randomness.len(),
    })
    .into_response()
}

async fn api_sign_auth(
    State(state): State<SharedState>,
    Json(req): Json<SignAuthRequest>,
) -> impl IntoResponse {
    let t0 = Instant::now();

    let (issuer_cert, issuer_sk) = {
        let guard = state.identities.read().unwrap();
        match guard.get(&req.issuer_id) {
            Some(id) if id.cert.role == Role::Issuer => (id.cert.clone(), id.sk.clone()),
            Some(_) => {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "ROLE_MISMATCH",
                    format!("'{}' 不是 Issuer 角色", req.issuer_id),
                )
            }
            None => {
                return api_err(
                    StatusCode::NOT_FOUND,
                    "IDENTITY_NOT_FOUND",
                    format!("未找到授权者 '{}'", req.issuer_id),
                )
            }
        }
    };

    let orig_image = match decode_image_b64(&req.image_b64) {
        Ok(img) => img,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, "IMAGE_DECODE_ERROR", e),
    };

    let layout = match ImageLayout::for_image(orig_image.width, orig_image.height, req.block_size) {
        Ok(l) => l,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, error_code_of(&e), e.to_string()),
    };

    if req.rules.is_empty() {
        return api_err(
            StatusCode::BAD_REQUEST,
            "POLICY_VIOLATION",
            "至少需要配置一条编辑者区域授权规则",
        );
    }

    let lch_params = match req.lch_profile.as_str() {
        "standard" => LchParams::standard(),
        _ => LchParams::fast_test(),
    };
    let ch_kp = match LchKeyPair::generate(lch_params) {
        Ok(kp) => kp,
        Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, error_code_of(&e), e.to_string()),
    };

    let nonce = format!("pqveil-{}-{}", unix_now(), state.next_seq());
    let img_id = derive_img_id(
        &issuer_cert.ml_dsa_pk,
        nonce.as_bytes(),
        &layout.layout_hash(),
    );

    let mut rules = Vec::with_capacity(req.rules.len());
    for r in &req.rules {
        if r.rect.x1 <= r.rect.x0 || r.rect.y1 <= r.rect.y0 {
            return api_err(
                StatusCode::BAD_REQUEST,
                "POLICY_VIOLATION",
                format!("编辑者 '{}' 的矩形区域无效（需满足 x1 > x0 且 y1 > y0）", r.editor_id),
            );
        }
        let mask = RegionMask::from_rect(
            layout.clone(),
            r.rect.x0,
            r.rect.y0,
            r.rect.x1,
            r.rect.y1,
        );
        if mask.editable_leaf_indices().is_empty() {
            return api_err(
                StatusCode::BAD_REQUEST,
                "POLICY_VIOLATION",
                format!("编辑者 '{}' 的授权区域未覆盖任何有效图像像素", r.editor_id),
            );
        }
        rules.push(EditorRule {
            editor_id: r.editor_id.clone(),
            allowed_region: mask,
            allowed_ops: r.allowed_ops.clone(),
        });
    }

    let policy = RegionPolicy {
        img_id,
        layout_hash: layout.layout_hash(),
        rules,
        ch_pk: ch_kp.pk,
    };

    let (auth_cert, initial_randomness) = match sign_auth(
        state.ca.public_key(),
        issuer_cert,
        &issuer_sk,
        &orig_image,
        layout,
        policy,
    ) {
        Ok(res) => res,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, error_code_of(&e), e.to_string()),
    };

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let img_id_hex = digest_to_hex(&img_id);
    let title = if req.title.trim().is_empty() {
        format!("Image-{}", &img_id_hex[..8])
    } else {
        req.title.trim().to_string()
    };

    let stored = StoredImageRecord {
        img_id_hex: img_id_hex.clone(),
        title,
        lch_profile: req.lch_profile,
        orig_image: orig_image.clone(),
        current_image: orig_image,
        auth_cert,
        ch_sk: ch_kp.sk,
        current_randomness: initial_randomness,
        rules_input: req.rules,
        steps: Vec::new(),
        step_summaries: Vec::new(),
        zkp_proofs: Vec::new(),
        sign_elapsed_ms: elapsed_ms,
    };

    let summary = summarize_image(&stored, false);
    state.images.write().unwrap().insert(img_id_hex, stored);

    Json(json!({
        "schema_version": SCHEMA_VERSION,
        "summary": summary
    }))
    .into_response()
}

async fn api_create_offline_bundle(
    State(state): State<SharedState>,
    Json(req): Json<CreateOfflineBundleRequest>,
) -> impl IntoResponse {
    let t0 = Instant::now();

    let (editor_cert, editor_sk) = {
        let guard = state.identities.read().unwrap();
        match guard.get(&req.editor_id) {
            Some(id) if id.cert.role == Role::Editor => (id.cert.clone(), id.sk.clone()),
            Some(_) => {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "ROLE_MISMATCH",
                    format!("'{}' 不是 Editor 角色", req.editor_id),
                )
            }
            None => {
                return api_err(
                    StatusCode::NOT_FOUND,
                    "IDENTITY_NOT_FOUND",
                    format!("未找到编辑者 '{}'", req.editor_id),
                )
            }
        }
    };

    let (auth_cert, current_image) = {
        let guard = state.images.read().unwrap();
        match guard.get(&req.img_id_hex) {
            Some(rec) => (rec.auth_cert.clone(), rec.current_image.clone()),
            None => {
                return api_err(
                    StatusCode::NOT_FOUND,
                    "IMAGE_NOT_FOUND",
                    format!("未找到图像 {}", req.img_id_hex),
                )
            }
        }
    };

    let requested_region = RegionMask::from_rect(
        auth_cert.layout.clone(),
        req.rect.x0,
        req.rect.y0,
        req.rect.x1,
        req.rect.y1,
    );

    let outcome = match apply_edit(&current_image, &requested_region, &req.op) {
        Ok(o) => o,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, error_code_of(&e), e.to_string()),
    };

    let req_id = req
        .req_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("req-{}-{}", unix_now(), state.next_seq()));

    let bundle = match create_edit_bundle(
        req_id,
        &auth_cert,
        editor_cert,
        &editor_sk,
        &current_image,
        requested_region.clone(),
        req.op.clone(),
    ) {
        Ok(b) => b,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, error_code_of(&e), e.to_string()),
    };

    // Phase 2: Generate real 128-bit Post-Quantum HierFold-PQ Zero-Knowledge Proof if enabled.
    let (proof_payload, zkp_prove_ms, zkp_proof_kb) = if req.enable_hierfold_zkp {
        match prove_hierfold(
            &current_image,
            &outcome.edited_image,
            auth_cert.img_id,
            &requested_region,
            &req.op,
            HierFoldConfig::a4_full_hierfold_pq(),
        ) {
            Ok((zk_proof, tel)) => {
                let pub_hash = zk_proof.public_inputs_hash_hex();
                let proof_json = match serde_json::to_vec(&zk_proof) {
                    Ok(v) => v,
                    Err(e) => {
                        return api_err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "ZK_SERIALIZE_ERROR",
                            e.to_string(),
                        )
                    }
                };
                (
                    ProofPayload::Phase2ZkProof {
                        zk_backend: "hierfold-pq-128".to_string(),
                        proof_bytes_b64: B64.encode(&proof_json),
                        public_inputs_hash: pub_hash,
                    },
                    Some(tel.total_prove_ms),
                    Some(tel.proof_bytes as f64 / 1024.0),
                )
            }
            Err(e) => {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "ZK_PROVE_FAILED",
                    format!("HierFold-PQ 零知识证明生成失败: {e}"),
                )
            }
        }
    } else {
        (ProofPayload::Phase1DeterministicReference, None, None)
    };

    let preview_png_b64 = match rgb_to_png_b64(&outcome.edited_image) {
        Ok(s) => s,
        Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "ENCODE_ERROR", e),
    };

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Json(CreateOfflineBundleResponse {
        schema_version: SCHEMA_VERSION.into(),
        versioned_bundle: VersionedEditBundle {
            schema_version: SCHEMA_VERSION.into(),
            img_id_hex: req.img_id_hex,
            bundle,
            proof_payload,
        },
        preview_png_b64,
        write_leaves_count: outcome.write_leaves.len(),
        neighborhood_leaves_count: outcome.read_only_neighborhood_leaves.len(),
        elapsed_ms,
        zkp_prove_ms,
        zkp_proof_kb,
    })
    .into_response()
}

async fn api_sanitizer_submit(
    State(state): State<SharedState>,
    Json(req): Json<SanitizeSubmitRequest>,
) -> impl IntoResponse {
    let t0 = Instant::now();

    let sanitizer_id = req
        .sanitizer_id
        .unwrap_or_else(|| "platform_sanitizer".to_string());
    let (sanitizer_cert, sanitizer_sk) = {
        let guard = state.identities.read().unwrap();
        match guard.get(&sanitizer_id) {
            Some(id) if id.cert.role == Role::Sanitizer => (id.cert.clone(), id.sk.clone()),
            _ => {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "INVALID_IDENTITY",
                    format!("无效的平台净化者身份 '{sanitizer_id}'"),
                )
            }
        }
    };

    let receipt_id = format!("rec-{}-{}", unix_now(), state.next_seq());
    let mut guard = state.images.write().unwrap();
    let rec = match guard.get_mut(&req.versioned_bundle.img_id_hex) {
        Some(r) => r,
        None => {
            return api_err(
                StatusCode::NOT_FOUND,
                "IMAGE_NOT_FOUND",
                format!("未找到图像 {}", req.versioned_bundle.img_id_hex),
            )
        }
    };

    let new_img = match RgbImage::new(
        req.versioned_bundle.bundle.edited_width,
        req.versioned_bundle.bundle.edited_height,
        req.versioned_bundle.bundle.edited_rgb_data.clone(),
    ) {
        Ok(img) => img,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, error_code_of(&e), e.to_string()),
    };

    // Phase 2: Verify HierFold-PQ zero-knowledge proof if submitted (real verification, no HTTP 501 stub!).
    let (proof_mode, verified_zkp) = match &req.versioned_bundle.proof_payload {
        ProofPayload::Phase1DeterministicReference => {
            ("phase1_deterministic_reference".to_string(), None)
        }
        ProofPayload::Phase2ZkProof {
            zk_backend,
            proof_bytes_b64,
            public_inputs_hash,
        } => {
            if zk_backend != "hierfold-pq-128" {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "UNSUPPORTED_ZK_BACKEND",
                    format!("不支持的 ZKP 后端 '{zk_backend}'，仅接受 'hierfold-pq-128'"),
                );
            }
            if proof_bytes_b64.len() > 8 * 1024 * 1024 {
                return api_err(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "ZK_PROOF_TOO_LARGE",
                    "HierFold-PQ 证明负载超过 8 MB 安全上限",
                );
            }
            let raw = match B64.decode(proof_bytes_b64) {
                Ok(b) => b,
                Err(e) => {
                    return api_err(
                        StatusCode::BAD_REQUEST,
                        "ZK_DECODE_ERROR",
                        format!("ZKP Base64 解码失败: {e}"),
                    )
                }
            };
            let zk_proof: HierFoldProof = match serde_json::from_slice(&raw) {
                Ok(p) => p,
                Err(e) => {
                    return api_err(
                        StatusCode::BAD_REQUEST,
                        "ZK_DESERIALIZE_ERROR",
                        format!("HierFold-PQ 证明反序列化失败: {e}"),
                    )
                }
            };
            if zk_proof.public_inputs_hash_hex() != *public_inputs_hash {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "ZK_PUBLIC_INPUTS_MISMATCH",
                    "HierFold-PQ 公开输入哈希与提交负载不匹配（防替换拦截）",
                );
            }
            if zk_proof.public_inputs.img_id != rec.auth_cert.img_id
                || zk_proof.public_inputs.layout != rec.auth_cert.layout
                || zk_proof.public_inputs.region != req.versioned_bundle.bundle.request.requested_region
                || zk_proof.public_inputs.op != req.versioned_bundle.bundle.request.op
            {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "ZK_CONTEXT_MISMATCH",
                    "HierFold-PQ 证明绑定图像 ID、布局、编辑区域或算子与编辑请求不一致",
                );
            }
            let old_padded = match rec.current_image.pad_to_layout(&rec.auth_cert.layout) {
                Ok(p) => p,
                Err(e) => return api_err(StatusCode::BAD_REQUEST, error_code_of(&e), e.to_string()),
            };
            let new_padded = match new_img.pad_to_layout(&rec.auth_cert.layout) {
                Ok(p) => p,
                Err(e) => return api_err(StatusCode::BAD_REQUEST, error_code_of(&e), e.to_string()),
            };
            let r_old_rp = match RpContentTree::build(rec.auth_cert.img_id, &old_padded) {
                Ok(t) => t.root(),
                Err(e) => {
                    return api_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "RP_TREE_ERROR",
                        e.to_string(),
                    )
                }
            };
            let r_new_rp = match RpContentTree::build(rec.auth_cert.img_id, &new_padded) {
                Ok(t) => t.root(),
                Err(e) => {
                    return api_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "RP_TREE_ERROR",
                        e.to_string(),
                    )
                }
            };
            if let Err(e) = verify_hierfold(&zk_proof, r_old_rp, r_new_rp) {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "ZK_PROOF_INVALID",
                    format!("HierFold-PQ 128-bit 零知识验证失败: {e}"),
                );
            }
            ("phase2_hierfold_pq_128".to_string(), Some(zk_proof))
        }
    };

    let (receipt, next_randomness) = match sanitize_edit(
        &receipt_id,
        state.ca.public_key(),
        &rec.auth_cert,
        sanitizer_cert,
        &sanitizer_sk,
        &rec.ch_sk,
        &rec.current_image,
        &rec.current_randomness,
        &req.versioned_bundle.bundle,
    ) {
        Ok(res) => res,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, error_code_of(&e), e.to_string()),
    };

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let adapted_leaves_count = receipt.adapted_randomness.len();
    let r_auth_hex = digest_to_hex(&receipt.r_auth);
    let r_auth_preserved = receipt.r_auth == rec.auth_cert.r_auth;
    let r_old_hex = digest_to_hex(&receipt.r_old);
    let r_new_hex = digest_to_hex(&receipt.r_new);

    rec.current_image = new_img.clone();
    rec.current_randomness = next_randomness;
    let step_index = rec.steps.len() + 1;
    rec.step_summaries.push(StepSummaryDto {
        step_index,
        req_id: req.versioned_bundle.bundle.request.req_id.clone(),
        receipt_id,
        editor_id: req
            .versioned_bundle
            .bundle
            .request
            .editor_cert
            .user_id
            .clone(),
        sanitizer_id,
        op: req.versioned_bundle.bundle.request.op.clone(),
        r_old_hex: r_old_hex.clone(),
        r_new_hex: r_new_hex.clone(),
        adapted_leaves_count,
        proof_mode,
        elapsed_ms,
    });
    rec.steps.push(EditStep {
        request: req.versioned_bundle.bundle.request,
        receipt: receipt.clone(),
    });
    rec.zkp_proofs.push(verified_zkp);

    let current_png_b64 = match rgb_to_png_b64(&new_img) {
        Ok(s) => s,
        Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "ENCODE_ERROR", e),
    };

    Json(SanitizeSubmitResponse {
        schema_version: SCHEMA_VERSION.into(),
        receipt,
        r_auth_hex,
        r_auth_preserved,
        r_old_hex,
        r_new_hex,
        adapted_leaves_count,
        elapsed_ms,
        current_png_b64,
        edit_count: rec.steps.len(),
    })
    .into_response()
}

async fn api_verifier_verify(
    State(state): State<SharedState>,
    Json(req): Json<VerifyRequest>,
) -> impl IntoResponse {
    let guard = state.images.read().unwrap();
    let rec = match guard.get(&req.img_id_hex) {
        Some(r) => r,
        None => {
            return api_err(
                StatusCode::NOT_FOUND,
                "IMAGE_NOT_FOUND",
                format!("未找到图像 {}", req.img_id_hex),
            )
        }
    };

    let mut test_image = rec.current_image.clone();
    let mut test_rand = rec.current_randomness.clone();
    let mut test_steps = rec.steps.clone();
    let mut test_zkps = rec.zkp_proofs.clone();
    let union = rec
        .auth_cert
        .policy
        .union_editable_region(&rec.auth_cert.layout)
        .unwrap();

    // Apply requested security counterexample fault injection (in-memory only, never mutates stored state)
    match req.fault_injection {
        FaultInjection::None => {}
        FaultInjection::TamperImmutablePixel => {
            // Find an immutable pixel and flip 1 LSB
            let mut flipped = false;
            'outer: for y in 0..test_image.height {
                for x in 0..test_image.width {
                    if !union.is_pixel_editable(x, y) {
                        let px = test_image.get_pixel(x, y);
                        test_image.set_pixel(x, y, [px[0] ^ 1, px[1], px[2]]);
                        flipped = true;
                        break 'outer;
                    }
                }
            }
            if !flipped {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "NO_IMMUTABLE_PIXEL",
                    "当前整图均被设为可编辑，无法注入不可编辑区像素篡改反例",
                );
            }
        }
        FaultInjection::TamperBoundaryReadonlyPixel => {
            // Find a read-only pixel inside a PartialEditable leaf and flip 1 LSB
            let mut flipped = false;
            let b = rec.auth_cert.layout.block_size;
            for (idx, kind) in union.leaves.iter().enumerate() {
                if let LeafAuthKind::PartialEditable(mask) = kind {
                    let p = QuadPath::from_leaf_index(idx, rec.auth_cert.layout.depth).unwrap();
                    let (bx, by) = p.to_leaf_coords();
                    for ly in 0..b {
                        for lx in 0..b {
                            let gx = bx * b + lx;
                            let gy = by * b + ly;
                            if gx < test_image.width
                                && gy < test_image.height
                                && !mask.get(lx, ly)
                            {
                                let px = test_image.get_pixel(gx, gy);
                                test_image.set_pixel(gx, gy, [px[0] ^ 1, px[1], px[2]]);
                                flipped = true;
                                break;
                            }
                        }
                        if flipped {
                            break;
                        }
                    }
                }
                if flipped {
                    break;
                }
            }
            if !flipped {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "NO_PARTIAL_LEAF",
                    "当前授权区域恰好整块对齐，没有边界掩码叶块可注入反例",
                );
            }
        }
        FaultInjection::SwapLeafRandomness => {
            let keys: Vec<usize> = test_rand.keys().copied().collect();
            if keys.len() < 2 {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "TOO_FEW_EDITABLE_LEAVES",
                    "可编辑叶块少于 2 个，无法注入跨位置互换随机量反例",
                );
            }
            let r0 = test_rand.get(&keys[0]).unwrap().clone();
            let r1 = test_rand.get(&keys[1]).unwrap().clone();
            test_rand.insert(keys[0], r1);
            test_rand.insert(keys[1], r0);
        }
        FaultInjection::SkipIntermediateStep => {
            if test_steps.len() < 2 {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "NEED_MULTIPLE_EDITS",
                    "请先完成至少 2 次连续编辑，再测试跳过中间版本（断链）反例",
                );
            }
            test_steps.remove(0);
        }
        FaultInjection::DropEditChain => {
            if test_steps.is_empty() {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "NO_EDITS_YET",
                    "当前图像尚未编辑过，请先执行 1 次编辑再测试丢弃编辑链反例",
                );
            }
            test_steps.clear();
            test_zkps.clear();
        }
        FaultInjection::TamperZkProof => {
            let mut tampered = false;
            for opt in test_zkps.iter_mut().rev() {
                if let Some(p) = opt {
                    if let Some(first_c) = p.row_commits.first_mut() {
                        first_c.elems[0].coeffs[0] ^= 1;
                        tampered = true;
                        break;
                    }
                }
            }
            if !tampered {
                return api_err(
                    StatusCode::BAD_REQUEST,
                    "NO_ZKP_YET",
                    "当前尚无 HierFold-PQ 零知识证明步骤，请先启用 ZKP 执行 1 次编辑再注入反例",
                );
            }
        }
    }

    // Start timing strictly around cryptographic + incremental cache + ZKP verification.
    let t0 = Instant::now();
    let commit_cache = req.fault_injection == FaultInjection::None;

    let (prev_cached_steps, report) = {
        let mut cache = state.verify_cache.write().unwrap();
        let prev_steps = cache
            .get(&rec.auth_cert.img_id)
            .map(|e| e.cached_step_count)
            .unwrap_or(0);
        let rep_res = match req.verify_mode {
            VerifyMode::Full => cache.verify_full_and_cache(
                state.ca.public_key(),
                &rec.auth_cert,
                &test_image,
                &test_rand,
                &test_steps,
                commit_cache,
            ),
            VerifyMode::CachedIncremental => cache.verify_incremental(
                state.ca.public_key(),
                &rec.auth_cert,
                &test_image,
                &test_rand,
                &test_steps,
                commit_cache,
            ),
        };
        match rep_res {
            Ok(rep) => (prev_steps, rep),
            Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, error_code_of(&e), e.to_string()),
        }
    };

    let auth_ok = matches!(
        report.verdict,
        VerificationVerdict::VerifiedOriginal { .. } | VerificationVerdict::VerifiedEdited { .. }
    );

    // Phase 2 + 3: Original-image-free HierFold-PQ ZKP verification.
    // On a clean CachedIncremental hit, only verify newly appended delta ZKP steps!
    let mut zkp_verified_steps = 0usize;
    let mut zkp_error: Option<String> = None;
    if auth_ok {
        let start_idx = if req.verify_mode == VerifyMode::CachedIncremental
            && report.cache_hit
            && req.fault_injection == FaultInjection::None
        {
            prev_cached_steps.min(test_zkps.len())
        } else {
            0
        };
        for (idx, opt_p) in test_zkps.iter().enumerate().skip(start_idx) {
            if let Some(zkp) = opt_p {
                if let Err(e) = verify_hierfold(
                    zkp,
                    zkp.public_inputs.r_old,
                    zkp.public_inputs.r_new,
                ) {
                    if commit_cache {
                        state.verify_cache.write().unwrap().remove(&rec.auth_cert.img_id);
                    }
                    zkp_error = Some(format!(
                        "步骤 #{} HierFold-PQ 零知识验证失败（拦截篡改）: {e}",
                        idx + 1
                    ));
                    break;
                }
                zkp_verified_steps += 1;
            }
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let r_current_hex = match &report.verdict {
        VerificationVerdict::VerifiedOriginal { r_orig, .. } => digest_to_hex(r_orig),
        VerificationVerdict::VerifiedEdited { r_current, .. } => digest_to_hex(r_current),
        VerificationVerdict::IncompleteOrInvalid { .. } => {
            let padded = test_image.pad_to_layout(&rec.auth_cert.layout).unwrap();
            digest_to_hex(
                &ContentTree::build(rec.auth_cert.img_id, &padded)
                    .unwrap()
                    .root(),
            )
        }
    };

    let mode_tag = if req.verify_mode == VerifyMode::CachedIncremental && report.cache_hit {
        format!(
            "【可信缓存命中：复用 {}/{} 叶块，仅重算 {} 叶块 + {} 内部节点】",
            report.reused_leaves,
            report.total_leaves,
            report.recomputed_leaves,
            report.recomputed_internal_nodes
        )
    } else if req.verify_mode == VerifyMode::CachedIncremental {
        "【首次冷启动回退 Full 并已写入可信子树缓存】".to_string()
    } else {
        "【Full 完整验证，已刷新可信子树缓存】".to_string()
    };

    let (verdict, ok, detail, error_code, edit_count, zkp_detail) = if let Some(zerr) = zkp_error {
        (
            "IncompleteOrInvalid".to_string(),
            false,
            zerr.clone(),
            Some("ZK_PROOF_INVALID".to_string()),
            test_steps.len(),
            Some(zerr),
        )
    } else {
        match report.verdict {
            VerificationVerdict::VerifiedOriginal { .. } => (
                "VerifiedOriginal".to_string(),
                true,
                format!("内容一致：来源签名有效，稳定授权根与原始内容根 R_orig 严格匹配。{mode_tag}"),
                None,
                0,
                None,
            ),
            VerificationVerdict::VerifiedEdited { edit_count, .. } => {
                let zmsg = if zkp_verified_steps > 0 {
                    Some(format!(
                        "无原图 HierFold-PQ 128-bit 零知识验证通过（本次校验 {zkp_verified_steps} 步：C1 原图根绑定 + C2 新图根绑定 + C3 算子/LogUp 约束全部成立）。"
                    ))
                } else if req.verify_mode == VerifyMode::CachedIncremental && report.cache_hit && report.verified_new_steps == 0 {
                    Some("可信缓存命中且无新增编辑步骤，历史 HierFold-PQ 证明已通过可信缓存免重复核验。".to_string())
                } else {
                    None
                };
                (
                    "VerifiedEdited".to_string(),
                    true,
                    format!(
                        "已认证编辑：来源、{edit_count} 次编辑链与稳定授权根 R_auth 全部通过。{mode_tag}"
                    ),
                    None,
                    edit_count,
                    zmsg,
                )
            }
            VerificationVerdict::IncompleteOrInvalid { reason } => (
                "IncompleteOrInvalid".to_string(),
                false,
                reason,
                Some("INCOMPLETE_OR_INVALID".to_string()),
                test_steps.len(),
                None,
            ),
        }
    };

    Json(VerifyResponse {
        schema_version: SCHEMA_VERSION.into(),
        verify_mode: req.verify_mode,
        fault_injection: req.fault_injection,
        verdict,
        ok,
        detail,
        error_code,
        r_orig_hex: digest_to_hex(&rec.auth_cert.r_orig),
        r_auth_expected_hex: digest_to_hex(&rec.auth_cert.r_auth),
        r_current_hex,
        edit_count,
        zkp_verified_steps,
        zkp_detail,
        cache_hit: report.cache_hit,
        total_leaves: report.total_leaves,
        recomputed_leaves: report.recomputed_leaves,
        recomputed_internal_nodes: report.recomputed_internal_nodes,
        reused_leaves: report.reused_leaves,
        verified_new_steps: report.verified_new_steps,
        cache_digest_bytes: report.cache_digest_bytes,
        elapsed_ms,
    })
    .into_response()
}
