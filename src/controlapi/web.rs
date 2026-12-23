//! 内嵌 React 控制台静态资源 / Embedded React console static assets
//!
//! 构建脚本把 web/dist 产物生成为 include_bytes 映射，Control 直接托管单页应用

use axum::extract::Path;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};

include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));

/// 单页应用入口：所有前端路由都返回 index.html
/// 禁止缓存入口页，避免升级后浏览器仍引用已删除的旧版 JS/CSS
pub async fn index() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CACHE_CONTROL,
                "no-store, no-cache, must-revalidate",
            ),
            (header::PRAGMA, "no-cache"),
            (header::EXPIRES, "0"),
        ],
        INDEX_HTML,
    )
        .into_response()
}

/// 静态资源：按 /assets/... 路径查找嵌入产物
/// 文件名带内容哈希，可长期强缓存
pub async fn asset(Path(path): Path<String>) -> Response {
    let key = format!("/assets/{path}");
    match lookup(&key) {
        Some(asset) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, asset.content_type),
                (
                    header::CACHE_CONTROL,
                    "public, max-age=31536000, immutable",
                ),
            ],
            asset.bytes,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "asset not found").into_response(),
    }
}

/// 根路径静态文件，例如 /favicon.ico
pub async fn root_file(Path(path): Path<String>) -> Response {
    let key = format!("/{path}");
    match lookup(&key) {
        Some(asset) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, asset.content_type),
                (header::CACHE_CONTROL, "public, max-age=3600"),
            ],
            asset.bytes,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}
