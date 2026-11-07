use axum::http::{header, HeaderMap, Uri};
use subtle::ConstantTimeEq;

/// Match Go's controller auth, including its exact Upgrade/query precedence.
/// Header/URI lengths have already been bounded by Hyper before this runs.
pub(crate) fn authorized(headers: &HeaderMap, uri: &Uri, secret: &[u8]) -> bool {
    if secret.is_empty() {
        return true;
    }
    if headers
        .get(header::UPGRADE)
        .is_some_and(|value| value.as_bytes() == b"websocket")
    {
        if let Some((_, token)) = uri.query().and_then(|query| {
            form_urlencoded::parse(query.as_bytes()).find(|(name, _)| name == "token")
        }) {
            if !token.is_empty() {
                return bool::from(token.as_bytes().ct_eq(secret));
            }
        }
    }
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Some(token) = value.as_bytes().strip_prefix(b"Bearer ") else {
        return false;
    };
    bool::from(token.ct_eq(secret))
}
