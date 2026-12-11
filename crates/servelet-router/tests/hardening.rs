//! Router hardening from the strix gap-closing pass (Orca item 343):
//!
//! * a wildcard in a non-final position used to reach an `unreachable!` in `match_pattern`
//!   from an ordinary request - a remotely triggerable panic (CWE-670). It is a 404 now.
//! * a route's pattern is matched against the raw path; the trailing wildcard keeps working.
//!
//! RED on `origin/main` before the fix: `a_wildcard_route_that_is_not_last_does_not_panic`
//! panicked with "wildcard is never in the fixed prefix".

use servelet_core::{Method, Request, Response, StatusCode};
use servelet_router::Router;

#[tokio::test]
async fn a_wildcard_route_that_is_not_last_does_not_panic_the_router() {
    let router = Router::new().get("/files/*rest/info", |_req| async { Response::ok("matched") });
    let req = Request::new(Method::GET, "/files/a/info".parse().unwrap());
    let resp = router.handle(req).await;
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "a non-final wildcard matches nothing; it must not panic"
    );
}

#[tokio::test]
async fn a_trailing_wildcard_still_captures_the_rest() {
    let router = Router::new().get("/files/*rest", |req: Request| async move {
        let params = req
            .extensions()
            .get::<servelet_router::PathParams>()
            .and_then(|p| p.get("rest").map(str::to_string))
            .unwrap_or_default();
        Response::ok(params)
    });
    let req = Request::new(Method::GET, "/files/a/b/c".parse().unwrap());
    let resp = router.handle(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "a/b/c");
}
