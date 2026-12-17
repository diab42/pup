use std::collections::HashSet;

use anyhow::Result;
use chrono::{DateTime, Utc};
use datadog_api_client::datadogV2::api_key_management::KeyManagementAPI;
use datadog_api_client::datadogV2::model::{
    PersonalAccessTokenCreateAttributes, PersonalAccessTokenCreateData,
    PersonalAccessTokenCreateRequest, PersonalAccessTokensType,
};
use serde_json::Value;

use crate::config::Config;
use crate::formatter;
use crate::raw_client;
use crate::util_ext;

const CURRENT_USER_PATH: &str = "/api/v2/current_user";

fn parse_scopes(scopes: &str) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let list: Vec<String> = scopes
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .filter(|s| seen.insert(s.clone()))
        .collect();
    if list.is_empty() {
        anyhow::bail!("--scopes must list at least one scope (e.g. dashboards_read,metrics_read)");
    }
    Ok(list)
}

/// `--expires-at` takes precedence; otherwise `--expires-in` is added to `now`.
fn resolve_expires_at(
    expires_in: &str,
    expires_at: Option<&str>,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>> {
    let resolved = match expires_at {
        Some(at) => util_ext::parse_time_to_datetime(at)?,
        None => {
            let ms = util_ext::parse_duration_to_millis(expires_in)?;
            now + chrono::Duration::milliseconds(ms)
        }
    };
    // parse_time_to_datetime reads relative inputs like "7d" as "7 days ago".
    if resolved <= now {
        anyhow::bail!(
            "token expiration must be in the future (got {}); use --expires-in for a relative duration",
            resolved.to_rfc3339()
        );
    }
    Ok(resolved)
}

fn check_scopes_held(requested: &[String], held: &HashSet<String>) -> Result<()> {
    let missing: Vec<&str> = requested
        .iter()
        .filter(|s| !held.contains(s.as_str()))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        anyhow::bail!(
            "you do not hold these scopes, or they are not valid permission names: {}\n\
             A personal access token can only be granted permissions your roles give you.",
            missing.join(", ")
        );
    }
    Ok(())
}

/// Every held scope, sorted so the request is deterministic.
fn all_held_scopes(held: &HashSet<String>) -> Result<Vec<String>> {
    if held.is_empty() {
        anyhow::bail!("your roles grant no permissions to give the token");
    }
    let mut scopes: Vec<String> = held.iter().cloned().collect();
    scopes.sort();
    Ok(scopes)
}

fn permission_names(resp: &Value) -> Result<HashSet<String>> {
    let data = resp
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("user permissions response did not contain a data array"))?;
    Ok(data
        .iter()
        .filter_map(|p| p.pointer("/attributes/name").and_then(Value::as_str))
        .map(str::to_string)
        .collect())
}

/// Returns the permission names the authenticated user's roles grant.
async fn fetch_held_scopes(cfg: &Config) -> Result<HashSet<String>> {
    let lookup_err = |e: anyhow::Error| {
        anyhow::anyhow!(
            "failed to look up your permissions: {e}\n\
             With OAuth, this needs the user_access_read scope: \
             pup auth login --extra-scopes user_app_keys,user_access_read"
        )
    };
    let me = raw_client::raw_get(cfg, CURRENT_USER_PATH, &[])
        .await
        .map_err(lookup_err)?;
    let uuid = me
        .pointer("/data/attributes/uuid")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("current user response did not contain data.attributes.uuid")
        })?;
    let path = format!(
        "/api/v2/users/{}/permissions",
        util_ext::percent_encode(uuid)
    );
    let perms = raw_client::raw_get(cfg, &path, &[])
        .await
        .map_err(lookup_err)?;
    permission_names(&perms)
}

fn default_name(now: DateTime<Utc>) -> String {
    format!("pup-{}", now.format("%Y%m%d-%H%M%S"))
}

// ---------------------------------------------------------------------------
// Create personal access token (current user)
// ---------------------------------------------------------------------------

/// Without `scopes`, the token gets every scope the caller holds.
pub async fn create(
    cfg: &Config,
    name: Option<&str>,
    scopes: Option<&str>,
    expires_in: &str,
    expires_at: Option<&str>,
) -> Result<()> {
    let now = Utc::now();
    let name = name.map_or_else(|| default_name(now), str::to_string);
    let name = name.as_str();
    let requested = scopes.map(parse_scopes).transpose()?;
    let expires = resolve_expires_at(expires_in, expires_at, now)?;

    let held = fetch_held_scopes(cfg).await?;
    let scope_list = match requested {
        Some(list) => {
            check_scopes_held(&list, &held)?;
            list
        }
        None => all_held_scopes(&held)?,
    };

    let body = PersonalAccessTokenCreateRequest::new(PersonalAccessTokenCreateData::new(
        PersonalAccessTokenCreateAttributes::new(expires, name.to_string(), scope_list),
        PersonalAccessTokensType::PERSONAL_ACCESS_TOKENS,
    ));

    let api = crate::make_api!(KeyManagementAPI, cfg);
    let resp = api
        .create_personal_access_token(body)
        .await
        .map_err(|e| anyhow::anyhow!("failed to create personal access token: {e:?}"))?;
    formatter::output(cfg, &resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::*;

    const USER_UUID: &str = "00000000-0000-0000-0000-000000000001";

    fn fixed_now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn held(names: &[&str]) -> HashSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    async fn mock_held_permissions(server: &mut mockito::ServerGuard, names: &[&str]) {
        let data: Vec<Value> = names
            .iter()
            .map(|n| serde_json::json!({"type": "permissions", "attributes": {"name": n}}))
            .collect();
        server
            .mock("GET", CURRENT_USER_PATH)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::json!({"data": {"type": "users", "attributes": {"uuid": USER_UUID}}})
                    .to_string(),
            )
            .create_async()
            .await;
        server
            .mock(
                "GET",
                format!("/api/v2/users/{USER_UUID}/permissions").as_str(),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::json!({ "data": data }).to_string())
            .create_async()
            .await;
    }

    // -----------------------------------------------------------------------
    // parse_scopes()
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_scopes_trims_and_drops_empty() {
        let scopes = parse_scopes(" dashboards_read, ,metrics_read ,").unwrap();
        assert_eq!(scopes, vec!["dashboards_read", "metrics_read"]);
    }

    #[test]
    fn test_parse_scopes_dedupes() {
        let scopes = parse_scopes("dashboards_read,dashboards_read").unwrap();
        assert_eq!(scopes, vec!["dashboards_read"]);
    }

    #[test]
    fn test_parse_scopes_rejects_empty() {
        let err = parse_scopes(" , ").unwrap_err().to_string();
        assert!(
            err.contains("--scopes must list at least one scope"),
            "{err}"
        );
    }

    // -----------------------------------------------------------------------
    // check_scopes_held() / permission_names()
    // -----------------------------------------------------------------------

    #[test]
    fn test_check_scopes_held_accepts_subset() {
        let requested = vec!["dashboards_read".to_string()];
        assert!(check_scopes_held(&requested, &held(&["dashboards_read", "metrics_read"])).is_ok());
    }

    #[test]
    fn test_check_scopes_held_lists_every_missing_scope() {
        let requested = vec![
            "dashboards_read".to_string(),
            "logs_read_data".to_string(),
            "dashbaords_write".to_string(),
        ];
        let err = check_scopes_held(&requested, &held(&["dashboards_read"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("logs_read_data, dashbaords_write"), "{err}");
        assert!(!err.contains("dashboards_read,"), "{err}");
    }

    #[test]
    fn test_permission_names_reads_attribute_names() {
        let resp = serde_json::json!({"data": [
            {"attributes": {"name": "dashboards_read"}},
            {"attributes": {}},
        ]});
        assert_eq!(permission_names(&resp).unwrap(), held(&["dashboards_read"]));
    }

    #[test]
    fn test_permission_names_rejects_missing_data() {
        assert!(permission_names(&serde_json::json!({})).is_err());
    }

    #[test]
    fn test_default_name_uses_utc_timestamp() {
        assert_eq!(default_name(fixed_now()), "pup-20260101-000000");
    }

    #[test]
    fn test_all_held_scopes_sorted() {
        let got = all_held_scopes(&held(&["metrics_read", "dashboards_read"])).unwrap();
        assert_eq!(got, vec!["dashboards_read", "metrics_read"]);
    }

    #[test]
    fn test_all_held_scopes_rejects_empty() {
        assert!(all_held_scopes(&HashSet::new()).is_err());
    }

    // -----------------------------------------------------------------------
    // resolve_expires_at()
    // -----------------------------------------------------------------------

    #[test]
    fn test_resolve_expires_in_adds_duration() {
        let got = resolve_expires_at("30d", None, fixed_now()).unwrap();
        assert_eq!(got, fixed_now() + chrono::Duration::days(30));
    }

    #[test]
    fn test_resolve_expires_at_rfc3339() {
        let got = resolve_expires_at("30d", Some("2026-06-01T12:00:00Z"), fixed_now()).unwrap();
        assert_eq!(got.to_rfc3339(), "2026-06-01T12:00:00+00:00");
    }

    #[test]
    fn test_resolve_expires_at_rejects_past() {
        let err = resolve_expires_at("30d", Some("2020-01-01"), fixed_now())
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be in the future"), "{err}");
    }

    #[test]
    fn test_resolve_expires_in_rejects_zero() {
        assert!(resolve_expires_at("now", None, fixed_now()).is_err());
    }

    #[test]
    fn test_resolve_expires_in_rejects_garbage() {
        let err = resolve_expires_at("soon", None, fixed_now())
            .unwrap_err()
            .to_string();
        assert!(err.contains("unable to parse duration"), "{err}");
    }

    // -----------------------------------------------------------------------
    // create() with --scopes
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_pat_create_success() {
        let _lock = lock_env().await;
        let mut server = mockito::Server::new_async().await;
        let cfg = test_config(&server.url());
        mock_held_permissions(&mut server, &["dashboards_read", "metrics_read"]).await;
        let create = server
            .mock("POST", "/api/v2/personal_access_tokens")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"data":{"type":"personal_access_tokens","attributes":{"name":"ci","scopes":["dashboards_read"]}}}"#
                    .to_string(),
            ))
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"data":{"id":"pat-1","type":"personal_access_tokens","attributes":{"name":"ci","key":"ddpat_secret"}}}"#,
            )
            .create_async()
            .await;
        let result = super::create(&cfg, Some("ci"), Some("dashboards_read"), "30d", None).await;
        assert!(result.is_ok(), "create should succeed: {:?}", result.err());
        create.assert_async().await;
        cleanup_env();
    }

    #[tokio::test]
    async fn test_pat_create_rejects_unheld_scope_before_create() {
        let _lock = lock_env().await;
        let mut server = mockito::Server::new_async().await;
        let cfg = test_config(&server.url());
        mock_held_permissions(&mut server, &["dashboards_read"]).await;
        let create = server
            .mock("POST", "/api/v2/personal_access_tokens")
            .expect(0)
            .create_async()
            .await;
        let result = super::create(
            &cfg,
            Some("ci"),
            Some("dashboards_read,logs_read_data"),
            "30d",
            None,
        )
        .await;
        let err = result.unwrap_err().to_string();
        assert!(err.contains("logs_read_data"), "{err}");
        create.assert_async().await;
        cleanup_env();
    }

    #[tokio::test]
    async fn test_pat_create_permission_lookup_403_explains_scope() {
        let _lock = lock_env().await;
        let mut server = mockito::Server::new_async().await;
        let cfg = test_config(&server.url());
        server
            .mock("GET", CURRENT_USER_PATH)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"data":{{"attributes":{{"uuid":"{USER_UUID}"}}}}}}"#
            ))
            .create_async()
            .await;
        server
            .mock(
                "GET",
                format!("/api/v2/users/{USER_UUID}/permissions").as_str(),
            )
            .with_status(403)
            .with_header("content-type", "application/json")
            .with_body(r#"{"errors":["Forbidden"]}"#)
            .create_async()
            .await;
        let create = server
            .mock("POST", "/api/v2/personal_access_tokens")
            .expect(0)
            .create_async()
            .await;
        let err = super::create(&cfg, Some("ci"), Some("dashboards_read"), "30d", None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("user_access_read"), "{err}");
        create.assert_async().await;
        cleanup_env();
    }

    #[tokio::test]
    async fn test_pat_create_invalid_scopes_rejected_before_network() {
        let _lock = lock_env().await;
        let server = mockito::Server::new_async().await;
        let cfg = test_config(&server.url());
        let result = super::create(&cfg, Some("ci"), Some(""), "30d", None).await;
        assert!(result.is_err(), "empty scopes should be rejected");
        cleanup_env();
    }

    #[tokio::test]
    async fn test_pat_create_error_403() {
        let _lock = lock_env().await;
        let mut server = mockito::Server::new_async().await;
        let cfg = test_config(&server.url());
        mock_held_permissions(&mut server, &["dashboards_read"]).await;
        server
            .mock("POST", "/api/v2/personal_access_tokens")
            .with_status(403)
            .with_header("content-type", "application/json")
            .with_body(r#"{"errors":["Forbidden"]}"#)
            .create_async()
            .await;
        let result = super::create(&cfg, Some("ci"), Some("dashboards_read"), "30d", None).await;
        assert!(result.is_err(), "expected error on 403");
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("failed to create personal access token"));
        cleanup_env();
    }

    // -----------------------------------------------------------------------
    // create() without --scopes
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_pat_create_without_scopes_sends_every_held_scope() {
        let _lock = lock_env().await;
        let mut server = mockito::Server::new_async().await;
        let cfg = test_config(&server.url());
        mock_held_permissions(&mut server, &["metrics_read", "dashboards_read"]).await;
        let create = server
            .mock("POST", "/api/v2/personal_access_tokens")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"data":{"attributes":{"name":"ci","scopes":["dashboards_read","metrics_read"]}}}"#
                    .to_string(),
            ))
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"data":{"id":"pat-1","type":"personal_access_tokens"}}"#)
            .create_async()
            .await;
        let result = super::create(&cfg, Some("ci"), None, "1d", None).await;
        assert!(result.is_ok(), "create should succeed: {:?}", result.err());
        create.assert_async().await;
        cleanup_env();
    }

    #[tokio::test]
    async fn test_pat_create_without_name_sends_default_name() {
        let _lock = lock_env().await;
        let mut server = mockito::Server::new_async().await;
        let cfg = test_config(&server.url());
        mock_held_permissions(&mut server, &["dashboards_read"]).await;
        let create = server
            .mock("POST", "/api/v2/personal_access_tokens")
            .match_body(mockito::Matcher::Regex(
                r#""name":"pup-\d{8}-\d{6}""#.to_string(),
            ))
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"data":{"id":"pat-1","type":"personal_access_tokens"}}"#)
            .create_async()
            .await;
        let result = super::create(&cfg, None, None, "1d", None).await;
        assert!(result.is_ok(), "create should succeed: {:?}", result.err());
        create.assert_async().await;
        cleanup_env();
    }
}
