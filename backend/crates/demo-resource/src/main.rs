//! `demo-resource --config config/demo/demo-resource.json`
//!
//! Resursa protejata, independenta de agent (etapa 5): mTLS standard (fara
//! AHPQ), un singur endpoint `GET /protected`, fara frontend si fara alta
//! ruta. Dispozitivul se identifica din certificatul client (rol `agent`,
//! amprenta), iar decizia se ia din PostgreSQL la **fiecare** cerere, fara a
//! crede starea declarata de agent. Acces numai pentru: dispozitiv inrolat,
//! certificat autorizat, heartbeat recent, lease activ, `trusted` si fara izolare
//! de retea inregistrata (EDR-lite, faza 3). Baza de date indisponibila inseamna
//! refuz.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ahpq_transport::{AuthorizedPeer, TlsSettings, tls};
use security_common::config::{self, ResourceConfig};
use security_common::http;
use security_common::identity::{self, CertRole};
use security_common::limits::OFFLINE_AFTER;
use security_common::msg::Hex32;
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct AccessRow {
    enrolled: bool,
    cert_active: Option<bool>,
    security_state: String,
    recent_heartbeat: bool,
    active_lease: bool,
    net_isolated: bool,
}

/// Decizia de acces si motivele refuzului.
async fn decide(db: &PgPool, device: Uuid, fingerprint: &Hex32) -> (bool, Vec<&'static str>) {
    let row: Result<Option<AccessRow>, sqlx::Error> = sqlx::query_as(
        "SELECT d.enrollment = 'active' AS enrolled, c.active AS cert_active, d.security_state, \
                (d.last_heartbeat_at > now() - make_interval(secs => $3)) IS TRUE AS recent_heartbeat, \
                (l.expires_at > now()) IS TRUE AS active_lease, \
                d.net_isolation_event IS NOT NULL AS net_isolated \
         FROM devices d \
         LEFT JOIN device_certificates c ON c.device_id = d.device_id AND c.fingerprint = $2 \
         LEFT JOIN device_leases l ON l.device_id = d.device_id \
         WHERE d.device_id = $1",
    )
    .bind(device)
    .bind(fingerprint.0.to_vec())
    .bind(OFFLINE_AFTER.as_secs_f64())
    .fetch_optional(db)
    .await;
    match row {
        Err(_) => (false, vec!["database unavailable"]),
        Ok(None) => (false, vec!["device not enrolled"]),
        Ok(Some(r)) => {
            let mut reasons = Vec::new();
            if !r.enrolled {
                reasons.push("device revoked");
            }
            if r.cert_active != Some(true) {
                reasons.push("certificate not authorized");
            }
            if r.security_state != "trusted" {
                reasons.push(match r.security_state.as_str() {
                    "pending" => "state pending",
                    "suspicious" => "state suspicious",
                    "quarantined" => "state quarantined",
                    "recovering" => "state recovering",
                    _ => "state not trusted",
                });
            }
            if !r.recent_heartbeat {
                reasons.push("no recent heartbeat");
            }
            if !r.active_lease {
                reasons.push("no active lease");
            }
            // EDR-lite (faza 3): o gazda izolata de retea nu primeste acces nici daca starea s-ar schimba.
            if r.net_isolated {
                reasons.push("network isolated");
            }
            (reasons.is_empty(), reasons)
        }
    }
}

async fn serve_one(db: PgPool, settings: Arc<TlsSettings>, tcp: TcpStream) -> security_common::Result<()> {
    let mut stream = tls::accept(tcp, &settings).await?;
    let leaf = tls::peer_leaf(&**stream.get_ref().1)?;
    let fingerprint = identity::fingerprint(&leaf);
    let (method, path) = tokio::time::timeout(Duration::from_secs(5), http::read_request(&mut stream))
        .await
        .map_err(|_| security_common::Error::Timeout("HTTP request"))??;
    if method != "GET" || path != "/protected" {
        return http::write_response(&mut stream, 404, "Not Found", r#"{"error":"not found"}"#).await;
    }
    let CertRole::Agent(device) = identity::cert_role(&leaf)? else {
        tracing::warn!(%fingerprint, "access denied: client is not an agent");
        return http::write_response(
            &mut stream,
            403,
            "Forbidden",
            r#"{"access":"denied","reasons":["not an agent"]}"#,
        )
        .await;
    };
    let (granted, reasons) = decide(&db, device, &fingerprint).await;
    tracing::info!(%device, granted, ?reasons, "access decision");
    // Telemetrie numai-citire pentru consola; un esec aici nu schimba decizia.
    let _ = sqlx::query(
        "INSERT INTO telemetry (node, device_id, kind, detail) VALUES ('demo-resource', $1, 'access_decision', $2)",
    )
    .bind(device)
    .bind(json!({ "granted": granted, "reasons": reasons, "path": "/protected" }))
    .execute(&db)
    .await;
    let body = json!({ "access": if granted { "granted" } else { "denied" }, "device_id": device, "reasons": reasons })
        .to_string();
    if granted {
        http::write_response(&mut stream, 200, "OK", &body).await
    } else if reasons == ["database unavailable"] {
        http::write_response(&mut stream, 503, "Service Unavailable", &body).await
    } else {
        http::write_response(&mut stream, 403, "Forbidden", &body).await
    }
}

async fn run(cfg: ResourceConfig) -> security_common::Result<()> {
    config::require_loopback(&cfg.listen)?;
    let url = config::database_url(&cfg.database_url_env)?;
    // Pool lenes: pornirea nu depinde de DB; fiecare cerere o interogheaza.
    let db = PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(3))
        .connect_lazy(&url)
        .map_err(|e| security_common::Error::Invalid(format!("database URL: {e}")))?;
    let settings = Arc::new(cfg.tls.settings(AuthorizedPeer::Allowlist, "")?);
    let listener = TcpListener::bind(cfg.listen).await?;
    tracing::info!(listen = %cfg.listen, "ready");
    loop {
        let (tcp, _) = listener.accept().await?;
        let (db, settings) = (db.clone(), Arc::clone(&settings));
        tokio::spawn(async move {
            if let Err(e) = serve_one(db, settings, tcp).await {
                tracing::warn!(error = %e, "request rejected");
            }
        });
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(path) = args.iter().position(|a| a == "--config").and_then(|i| args.get(i + 1)) else {
        eprintln!("usage: demo-resource --config <demo-resource.json>");
        return ExitCode::from(2);
    };
    security_common::init_logging("demo-resource");
    let cfg: ResourceConfig = match config::load(&PathBuf::from(path)) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "configuration");
            return ExitCode::from(2);
        }
    };
    tokio::select! {
        r = run(cfg) => match r {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(error = %e, "resource stopped");
                ExitCode::FAILURE
            }
        },
        _ = tokio::signal::ctrl_c() => ExitCode::SUCCESS,
    }
}
