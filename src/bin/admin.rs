//! Operator CLI for the private admin console.
//!
//! Commands:
//!   admin bootstrap --label <label>   create an admin and print the only bundle
//!   admin list                        list admin identities (no secrets)
//!   admin rotate <admin-id>           issue a new K1 + TOTP pair, revoke sessions
//!   admin revoke <admin-id>           revoke an admin and all of its sessions
//!   admin unlock <admin-id>           clear failed attempts / lockout

use anyhow::{bail, Context, Result};
use sqlx::Row;
use uuid::Uuid;
use zylara_api::admin::keys::{generate_admin_bundle, GeneratedAdminBundle};
use zylara_api::config::Config;
use zylara_api::state::{connect_db, run_migrations};

const USAGE: &str = "Uso:
  admin bootstrap --label <label>
  admin list
  admin rotate <admin-id>
  admin revoke <admin-id>
  admin unlock <admin-id>";

fn validate_label(raw: &str) -> Result<String> {
    let label = raw.trim();
    if label.is_empty() || label.chars().count() > 80 || label.chars().any(char::is_control) {
        bail!("label precisa ter entre 1 e 80 caracteres, sem caracteres de controle");
    }
    Ok(label.to_string())
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .cloned()
}

fn print_bundle(heading: &str, label: &str, bundle: &GeneratedAdminBundle) {
    println!("{heading}");
    println!("ID: {label} ({})", bundle.admin_id);
    println!("Chave de acesso (K1): {}", bundle.access_key);
    println!("Segredo TOTP (K2): {}", bundle.totp_secret);
    println!("URI otpauth: {}", bundle.otpauth_uri);
    println!(
        "Guarde K1 e K2 em locais separados. Eles não serão exibidos novamente; use `admin rotate` se perder um deles."
    );
}

async fn load_admin_label(pool: &sqlx::PgPool, id: Uuid) -> Result<String> {
    let row = sqlx::query("SELECT label FROM admin_users WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .context("consultando admin")?;
    match row {
        Some(row) => Ok(row.get("label")),
        None => bail!("admin {id} não encontrado"),
    }
}

async fn bootstrap(pool: &sqlx::PgPool, config: &Config, args: &[String]) -> Result<()> {
    let Some(raw_label) = flag_value(args, "--label") else {
        bail!("informe --label <label>");
    };
    let label = validate_label(&raw_label)?;
    let bundle = generate_admin_bundle(&label).context("gerando bundle administrativo")?;
    let totp_enc = config
        .crypto
        .encrypt_admin_totp(bundle.admin_id, &bundle.totp_secret)
        .context("cifrando segredo TOTP")?;
    let inserted = sqlx::query(
        "INSERT INTO admin_users
            (id, label, access_key_prefix, access_key_hash, totp_secret_enc)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (access_key_prefix) DO NOTHING",
    )
    .bind(bundle.admin_id)
    .bind(&label)
    .bind(&bundle.prefix)
    .bind(&bundle.access_key_hash)
    .bind(&totp_enc)
    .execute(pool)
    .await
    .context("inserindo admin")?;
    if inserted.rows_affected() == 0 {
        bail!("colisão de prefixo de chave; execute o comando novamente");
    }
    print_bundle("Admin criado.", &label, &bundle);
    Ok(())
}

async fn list(pool: &sqlx::PgPool) -> Result<()> {
    let rows = sqlx::query(
        "SELECT a.id, a.label, a.status, a.failed_attempts, a.locked_until,
                a.created_at, a.last_login_at,
                (SELECT COUNT(*)::BIGINT FROM admin_sessions s
                  WHERE s.admin_id = a.id AND s.revoked_at IS NULL
                    AND s.idle_expires_at > now() AND s.absolute_expires_at > now()) AS active_sessions
           FROM admin_users a
          ORDER BY a.created_at, a.id",
    )
    .fetch_all(pool)
    .await
    .context("listando admins")?;
    if rows.is_empty() {
        println!("Nenhum admin cadastrado. Use `admin bootstrap --label <label>`.");
        return Ok(());
    }
    for row in rows {
        let id: Uuid = row.get("id");
        let label: String = row.get("label");
        let status: String = row.get("status");
        let failed: i32 = row.get("failed_attempts");
        let locked: Option<chrono::DateTime<chrono::Utc>> = row.get("locked_until");
        let created: chrono::DateTime<chrono::Utc> = row.get("created_at");
        let last_login: Option<chrono::DateTime<chrono::Utc>> = row.get("last_login_at");
        let sessions: i64 = row.get("active_sessions");
        println!(
            "{id}  label={label:?}  status={status}  failed={failed}  locked_until={}  created={created}  last_login={}  sessions={sessions}",
            locked.map(|value| value.to_rfc3339()).unwrap_or_else(|| "-".into()),
            last_login
                .map(|value| value.to_rfc3339())
                .unwrap_or_else(|| "-".into()),
        );
    }
    Ok(())
}

async fn rotate(pool: &sqlx::PgPool, config: &Config, payload: &str) -> Result<()> {
    let admin_id = Uuid::parse_str(payload.trim()).context("admin-id inválido")?;
    let label = load_admin_label(pool, admin_id).await?;
    let bundle = generate_admin_bundle(&label).context("gerando novo bundle")?;
    let totp_enc = config
        .crypto
        .encrypt_admin_totp(bundle.admin_id, &bundle.totp_secret)
        .context("cifrando segredo TOTP")?;
    let mut tx = pool.begin().await.context("abrindo transação")?;
    let updated = sqlx::query(
        "UPDATE admin_users
            SET access_key_prefix = $2,
                access_key_hash = $3,
                totp_secret_enc = $4,
                totp_last_step = 0,
                status = 'active',
                failed_attempts = 0,
                locked_until = NULL,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(admin_id)
    .bind(&bundle.prefix)
    .bind(&bundle.access_key_hash)
    .bind(&totp_enc)
    .execute(&mut *tx)
    .await
    .context("atualizando admin")?;
    if updated.rows_affected() == 0 {
        bail!("admin {admin_id} não encontrado");
    }
    sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now()
          WHERE admin_id = $1 AND revoked_at IS NULL",
    )
    .bind(admin_id)
    .execute(&mut *tx)
    .await
    .context("revogando sessões")?;
    tx.commit().await.context("confirmando transação")?;
    print_bundle(
        "Novo par de chaves emitido; sessões anteriores revogadas.",
        &label,
        &bundle,
    );
    Ok(())
}

async fn revoke(pool: &sqlx::PgPool, payload: &str) -> Result<()> {
    let admin_id = Uuid::parse_str(payload.trim()).context("admin-id inválido")?;
    let mut tx = pool.begin().await.context("abrindo transação")?;
    let revoked_sessions: u64 = sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now()
          WHERE admin_id = $1 AND revoked_at IS NULL",
    )
    .bind(admin_id)
    .execute(&mut *tx)
    .await
    .context("revogando sessões")?
    .rows_affected();
    let updated = sqlx::query(
        "UPDATE admin_users
            SET status = 'revoked', failed_attempts = 0, locked_until = NULL, updated_at = now()
          WHERE id = $1",
    )
    .bind(admin_id)
    .execute(&mut *tx)
    .await
    .context("revogando admin")?;
    if updated.rows_affected() == 0 {
        bail!("admin {admin_id} não encontrado");
    }
    tx.commit().await.context("confirmando transação")?;
    println!("Admin {admin_id} revogado; {revoked_sessions} sessão(ões) encerrada(s).");
    Ok(())
}

async fn unlock(pool: &sqlx::PgPool, payload: &str) -> Result<()> {
    let admin_id = Uuid::parse_str(payload.trim()).context("admin-id inválido")?;
    let updated = sqlx::query(
        "UPDATE admin_users
            SET failed_attempts = 0, locked_until = NULL, updated_at = now()
          WHERE id = $1",
    )
    .bind(admin_id)
    .execute(pool)
    .await
    .context("desbloqueando admin")?;
    if updated.rows_affected() == 0 {
        bail!("admin {admin_id} não encontrado");
    }
    println!("Admin {admin_id} desbloqueado.");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().map(String::as_str) else {
        bail!("{USAGE}");
    };
    if command == "--help" || command == "-h" || command == "help" {
        println!("{USAGE}");
        return Ok(());
    }
    let config = Config::from_env().context("carregando configuração")?;
    let pool = connect_db(&config.database_url)
        .await
        .context("conectando ao PostgreSQL")?;
    run_migrations(&pool)
        .await
        .context("aplicando migrations")?;

    match command {
        "bootstrap" => bootstrap(&pool, &config, &args[1..]).await,
        "list" => list(&pool).await,
        "rotate" => {
            let Some(payload) = args.get(1) else {
                bail!("{USAGE}");
            };
            rotate(&pool, &config, payload).await
        }
        "revoke" => {
            let Some(payload) = args.get(1) else {
                bail!("{USAGE}");
            };
            revoke(&pool, payload).await
        }
        "unlock" => {
            let Some(payload) = args.get(1) else {
                bail!("{USAGE}");
            };
            unlock(&pool, payload).await
        }
        other => bail!("comando desconhecido `{other}`\n{USAGE}"),
    }
}
