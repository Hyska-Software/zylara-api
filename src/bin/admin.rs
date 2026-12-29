//! Operator CLI for the private admin console.
//!
//! Commands:
//!   admin bootstrap --label <label> [--role owner|operator|read_only]
//!                                     create an admin and print the only bundle
//!   admin list                        list admin identities (no secrets)
//!   admin rotate <admin-id>           issue a new K1 + TOTP pair, revoke sessions
//!   admin revoke <admin-id>           revoke an admin and all of its sessions
//!   admin unlock <admin-id>           clear failed attempts / lockout

use anyhow::{bail, Context, Result};
use sqlx::Row;
use uuid::Uuid;
use zylara_api::admin::keys::{generate_admin_bundle, GeneratedAdminBundle};
use zylara_api::admin::roles::{
    has_other_active_owner, lock_owner_mutations, normalize_operator_label, AdminRole,
};
use zylara_api::config::Config;
use zylara_api::state::{connect_db, run_migrations};

const USAGE: &str = "Uso:
  admin bootstrap --label <label> [--role owner|operator|read_only]
  admin list
  admin rotate <admin-id>
  admin revoke <admin-id>
  admin unlock <admin-id>";

fn validate_label(raw: &str) -> Result<String> {
    normalize_operator_label(raw).map_err(|message| anyhow::anyhow!(message))
}

fn parse_role(raw: &str) -> Result<AdminRole> {
    AdminRole::parse(raw)
        .ok_or_else(|| anyhow::anyhow!("papel inválido `{raw}`; use owner, operator ou read_only"))
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .cloned()
}

fn print_bundle(heading: &str, label: &str, role: AdminRole, bundle: &GeneratedAdminBundle) {
    println!("{heading}");
    println!("ID: {label} ({})", bundle.admin_id);
    println!("Papel: {role}");
    println!("Chave de acesso (K1): {}", bundle.access_key);
    println!("Segredo TOTP (K2): {}", bundle.totp_secret);
    println!("URI otpauth: {}", bundle.otpauth_uri);
    println!(
        "Guarde K1 e K2 em locais separados. Eles não serão exibidos novamente; use `admin rotate` se perder um deles."
    );
}

async fn load_admin_identity(pool: &sqlx::PgPool, id: Uuid) -> Result<(String, AdminRole)> {
    let row = sqlx::query("SELECT label, role FROM admin_users WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .context("consultando admin")?;
    match row {
        Some(row) => {
            let label: String = row.get("label");
            let role_raw: String = row.get("role");
            let role = parse_role(&role_raw)?;
            Ok((label, role))
        }
        None => bail!("admin {id} não encontrado"),
    }
}

async fn bootstrap(pool: &sqlx::PgPool, config: &Config, args: &[String]) -> Result<()> {
    let Some(raw_label) = flag_value(args, "--label") else {
        bail!("informe --label <label>");
    };
    let label = validate_label(&raw_label)?;
    let role = match flag_value(args, "--role") {
        Some(raw) => parse_role(&raw)?,
        None => AdminRole::Owner,
    };
    let bundle = generate_admin_bundle(&label).context("gerando bundle administrativo")?;
    let totp_enc = config
        .crypto
        .encrypt_admin_totp(bundle.admin_id, &bundle.totp_secret)
        .context("cifrando segredo TOTP")?;
    let inserted = sqlx::query(
        "INSERT INTO admin_users
            (id, label, role, access_key_prefix, access_key_hash, totp_secret_enc)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (access_key_prefix) DO NOTHING",
    )
    .bind(bundle.admin_id)
    .bind(&label)
    .bind(role.as_str())
    .bind(&bundle.prefix)
    .bind(&bundle.access_key_hash)
    .bind(&totp_enc)
    .execute(pool)
    .await
    .context("inserindo admin")?;
    if inserted.rows_affected() == 0 {
        bail!("colisão de prefixo de chave; execute o comando novamente");
    }
    print_bundle("Admin criado.", &label, role, &bundle);
    Ok(())
}

async fn list(pool: &sqlx::PgPool) -> Result<()> {
    let rows = sqlx::query(
        "SELECT a.id, a.label, a.role, a.status, a.failed_attempts, a.locked_until,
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
        let role_raw: String = row.get("role");
        let role = parse_role(&role_raw)?;
        let status: String = row.get("status");
        let failed: i32 = row.get("failed_attempts");
        let locked: Option<chrono::DateTime<chrono::Utc>> = row.get("locked_until");
        let created: chrono::DateTime<chrono::Utc> = row.get("created_at");
        let last_login: Option<chrono::DateTime<chrono::Utc>> = row.get("last_login_at");
        let sessions: i64 = row.get("active_sessions");
        println!(
            "{id}  label={label:?}  role={role}  status={status}  failed={failed}  locked_until={}  created={created}  last_login={}  sessions={sessions}",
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
    let (label, role) = load_admin_identity(pool, admin_id).await?;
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
        role,
        &bundle,
    );
    Ok(())
}

async fn revoke(pool: &sqlx::PgPool, payload: &str) -> Result<()> {
    let admin_id = Uuid::parse_str(payload.trim()).context("admin-id inválido")?;
    let mut tx = pool.begin().await.context("abrindo transação")?;
    lock_owner_mutations(&mut tx)
        .await
        .context("travando mutações de owners")?;
    let row = sqlx::query(
        "SELECT role, status
           FROM admin_users
          WHERE id = $1
          FOR UPDATE",
    )
    .bind(admin_id)
    .fetch_optional(&mut *tx)
    .await
    .context("consultando admin")?;
    let Some(row) = row else {
        bail!("admin {admin_id} não encontrado");
    };
    let role_raw: String = row.get("role");
    let role = parse_role(&role_raw)?;
    let status: String = row.get("status");
    if status == "active" && role == AdminRole::Owner {
        let another_owner = has_other_active_owner(&mut tx, admin_id)
            .await
            .context("contando owners ativos")?;
        if !another_owner {
            bail!("não é possível revogar o último owner ativo");
        }
    }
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
