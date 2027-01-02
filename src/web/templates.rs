//! Askama templates for the minimal browser pages required by account login
//! (Google/e-mail), OAuth consent and Checkout return.

use askama::Template;

#[derive(Template)]
#[template(path = "web/templates/login.html")]
pub struct LoginTemplate {
    pub email: String,
    pub notice: String,
    pub error: String,
    pub return_to: String,
    pub csrf: String,
    pub google_enabled: bool,
    pub google_start_url: String,
    pub signup_url: String,
    pub forgot_url: String,
}

#[derive(Template)]
#[template(path = "web/templates/signup.html")]
pub struct SignupTemplate {
    pub name: String,
    pub email: String,
    pub error: String,
    pub return_to: String,
    pub csrf: String,
    pub google_enabled: bool,
    pub google_start_url: String,
    pub login_url: String,
}

/// One permission row on the OAuth consent page: a formatted name for the
/// permission, a short explanation and the raw OAuth scope code (tooltip).
pub struct ConsentScopeView {
    pub code: String,
    pub label: String,
    pub description: String,
}

/// Human-readable name and description for a desktop OAuth scope. Unknown
/// scopes fall back to the raw code so a newly added scope stays visible.
pub fn consent_scope_view(scope: &str) -> ConsentScopeView {
    let (label, description) = match scope {
        "account:read" => (
            "Ver sua conta",
            "Perfil, saldo de créditos e extrato da conta ZylaraAI.",
        ),
        "account:write" => (
            "Gerenciar sua conta",
            "Limite mensal de gastos, compra de créditos e portal de cobrança.",
        ),
        "usage:read" => (
            "Ver seu uso",
            "Histórico de requisições, tokens e custos por modelo e período.",
        ),
        "billing:read" => (
            "Ver pacotes e cobrança",
            "Pacotes de crédito disponíveis e seus preços.",
        ),
        "keys:read" => (
            "Ver chaves de API",
            "Lista das chaves de API da conta e a última vez que foram usadas.",
        ),
        "keys:write" => (
            "Gerenciar chaves de API",
            "Criar e revogar chaves de API da sua conta.",
        ),
        "offline_access" => (
            "Manter você conectado",
            "Renovar o acesso do aplicativo sem pedir login novamente.",
        ),
        _ => (scope, "Permissão adicional solicitada pelo aplicativo."),
    };
    ConsentScopeView {
        code: scope.to_string(),
        label: label.to_string(),
        description: description.to_string(),
    }
}

#[derive(Template)]
#[template(path = "web/templates/consent.html")]
pub struct ConsentTemplate {
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: String,
    pub state: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub csrf: String,
    pub account: String,
    pub scopes: Vec<ConsentScopeView>,
}

#[derive(Template)]
#[template(path = "web/templates/message.html")]
pub struct MessageTemplate {
    pub title: String,
    pub message: String,
    pub has_link: bool,
    pub link_href: String,
    pub link_label: String,
}

impl MessageTemplate {
    pub fn new(title: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            message: message.into(),
            has_link: false,
            link_href: String::new(),
            link_label: String::new(),
        }
    }

    pub fn with_link(mut self, href: impl Into<String>, label: impl Into<String>) -> Self {
        self.has_link = true;
        self.link_href = href.into();
        self.link_label = label.into();
        self
    }
}

#[derive(Template)]
#[template(path = "web/templates/forgot.html")]
pub struct ForgotTemplate {
    pub error: String,
    pub csrf: String,
}

#[derive(Template)]
#[template(path = "web/templates/reset.html")]
pub struct ResetTemplate {
    pub token: String,
    pub error: String,
    pub csrf: String,
}

#[derive(Template)]
#[template(path = "web/templates/confirm_email.html")]
pub struct ConfirmEmailTemplate {
    pub token: String,
    pub error: String,
    pub csrf: String,
}

#[derive(Template)]
#[template(path = "web/templates/billing_result.html")]
pub struct BillingResultTemplate {
    pub success: bool,
    pub title: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use askama::Template;

    /// Garante o shell do design system e que nenhum template use `<style>` ou
    /// `style=` (a CSP das páginas só permite o `/assets/web.css`).
    fn assert_design_page(html: &str, expected_title: &str) {
        assert!(
            html.contains("class=\"auth-card\""),
            "card do design system ausente"
        );
        assert!(
            html.contains("id=\"auth-title\""),
            "título sem âncora de acessibilidade"
        );
        assert!(
            html.contains("href=\"/assets/web.css?v=5\""),
            "stylesheet sem versão"
        );
        assert!(
            html.contains("src=\"/assets/zylara-mark.svg\""),
            "marca oficial ausente"
        );
        assert!(
            html.contains(expected_title),
            "título esperado ausente: {expected_title}"
        );
        assert!(!html.contains("<style"), "CSS inline bloqueado pela CSP");
        assert!(
            !html.contains("style="),
            "atributo style inline bloqueado pela CSP"
        );
    }

    #[test]
    fn login_and_signup_render_with_design_shell() {
        let login = LoginTemplate {
            email: "user@example.com".into(),
            notice: "E-mail verificado com sucesso.".into(),
            error: "E-mail ou senha inválidos.".into(),
            return_to: "/billing".into(),
            csrf: "csrf-login".into(),
            google_enabled: true,
            google_start_url: "/auth/google/start".into(),
            signup_url: "/signup".into(),
            forgot_url: "/forgot-password".into(),
        };
        let html = login.render().expect("login render");
        assert_design_page(&html, "<title>Entrar — ZylaraAI</title>");
        assert!(html.contains("name=\"return_to\" value=\"/billing\""));
        assert!(html.contains("name=\"csrf\" value=\"csrf-login\""));
        assert!(html.contains("class=\"alert alert-success\" role=\"status\""));
        assert!(html.contains("class=\"alert alert-error\" role=\"alert\""));
        assert!(html.contains("btn-secondary\" type=\"submit\">Entrar com e-mail"));
        assert!(html.contains(
            "<a class=\"btn btn-google\" href=\"/auth/google/start\"><img class=\"btn-icon\" src=\"/assets/google-g.svg\" width=\"18\" height=\"18\" alt=\"\">Continuar com Google</a>"
        ));
        assert!(
            !html.contains("btn-primary\" href=\"/auth/google/start\""),
            "botão do Google não usa mais o acento roxo"
        );

        let signup = SignupTemplate {
            name: "Ana".into(),
            email: "ana@example.com".into(),
            error: String::new(),
            return_to: String::new(),
            csrf: "csrf-signup".into(),
            google_enabled: false,
            google_start_url: "/auth/google/start".into(),
            login_url: "/login".into(),
        };
        let html = signup.render().expect("signup render");
        assert_design_page(&html, "<title>Criar conta — ZylaraAI</title>");
        assert!(html.contains("name=\"csrf\" value=\"csrf-signup\""));
        assert!(html.contains("btn-primary\" type=\"submit\">Criar conta com e-mail"));
        assert!(html.contains("for=\"password\">Senha</label>"));

        let signup_google = SignupTemplate {
            name: String::new(),
            email: String::new(),
            error: String::new(),
            return_to: String::new(),
            csrf: "csrf-signup".into(),
            google_enabled: true,
            google_start_url: "/auth/google/start".into(),
            login_url: "/login".into(),
        };
        let html = signup_google.render().expect("signup google render");
        assert!(html.contains("class=\"btn btn-google\" href=\"/auth/google/start\""));
        assert!(html.contains("src=\"/assets/google-g.svg\""));
        assert!(html.contains("btn-secondary\" type=\"submit\">Criar conta com e-mail"));
    }

    #[test]
    fn password_and_email_pages_render_with_design_shell() {
        let forgot = ForgotTemplate {
            error: String::new(),
            csrf: "csrf-forgot".into(),
        };
        let html = forgot.render().expect("forgot render");
        assert_design_page(&html, "<title>Recuperar senha — ZylaraAI</title>");
        assert!(html.contains("name=\"csrf\" value=\"csrf-forgot\""));

        let reset = ResetTemplate {
            token: "reset-token".into(),
            error: "As senhas não coincidem.".into(),
            csrf: "csrf-reset".into(),
        };
        let html = reset.render().expect("reset render");
        assert_design_page(&html, "<title>Definir nova senha — ZylaraAI</title>");
        assert!(html.contains("name=\"token\" value=\"reset-token\""));
        assert!(html.contains("name=\"csrf\" value=\"csrf-reset\""));
        assert!(html.contains("class=\"alert alert-error\" role=\"alert\""));

        let confirm = ConfirmEmailTemplate {
            token: "verify-token".into(),
            error: String::new(),
            csrf: "csrf-verify".into(),
        };
        let html = confirm.render().expect("confirm render");
        assert_design_page(&html, "<title>Confirmar e-mail — ZylaraAI</title>");
        assert!(html.contains("name=\"token\" value=\"verify-token\""));
        assert!(html.contains("status-tile is-accent"));
    }

    #[test]
    fn consent_message_and_billing_pages_render_with_design_shell() {
        let consent = ConsentTemplate {
            client_id: "zylara-desktop".into(),
            redirect_uri: "http://127.0.0.1:5555/auth/callback".into(),
            response_type: "code".into(),
            scope: "account:read keys:read".into(),
            state: "state-test".into(),
            code_challenge: "challenge".into(),
            code_challenge_method: "S256".into(),
            csrf: "csrf-consent".into(),
            account: "guser@example.com".into(),
            scopes: ["account:read", "keys:read"]
                .iter()
                .map(|scope| consent_scope_view(scope))
                .collect(),
        };
        let html = consent.render().expect("consent render");
        assert_design_page(&html, "<title>Autorizar Zylara Desktop — ZylaraAI</title>");
        assert!(html.contains("guser@example.com"));
        assert!(html.contains("scope-name\">Ver sua conta</span>"));
        assert!(html.contains("scope-name\">Ver chaves de API</span>"));
        assert!(html.contains("scope-detail\">Perfil, saldo de créditos"));
        assert!(
            html.contains("name=\"scope\" value=\"account:read keys:read\""),
            "form ainda envia os escopos técnicos"
        );
        assert!(html.contains("title=\"account:read\""));
        assert!(
            !html.contains("scope-code"),
            "o código cru do escopo não deve aparecer como nome da permissão"
        );
        assert!(html.contains("name=\"csrf\" value=\"csrf-consent\""));

        let message = MessageTemplate::new("Link inválido", "Solicite um novo link.")
            .with_link("/forgot-password", "Solicitar novo link");
        let html = message.render().expect("message render");
        assert_design_page(&html, "<title>ZylaraAI</title>");
        assert!(html.contains("btn btn-primary\" href=\"/forgot-password\""));

        let success = BillingResultTemplate {
            success: true,
            title: "Pagamento recebido".into(),
            message: "Obrigado!".into(),
        };
        let html = success.render().expect("billing success render");
        assert_design_page(&html, "<title>Pagamento recebido — ZylaraAI</title>");
        assert!(html.contains("status-tile is-success"));
        assert!(html.contains("alert alert-info"));

        let cancel = BillingResultTemplate {
            success: false,
            title: "Compra cancelada".into(),
            message: "Nenhum valor foi cobrado.".into(),
        };
        let html = cancel.render().expect("billing cancel render");
        assert_design_page(&html, "<title>Compra cancelada — ZylaraAI</title>");
        assert!(html.contains("alert alert-neutral"));
    }

    #[test]
    fn every_desktop_scope_has_a_formatted_permission_name() {
        for scope in crate::auth::DESKTOP_SCOPES {
            let view = consent_scope_view(scope);
            assert_eq!(view.code, *scope);
            assert_ne!(
                view.label, *scope,
                "escopo {scope} sem nome formatado no consentimento"
            );
            assert!(
                !view.description.trim().is_empty(),
                "escopo {scope} sem descrição no consentimento"
            );
        }
        // A scope added in the future must stay visible even without a mapping.
        let unknown = consent_scope_view("future:scope");
        assert_eq!(unknown.label, "future:scope");
        assert!(!unknown.description.trim().is_empty());
    }
}
