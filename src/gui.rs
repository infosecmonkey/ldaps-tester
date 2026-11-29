//! Graphical front end (egui). The form maps onto the same `TestOptions` the CLI
//! uses; the test runs on a worker thread and streams its lines back here.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};

use eframe::egui::{self, Color32, RichText};
use serde::{Deserialize, Serialize};

use crate::certs::CertFormat;
use crate::core::{self, Level, SearchParams, SearchScope, Sink, TestOptions};

const CERT_EXTS: &[&str] = &["pem", "crt", "cer", "der", "p12", "pfx"];

/// Everything on the form. Passwords are never saved between launches.
#[derive(Serialize, Deserialize)]
#[serde(default)]
struct Form {
    host: String,
    port: String,
    starttls: bool,
    certs: Vec<PathBuf>,
    cert_format: Option<CertFormat>,
    #[serde(skip)]
    p12_password: String,
    system_roots: bool,
    tls_name: String,
    insecure: bool,
    anonymous: bool,
    bind_dn: String,
    #[serde(skip)]
    password: String,
    #[serde(skip)]
    show_password: bool,
    allow_empty_password: bool,
    whoami: bool,
    search: bool,
    base: String,
    filter: String,
    scope: SearchScope,
    attrs: String,
    limit: i32,
    timeout: u64,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: String::new(),
            starttls: false,
            certs: Vec::new(),
            cert_format: None,
            p12_password: String::new(),
            system_roots: false,
            tls_name: String::new(),
            insecure: false,
            anonymous: false,
            bind_dn: String::new(),
            password: String::new(),
            show_password: false,
            allow_empty_password: false,
            whoami: true,
            search: false,
            base: String::new(),
            filter: "(objectClass=*)".into(),
            scope: SearchScope::Sub,
            attrs: String::new(),
            limit: 5,
            timeout: 10,
        }
    }
}

impl Form {
    fn port(&self) -> Result<Option<u16>, String> {
        let p = self.port.trim();
        if p.is_empty() {
            return Ok(None);
        }
        p.parse::<u16>()
            .map(Some)
            .map_err(|_| format!("\"{p}\" is not a valid port"))
    }

    fn attrs(&self) -> Vec<String> {
        self.attrs
            .split(',')
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect()
    }

    fn to_options(&self) -> Result<TestOptions, String> {
        if self.host.trim().is_empty() {
            return Err("enter a server hostname or IP address".into());
        }
        let bind_dn = (!self.anonymous && !self.bind_dn.trim().is_empty())
            .then(|| self.bind_dn.trim().to_string());
        if !self.anonymous && bind_dn.is_none() {
            return Err("enter a bind DN, or tick Anonymous bind".into());
        }
        if self.search && self.base.trim().is_empty() {
            return Err("enter a search base, or untick Test search".into());
        }
        Ok(TestOptions {
            host: self.host.trim().to_string(),
            port: self.port()?,
            starttls: self.starttls,
            certs: self.certs.clone(),
            cert_format: self.cert_format,
            p12_password: (!self.p12_password.is_empty()).then(|| self.p12_password.clone()),
            system_roots: self.system_roots,
            tls_name: Some(self.tls_name.trim().to_string()).filter(|s| !s.is_empty()),
            insecure: self.insecure,
            bind_dn,
            password: self.password.clone(),
            allow_empty_password: self.allow_empty_password,
            whoami: self.whoami,
            search: self.search.then(|| SearchParams {
                base: self.base.trim().to_string(),
                filter: self.filter.clone(),
                scope: self.scope,
                attrs: self.attrs(),
                limit: self.limit,
            }),
            timeout_secs: self.timeout,
        })
    }

    /// The equivalent command line. Passwords are left out: the CLI prompts for them.
    fn cli_command(&self) -> String {
        let mut a: Vec<String> = vec!["ldaps-tester".into(), "-H".into(), q(self.host.trim())];
        if let Ok(Some(p)) = self.port() {
            a.extend(["-p".into(), p.to_string()]);
        }
        if self.starttls {
            a.push("--starttls".into());
        }
        for c in &self.certs {
            a.extend(["-c".into(), q(&c.display().to_string())]);
        }
        if let Some(f) = self.cert_format {
            a.extend(["--cert-format".into(), format!("{f:?}").to_lowercase()]);
        }
        if self.system_roots {
            a.push("--system-roots".into());
        }
        if !self.tls_name.trim().is_empty() {
            a.extend(["--tls-name".into(), q(self.tls_name.trim())]);
        }
        if self.insecure {
            a.push("-k".into());
        }
        if !self.anonymous && !self.bind_dn.trim().is_empty() {
            a.extend(["-D".into(), q(self.bind_dn.trim())]);
            if self.allow_empty_password {
                a.push("--allow-empty-password".into());
            }
        }
        if self.whoami {
            a.push("--whoami".into());
        }
        if self.search && !self.base.trim().is_empty() {
            a.extend(["-b".into(), q(self.base.trim())]);
            a.extend(["-f".into(), q(&self.filter)]);
            if self.scope != SearchScope::Sub {
                a.extend(["--scope".into(), format!("{:?}", self.scope).to_lowercase()]);
            }
            let attrs = self.attrs();
            if !attrs.is_empty() {
                a.extend(["-a".into(), q(&attrs.join(","))]);
            }
            if self.limit != 5 {
                a.extend(["--limit".into(), self.limit.to_string()]);
            }
        }
        if self.timeout != 10 {
            a.extend(["-t".into(), self.timeout.to_string()]);
        }
        a.join(" ")
    }
}

/// Shell-quote a value when it needs it.
fn q(s: &str) -> String {
    let safe = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./@:,+=%".contains(c));
    if safe {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

enum Msg {
    Line(Level, String),
    Done(Result<(), String>),
}

struct ChannelSink {
    tx: Sender<Msg>,
    ctx: egui::Context,
}

impl Sink for ChannelSink {
    fn emit(&mut self, level: Level, text: String) {
        let _ = self.tx.send(Msg::Line(level, text));
        self.ctx.request_repaint();
    }
}

enum Status {
    Idle,
    Running,
    Passed,
    Failed(String),
}

pub struct App {
    form: Form,
    log: Vec<(Level, String)>,
    status: Status,
    rx: Option<Receiver<Msg>>,
    form_error: Option<String>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let form = cc
            .storage
            .and_then(|s| eframe::get_value(s, eframe::APP_KEY))
            .unwrap_or_default();
        Self {
            form,
            log: Vec::new(),
            status: Status::Idle,
            rx: None,
            form_error: None,
        }
    }

    fn start(&mut self, ctx: &egui::Context) {
        let opts = match self.form.to_options() {
            Ok(o) => o,
            Err(e) => {
                self.form_error = Some(e);
                return;
            }
        };
        self.form_error = None;
        self.log.clear();
        self.status = Status::Running;
        let (tx, rx) = channel();
        self.rx = Some(rx);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut sink = ChannelSink { tx: tx.clone(), ctx: ctx.clone() };
            let result = match tokio::runtime::Runtime::new() {
                Ok(rt) => rt
                    .block_on(core::run(&opts, &mut sink, &|_| None))
                    .map_err(|e| format!("{e:#}")),
                Err(e) => Err(format!("cannot start async runtime: {e}")),
            };
            let _ = tx.send(Msg::Done(result));
            ctx.request_repaint();
        });
    }

    fn drain(&mut self) {
        let Some(rx) = &self.rx else { return };
        while let Ok(msg) = rx.try_recv() {
            match msg {
                Msg::Line(l, t) => self.log.push((l, t)),
                Msg::Done(Ok(())) => self.status = Status::Passed,
                Msg::Done(Err(e)) => {
                    self.log.push((Level::Fail, e.clone()));
                    self.status = Status::Failed(e);
                }
            }
        }
        if !matches!(self.status, Status::Running) {
            self.rx = None;
        }
    }

    fn log_text(&self) -> String {
        let mut s = String::new();
        for (level, text) in &self.log {
            let line = match level {
                Level::Step => format!("\n{text}"),
                Level::Ok => format!("    \u{2714} {text}"),
                Level::Warn => format!("    ! {text}"),
                Level::Info => format!("      {text}"),
                Level::Detail => format!("        {text}"),
                Level::Fail => format!("    \u{2718} {text}"),
            };
            s.push_str(&line);
            s.push('\n');
        }
        match &self.status {
            Status::Passed => s.push_str("\nRESULT: SUCCESS\n"),
            Status::Failed(_) => s.push_str("\nRESULT: FAILED\n"),
            _ => {}
        }
        s
    }

    fn form_ui(&mut self, ui: &mut egui::Ui) {
        let running = matches!(self.status, Status::Running);
        let f = &mut self.form;

        section(ui, "Server");
        egui::Grid::new("server").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            ui.label("Host / IP");
            ui.add(full(&mut f.host, "dc01.corp.local or 10.0.0.10"));
            ui.end_row();
            ui.label("Port");
            let default = if f.starttls { "389 (default)" } else { "636 (default)" };
            ui.add(egui::TextEdit::singleline(&mut f.port).hint_text(default).desired_width(110.0));
            ui.end_row();
            ui.label("Mode");
            ui.horizontal(|ui| {
                ui.radio_value(&mut f.starttls, false, "LDAPS");
                ui.radio_value(&mut f.starttls, true, "LDAP + StartTLS");
            });
            ui.end_row();
        });

        section(ui, "Certificate");
        ui.horizontal(|ui| {
            if ui.button("Add certificate\u{2026}").clicked() {
                if let Some(paths) = rfd::FileDialog::new()
                    .set_title("Choose certificate file(s)")
                    .add_filter("Certificates (PEM, CER, DER, PKCS#12)", CERT_EXTS)
                    .add_filter("All files", &["*"])
                    .pick_files()
                {
                    for p in paths {
                        if !f.certs.contains(&p) {
                            f.certs.push(p);
                        }
                    }
                }
            }
            ui.weak("or drop files on the window");
        });
        if f.certs.is_empty() {
            ui.weak("No certificate loaded: the macOS system roots will be used.");
        }
        let mut remove = None;
        for (i, p) in f.certs.iter().enumerate() {
            ui.horizontal(|ui| {
                if ui.small_button("\u{00D7}").on_hover_text("Remove").clicked() {
                    remove = Some(i);
                }
                let name = p.file_name().map(|n| n.to_string_lossy()).unwrap_or_default();
                ui.label(RichText::new(name).strong())
                    .on_hover_text(p.display().to_string());
            });
        }
        if let Some(i) = remove {
            f.certs.remove(i);
        }
        let has_p12 = f.cert_format == Some(CertFormat::Pkcs12)
            || f.certs.iter().any(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("p12") || e.eq_ignore_ascii_case("pfx"))
            });
        egui::Grid::new("cert").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            ui.label("Format");
            egui::ComboBox::from_id_salt("fmt")
                .selected_text(match f.cert_format {
                    None => "Detect automatically",
                    Some(CertFormat::Pem) => "PEM",
                    Some(CertFormat::Der) => "DER / binary .cer",
                    Some(CertFormat::Pkcs12) => "PKCS#12 (.p12/.pfx)",
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut f.cert_format, None, "Detect automatically");
                    ui.selectable_value(&mut f.cert_format, Some(CertFormat::Pem), "PEM");
                    ui.selectable_value(&mut f.cert_format, Some(CertFormat::Der), "DER / binary .cer");
                    ui.selectable_value(&mut f.cert_format, Some(CertFormat::Pkcs12), "PKCS#12 (.p12/.pfx)");
                });
            ui.end_row();
            if has_p12 {
                ui.label("PKCS#12 password");
                ui.add(
                    egui::TextEdit::singleline(&mut f.p12_password)
                        .password(true)
                        .hint_text("leave empty if none")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
            }
            ui.label("Verify name");
            ui.add(full(&mut f.tls_name, "optional: hostname on the cert, if connecting by IP"));
            ui.end_row();
        });
        ui.checkbox(&mut f.system_roots, "Also trust macOS system roots");
        ui.checkbox(&mut f.insecure, "Skip certificate verification (diagnostics only)");
        if f.insecure {
            ui.colored_label(warn_color(ui), "The server certificate will be accepted even if untrusted.");
        }

        section(ui, "Bind");
        ui.checkbox(&mut f.anonymous, "Anonymous bind");
        ui.add_enabled_ui(!f.anonymous, |ui| {
            egui::Grid::new("bind").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label("Bind DN / UPN");
                ui.add(full(&mut f.bind_dn, "svc_ldap@corp.local or CN=svc,OU=…,DC=corp,DC=local"));
                ui.end_row();
                ui.label("Password");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut f.password)
                            .password(!f.show_password)
                            .desired_width(ui.available_width() - 60.0),
                    );
                    ui.toggle_value(&mut f.show_password, "Show");
                });
                ui.end_row();
            });
            ui.checkbox(&mut f.allow_empty_password, "Allow empty password")
                .on_hover_text("Servers treat a DN with an empty password as an unauthenticated bind and report success without checking anything.");
        });

        section(ui, "After binding");
        ui.checkbox(&mut f.whoami, "Run WhoAmI");
        ui.checkbox(&mut f.search, "Test search");
        if f.search {
            egui::Grid::new("search").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label("Base DN");
                ui.add(full(&mut f.base, "DC=corp,DC=local"));
                ui.end_row();
                ui.label("Filter");
                ui.add(full(&mut f.filter, "(objectClass=*)"));
                ui.end_row();
                ui.label("Scope");
                ui.horizontal(|ui| {
                    ui.radio_value(&mut f.scope, SearchScope::Base, "Base");
                    ui.radio_value(&mut f.scope, SearchScope::One, "One level");
                    ui.radio_value(&mut f.scope, SearchScope::Sub, "Subtree");
                });
                ui.end_row();
                ui.label("Attributes");
                ui.add(full(&mut f.attrs, "cn,mail (empty = all)"));
                ui.end_row();
                ui.label("Max entries");
                ui.add(egui::DragValue::new(&mut f.limit).range(1..=1000));
                ui.end_row();
            });
        }

        section(ui, "Connection");
        ui.horizontal(|ui| {
            ui.label("Timeout");
            ui.add(egui::Slider::new(&mut f.timeout, 1..=60).suffix(" s"));
        });

        ui.add_space(14.0);
        if let Some(e) = &self.form_error {
            ui.colored_label(fail_color(ui), e);
        }
        ui.horizontal(|ui| {
            let run = ui.add_enabled(
                !running,
                egui::Button::new(RichText::new("\u{25B6}  Run test").strong().size(15.0))
                    .min_size(egui::vec2(140.0, 30.0)),
            );
            if run.clicked() || (!running && ui.input(|i| i.key_pressed(egui::Key::Enter) && i.modifiers.command)) {
                let ctx = ui.ctx().clone();
                self.start(&ctx);
            }
            if ui.button("Copy CLI command").on_hover_text("Passwords are left out; the CLI asks for them.").clicked() {
                ui.ctx().copy_text(self.form.cli_command());
            }
        });
        ui.weak("\u{2318} + Return also runs the test");
    }

    fn log_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            match &self.status {
                Status::Idle => {
                    ui.label(RichText::new("Ready").size(18.0));
                }
                Status::Running => {
                    ui.spinner();
                    ui.label(RichText::new("Testing\u{2026}").size(18.0));
                }
                Status::Passed => {
                    ui.label(RichText::new("\u{2714} SUCCESS").size(18.0).strong().color(ok_color(ui)));
                }
                Status::Failed(_) => {
                    ui.label(RichText::new("\u{00D7} FAILED").size(18.0).strong().color(fail_color(ui)));
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add_enabled(!self.log.is_empty(), egui::Button::new("Copy log")).clicked() {
                    ui.ctx().copy_text(self.log_text());
                }
                if ui
                    .add_enabled(!self.log.is_empty() && !matches!(self.status, Status::Running), egui::Button::new("Clear"))
                    .clicked()
                {
                    self.log.clear();
                    self.status = Status::Idle;
                }
            });
        });
        if let Status::Failed(e) = &self.status {
            ui.colored_label(fail_color(ui), e);
        }
        ui.separator();

        if self.log.is_empty() && matches!(self.status, Status::Idle) {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| {
                ui.weak("Fill in the server and certificate on the left, then Run test.");
                ui.weak("Each step (trust, TCP, TLS, bind) is reported here.");
            });
            return;
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for (level, text) in &self.log {
                    let mono = |t: String| RichText::new(t).monospace();
                    match level {
                        Level::Step => {
                            ui.add_space(8.0);
                            ui.label(RichText::new(text).strong().size(15.0));
                        }
                        Level::Ok => {
                            ui.label(mono(format!("  \u{2714} {text}")).color(ok_color(ui)));
                        }
                        Level::Warn => {
                            ui.label(mono(format!("  ! {text}")).color(warn_color(ui)));
                        }
                        Level::Info => {
                            ui.label(mono(format!("    {text}")));
                        }
                        Level::Detail => {
                            ui.label(mono(format!("        {text}")).weak());
                        }
                        Level::Fail => {
                            ui.label(mono(format!("  \u{00D7} {text}")).color(fail_color(ui)));
                        }
                    }
                }
            });
    }
}

fn full<'a>(s: &'a mut String, hint: &str) -> egui::TextEdit<'a> {
    egui::TextEdit::singleline(s)
        .hint_text(hint.to_string())
        .desired_width(f32::INFINITY)
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(10.0);
    ui.label(RichText::new(title).strong().size(15.0));
    ui.separator();
}

fn ok_color(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode { Color32::from_rgb(110, 205, 120) } else { Color32::from_rgb(20, 130, 50) }
}
fn warn_color(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode { Color32::from_rgb(240, 180, 80) } else { Color32::from_rgb(170, 100, 0) }
}
fn fail_color(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode { Color32::from_rgb(255, 110, 100) } else { Color32::from_rgb(190, 30, 30) }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain();

        // Certificates dropped on the window are added to the list.
        let dropped: Vec<PathBuf> = ui.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).filter(|p| !p.as_os_str().is_empty()).collect());
        for p in dropped {
            if !self.form.certs.contains(&p) {
                self.form.certs.push(p);
            }
        }

        egui::Panel::left("form")
            .resizable(true)
            .default_size(440.0)
            .min_size(360.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.add_space(6.0);
                    self.form_ui(ui);
                    ui.add_space(10.0);
                });
            });
        egui::CentralPanel::default().show(ui, |ui| self.log_ui(ui));
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, eframe::APP_KEY, &self.form);
    }
}

pub fn main() -> std::process::ExitCode {
    // Window/Dock icon, so the GUI has its icon even when started from a terminal
    // rather than from the .app bundle.
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("LDAPS Tester")
        .with_inner_size([1150.0, 800.0])
        .with_min_inner_size([820.0, 520.0])
        .with_drag_and_drop(true);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon-512.png")) {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    match eframe::run_native(
        "LDAPS Tester",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    ) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("GUI failed to start: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(q("dc01.corp.local"), "dc01.corp.local");
        assert_eq!(q("svc@corp.local"), "svc@corp.local");
        assert_eq!(q("CN=svc ldap,DC=corp"), "'CN=svc ldap,DC=corp'");
        assert_eq!(q("(uid=jdoe)"), "'(uid=jdoe)'");
        assert_eq!(q("it's"), r"'it'\''s'");
    }

    #[test]
    fn cli_command_matches_form() {
        let f = Form {
            host: "10.0.0.10".into(),
            starttls: true,
            certs: vec![PathBuf::from("/Users/me/My Certs/ca.pem")],
            tls_name: "dc01.corp.local".into(),
            bind_dn: "svc@corp.local".into(),
            password: "secret".into(),
            search: true,
            base: "DC=corp,DC=local".into(),
            filter: "(sAMAccountName=jdoe)".into(),
            attrs: "cn, mail".into(),
            ..Form::default()
        };
        let cmd = f.cli_command();
        assert_eq!(
            cmd,
            "ldaps-tester -H 10.0.0.10 --starttls -c '/Users/me/My Certs/ca.pem' \
             --tls-name dc01.corp.local -D svc@corp.local --whoami -b DC=corp,DC=local \
             -f '(sAMAccountName=jdoe)' -a cn,mail"
        );
        assert!(!cmd.contains("secret"), "password must never appear in the command");
        // And the command parses back with the real CLI definition.
        use clap::Parser;
        let words = ["ldaps-tester", "-H", "10.0.0.10", "--starttls", "-c", "/Users/me/My Certs/ca.pem",
            "--tls-name", "dc01.corp.local", "-D", "svc@corp.local", "--whoami", "-b", "DC=corp,DC=local",
            "-f", "(sAMAccountName=jdoe)", "-a", "cn,mail"];
        let cli = crate::cli::Cli::try_parse_from(words).expect("CLI accepts the generated command");
        assert_eq!(cli.attrs, vec!["cn", "mail"]);
        assert!(cli.starttls && cli.whoami);
    }

    #[test]
    fn form_validation() {
        let mut f = Form::default();
        assert!(f.to_options().is_err(), "host required");
        f.host = "dc01".into();
        assert!(f.to_options().is_err(), "bind DN or anonymous required");
        f.anonymous = true;
        assert!(f.to_options().unwrap().bind_dn.is_none());
        f.port = "abc".into();
        assert!(f.to_options().is_err(), "bad port rejected");
    }
}
