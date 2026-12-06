//! `securityctl`: administrare CLI si orchestrarea laboratorului.
//!
//! ```text
//! securityctl [--lab config/demo/lab.json] <comanda>
//!   pki init
//!   enroll --agent a1 [--rotate]
//!   admin status | snapshot|latest-snapshot|restore|reconnect|rekey|resolve|reintegrate|revoke|commands --device a1
//!   access --agent a1
//!   demo init | enroll-all | wait-ready [--timeout S] [--standby] | approve-clean-baselines | status
//!   demo integrity --agent a1
//!   demo rekey --agent a1
//!   demo restore-interrupted --agent a2 --phase crash|resume
//!   demo address-change --agent a3 --source-ip 127.0.0.2
//!   demo usb --agent a2 --fixture unknown|allowed
//!   demo url-check --agent a3 --url URL
//!   demo failover --stop-node node-a
//!   lab tamper|add-file|access --agent a1      (o singura etapa, raspuns JSON)
//!   lab inject-file --agent a1 --sample ID     (proba inerta: report|notes|eicar|invoice_script|masqueraded_binary)
//!   lab usb-insert|usb-eject --agent a1 --stick ID  (company_stick|unknown_stick|partner_stick|infected_stick|badusb)
//!   lab usb-reconnect --agent a1 --stick ID [--content same|changed|infected]  (numai un dispozitiv cunoscut)
//!   lab usb-trust --agent a1 --stick ID        (decizia administratorului pe nod: stick analizat clean -> de incredere)
//!   lab usb-unlock --agent a1                  (nodul ridica lockdown-ul USB; refuzat cu incidentul USB deschis)
//!   lab hardware --agent a1                    (inventarul hardware, lockdown-ul si dispozitivele cunoscute; JSON)
//!   lab behavior --agent a1 --sample ID        (proba comportamentala inerta, proces copil separat; JSON:
//!                                               ransomware|dropper|doc_macro|persistence|c2_beacon|beaconing)
//!   lab net-release --agent a1                 (nodul ridica izolarea de retea; refuzat cu incidentul deschis)
//!   lab processes --agent a1                   (tabela proceselor endpoint-ului, perimetrul de laborator; JSON)
//!   lab kill --agent a1 --pid P --start-time S (oprire ordonata de nod: numai un proces raportat; JSON)
//!   lab repair --agent a1                      (opreste procesele semnalate, persistenta, restore, sesiune noua,
//!                                               remediere, USB, izolarea de retea, reintegrare; raspuns JSON)
//!   lab stop-node --node node-a                (o singura etapa, raspuns JSON)
//!   lab connect|disconnect --agent a1|all      (modul legaturii agentului, raspuns JSON)
//!   lab reset                                  (toti agentii: standby, fisiere curate, coada goala;
//!                                               pe nod: incidente inchise, comenzi expirate, pending)
//! ```

mod behavior;
mod client;
mod demo;
mod lab;
mod pki;
mod repair;
mod samples;
mod sticks;

use std::fmt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use security_common::admin::NodeRequest;

/// Erorile CLI.
#[derive(Debug)]
pub enum Error {
    /// Utilizare gresita.
    Usage(String),
    /// Pas esuat sau refuzat.
    Failed(String),
    /// Eroare comuna.
    Common(security_common::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(m) => write!(f, "usage: {m}"),
            Error::Failed(m) => write!(f, "{m}"),
            Error::Common(e) => write!(f, "{e}"),
        }
    }
}

impl<E: Into<security_common::Error>> From<E> for Error {
    fn from(e: E) -> Self {
        Error::Common(e.into())
    }
}

/// Rezultat CLI.
pub type Result<T> = std::result::Result<T, Error>;

struct Args(Vec<String>);

impl Args {
    fn opt(&self, name: &str) -> Option<String> {
        self.0
            .iter()
            .position(|a| a == name)
            .and_then(|i| self.0.get(i + 1))
            .cloned()
    }

    fn req(&self, name: &str) -> Result<String> {
        self.opt(name).ok_or_else(|| Error::Usage(format!("missing {name}")))
    }

    fn flag(&self, name: &str) -> bool {
        self.0.iter().any(|a| a == name)
    }

    fn word(&self, i: usize) -> &str {
        self.0.get(i).map_or("", String::as_str)
    }
}

async fn admin(lab: &lab::Lab, args: &Args) -> Result<()> {
    let op = args.word(1);
    let req = match op {
        "status" => NodeRequest::Status,
        _ => admin_device_request(op, args.req("--device")?)?,
    };
    let resp = client::node(lab, &req).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).map_err(security_common::Error::from)?
    );
    match resp {
        security_common::admin::NodeResponse::Refused { message } => Err(Error::Failed(message)),
        _ => Ok(()),
    }
}

fn admin_device_request(op: &str, device: String) -> Result<NodeRequest> {
    Ok(match op {
        "snapshot" => NodeRequest::RequestSnapshot { device },
        "latest-snapshot" => NodeRequest::LatestSnapshot { device },
        "restore" => NodeRequest::Restore { device },
        "reconnect" => NodeRequest::Reconnect { device },
        "rekey" => NodeRequest::Rekey { device },
        "resolve" => NodeRequest::ResolveIncidents { device },
        "reintegrate" => NodeRequest::Reintegrate { device },
        "revoke" => NodeRequest::Revoke { device },
        "commands" => NodeRequest::Commands { device },
        other => return Err(Error::Usage(format!("unknown admin operation '{other}'"))),
    })
}

async fn run(args: Args) -> Result<()> {
    // Procesul copil al unei probe comportamentale: ruleaza in directorul de laborator
    // al agentului, fara configuratia laboratorului (vezi `behavior::run`).
    if args.word(0) == "sample-run" {
        let role = behavior::Role::parse(args.opt("--role").as_deref())?;
        let out = behavior::child(&args.req("--sample")?, &args.req("--dir")?, role)?;
        println!("{}", serde_json::json!({ "result": out }));
        return Ok(());
    }
    let lab_path = PathBuf::from(args.opt("--lab").unwrap_or_else(|| "config/demo/lab.json".into()));
    let lab = lab::Lab::load(&lab_path)?;
    match (args.word(0), args.word(1)) {
        ("pki", "init") => pki::init(&lab),
        ("enroll", _) => demo::enroll(&lab, &args.req("--agent")?, args.flag("--rotate")).await,
        ("admin", _) => admin(&lab, &args).await,
        ("access", _) => {
            let (code, body) = client::access(&lab, &args.req("--agent")?).await?;
            println!("HTTP {code} {body}");
            if code == 200 {
                Ok(())
            } else {
                Err(Error::Failed(format!("access denied (HTTP {code})")))
            }
        }
        ("demo", "init") => demo::init(&lab),
        ("demo", "enroll-all") => {
            for a in &lab.agents {
                demo::enroll(&lab, &a.name, false).await?;
            }
            Ok(())
        }
        ("demo", "wait-ready") => {
            let secs = args.opt("--timeout").and_then(|s| s.parse().ok()).unwrap_or(120);
            demo::wait_ready(&lab, Duration::from_secs(secs), args.flag("--standby")).await
        }
        ("demo", "approve-clean-baselines") => demo::approve_clean_baselines(&lab).await,
        ("demo", "status") => demo::status(&lab).await,
        ("demo", "integrity") => demo::integrity(&lab, &args.req("--agent")?).await,
        ("demo", "rekey") => demo::rekey(&lab, &args.req("--agent")?).await,
        ("demo", "address-change") => {
            let ip = args
                .req("--source-ip")?
                .parse()
                .map_err(|_| Error::Usage("--source-ip must be an IP address".into()))?;
            demo::address_change(&lab, &args.req("--agent")?, ip).await
        }
        ("demo", "restore-interrupted") => {
            demo::restore_interrupted(&lab, &args.req("--agent")?, &args.req("--phase")?).await
        }
        ("demo", "usb") => demo::usb(&lab, &args.req("--agent")?, &args.req("--fixture")?).await,
        ("demo", "url-check") => demo::url_check(&lab, &args.req("--agent")?, &args.req("--url")?).await,
        ("demo", "failover") => demo::failover(&lab, &args.req("--stop-node")?).await,
        // Etape individuale pentru consola: o singura actiune, fara asteptari,
        // cu raspuns JSON pe o linie. Tintele sunt numai cele din `lab.json`.
        ("lab", "tamper") => {
            let agent = args.req("--agent")?;
            let path = demo::inject_tamper(&lab, &agent)?;
            println!(
                "{}",
                serde_json::json!({ "agent": agent, "path": path, "change": "modified" })
            );
            Ok(())
        }
        ("lab", "add-file") => {
            let agent = args.req("--agent")?;
            let path = demo::inject_extra_file(&lab, &agent)?;
            println!(
                "{}",
                serde_json::json!({ "agent": agent, "path": path, "change": "added" })
            );
            Ok(())
        }
        ("lab", "inject-file") => {
            let agent = args.req("--agent")?;
            let (sample, path) = demo::inject_sample(&lab, &agent, &args.req("--sample")?)?;
            println!(
                "{}",
                serde_json::json!({ "agent": agent, "sample": sample.id, "path": path, "expected": sample.expected })
            );
            Ok(())
        }
        ("lab", verb @ ("usb-insert" | "usb-reconnect")) => {
            let agent = args.req("--agent")?;
            let id = args.req("--stick")?;
            let (stick, result) = if verb == "usb-insert" {
                demo::insert_stick(&lab, &agent, &id, sticks::Content::Same).await?
            } else {
                let content = args.opt("--content").unwrap_or_else(|| "same".into());
                let content = sticks::Content::parse(&content)
                    .ok_or_else(|| Error::Usage("--content must be same, changed or infected".into()))?;
                demo::reconnect_stick(&lab, &agent, &id, content).await?
            };
            println!(
                "{}",
                serde_json::json!({ "agent": agent, "stick": stick.id, "label": stick.label, "expected": stick.expected, "result": result })
            );
            Ok(())
        }
        ("lab", "usb-trust") => {
            let agent = args.req("--agent")?;
            let stick = args.req("--stick")?;
            let message = demo::usb_trust(&lab, &agent, &stick).await?;
            println!(
                "{}",
                serde_json::json!({ "agent": agent, "stick": stick, "message": message })
            );
            Ok(())
        }
        ("lab", "usb-unlock") => {
            let agent = args.req("--agent")?;
            let message = demo::usb_unlock(&lab, &agent).await?;
            println!("{}", serde_json::json!({ "agent": agent, "message": message }));
            Ok(())
        }
        ("lab", "net-release") => {
            let agent = args.req("--agent")?;
            let message = demo::net_release(&lab, &agent).await?;
            println!("{}", serde_json::json!({ "agent": agent, "message": message }));
            Ok(())
        }
        ("lab", "hardware") => {
            let agent = args.req("--agent")?;
            let hw = demo::hardware(&lab, &agent).await?;
            println!("{}", serde_json::to_string(&hw).map_err(security_common::Error::from)?);
            Ok(())
        }
        ("lab", "usb-eject") => {
            let agent = args.req("--agent")?;
            let stick = args.req("--stick")?;
            demo::eject(&lab, &agent, &stick).await?;
            println!(
                "{}",
                serde_json::json!({ "agent": agent, "stick": stick, "ejected": true })
            );
            Ok(())
        }
        ("lab", "behavior") => {
            // O singura operatie CLI: asteptarea sincrona a copilului (cel mult 30 s) nu blocheaza altceva.
            let out =
                tokio::task::block_in_place(|| behavior::run(&lab, &args.req("--agent")?, &args.req("--sample")?))?;
            println!("{out}");
            Ok(())
        }
        ("lab", "processes") => {
            let agent = args.req("--agent")?;
            match client::agent(&lab, &agent, &security_common::admin::AgentRequest::Processes).await? {
                security_common::admin::AgentResponse::Processes { table } => {
                    println!(
                        "{}",
                        serde_json::to_string(&table).map_err(security_common::Error::from)?
                    );
                    Ok(())
                }
                security_common::admin::AgentResponse::Error { message } => Err(Error::Failed(message)),
                other => Err(Error::Failed(format!("unexpected answer {other:?}"))),
            }
        }
        ("lab", "kill") => {
            // Oprirea o ordona nodul (comanda AHPQ, auditata); agentul reverifica procesul.
            let agent = args.req("--agent")?;
            let pid: u32 = args
                .req("--pid")?
                .parse()
                .map_err(|_| Error::Usage("--pid must be a number".into()))?;
            let start_time: u64 = args
                .req("--start-time")?
                .parse()
                .map_err(|_| Error::Usage("--start-time must be a number".into()))?;
            let out = repair::kill_ordered(&lab, &agent, pid, start_time).await?;
            println!("{out}");
            Ok(())
        }
        ("lab", "repair") => {
            let report = repair::repair(&lab, &args.req("--agent")?).await?;
            println!("{report}");
            Ok(())
        }
        ("lab", "access") => {
            let agent = args.req("--agent")?;
            let (code, body) = client::access(&lab, &agent).await?;
            let body = serde_json::from_str::<serde_json::Value>(&body).unwrap_or(serde_json::Value::String(body));
            println!("{}", serde_json::json!({ "agent": agent, "code": code, "body": body }));
            Ok(())
        }
        ("lab", verb @ ("connect" | "disconnect")) => {
            let agents = demo::link(&lab, &args.req("--agent")?, verb == "connect").await?;
            println!("{}", serde_json::json!({ "agents": agents }));
            Ok(())
        }
        ("lab", "reset") => {
            let agents = demo::lab_reset(&lab).await?;
            println!("{}", serde_json::json!({ "agents": agents }));
            Ok(())
        }
        ("lab", "stop-node") => {
            let node = args.req("--node")?;
            demo::kill_node(&lab, &node)?;
            println!("{}", serde_json::json!({ "node": node, "signal": "SIGKILL" }));
            Ok(())
        }
        (a, b) => Err(Error::Usage(format!(
            "unknown command '{a} {b}' (see securityctl --help)"
        ))),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() || raw.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "{}",
            include_str!("main.rs")
                .lines()
                .skip_while(|l| !l.starts_with("//! ```text"))
                .skip(1)
                .take_while(|l| !l.starts_with("//! ```"))
                .map(|l| l.trim_start_matches("//! "))
                .collect::<Vec<_>>()
                .join("\n")
        );
        return ExitCode::SUCCESS;
    }
    // `--lab X` poate aparea oriunde; comanda incepe cu primul cuvant ramas.
    let mut words = Vec::new();
    let mut lab = None;
    let mut it = raw.into_iter();
    while let Some(a) = it.next() {
        if a == "--lab" {
            lab = it.next();
        } else {
            words.push(a);
        }
    }
    if let Some(l) = lab {
        words.extend(["--lab".to_string(), l]);
    }
    match run(Args(words)).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
