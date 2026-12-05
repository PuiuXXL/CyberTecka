# REPORT — Enterprise Security Overlay MVP

Specificația: [`docs/MVP-BACKEND.md`](docs/MVP-BACKEND.md). Ramura: `mvp-backend`. Nimic nu este încă comis (modificările sunt în working tree). Data: 2026-12-05, Fedora (kernel 7.3.6), rustc 1.100.1, Podman 5.8.9 rootless, PostgreSQL 17 în container.

**Concluzie:** fluxul complet cerut de criteriul final rulează pe o pornire curată, cu procese reale: mTLS+AHPQ → baseline aprobat → tampering → carantină impusă extern agentului → failover → restore verificat → sesiune nouă → reintegrare. USB și verificarea URL funcționează în limitele declarate. Rămân câteva puncte **parțiale** sau **NOT RUN**, enumerate mai jos. Nu prezint niciunul dintre ele ca trecut.

## Etape

| Etapa | Stare | Pe scurt |
|---|---|---|
| 0 Inventar și regresie | DONE | 111 teste inițiale verificate (nu doar raportate), exit 0 |
| 1 Schelet Rust și transport real | DONE | 5 crate-uri noi, un singur workspace; AHPQ real între procese |
| 2 Identitate, enrollment, mesaje | DONE, cu o excepție | schimbarea adresei IP nu e testată separat (doar loopback) |
| 3 Persistență și failover | DONE, cu o abatere minoră | reîncercarea cozii în sesiune are interval fix de 5 s, fără jitter |
| 4 Director monitorizat, Merkle, backup | DONE, cu o excepție | întreruperea restaurării nu e testată la nivel de proces |
| 5 Politică și serviciu protejat | DONE | |
| 6 USB și phishing | PARTIAL | adaptor uevent de kernel, nu libudev; test cu hardware NOT RUN; ClamAV (opțional) neimplementat |
| 7 Comenzi, teste, livrare | DONE | harness 22/22 PASS |

## Etapa 0 — inventar

- `git status --short`: curat la început (exista doar commit-ul utilizatorului „Made the cryptographic algorithm”). `AGENTS.md` nu există în repository.
- `cargo metadata --no-deps`: 2 pachete (`ahpq`, `ahpq-transport`), exit 0.
- `cargo test --locked --workspace` (în vechea rădăcină `backend/cryptography`, înainte de orice modificare): **111 passed, 0 failed**, exit 0. Cifra de 111 din specificație coincide.
- Funcțiile identificate în `ahpq-transport`: stabilirea mTLS (`tls::connect`, `tls::accept`), autorizarea peer-ului (pin în `PinnedServerVerifier` / `PinnedClientVerifier`, plus `tls::session_context`), rolurile Alice/Bob (`connect_alice`, `accept_bob`, `serve_bob`), aplicația (`NodeHandle::send`, `NodeHandle::next_event` → `SessionEvent::Application`) și rekey-ul (`NodeHandle::request_rekey`). Testul între procese este `ahpq-demo local` / `demo_runs_as_two_local_processes`.
- După restructurare (rădăcina workspace-ului mutată în `backend/`) și după extinderea transportului, aceleași 111 teste trec în continuare.

## Integrarea AHPQ — simboluri reale

Protocolul AHPQ (`ahpq`: parametri, mesaje, derivări, exporteri, bariere, ratchet, rekey) **nu a fost modificat**. Am adăugat doar în adaptorul `ahpq-transport`:

- `tls::AuthorizedPeer::{Pinned, Allowlist}`. Câmpul `TlsSettings::authorized_peer` era înainte o singură amprentă. Cu `Allowlist`, lanțul, valabilitatea și EKU se verifică în handshake, iar aplicația autorizează certificatul (allowlist din DB) **înainte** de pornirea AHPQ. Un client TLS trebuie să folosească obligatoriu pin.
- `tls::peer_leaf`, `node::accept_bob_authorized`, `node::serve_bob_authorized`. `accept_bob_stream` și `serve_bob` refolosesc aceeași cale, doar cu pin.
- `pki::LabCa::{issue_leaf, from_pem, key_pem}`, `pki::{LeafSpec, LeafUsage}`, `pki::write_private` (acum public): certificate pe roluri și CA persistent.

Simbolurile folosite de servicii:

- Agentul (Alice): `ahpq_transport::connect_alice` cu `AuthorizedPeer::Pinned`; rekey prin `NodeHandle::request_rekey`.
- Nodul (Bob): `ahpq_transport::serve_bob_authorized` + `AcceptLimiter`.
- Ambele: `ahpq::protocol::SessionConfig::default()`; mesajele trec prin `security_common::link::{send, recv}`, care fragmentează peste `NodeHandle::send` / `next_event`.

## Ce este implementat, punct cu punct

### Etapa 1
- [x] `crates/{security-common, security-node, endpoint-agent, securityctl, demo-resource}`, `migrations/`, `config/demo/`, `scripts/`, `docs/MVP-BACKEND.md`, `REPORT.md`; un singur `Cargo.toml` și `Cargo.lock`.
- [x] Tokio, Serde (JSON), SQLx (PostgreSQL pentru noduri, SQLite pentru agent). Logurile sunt `tracing` în format `key=value`, fără chei, tokenuri sau query string-uri (nu sunt JSON).
- [x] Agent = Alice, nod = Bob. Fiecare conexiune are propria sesiune AHPQ și cozi limitate. Tot traficul agent–nod (telemetrie, comenzi, backup) trece numai prin mesaje de aplicație AHPQ; nu există canal plaintext.
- [x] Reconectarea creează mTLS și AHPQ noi. Secretele nu se persistă și nu se mută între noduri; profilul fără resumption și fără 0-RTT se păstrează.
- [x] Rekey administrativ: Bob trimite comanda `Rekey`, Alice apelează inițiatorul existent. Bob nu poate iniția direct un Full Hybrid Rekey.

### Etapa 2
- [x] CA offline (`.demo/offline-ca/`); nodurile nu primesc cheia CA. Enrollment explicit: `securityctl enroll` sau `demo enroll-all`. În laborator cheia se generează local. Documentat că în producție s-ar folosi CSR generat pe endpoint (neimplementat).
- [x] `device_id` este un UUID v4 creat o singură dată și persistat cu cheia și certificatul (0700/0600). Lipsa fișierelor oprește agentul, fără reînrolare automată.
- [x] SAN URI `urn:ahpq:agent:<uuid>`. Registrul DB leagă UUID-ul de amprenta activă; un certificat CA neînrolat este refuzat.
- [x] Nodul verifică lanțul, valabilitatea, EKU, rolul și allowlist-ul. UUID-ul din payload trebuie să fie cel autentificat. Revocarea închide sesiunea locală imediat, iar pe celălalt nod la următoarea reînnoire a lease-ului (≤ 5 s); conexiunile noi sunt refuzate.
- [x] Agentul are lista explicită a celor 2 noduri (adresă, nume TLS); amprentele vin din `.demo/pki/pins.json`, generat de `pki init`. Lanțul CA se verifică. Fără TOFU.
- [x] Roluri separate prin URI și EKU (agent doar clientAuth; nod și resursă doar serverAuth). Rotația certificatului (`enroll --rotate`) păstrează identitatea.
- [x] Administrare prin socket Unix 0600, cu verificarea utilizatorului OS (`SO_PEERCRED`). Nu există API public și nici parole.
- [x] Toate cele 12 tipuri de mesaje. Envelope cu `schema_version`, `message_id`, `device_id`, `occurred_at`, tip și payload. `event_id` stabil, generat înainte de stocare. Comenzile au `command_id`, `expires_at`, `policy_version` și generația. Timpul de recepție se păstrează separat (`events.received_at`).
- [x] Heartbeat 5 s, offline după 20 s, payload ≤ 64 KiB, chunk-uri ≤ 32 KiB. Dimensiunile se validează înainte de alocare. Un tip necunoscut produce o eroare controlată. Nu există execuție de shell.
- [x] Trei agenți concurenți. UUID păstrat după restart. Certificate necunoscute, expirate, revocate, cu rol greșit, cu UUID fals sau rotite în afara allowlist-ului sunt respinse, la fel un nod neautorizat. Eroarea unui agent nu afectează celelalte sesiuni.
- [ ] **Parțial:** „UUID păstrat după schimbarea adresei” nu e testat separat. Identitatea nu depinde de adresă prin construcție, dar laboratorul rulează doar pe loopback.

### Etapa 3
- [x] Două noduri (7401, 7402) și același PostgreSQL. DB conține dispozitive, conexiuni, evenimente, incidente, politici (tabela `policies`, v1), comenzi, manifesturi, bloburi, baseline-uri și audit, cu constrângeri unice.
- [x] `connectivity` (calculată) este separată de `security_state`; starea inițială e `pending`; reconectarea nu scoate dispozitivul din carantină.
- [x] Coadă SQLite (WAL, `synchronous=FULL`), maximum 10.000 evenimente / 50 MiB. Evenimentul se șterge doar la `EventAck`, trimis după commit. La umplere: contor + eveniment `QueueOverflow`, fără creștere în memorie.
- [ ] **Abatere minoră:** reîncercarea în sesiune a evenimentelor fără ACK are interval fix de 5 s. Backoff-ul cu jitter 1–10 s se aplică doar reconectării.
- [x] At least once, cu deduplicare pe `(device_id, event_id)`. Evenimentul, starea, incidentul, comanda și auditul sunt scrise în aceeași tranzacție.
- [x] Lease cu timpul DB: TTL 15 s, reînnoire la 5 s, generație monotonă. Orice scriere sau dispatch blochează rândul dispozitivului și verifică proprietarul, generația și expirarea (`store::fenced`). O conexiune veche este respinsă.
- [x] Comenzile sunt persistate înainte de dispatch, cu stările `pending/sent/acked/failed/expired`; retransmiterea păstrează ID-ul și primește generația curentă. Agentul stochează rezultatele (idempotență) și verifică expirarea și generația. Restore-ul are jurnal de progres reluabil.
- [x] Failover A→B cu așteptarea lease-ului: **14,7–15,7 s** (ținta e 40 s). Fără enrollment nou, fără pierderea stării, fără incidente duplicate.
- [x] Fără DB: administrarea e refuzată, conexiunile se închid, resursa răspunde 503 și refuză accesul, agentul continuă local; recuperare completă după repornirea DB.

### Etapa 4
- [x] Se monitorizează doar `.demo/agents/<a>/monitored`, prin watcher (notify) cu debounce plus reconciliere la 10 s.
- [x] Limitele 1000 fișiere / 10 MiB / 100 MiB, cu refuz total la depășire. Fișierele temporare și starea agentului sunt excluse.
- [x] Căi UTF-8 normalizate și sortate după octeți. `..`, căile absolute, symlink-urile și fișierele speciale sunt refuzate. Accesul folosește `openat` + `O_NOFOLLOW` relativ la descriptor, inclusiv la înlocuirea unei componente cu un symlink în timpul operației (testat).
- [x] Formula Merkle exactă din specificație (frunză, părinte, nivel impar, arbore gol). Adăugarea, ștergerea, redenumirea și editarea schimbă rădăcina. Fișierele restaurate au mod 0644, fără executabil sau setuid.
- [x] Manifestul se construiește din octeții copiați. Modificările din timpul citirii se detectează și se reîncearcă de un număr limitat de ori, fără aprobare automată.
- [x] Baseline-ul e propus de agent, serverul recalculează rădăcina, iar aprobarea explicită (`approve-clean-baselines`) refuză orice diferență față de fixture. Baseline-urile sunt versionate și nu se actualizează automat.
- [x] Bloburile și manifesturile stau în PostgreSQL. Publicarea e atomică doar după verificarea tuturor chunk-urilor; snapshot-urile incomplete sau corupte devin `failed` și nu pot fi restaurate.
- [x] Restore numai din versiunea aprobată: copie de incident, hash verificat înainte de scriere, fișier temporar + `fsync` + `rename`, ștergerea fișierelor în plus, recalcularea rădăcinii. Starea rămâne `recovering` până la reintegrare.
- [x] Fișierele șterse la restore apar în rezultatul comenzii (`commands.detail`) și în logul agentului. Auditul DB conține `restore_verified` / `restore_failed`, dar fără o intrare separată per fișier.
- [ ] **Parțial:** „restore întrerupt” e acoperit doar de jurnalul reluabil și de testul DB (fără un rezultat verificat, reintegrarea e refuzată). Un test care oprește agentul în mijlocul restaurării nu există.

### Etapa 5
- [x] Politică deterministă și versionată (`policy.rs`). Evenimentele informative nu reduc starea. Escaladarea are loc doar în sus.
- [x] Reintegrarea cere: baseline aprobat, verificare după incident (restore verificat; pentru `suspicious`, o scanare egală cu baseline-ul), zero incidente deschise și o sesiune mTLS+AHPQ nouă și online, începută după incident. Refuzurile sunt explicite și auditate. „Recent” este interpretat ca „după ultimul incident”, fără fereastră de timp.
- [x] `demo-resource` e un proces separat, cu mTLS, doar `GET /protected` (orice altă rută dă 404). Interoghează DB la fiecare cerere. Refuză la: neînrolat, certificat neautorizat, heartbeat vechi, lease inactiv, stare ≠ trusted, DB indisponibil.
- [x] Testat: 200 → tampering → 403 → restore → 403 → reintegrare → 200; refuz după heartbeat expirat, revocare și pierderea DB; starea se păstrează după failover pe B.

### Etapa 6
- [x] USB: adaptor real pe socket-ul `NETLINK_KOBJECT_UEVENT` (evenimentele kernelului, aceeași sursă consumată de udev), cu atribute din sysfs: tip, vendor, product, serial. Allowlist local; necunoscut → incident `usb_unknown` + `suspicious`. Nu montează, nu execută, nu blochează.
- [ ] **Parțial:** adaptorul nu folosește libudev / grupul udevd (pe sistem lipsește `libudev-devel`, așa că am evitat o dependență C). Testul cu un dispozitiv fizic este **NOT RUN**: harness-ul doar confirmă că socket-ul uevent se deschide. Fixture-ul simulat trece prin aceeași normalizare și politică și este testat.
- [ ] **NOT RUN / neimplementat:** scanarea ClamAV, opțională în specificație; `clamscan` nu e instalat.
- [x] URL: `securityctl demo url-check` → socket privat al agentului → parser `url` (IDNA), doar HTTP/HTTPS, blocklist versionată, potrivire la limita etichetei. `login-demo.invalid` e blocat, `example.com` permis, `login-demo.invalid.evil.example` e `unknown`, un URL invalid e `malformed`. Userinfo, query și fragmentul sunt eliminate înainte de logare. Fără DNS, descărcare sau browser. Evenimentul ajunge prin AHPQ.

### Etapa 7
- [x] `check-prereqs.sh`, `demo-up.sh`, `demo-down.sh`, `test-mvp.sh` (cu `lib.sh` comun). Exit code nenul la eșec. Se opresc doar procesele proprii, după verificarea PID-ului și a liniei de comandă; fără `killall`. Totul pe loopback, fără root.
- [x] Toate comenzile `securityctl demo ...` cerute, plus `demo rekey`.
- [x] `cargo test` fără DB raportează testele DB ca `ignored`, nu ca trecute; harness-ul le rulează pe o bază izolată.

## Comenzi rulate și rezultate (ultima rulare)

| Comandă | Exit | Rezultat |
|---|---:|---|
| `cargo test --locked --workspace` (Etapa 0, înainte de modificări) | 0 | 111 passed, 0 failed |
| `cargo fmt --all -- --check` | 0 | ok |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | 0 | ok |
| `cargo test --locked --workspace` (fără DB) | 0 | **132 passed, 0 failed, 7 ignored** (111 AHPQ + 21 noi) |
| `cargo test -p security-node --test db_integration -- --ignored` (DB izolată) | 0 | **7 passed** |
| `./scripts/test-mvp.sh` (Podman) | 0 | **22/22 pași PASS**, plus 2 note manuale (USB fizic, ClamAV) |
| `AHPQ_CONTAINER_RUNTIME=docker ./scripts/test-mvp.sh` (Docker) | 0 | **22/22 pași PASS**, aceleași 2 note manuale |
| `./scripts/demo-up.sh` + toate comenzile `demo` pe laboratorul obișnuit (`.demo/`) | 0 | rulate manual, toate PASS |

Logurile: `.demo-test/report.md` (raportul harness-ului), `.demo-test/steps/*.log`, `.demo-test/.demo/logs/*.log`, `.demo/logs/*.log`. Toate sunt ignorate de Git.

Categorii: **unit** (`src/**`), **integration fără DB** (`cryptography/*/tests`), **integration cu DB** (`security-node/tests/db_integration.rs`: în-proces, dar cu TCP, mTLS și AHPQ reale), **e2e** (procese separate, `test-mvp.sh`), **simulare** (USB fixture), **manual** (USB fizic).

## Probe

- **Trei agenți:** `[PASS] 3 agents online; demo-resource listening`; status cu a1, a2, a3 online pe `node-a`, fiecare cu sesiunea și generația lui.
- **Rekey:** `a1: AHPQ epoch 0 -> 1 (Full Hybrid Rekey initiated by Alice)`, cu trafic confirmat înainte și după.
- **Refuz acces:** `HTTP 403 ... "reasons":["state quarantined"]`, `["state recovering"]`, `["no recent heartbeat","no active lease"]`, `["device revoked","certificate not authorized"]`, și `HTTP 503 ["database unavailable"]`.
- **Restore verificat:** `Merkle root of the restored directory equals approved baseline df2340908793`, apoi `reintegration refused before remediation: 1 unresolved incident(s); no online mTLS+AHPQ session started after the incident`, `a1 reintegrated: trusted`, `HTTP 200`.
- **Failover:** `a1/a2/a3 reconnected to node-b after 14.7s/15.7s/15.7s, generation 2->3, 2->3, 1->2`; device_id, stare și numărul de incidente neschimbate; cozile golite. Proprietarul vechi (`node-a` repornit) nu preia dispozitivele înapoi.

## Blocaje și condiții de mediu

- Docker este runtime-ul preferat pentru PostgreSQL; `AHPQ_CONTAINER_RUNTIME=docker|podman` forțează alegerea. Harness-ul complet a trecut pe ambele runtime-uri cu aceleași comenzi: pe Podman rootless (când daemon-ul Docker era oprit) și pe Docker 29.10.1 (`AHPQ_CONTAINER_RUNTIME=docker ./scripts/test-mvp.sh`: 22/22 PASS, exit 0, PostgreSQL în containerul Docker `ahpq-mvp-test-postgres`).
- `AGENTS.md` lipsește. `psql`, `sqlite3`, `clamscan` și `libudev` (pkg-config) nu sunt instalate.
- Imaginea `docker.io/library/postgres:17-alpine` a fost descărcată o singură dată.

## Limite cunoscute

- PostgreSQL este punct unic de eșec. Nu există replicare criptografică sau consens între noduri. Fencing-ul nu anulează o operație locală deja începută.
- Sistemul nu atestă un endpoint compromis; un agent compromis poate minți în telemetrie. Accesul la resursă se decide din DB, nu din ce declară agentul.
- AHPQ rămâne experimental (vezi `cryptography/README.md`). MVP-ul nu e certificat.
- Enrollment cu CSR generat pe endpoint: neimplementat (doar documentat).

## Pașii următori

1. Test de proces care oprește agentul în mijlocul unui restore și verifică reluarea din jurnal.
2. Jitter 1–10 s și pentru reîncercarea evenimentelor fără ACK din interiorul sesiunii.
3. Intrare de audit DB per fișier șters la restore.
4. Test de identitate cu altă adresă sursă (de exemplu `127.0.0.2`).
5. Adaptor libudev / grupul udevd și testul cu dispozitiv USB fizic; opțional ClamAV.
6. Loguri JSON, dacă sunt necesare pentru un SIEM.
