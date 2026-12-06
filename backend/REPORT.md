# REPORT — Enterprise Security Overlay MVP

Specificația: [`docs/MVP-BACKEND.md`](docs/MVP-BACKEND.md). Ramura: `mvp-backend`. Nimic nu este încă comis (modificările sunt în working tree). Data: 2026-12-05, Fedora (kernel 7.3.6), rustc 1.100.1, Podman 5.8.9 rootless, PostgreSQL 17 în container.

**Concluzie:** fluxul complet cerut de criteriul final rulează pe o pornire curată, cu procese reale: mTLS+AHPQ → baseline aprobat → tampering → carantină impusă extern agentului → failover → restore verificat → sesiune nouă → reintegrare. USB și verificarea URL funcționează în limitele declarate. Toate cerințele obligatorii sunt implementate și testate. Rămân **NOT RUN** testul USB cu dispozitiv fizic și ClamAV (opțional); sunt enumerate mai jos și nu le prezint ca trecute.

## Etape

| Etapa | Stare | Pe scurt |
|---|---|---|
| 0 Inventar și regresie | DONE | 111 teste inițiale verificate (nu doar raportate), exit 0 |
| 1 Schelet Rust și transport real | DONE | 5 crate-uri noi, un singur workspace; AHPQ real între procese |
| 2 Identitate, enrollment, mesaje | DONE | inclusiv UUID păstrat după schimbarea adresei sursă (testat) |
| 3 Persistență și failover | DONE | retrimitere fără ACK cu backoff și jitter 1–10 s |
| 4 Director monitorizat, Merkle, backup | DONE | restore întrerupt prin cădere reală a agentului, reluat din jurnal (testat); audit per fișier șters |
| 5 Politică și serviciu protejat | DONE | |
| 6 USB și phishing | DONE, cu NOT RUN | adaptor udevd (rezervă: kernel); testul cu dispozitiv fizic NOT RUN; ClamAV (opțional) neimplementat |
| 7 Comenzi, teste, livrare | DONE | harness 24/24 PASS (Docker) |
| Extensie: reset de laborator | DONE | `lab-proc.sh reset` / `securityctl lab reset`; pas nou în harness |
| Extensie: analiza fișierelor (politica v2) | DONE | OWASP + hash local + YARA-X în agent, verdict `FileScan`, izolare în seif; pas nou în harness |
| Extensie: redarea raționamentului | DONE | urme de scanare în agent (`scan_traces`), redate pas cu pas în consolă |
| Extensie: baseline actualizat de politică (v3) | DONE | snapshot verificat de nod, versiune nouă aprobată automat numai pentru fișiere noi `clean`; pas nou în harness |
| Extensie: Repair problem | DONE | `securityctl lab repair`: eject, restore, sesiune nouă, remediere, reintegrare, acces; pas nou în harness |
| Extensie: USB simulat | DONE | inventar hardware Merkle, verificări de dispozitiv și conținut, `UsbScan`; pas nou în harness; stick fizic: doar identificatori |
| Extensie: USB cunoscut / nou, eject automat, blocare USB (politica v4) | DONE | stoc de încredere pe nod (`usb_trusted`, migrația `0006`), drum rapid pentru conținut neschimbat, eject automat și blocare persistată, ridicată numai de nod; 4 pași noi în harness |

## Extensii după MVP (2026-12-05)

- **Reset de laborator.** `scripts/lab-proc.sh reset` pornește procesele lipsă și repornește normal un agent armat cu fault injection. Apoi `securityctl lab reset` lasă fiecare agent în standby, readuce fișierele fixture-ului curat (șterge intrările în plus, inclusiv symlink-uri, fără să le urmeze) și golește coada locală și seiful de carantină. Pe nod, resetul închide incidentele, expiră comenzile, trece dispozitivul în `pending` și se auditează ca `lab_reset`. `trusted` revine numai după ce nodul vede din nou baseline-ul aprobat, la Connect. Revocarea rămâne în vigoare.
- **Analiza fișierelor, politica v2** (migrația `0004`). Agentul analizează fiecare fișier adăugat sau modificat: verificări OWASP File Upload, reputația SHA-256 dintr-o listă locală, reguli YARA-X cu severitate și cod MITRE ATT&CK. Raportează rezultatul ca eveniment `FileScan`. Fișierele `malicious` sunt mutate în `state/quarantine/` (0400). Pe nod, un fișier nou din afara baseline-ului se doar înregistrează, iar verdictul decide:
  - `malicious` → `malware_detected`, `quarantined`;
  - `suspicious` → `suspicious_file`, `suspicious`;
  - `clean` → nimic.

  Un fișier din baseline modificat sau șters, ori o listă de modificări trunchiată, rămâne `unapproved_change`. Probele sunt inerte (EICAR asamblat la rulare, domenii `.invalid`, un antet ELF care nu e program). Regulile YARA sunt ale laboratorului; nu e o detecție antivirus și ClamAV nu e folosit.

- **Redarea raționamentului.** Pentru fiecare scanare care schimbă directorul, agentul păstrează local o urmă cu manifestele (anterior, observat, după izolare), rădăcinile, diferența, verificările și duratele. Păstrează ultimele 10 și le dă consolei pe socket-ul local. Consola le redă pas cu pas, doar la nivel de prezentare: agentul nu întârzie nimic.
- **Politica v3** (migrația `0005`). Un fișier nou `clean` pe un dispozitiv `trusted` declanșează un snapshot. Nodul îl aprobă automat ca versiune nouă numai dacă diferă de baseline doar prin fișiere noi analizate `clean` (aceeași cale și același SHA-256). Fișierele aprobate modificate sau șterse nu se aprobă niciodată automat. Resetul de laborator șterge versiunile aprobate de politică.
- **`securityctl lab repair`** rulează în ordine: scoate stick-urile semnalate, restaurează (când directorul diferă de baseline; rădăcina se citește de la agent), deschide o sesiune nouă, remediază, reintegrează (cu reîncercări până la heartbeat) și face proba de acces. Se oprește la primul refuz al nodului.
- **USB simulat.** Stick-urile au un descriptor plus conținut, în `media_dir`. Agentul ține un inventar hardware ca arbore Merkle și verifică pentru fiecare stick: allowlist-ul, interfețele (BadUSB, T1200), `autorun` (T1091), lansatoarele (T1204.002), executabilele ascunse (T1564.001) și memoria ultimei vederi. Fiecare fișier trece prin OWASP (cu extensiile pentru mediu amovibil), hash și YARA. Nodul decide:
  - `malicious` → `usb_malicious`, carantină;
  - `suspicious` → `usb_suspicious`.

  Un stick fizic rămâne raportat doar prin identificatori. Conținutul lui nu se citește.
- **Politica v4: dispozitive cunoscute și noi, eject automat, blocare USB** (migrația `0006`).
  - Identitatea unui stick e informativă: un stick nou și curat nu mai deschide incident (înainte, „necunoscut” însemna `usb_suspicious`, ceea ce ar fi blocat endpoint-ul la orice stick nou). Verdictul vine din interfețe, structură și conținut; `usb_suspicious` rămâne pentru autorun, lansatoare, executabile ascunse sau fișiere suspecte.
  - Stocul de încredere: configurația agentului (`usb_trusted`, cu serie) plus deciziile administratorului pe nod (`NodeRequest::TrustUsb`). Nodul ia identitatea și rădăcina conținutului din ultimul `UsbScan` `clean` înregistrat (nu din cerere), auditează `usb_trusted` și trimite agentului lista prin comanda `UsbTrustList`. Nodul refuză un stick neanalizat sau ne-`clean` și orice adăugare în timpul blocării.
  - Un dispozitiv cunoscut cu rădăcina conținutului egală cu ultima copie `clean` nu își mai analizează fișierele; cu alt conținut, trece prin analiza completă.
  - `malicious` → agentul scoate stick-ul (urma păstrează inventarul de după, egal cu cel anterior) și intră în blocare USB, persistată în SQLite; conectările următoare sunt doar identificate, refuzate și raportate (`UsbRefused`, audit `usb_attach_refused`).
  - Nodul înregistrează blocarea, o reimpune (`UsbLock`) dacă heartbeat-ul spune că agentul nu o aplică și e singurul care o ridică (`UsbUnlock`), numai fără incident `usb_malicious` deschis. `lab repair` o ridică după remediere; `lab reset` o șterge pe agent și pe nod.
  - Simulare: nu se ating sysfs, udev, USBGuard sau dispozitive reale.
- **`scripts/lib.sh`:** am corectat o problemă care exista dinainte. Imediat după pornire, `wait_log` putea declara procesul oprit înainte ca `exec` să înlocuiască subshell-ul.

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
- `tls::connect_from`, `node::connect_alice_from` (adresă sursă opțională) și `TlsInfo::peer_addr`.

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
- [x] UUID păstrat după schimbarea adresei: agentul se reconectează de pe `127.0.0.2` (câmpul opțional `source_ip`, `ahpq_transport::connect_alice_from`). Nodul înregistrează adresa peer a fiecărei conexiuni (migrația `0002`, `connections.peer_addr`). Același `device_id`, același enrollment, o singură intrare în registru (`demo address-change`).

### Etapa 3
- [x] Două noduri (7401, 7402) și același PostgreSQL. DB conține dispozitive, conexiuni, evenimente, incidente, politici (tabela `policies`, v1), comenzi, manifesturi, bloburi, baseline-uri și audit, cu constrângeri unice.
- [x] `connectivity` (calculată) este separată de `security_state`; starea inițială e `pending`; reconectarea nu scoate dispozitivul din carantină.
- [x] Coadă SQLite (WAL, `synchronous=FULL`), maximum 10.000 evenimente / 50 MiB. Evenimentul se șterge doar la `EventAck`, trimis după commit. La umplere: contor + eveniment `QueueOverflow`, fără creștere în memorie.
- [x] Retrimiterea evenimentelor fără ACK folosește backoff exponențial cu jitter în [1 s, 10 s], resetat la ACK. Modulul `endpoint-agent/src/backoff.rs` e comun cu reconectarea la noduri.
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
- [x] Restore întrerupt, testat cu procese reale:
  - Agentul pornit cu `AHPQ_FAULT_INJECT=restore-after-first-file` (modulul `fault.rs`) cade brusc după primul fișier restaurat.
  - Dispozitivul rămâne `recovering`, fără restore verificat, cu directorul doar parțial restaurat, acces 403 și reintegrare refuzată.
  - După repornire, nodul retransmite aceeași comandă, iar agentul reia din jurnal: verifică rădăcina, șterge fișierul neaprobat și urmează reintegrarea (`demo restore-interrupted --phase crash|resume`).
- [x] Fișierele șterse la restore: `RestoreResult.removed` (cel mult 64 de căi validate, plus `removed_total`), iar nodul scrie câte o intrare `restore_removed_file` în `audit_log` pentru fiecare, în aceeași tranzacție.

### Etapa 5
- [x] Politică deterministă și versionată (`policy.rs`). Evenimentele informative nu reduc starea. Escaladarea are loc doar în sus.
- [x] Reintegrarea cere: baseline aprobat, verificare după incident (restore verificat; pentru `suspicious`, o scanare egală cu baseline-ul), zero incidente deschise și o sesiune mTLS+AHPQ nouă și online, începută după incident. Refuzurile sunt explicite și auditate. „Recent” este interpretat ca „după ultimul incident”, fără fereastră de timp.
- [x] `demo-resource` e un proces separat, cu mTLS, doar `GET /protected` (orice altă rută dă 404). Interoghează DB la fiecare cerere. Refuză la: neînrolat, certificat neautorizat, heartbeat vechi, lease inactiv, stare ≠ trusted, DB indisponibil.
- [x] Testat: 200 → tampering → 403 → restore → 403 → reintegrare → 200; refuz după heartbeat expirat, revocare și pierderea DB; starea se păstrează după failover pe B.

### Etapa 6
- [x] USB: adaptor real pe socket-ul `NETLINK_KOBJECT_UEVENT` (evenimentele kernelului, aceeași sursă consumată de udev), cu atribute din sysfs: tip, vendor, product, serial. Allowlist local; necunoscut → incident `usb_unknown` + `suspicious`. Nu montează, nu execută, nu blochează.
- [x] Adaptorul ascultă grupul netlink udev, adică mesajele `libudev` emise de udevd după reguli, cu proprietăți ca `ID_SERIAL_SHORT`. Dacă udevd nu rulează, folosește grupul kernel. Expeditorul se verifică după port ID-ul netlink (udevd ≠ 0, kernel = 0). Parsarea e implementată direct, fără dependența C libudev.
- [ ] **NOT RUN:** testul cu un dispozitiv USB fizic (fără hardware în harness). Harness-ul confirmă doar că monitorul real s-a deschis pe sursa `udevd`. Fixture-ul simulat trece prin aceeași normalizare și politică și este testat.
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
| `cargo test --locked --workspace` (fără DB) | 0 | **134 passed, 0 failed, 7 ignored** (111 AHPQ + 23 noi) |
| `cargo test -p security-node --test db_integration -- --ignored` (DB izolată) | 0 | **7 passed** |
| `./scripts/test-mvp.sh` (Podman, înainte de ultimele adăugări) | 0 | 22/22 pași PASS |
| `AHPQ_CONTAINER_RUNTIME=docker ./scripts/test-mvp.sh` (Docker, versiunea curentă) | 0 | **24/24 pași PASS**, plus 2 note manuale (USB fizic, ClamAV) |
| `./scripts/demo-up.sh` + toate comenzile `demo` pe laboratorul obișnuit (`.demo/`) | 0 | rulate manual, toate PASS |
| `./scripts/test-mvp.sh` (Docker, după extensii: reset, analiza fișierelor, repair, politica v3, USB) | 0 | **31/31 pași PASS** |
| `./scripts/test-mvp.sh` (Docker, după politica v4: USB cunoscut/nou, eject automat, blocare USB) | 0 | **34/34 pași PASS**; teste fără DB: 159 passed, 10 ignored; teste DB: 10 passed |

Logurile: `.demo-test/report.md` (raportul harness-ului), `.demo-test/steps/*.log`, `.demo-test/.demo/logs/*.log`, `.demo/logs/*.log`. Toate sunt ignorate de Git.

Categorii: **unit** (`src/**`), **integration fără DB** (`cryptography/*/tests`), **integration cu DB** (`security-node/tests/db_integration.rs`: în-proces, dar cu TCP, mTLS și AHPQ reale), **e2e** (procese separate, `test-mvp.sh`), **simulare** (USB fixture), **manual** (USB fizic).

## Probe

- **Trei agenți:** `[PASS] 3 agents online; demo-resource listening`; status cu a1, a2, a3 online pe `node-a`, fiecare cu sesiunea și generația lui.
- **Rekey:** `a1: AHPQ epoch 0 -> 1 (Full Hybrid Rekey initiated by Alice)`, cu trafic confirmat înainte și după.
- **Refuz acces:** `HTTP 403 ... "reasons":["state quarantined"]`, `["state recovering"]`, `["no recent heartbeat","no active lease"]`, `["device revoked","certificate not authorized"]`, și `HTTP 503 ["database unavailable"]`.
- **Restore verificat:** `Merkle root of the restored directory equals approved baseline df2340908793`, apoi `reintegration refused before remediation: 1 unresolved incident(s); no online mTLS+AHPQ session started after the incident`, `a1 reintegrated: trusted`, `HTTP 200`.
- **Restore întrerupt:** `fault injection: simulated crash point="restore-after-first-file"`, apoi după repornire `extra file removed from the demo directory path="dropper.sh"`, `restore finished verified=true`, `a2 reintegrated: trusted`, `HTTP 200`.
- **Schimbarea adresei:** `a3 connected from 127.0.0.2:57019`, `a3 keeps device_id ... after the address change`, `a3 is still a single device in the registry`.
- **Failover:** `a1/a2/a3 reconnected to node-b after 14.7s/15.7s/15.7s, generation 2->3, 2->3, 1->2`; device_id, stare și numărul de incidente neschimbate; cozile golite. Proprietarul vechi (`node-a` repornit) nu preia dispozitivele înapoi.

## Blocaje și condiții de mediu

- Docker este runtime-ul preferat pentru PostgreSQL; `AHPQ_CONTAINER_RUNTIME=docker|podman` forțează alegerea. Harness-ul complet a trecut pe ambele runtime-uri cu aceleași comenzi: pe Podman rootless (când daemon-ul Docker era oprit) și pe Docker 29.10.1 (`AHPQ_CONTAINER_RUNTIME=docker ./scripts/test-mvp.sh`: 24/24 PASS, exit 0, PostgreSQL în containerul Docker `ahpq-mvp-test-postgres`).
- `AGENTS.md` lipsește. `psql`, `sqlite3`, `clamscan` și `libudev` (pkg-config) nu sunt instalate.
- Imaginea `docker.io/library/postgres:17-alpine` a fost descărcată o singură dată.

## Limite cunoscute

- PostgreSQL este punct unic de eșec. Nu există replicare criptografică sau consens între noduri. Fencing-ul nu anulează o operație locală deja începută.
- Sistemul nu atestă un endpoint compromis; un agent compromis poate minți în telemetrie. Accesul la resursă se decide din DB, nu din ce declară agentul.
- AHPQ rămâne experimental (vezi `cryptography/README.md`). MVP-ul nu e certificat.
- Enrollment cu CSR generat pe endpoint: neimplementat (doar documentat).

## Pașii următori

1. Testul USB cu un dispozitiv fizic (manual, pe hardware real).
2. Opțional: scanarea ClamAV (după instalarea `clamscan`), enrollment cu CSR generat pe endpoint, loguri JSON pentru un SIEM, CI care rulează `scripts/test-mvp.sh`.
