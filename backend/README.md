# backend — Enterprise Security Overlay (MVP)

Strat de securitate peste infrastructura existentă: agenți Rust permanenți, două Security Nodes, identitate stabilă, comunicații reale mTLS + AHPQ, integritatea fișierelor cu arbore Merkle, backup și restore verificat, plus controlul accesului la un serviciu demonstrativ. Consola de prezentare este în [`../frontend`](../frontend/README.md).

- Specificația implementată: [`docs/MVP-BACKEND.md`](docs/MVP-BACKEND.md)
- Starea reală, comenzile rulate, probele și limitele: [`REPORT.md`](REPORT.md)
- Protocolul criptografic AHPQ2-LAB-2 (neschimbat): [`cryptography/README.md`](cryptography/README.md)

> **Experimental.** AHPQ este un protocol de cercetare, iar acest MVP nu este un produs enterprise certificat. PostgreSQL este punct unic de eșec. Sistemul nu poate atesta independent un endpoint compromis.

## Structura

Un singur workspace Cargo (`Cargo.toml`, `Cargo.lock`), cu rădăcina în acest director:

```text
backend/
├── cryptography/              AHPQ: crate-urile ahpq (nucleu sans-IO) și ahpq-transport (mTLS + driver)
├── crates/
│   ├── security-common/       mesaje versionate și validare, fragmentare peste AHPQ, Merkle,
│   │                          acces sigur la fișiere (openat + O_NOFOLLOW), roluri din certificate,
│   │                          configurații, administrare prin socket Unix
│   ├── security-node/         Security Node (Bob): allowlist în DB, lease cu fencing, politici,
│   │                          evenimente, comenzi, snapshot-uri, administrare locală
│   ├── endpoint-agent/        agent (Alice): identitate, coadă SQLite, FIM, snapshot/restore,
│   │                          USB (uevent), verificare URL, failover între noduri
│   ├── securityctl/           CA offline, enrollment, administrare și scenariile demo
│   └── demo-resource/         resursa protejată /protected (mTLS, decizie din DB la fiecare cerere)
├── migrations/                schema PostgreSQL (sqlx)
├── config/demo/               configurații demo fără secrete, fixture-ul curat, blocklist-ul URL
├── scripts/                   check-prereqs, demo-up, demo-down, test-mvp, lab-proc (+ lib.sh comun)
└── docs/MVP-BACKEND.md
```

Fluxul de date:

```text
endpoint-agent (Alice) ──mTLS 1.3 + AHPQ──► security-node A │ B (Bob) ──► PostgreSQL ◄── demo-resource (mTLS)
        ▲  socket Unix privat                    ▲  socket Unix admin (0600, același utilizator OS)
        └───────────────────── securityctl ──────┘
```

## Pornire

Cerințe: Rust (rustup) și Docker pentru PostgreSQL 17. Dacă daemon-ul Docker nu răspunde, scripturile folosesc Podman. `AHPQ_CONTAINER_RUNTIME=docker|podman` forțează unul anume, iar `AHPQ_EXTERNAL_DATABASE_URL` folosește o bază existentă. Toate comenzile se rulează din `backend/`:

```bash
./scripts/check-prereqs.sh
./scripts/demo-up.sh                       # DB, CA/certificate, migrații, 2 noduri, 3 agenți (neconectați), resursa

cargo run --locked -p securityctl -- lab connect --agent all     # sau din consolă, câte un endpoint
cargo run --locked -p securityctl -- demo approve-clean-baselines  # doar la prima rulare
cargo run --locked -p securityctl -- demo status
cargo run --locked -p securityctl -- demo integrity --agent a1
cargo run --locked -p securityctl -- demo usb --agent a2 --fixture unknown
cargo run --locked -p securityctl -- demo url-check --agent a3 --url https://login-demo.invalid/
cargo run --locked -p securityctl -- demo rekey --agent a1
cargo run --locked -p securityctl -- demo failover --stop-node node-a
cargo run --locked -p securityctl -- lab inject-file --agent a1 --sample eicar   # analiza unui fișier
cargo run --locked -p securityctl -- lab usb-insert --agent a2 --stick badusb   # analiza unui stick
cargo run --locked -p securityctl -- lab repair --agent a2                      # tot răspunsul, o comandă

./scripts/test-mvp.sh                      # harness izolat: DB separată, procese reale, raport
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace            # fără DB; testele DB apar „ignored”, nu trecute

./scripts/lab-proc.sh reset                # laboratorul ca după demo-up (vezi mai jos)
./scripts/demo-down.sh                     # oprește procesele proprii; datele rămân
```

Agenții pornesc **neconectați** (`endpoint-agent --standby`): nu există sesiune, deci resursa protejată îi refuză („no active lease”), dar monitorizarea fișierelor continuă și evenimentele așteaptă în coada locală. Conectarea se cere pe socket-ul local al agentului (`securityctl lab connect|disconnect --agent a1|all` sau butonul **Connect** din consolă). Agentul reține modul cerut în `state_dir/link-mode`, deci o repornire obișnuită îl păstrează. `disconnect` închide sesiunea cu CLOSE AHPQ și eliberează lease-ul. A doua rulare a `demo-up.sh` păstrează identitățile, certificatele și datele. Totul se leagă numai de loopback: nodurile pe 7401/7402, resursa pe 7443, PostgreSQL pe 55432. Starea laboratorului (chei, certificate, cozi, loguri, PID-uri) stă în `.demo/`, ignorat de Git. Harness-ul folosește `.demo-test/` și porturi separate.

**Analiza fișierelor (politica v2).** Un fișier nou nu mai duce direct în carantină. Agentul analizează orice fișier adăugat sau modificat (`crates/endpoint-agent/src/scan.rs`, configurația în `config/demo/scan/`), în trei etape:

1. **OWASP File Upload Cheat Sheet:** nume sigur (fără caractere de control sau RTLO), fără extensie dublă deghizată, extensie permisă în directorul respectiv, semnătura conținutului potrivită cu extensia, fără conținut executabil într-un director de date.
2. **Reputația hash-ului:** SHA-256 comparat cu o listă locală, fără rețea.
3. **Reguli YARA (YARA-X):** fiecare regulă are severitate și, unde se aplică, o tehnică MITRE ATT&CK.

Verdictul (`clean` / `suspicious` / `malicious`) pleacă la nod ca eveniment `FileScan`, cu toate verificările. Fișierele `suspicious` și `malicious` sunt izolate de agent în `state/quarantine/`, read-only, păstrând verdictul: izolarea preventivă nu transformă suspiciunea în detecție malițioasă. Evenimentul raportează `contained` numai dacă izolarea a reușit; la eroare fișierul rămâne în director și accesul la resursă rămâne blocat. Nodul decide astfel:

- `malicious` → incident `malware_detected` și `quarantined`;
- `suspicious` → incident `suspicious_file` și `suspicious`;
- `clean` → doar se înregistrează, iar dispozitivul rămâne `trusted`.

Un fișier nou suspect izolat lasă baseline-ul intact. Pentru un endpoint `suspicious`, remedierea cere o scanare confirmată după incident, sesiune nouă, incidente rezolvate și reintegrare; restaurarea completă nu este obligatorie când rădăcina corespunde deja baseline-ului. Un fișier aprobat modificat sau șters duce în continuare la `quarantined` și necesită restaurare verificată.

Modificarea sau ștergerea unui fișier din baseline rămâne carantină, ca înainte. Probele de laborator sunt inerte: EICAR, un script deghizat (`.pdf.sh`, cu domenii `.invalid`) și un antet ELF salvat ca `.csv`. Se injectează cu `securityctl lab inject-file --agent a1 --sample report|notes|eicar|invoice_script|masqueraded_binary` sau din consolă. `clean` înseamnă doar că regulile laboratorului nu au găsit nimic, nu că fișierul e sigur. ClamAV nu e folosit.

Pentru fiecare scanare care schimbă directorul, agentul păstrează local o urmă: manifestul anterior, cel observat și cel de după izolare, cu rădăcinile lor, diferența, verificările fiecărui fișier și duratele (ultimele 10, cerute de consolă pe socket-ul local cu `scan_traces`). Urma conține manifeste și verificări, niciodată conținutul fișierelor.

**Baseline actualizat de politică (v3).** Un fișier nou analizat `clean` pe un dispozitiv `trusted` intră automat în baseline, ca versiune nouă. Pașii:

1. Nodul cere un snapshot.
2. Îl aprobă numai dacă diferă de baseline-ul aprobat doar prin fișiere noi pe care agentul le-a analizat `clean` (aceeași cale și același SHA-256).
3. Versiunea se marchează `approved_by = policy v3 …`, iar versiunile anterioare rămân.

Un fișier aprobat care se modifică sau se șterge nu se aprobă niciodată automat. O restaurare readuce ultima versiune aprobată, cu tot cu fișierele curate acceptate.

**Repair problem.** `securityctl lab repair --agent a1` (sau butonul din consolă) parcurge tot răspunsul la incident:

1. conectează agentul, dacă e nevoie;
2. scoate stick-urile semnalate;
3. restaurează ultima versiune aprobată, când directorul diferă de ea;
4. deschide o sesiune nouă mTLS + AHPQ;
5. marchează incidentul remediat;
6. cere nodului ridicarea blocării USB, dacă un stick malițios a declanșat-o;
7. cere reintegrarea;
8. face proba de acces.

Fiecare pas e aceeași operație administrativă, verificată de nod. La primul refuz, repararea se oprește și spune motivul.

**USB simulat (politica v4).** Stick-urile sunt o listă închisă (`crates/securityctl/src/sticks.rs`): `company_stick`, `unknown_stick`, `partner_stick`, `infected_stick`, `badusb`. Comenzile scriu descriptorul (ce ar raporta udev) și conținutul în `media_dir`-ul agentului, apoi îi cer agentului analiza (`crates/endpoint-agent/src/media.rs`):

```bash
securityctl lab usb-insert --agent a1 --stick unknown_stick                     # dispozitiv nou
securityctl lab usb-reconnect --agent a1 --stick company_stick --content same|changed|infected   # numai unul cunoscut
securityctl lab usb-trust --agent a1 --stick unknown_stick                      # decizia administratorului, pe nod
securityctl lab usb-unlock --agent a1                                           # nodul ridică blocarea USB
securityctl lab usb-eject --agent a1 --stick unknown_stick
securityctl lab hardware --agent a1                                             # inventar, blocare, dispozitive cunoscute (JSON)
```

- **Inventarul hardware:** arbore Merkle. Fiecare dispozitiv e o frunză, cu hash-ul descriptorului și al rădăcinii conținutului; conținutul are propriul arbore, cu aceeași formulă (frunză, părinte) ca directorul monitorizat.
- **Dispozitive cunoscute și noi.** Stocul de încredere al endpoint-ului are două surse: configurația agentului (`usb_trusted`, cu serie: stick-ul companiei) și deciziile unui administrator pe nod. `usb-trust` cere nodului să adauge un stick: nodul ia identitatea (vendor, product, serie) și rădăcina conținutului din ultimul eveniment `UsbScan` al stick-ului, numai dacă verdictul a fost `clean`, le scrie în `usb_trusted` (migrația `0006`), auditează `usb_trusted` și trimite agentului lista completă prin comanda `UsbTrustList`, pe canalul AHPQ. Un dispozitiv cunoscut cu aceeași rădăcină ca ultima copie analizată `clean` trece repede: arborele conținutului se recalculează, fișierele nu se mai analizează. Orice altă situație (dispozitiv nou, cunoscut fără copie verificată sau cu alt conținut) trece prin analiza completă: identificatorii se pot copia, deci conținutul se verifică mereu.
- **Verificări de dispozitiv:**
  - identitatea (cunoscut / model din allowlist cu altă serie / nou): informativă, nu schimbă verdictul;
  - interfețele declarate: o tastatură sau o placă de rețea lângă stocare înseamnă BadUSB, T1200;
  - `autorun.inf` (T1091), lansatoarele `.desktop`/`.lnk` (T1204.002) și executabilele ascunse (T1564.001);
  - comparația cu ultima dată când a văzut aceeași serie.
- **Conținutul:** fiecare fișier trece prin OWASP, hash și YARA, cu tipurile de documente așteptate pe un mediu amovibil.
- **Eject automat și blocare USB.** Un verdict `malicious` scoate dispozitivul din inventar imediat (rădăcina inventarului revine la cea anterioară; urma păstrează inventarul de după, ca la izolarea unui fișier) și pune endpoint-ul în blocare USB („comunicarea USB tăiată”). Blocarea e persistată în starea agentului (rezistă la repornire) și raportată în fiecare heartbeat. Cât durează, orice stick conectat este doar identificat, refuzat și raportat (`UsbRefused`), fără montare sau citire. Este o simulare: nu se ating sysfs, regulile udev, USBGuard sau dispozitive reale; pe o gazdă reală ar corespunde dezautorizării porturilor (`authorized=0`) sau unei reguli USBGuard `block`.
- **Autoritatea e nodul.** Agentul declanșează blocarea singur, imediat (fail-closed, și fără conexiune). Nodul o înregistrează (`devices.usb_lockdown_*`), o reimpune (`UsbLock`) dacă agentul raportează că nu o aplică și e singurul care o ridică: `UsbUnlock` pleacă numai la o cerere administrativă și numai fără incident `usb_malicious` deschis. Socket-ul local al agentului nu are o operație de deblocare; excepția e resetul de laborator, urmat imediat de resetul nodului.
- **Siguranța:** nimic de pe stick nu se execută și nu se modifică. Probele sunt inerte (EICAR asamblat la rulare, domenii `.invalid`).

Nodul decide astfel:

- `malicious` → `usb_malicious` și carantină (agentul a scos deja stick-ul și a blocat USB-ul);
- `suspicious` → `usb_suspicious` și `suspicious`; stick-ul rămâne conectat până la eject sau Repair;
- `clean` (nou sau cunoscut) → doar se înregistrează; unul nou poate fi adăugat;
- refuzat în blocare → se înregistrează și se auditează `usb_attach_refused`.

Stick-urile folosesc vendor ID-ul 1209 (pid.codes, rezervat testelor). Stick-ul infectat copiază modelul stick-ului companiei, cu altă serie: modelul din allowlist nu ajunge. Un stick fizic e raportat în continuare doar prin identificatori (adaptorul udev existent), fără citirea conținutului.

**Reset.** `./scripts/lab-proc.sh reset` (sau **Reset lab** din consolă) readuce laboratorul la starea de după `demo-up`. Pornește nodurile, resursa și agenții care lipsesc. Un agent armat cu fault injection e repornit normal. Apoi rulează `securityctl lab reset`, care face trei lucruri pentru fiecare agent:

- închide sesiunea și lasă agentul în standby;
- readuce directorul monitorizat la fixture-ul curat: șterge orice intrare în plus, inclusiv symlink-uri, fără să le urmeze;
- golește coada locală, ca evenimentele de dinainte să nu redeschidă incidente.

Resetul scoate și stick-urile simulate, ridică blocarea USB și golește stocul de încredere decis pe nod (pe agent și în `usb_trusted`; stick-ul companiei din configurație rămâne cunoscut). Pe nod, închide incidentele, expiră comenzile în așteptare, șterge versiunile de baseline aprobate de politică (cele aprobate de un administrator rămân) și trece dispozitivul în `pending`. Totul se auditează ca `lab_reset`. Resetul nu declară nimic `trusted`: la primul heartbeat după Connect, nodul vede rădăcina egală cu baseline-ul aprobat și abia atunci trece dispozitivul în `trusted`. O revocare rămâne în vigoare.

Alte comenzi `securityctl`:

```bash
securityctl enroll --agent a1 [--rotate]        # rotația păstrează identitatea, schimbă certificatul
securityctl admin status|commands|snapshot|latest-snapshot|restore|reconnect|rekey|resolve|reintegrate|revoke --device a1
securityctl access --agent a1                   # GET /protected cu certificatul dispozitivului

# Scenarii folosite de harness (cer repornirea agentului de catre script):
securityctl demo restore-interrupted --agent a2 --phase crash|resume   # agent pornit cu AHPQ_FAULT_INJECT
securityctl demo address-change --agent a3 --source-ip 127.0.0.2       # agent cu "source_ip" in configuratie
```

Configurația unui agent poate avea `"source_ip"` (adresa sursă locală, opțional). Variabila `AHPQ_FAULT_INJECT=restore-after-first-file` oprește brusc agentul după primul fișier restaurat; e folosită doar de harness ca să simuleze o cădere.

## Telemetrie și interfața pentru consolă

Consola nu deduce operațiile din diferențe de stare: nodurile înregistrează ce au observat, iar consola citește.

- **Telemetrie (migrația `0003_telemetry.sql`).** Driverul `ahpq-transport` are un „tap” numai-citire (`NodeHandle::take_tap`): pentru fiecare mesaj de control raportează antetul public (operație, pas, epoci, identificatorii sesiunii și tranzacției, `frame_len`, direcția), plus activarea epocii și avansul ratchet-ului. Trimiterea nu blochează sesiunea; dacă nimeni nu citește, observația se pierde. Nodul le scrie în tabelul `telemetry`, corelate cu conexiunea. Nu se înregistrează niciodată corpul mesajelor, MAC-uri, chei sau secrete de trafic. Matematica, formatul pe fir și semantica AHPQ sunt neschimbate.
- **Operații administrative noi** (același socket Unix 0600): `feed` (jurnalul de audit și telemetria, cu cursoare) și `detail` (conexiune, baseline cu manifest, incidente cu evenimentul sursă, ultima restaurare, precondițiile de reintegrare neîndeplinite). `detail` nu scrie nimic. Socket-ul agentului are în plus `manifest` (ultima scanare reușită).
- **Prima conectare, pas cu pas.** Nodul înregistrează în `telemetry` și etapele dinaintea AHPQ: `peer_admitted` (TLS 1.3 încheiat, suita și grupul negociate, identitatea din SAN, amprenta certificatului, allowlist-ul acceptat, cu momentele lor) și `session_closed` (motivul închiderii). Împreună cu cele șase mesaje AHPQ de inițializare și cu auditul `session_started`, consola reconstruiește conectarea: mTLS → admitere → AHPQ → lease.
- **Etape individuale pentru consolă.** `securityctl lab tamper|add-file|access --agent aN`, `securityctl lab connect|disconnect --agent aN|all` și `securityctl lab stop-node --node X` fac o singură acțiune și răspund JSON; refolosesc logica scenariilor `demo`. `scripts/lab-proc.sh start-node|restart-agent|start-agent` pornește procese numai pentru nodurile și agenții cunoscuți.
- **Generații distincte.** `connections.gen_agent_to_node` și `gen_node_to_agent` (ratchet simetric, pe direcții) sunt separate de generația lease-ului și de epoca AHPQ.

## Decizii de securitate, pe scurt

- **Identitate.** `device_id` este un UUID aleator, creat o singură dată și persistat cu cheia în directorul privat al agentului. Rolurile sunt separate prin SAN URI (`urn:ahpq:agent:<uuid>`, `urn:ahpq:node:<nume>`, `urn:ahpq:resource:<nume>`) și prin EKU (agent: doar clientAuth; nod și resursă: doar serverAuth). Un certificat valid emis de CA nu înseamnă enrollment: nodul cere allowlist-ul activ din DB înainte să pornească AHPQ.
- **Enrollment de laborator.** `securityctl` generează local cheia dispozitivului. În afara laboratorului cheia s-ar genera pe endpoint și s-ar trimite numai un CSR; varianta asta nu e implementată. Nodurile nu primesc cheia CA, care stă în `.demo/offline-ca/`.
- **Transport.** Agentul fixează prin pin amprenta fiecărui nod și verifică lanțul CA (fără TOFU, fără „skip verify”). Fiecare (re)conectare creează mTLS și o sesiune AHPQ noi. Telemetria, comenzile și backup-urile circulă numai ca mesaje de aplicație AHPQ (fragmentate, cel mult 64 KiB per mesaj). Rekey-ul administrativ e cerut de Bob și inițiat de Alice prin `request_rekey`.
- **Persistență.** PostgreSQL este sursa de adevăr. Lease-ul are TTL de 15 s, se reînnoiește la 5 s și are generație monotonă. Orice scriere verifică proprietarul, generația și expirarea, în aceeași tranzacție care blochează rândul dispozitivului. Evenimentele se livrează at least once, cu deduplicare pe `(device_id, event_id)`, iar cele fără ACK se retrimit cu backoff și jitter între 1 și 10 s. Comenzile sunt persistate înainte de dispatch și retransmise cu același ID.
- **Integritate.** Accesul la fișiere e relativ la descriptor, cu `O_NOFOLLOW`. Symlink-urile și fișierele speciale sunt refuzate. Manifestul se construiește din aceiași octeți copiați în snapshot. Baseline-ul e propus de agent, iar serverul îl verifică și îl aprobă explicit. Restore-ul se face numai din versiunea aprobată: copie de incident, scriere atomică per fișier, ștergerea fișierelor în plus (fiecare cu intrare proprie în audit), recalcularea rădăcinii întregului director. Jurnalul local permite reluarea după o cădere. Dispozitivul rămâne blocat până la reintegrarea administrativă.
- **Acces.** `demo-resource` consultă PostgreSQL la fiecare cerere: dispozitiv înrolat, certificat autorizat, heartbeat în ultimele 20 s, lease activ și stare `trusted`. Dacă DB-ul e indisponibil, accesul e refuzat.
- **USB și URL.** Adaptorul USB ascultă mesajele udevd (grupul netlink udev, cu proprietăți ca `ID_SERIAL_SHORT`). Dacă udevd nu rulează, folosește evenimentele brute ale kernelului. Expeditorul se verifică după PID-ul netlink. Fixture-ul demo trece prin aceeași normalizare și aceeași politică. Verificatorul URL nu face DNS, nu descarcă nimic și nu deschide browserul; potrivirea domeniilor se face numai la limita etichetei DNS. Nu interceptează click-uri reale.
