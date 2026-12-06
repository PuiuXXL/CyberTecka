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
│   │                          USB (uevent), verificare URL, detecții comportamentale
│   │                          (EDR-lite: ransomware T1486; senzor de procese, execuție din
│   │                          directoare scriptibile, shell din document, persistență;
│   │                          senzor de rețea, C2 și beaconing, izolarea simulată a gazdei),
│   │                          failover între noduri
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
cargo run --locked -p securityctl -- lab behavior --agent a1 --sample ransomware  # EDR-lite: probă de ransomware (T1486)
cargo run --locked -p securityctl -- lab behavior --agent a1 --sample dropper     # EDR-lite: dropper|doc_macro|persistence
cargo run --locked -p securityctl -- lab behavior --agent a1 --sample c2_beacon   # EDR-lite: rețea, c2_beacon|beaconing (numai loopback)
cargo run --locked -p securityctl -- lab processes --agent a1                      # tabela proceselor endpoint-ului (JSON)
cargo run --locked -p securityctl -- lab net-release --agent a1                    # nodul ridică izolarea de rețea (după remediere)
cargo run --locked -p securityctl -- lab repair --agent a2                      # tot răspunsul, o comandă

./scripts/test-mvp.sh                      # harness izolat: DB separată, procese reale, raport
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace            # fără DB; testele DB apar „ignored”, nu trecute

./scripts/lab-proc.sh reset                # laboratorul ca după demo-up (vezi mai jos)
./scripts/demo-down.sh                     # oprește procesele proprii; datele rămân
```

Agenții pornesc **neconectați** (`endpoint-agent --standby`): nu există sesiune, deci resursa protejată îi refuză („no active lease”), dar monitorizarea fișierelor continuă și evenimentele așteaptă în coada locală. Conectarea se cere pe socket-ul local al agentului (`securityctl lab connect|disconnect --agent a1|all` sau butonul **Connect** din consolă). Agentul reține modul cerut în `state_dir/link-mode`, deci o repornire obișnuită îl păstrează. `disconnect` închide sesiunea cu CLOSE AHPQ și eliberează lease-ul. A doua rulare a `demo-up.sh` păstrează identitățile, certificatele și datele. Totul se leagă numai de loopback: nodurile pe 7401/7402, resursa pe 7443, PostgreSQL pe 55432. Starea laboratorului (chei, certificate, cozi, loguri, PID-uri) stă în `.demo/`, ignorat de Git. Harness-ul folosește `.demo-test/` și porturi separate.

**Analiza fișierelor (politica v2).** Un fișier nou nu mai duce direct în carantină. Agentul analizează orice fișier adăugat sau modificat (`crates/endpoint-agent/src/scan.rs`, configurația în `config/demo/scan/`), în patru etape:

1. **OWASP File Upload Cheat Sheet:** nume sigur (fără caractere de control sau RTLO), fără extensie dublă deghizată, extensie permisă în directorul respectiv, semnătura conținutului potrivită cu extensia, fără conținut executabil într-un director de date.
2. **Reputația hash-ului:** SHA-256 comparat cu o listă locală, fără rețea.
3. **Reguli YARA (YARA-X):** fiecare regulă are severitate și, unde se aplică, o tehnică MITRE ATT&CK.
4. **Entropia conținutului:** peste 7,2 biți/octet, pe cel puțin 512 octeți, fără semnătura unui format comprimat sau media (ZIP/DOCX, gzip, bzip2, xz, 7z, zstd, RAR, PNG, JPEG, GIF, WebP, PDF, MP4, Ogg, FLAC, MP3), conținutul pare criptat: `suspicious` (`content.entropy`). Sub 512 octeți nu se judecă: 256 de octeți aleatori au în medie doar ~7,2 biți/octet. Un singur fișier criptat poate fi o arhivă legitimă, deci verificarea nu revendică o tehnică ATT&CK; T1486 îl atribuie numai regula comportamentală de mai jos.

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
3. oprește, la ordinul nodului, procesele semnalate care încă rulează (`KillProcess`) și mută artefactele de persistență în seiful agentului (`RemovePersistence`); vezi EDR-lite, faza 2. Un ordin refuzat pentru un proces care a ieșit între timp nu oprește repararea (pasul spune „already exited”);
4. restaurează ultima versiune aprobată, când directorul diferă de ea;
5. deschide o sesiune nouă mTLS + AHPQ;
6. marchează incidentul remediat;
7. cere nodului ridicarea blocării USB, dacă un stick malițios a declanșat-o;
8. cere nodului ridicarea izolării de rețea, dacă o detecție de rețea malițioasă a declanșat-o (EDR-lite, faza 3); dacă nodul abia adoptă izolarea raportată de agent sau procesele tocmai oprite nu au ajuns încă în heartbeat, cererea se reia cel mult 20 s;
9. cere reintegrarea;
10. face proba de acces.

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

**EDR-lite, faza 1: ransomware (politica v5).** Un strat de detecții comportamentale numit onest „EDR-lite”: reguli de laborator mapate pe MITRE ATT&CK, fără root, fără drivere de kernel, eBPF, auditd sau fanotify. Prima regulă, `ransomware` (T1486, Data Encrypted for Impact), stă în agent (`crates/endpoint-agent/src/behavior.rs`) și se hrănește din FIM:

- **Fereastra.** 10 s, glisantă, peste schimbările văzute de scanări. Watcher-ul cere o scanare la 0,5 s după ce directorul se liniștește, deci un val e văzut în mai puțin de o secundă; un val mai lung se adună din mai multe scanări. Scanarea periodică de 10 s rămâne plasa de siguranță; cazul normal nu se schimbă.
- **Pragurile** (alese pentru fixture-ul de trei fișiere): un **val** înseamnă cel puțin 3 fișiere existente rescrise, redenumite sau șterse în fereastră. **`malicious`** = val + cel puțin 2 fișiere scrise cu dovezi de criptare (entropia de mai sus sau o extensie tipică: `.locked`, `.enc`, `.crypt`, `.encrypted`, `.wncry`…); nota de răscumpărare (`README_DECRYPT*`, `HOW_TO_RECOVER*`, `!README`…) e o dovadă în plus. **`suspicious`** = val cu o singură dovadă sau numai cu o notă, ori o notă lângă un fișier criptat fără val. Un val, un eveniment; altul numai dacă verdictul crește.
- **Gărzi împotriva alarmelor false:** fișierele noi singure (copiere, descărcare, dezarhivare) nu fac un val; un fișier creat și șters în fereastră nu contează; entropia nu se judecă sub 512 octeți și nici pentru formatele comprimate sau media (după semnătură); `.lock` nu e pe listă (`Cargo.lock`). Rămâne o euristică: cine criptează legitim, în loc, mai multe fișiere arată la fel; o semnătură de format poate fi imitată.
- **Laborator.** Trei endpoint-uri rulează pe aceeași mașină, deci fiecare agent ia în calcul numai directorul lui monitorizat. O implementare reală ar urmări toată gazda.
- **Răspunsul local**, raportat în eveniment: copiile criptate și nota (marcate de analiza per fișier: entropie, extensie nepermisă, regula YARA `Ransom_Note`) sunt mutate în seiful agentului, ca orice fișier semnalat; agentul refuză cererile de snapshot până la 10 s după ultima schimbare a valului; nu repară singur fișierele aprobate (restaurarea e decizia nodului). Din faza 2 valul se atribuie procesului care ține deschis directorul monitorizat, iar agentul îl oprește (vezi mai jos).
- **Evenimentul** `Behavior` pleacă înaintea evenimentelor `FileScan` și `FileIntegrity` ale aceleiași scanări. E generic: `rule_id`, `title`, `mitre`, `verdict` (`suspicious`/`malicious`), `evidence` (≤ 16), `paths` (≤ 64), `process` (`ProcessRef`: `pid`, `start_time` din `/proc/<pid>/stat` contra reutilizării PID-ului, `exe`, `exe_sha256`, `cmdline`, `ppid`; `None` în faza 1, completat din faza 2), `lineage` (strămoșii procesului din perimetru, cel mai vechi întâi, ≤ 4; faza 2) și `response` (≤ 8). Textele se trunchiază la 512 octeți pe o limită de caracter și evenimentul serializat rămâne sub 32 KiB, la creare (`BehaviorDraft::into_event`): un eveniment prea mare nu poate bloca coada.
- **Nodul (politica v5, migrația `0007`):** `malicious` → incident `behavior_ransomware` + `quarantined`; `suspicious` → `behavior_ransomware` + `suspicious`. Analizele și schimbările de integritate ale fișierelor numite de un incident comportamental `malicious` deschis se înregistrează sub el, fără incidente noi (un atac, un incident); fișierele nenumite deschid incidentele obișnuite. Un fișier numit de o detecție nu intră niciodată automat în baseline (politica v3; refuzul se auditează ca `baseline_auto_approval_refused`). `detail` întoarce și ultimele detecții (`behaviors`).
- **Urma** pentru consolă: aceeași `scan_traces`, cu `cause = behavior` și `behavior` (regula, dovezile, răspunsul, fereastra cu pragurile și fișierele văzute, fiecare cu entropia, redenumirea, verdictul și izolarea; cel mult 64 de fișiere).
- **Proba** `securityctl lab behavior --agent a1 --sample ransomware` (listă închisă, `crates/securityctl/src/behavior.rs`) rulează ca **proces copil separat** (`argv[0] = cybertecka-lab-sample`), cu `CYBERTECKA_ENDPOINT=a1`, `CYBERTECKA_SAMPLE=ransomware`, fără mediul părintelui, cu directorul curent în `.demo/agents/a1/`. Copilul verifică marcajele și lucrează numai în directorul monitorizat, prin `SafeDir` (un symlink sau un fișier special oprește proba înainte de orice schimbare): scrie copii AES-256-GCM `<cale>.locked` (0644, nimic executabil; ca multe familii reale, cu 512 octeți de „cheie împachetată” la coadă, aici aleatori), șterge originalele, lasă `README_DECRYPT.txt` cu un contact `.invalid` și iese. Cheia e aleatoare și nu se scrie nicăieri. Fără rețea, nimic în afara directorului.
- **Recuperarea:** `lab repair` restaurează baseline-ul aprobat (copiile și nota, dacă au rămas, sunt șterse ca fișiere în plus), deschide o sesiune nouă, remediază și reintegrează.

**EDR-lite, faza 2: procese (tot politica v5, migrația `0008`).** Agentul are un senzor de procese fără privilegii, trei reguli noi și un răspuns pe procese. Codul: `crates/endpoint-agent/src/procmon.rs` (senzorul, perimetrul, garda opririi), `proc_rules.rs` (regulile pe procese), `persistence.rs` (home-ul de laborator), `edr.rs` (legătura cu evenimentele, urmele și comenzile).

- **Senzorul.** La fiecare 400 ms agentul citește `/proc` și ține tabela și arborele proceselor: pid, ppid, `start_time` (câmpul 22 din `/proc/<pid>/stat`; împreună cu PID-ul identifică procesul și după reutilizarea PID-ului), `exe` (`/proc/<pid>/exe`), linia de comandă trunchiată, directorul curent, uid-ul și SHA-256 al executabilului (cache după dispozitiv, inode, dimensiune și mtime). Munca grea nu stă sub lacătul senzorului și nu blochează runtime-ul: hash-urile executabilelor (până la 8 MiB pe `spawn_blocking`, cele mai mari pe un fir separat) și analiza fișierului rulat (aceeași ca FIM, cu YARA) se fac între eșantionare și reguli, fără lacăt. Un proces văzut între `fork` și `exec` (sau care rulează alt program mai târziu) se descrie din nou când `/proc/<pid>/exe` sau linia de comandă se schimbă, iar regulile de execuție se reevaluează pe programul real (o regulă, o detecție per proces). O scanare FIM care vede schimbări cere întâi o eșantionare, deci un fișier abia scris și rulat apare ca execuție înaintea analizei lui.
- **Perimetrul de laborator.** Trei endpoint-uri împart aceeași mașină, iar procesele utilizatorului (browser, editor) sunt și ele vizibile. Un agent ia în calcul numai procesele aceluiași utilizator OS care au exact `CYBERTECKA_ENDPOINT=<numele lui>` în `/proc/<pid>/environ` **și** directorul curent în directorul lui de laborator (`.demo/agents/<nume>`; harness-ul are tot endpoint-uri `a1`–`a3`, în `.demo-test/`), plus descendenții lor. Niciun alt proces nu se raportează și nu se oprește. Fail-closed: dacă directorul monitorizat nu stă într-un director de laborator numit ca endpoint-ul (`.../<nume>/monitored`), senzorul nu ia nimic în perimetru, garda refuză orice oprire (`NoLabDir`) și regula de persistență e oprită; agentul scrie o eroare în jurnal, iar tabela `processes` o arată (`error`). O implementare reală urmărește toată gazda, cu un senzor privilegiat (eBPF, auditd, fanotify) care vede fiecare `exec`; eșantionarea poate rata procesele care trăiesc sub 400 ms, iar `environ` arată mediul de la `exec`.
- **Regulile** (fiecare cu verdict, tehnici MITRE ATT&CK, dovezi, `ProcessRef` și `lineage`):

| Regula (`rule_id`) | Ce vede | MITRE | Verdict |
|---|---|---|---|
| `exec_from_writable` | un proces rulează un executabil sau un script (argumentul unui interpretor) aflat în directorul monitorizat | T1204.002 | `malicious` dacă analiza per fișier l-a semnalat sau a apărut în ultimele 10 minute (tiparul dropper: scrie, apoi rulează); altfel `suspicious` (un script vechi al utilizatorului e neobișnuit, nu o dovadă) |
| `exec_from_writable` | același, de pe un stick (`media_dir`) | T1091, T1204.002 | `malicious` dacă stick-ul a fost semnalat sau nu mai e în inventar; altfel `suspicious` |
| `shell_from_document` | un vizualizator de documente (`invoice-viewer`, `evince`, `okular`, `soffice.bin`…) pornește un shell (`sh`, `bash`, `dash`…) | T1059.004, T1204.002 | `malicious`: un vizualizator nu are nevoie de shell; e tiparul unui macro sau exploit dintr-un atașament |
| `persistence` | fișiere noi sau schimbate în locurile de pornire ale home-ului de laborator: `.bashrc`/`.profile` (T1546.004), `.config/autostart/*.desktop` (T1547.013), `.config/systemd/user/*.service` (T1543.002), `crontab` (T1053.003) | tehnicile găsite | `suspicious` (și instalatoarele legitime scriu aici); `malicious` dacă intrarea pornește ceva din directorul monitorizat, de pe stick, din `/tmp`/`/dev/shm` sau descarcă și rulează cod, ori dacă procesul care a scris e deja semnalat `malicious` |
| `ransomware` | valul din faza 1, atribuit procesului care ține deschis directorul monitorizat | T1486 | ca în faza 1; cu atribuire sigură (exact un proces din perimetru ține directorul deschis) pragul scade la 2 fișiere existente (cu cel puțin 2 copii criptate), ca agentul să oprească procesul înainte să termine; cu mai mulți (atribuire ambiguă) sau numai după timp, pragul rămâne 3 și nimic nu se oprește |

- **Home-ul de laborator.** `persistence` urmărește numai `.demo/agents/<nume>/home/`, creat de agent cu un `.bashrc` și un `.profile` de laborator. Directorul home real (`~`), crontab-ul, systemd și autostart-ul utilizatorului nu sunt citite, scrise sau activate. Agentul nu atinge nimic printr-un symlink: home-ul se verifică fără a-l urma (`symlink_metadata`), se creează numai el (0700), iar permisiunile se schimbă prin descriptorul deschis cu `O_NOFOLLOW`; un home symlink sau care nu e director se refuză. Prima citire e inventarul: fișierele inițiale nu sunt artefacte, dar un loc de pornire care diferă de starea inițială (scris cât agentul nu rula) se raportează ca artefact „găsit la pornire”, fără scriitor atribuit, ca nodul să poată ordona mutarea lui; după un reset de laborator home-ul e cel inițial și nu se raportează nimic. Schimbările apropiate (sub 600 ms) formează o singură detecție. Scriitorul se atribuie sigur numai când exact un proces ține home-ul deschis; altfel (dedus, spus ca atare) procesului marcat activ în acel moment. Contorul din heartbeat (`persistence_pending`) numără numai artefacte raportate sau pe cale să fie, adică tot ce nodul poate ordona să fie mutat.
- **Răspunsul local (prevenire).** La un verdict `malicious` agentul oprește imediat procesul cu SIGKILL, împreună cu descendenții lui marcați, ca eject-ul automat al unui stick, și o raportează în `response` și în urmă. Exemple: payload-ul dropper-ului (shell-ul și `sleep`-ul lui), shell-ul pornit din document (vizualizatorul rămâne, semnalat ca părinte: poate ține alte documente deschise, iar oprirea lui e decizia nodului), procesul de ransomware după 2 fișiere. Pentru ransomware și persistență oprirea cere atribuire sigură (un singur proces cu descriptor deschis); un scriitor dedus din timp sau ambiguu rămâne semnalat, iar `response` spune de ce nu a fost oprit. Un verdict `suspicious` nu oprește nimic: procesul rămâne semnalat și decide nodul. Linia semnalată este exact linia raportată: cei mai apropiați 4 strămoși din perimetru (`lineage`, ≤ 4), semnalați ca părinți pentru acel eveniment.
- **Garda opririi**, reverificată chiar înainte de semnal: `pidfd_open` fixează procesul, apoi agentul verifică același uid (real și efectiv), marcajul și directorul de laborator pe procesul însuși, `start_time` neschimbat (fără reutilizarea PID-ului), niciodată PID 1, agentul sau părintele lui, apoi trimite SIGKILL prin `pidfd_send_signal`. Un descendent fără marcaj nu e oprit (apare ca `refused`). Arborele se verifică înainte de orice semnal: întâi rădăcina (PID, `start_time`, utilizator, marcaj, laborator); numai apoi descendenții, fiecare legat de un părinte deja verificat prin `ppid`-ul și `start_time`-ul citite atunci din `/proc`. Cu PID-ul rădăcinii reutilizat sau rădăcina ieșită nu se atinge niciun descendent (tabela poate fi veche cu o eșantionare).
- **Oprirea ordonată de nod.** `CommandAction::KillProcess { pid, start_time, event_id }` și `RemovePersistence { event_id, paths }` folosesc cadrul de comenzi existent (`command_id`, `expires_at`, `policy_version`, generația conexiunii, retransmitere cu același ID), cu audit: `process_kill_requested`, `process_killed` / `process_kill_refused`, `persistence_removal_requested`, `persistence_removed`. Nodul refuză un PID oarecare: ordonă oprirea numai pentru un proces numit (`process` sau `lineage`, cu același `start_time`) de o detecție a dispozitivului de la ultimul reset, iar căile de persistență le ia din detecțiile `persistence`, nu din cerere. Agentul aplică aceeași gardă, execută ordinul numai pentru un proces pe care l-a semnalat el pentru acel `event_id` (apărare în adâncime; un proces deja ieșit e `Ok`, „nothing left to stop”) și răspunde cu `CommandResult`. Artefactele ajung în seiful agentului (`state/quarantine/…-home__<cale>`, 0400); un `.bashrc` modificat revine la conținutul inițial.
- **Nodul.** Regulile noi deschid `behavior_<regulă>` fără schimbări de politică. Heartbeat-ul raportează câte procese semnalate încă rulează și câte artefacte de persistență au rămas (`devices.edr_*`, migrația `0008`); reintegrarea le cere pe zero. Un val lent, văzut în mai multe scanări, poate deschide incidente de fișier înaintea detecției: cele din ultimele 30 s ale căror fișiere sunt toate numite de detecția `malicious` se închid ca parte a ei („folded into the behavior_… incident”, audit `incidents_folded`). Un atac, un incident.
- **Probele** (listă închisă, inerte; doar `sleep`, copii `sh -c 'sleep N; true'` și fișiere text în directoarele de laborator; nimic descărcat, nimic în afara `.demo/agents/<nume>/`, fără rețea; orice proces iese singur după cel mult 300 s): `dropper` scrie `monitored/invoice-update.sh` (doar așteaptă) și îl rulează cu `/bin/sh`; `doc_macro` pornește `invoice-viewer`, care pornește `sh -c 'sleep 300; true'`; `persistence` pornește `cybertecka-updater`, care scrie cele patru artefacte (toate cu `/bin/true`, nimic instalat sau activat) și rămâne în așteptare; `ransomware` lucrează acum câte un fișier la 1,2 s, cel mult 16 fișiere (proba termină mereu înaintea limitei de 30 s a părintelui; verificat la compilare). Gărzile copilului rămân: rulează numai cu directorul curent `.../agents/<endpoint>` și `--dir monitored`; persistența scrie numai în `./home`.
- **Tabela pentru consolă:** `{"op":"processes"}` pe socket-ul agentului (sau `securityctl lab processes --agent a1`) întoarce perimetrul explicat, procesele (active, apoi încheiate), regulile care le-au semnalat, oprirea (cine, când, de ce) și artefactele de persistență. Socket-ul local nu are o operație de oprire.
- **Urma** comportamentală are `activity`: linia procesului (de la cel mai vechi strămoș), fișierul rulat cu locul și hash-ul, verificările regulii una câte una, atribuirea, oprirea (cu fiecare țintă: `killed`, `refused`, `gone`) și artefactele.

**EDR-lite, faza 3: rețea, C2, izolarea gazdei (tot politica v5, migrația `0009`).** Un senzor de rețea fără privilegii, două reguli noi și izolarea de rețea simulată a gazdei. Codul: `crates/endpoint-agent/src/netmon.rs` (senzorul, lista de threat intel, intervalele), `edr.rs` (regulile, răspunsul, izolarea, comenzile), `config/demo/threat-intel.json` (lista laboratorului).

- **Senzorul.** La fiecare 200 ms agentul citește `/proc/net/tcp`, `tcp6`, `udp` și `udp6` și leagă fiecare socket de un proces după inode: `/proc/<pid>/fd/*` → `socket:[<inode>]`. Se citesc numai descriptorii proceselor din perimetrul de laborator (aceleași ca în faza 2, cu `start_time` reverificat înainte); un socket al oricărui alt proces nu se atribuie, nu se reține și nu se raportează. Dacă nu rulează niciun proces de laborator, tabelele nici nu se citesc. Formatul: adresele sunt hex, IPv4 un cuvânt de 32 de biți în ordinea octeților gazdei (`0100007F` = 127.0.0.1 pe x86), IPv6 patru astfel de cuvinte, portul în ordinea rețelei; adresele IPv4 mapate în IPv6 se normalizează. Pentru fiecare proces: adresa locală și cea de la distanță, starea, direcția (`outbound`; `inbound` = acceptată de un socket în ascultare; `listen`), prima și ultima observare, iar pe destinație numărul de conexiuni distincte (inode-uri diferite) în timp. Tabela `processes` le arată pe proces.
- **Regulile** (eveniment `Behavior`, cu `ProcessRef`, `lineage`, dovezi și verificările una câte una):

| Regula (`rule_id`) | Ce vede | MITRE | Verdict |
|---|---|---|---|
| `c2_connection` | o conexiune ieșită nouă către o destinație din lista locală de threat intel (`ip:port` sau `ip`) | tehnicile declarate de intrare (pentru C2-ul laboratorului `T1071.001`: beacon-ul vorbește HTTP) + `T1571` observat de agent când portul nu e unul de serviciu cunoscut | `malicious` |
| `beaconing` | același proces, aceeași destinație, cel puțin 4 conexiuni distincte în 120 s, intervalul mediu între 0,5 s și 300 s, jitter (abaterea standard / media) cel mult 25% | `T1071` (plus tehnicile intrării, dacă destinația e și IOC); `T1029` nu se revendică: nu se observă volume de date | `suspicious`; `malicious` dacă destinația e în lista de threat intel |

  Pragurile `beaconing`: 4 conexiuni dau cel puțin 3 intervale; momentul unei conexiuni este prima ei observare, cu rezoluția eșantionării (200 ms), deci pentru un interval de 1 s eroarea e de cel mult ~20%, sub pragul de 25%; sub 0,5 s eșantionarea nu mai măsoară. O conexiune, o detecție per proces și destinație (`beaconing` nu se repetă după `c2_connection`). Lista de threat intel nu face DNS și nu atinge rețeaua; laboratorul are o singură intrare, `127.0.0.66:47444` („lab C2 (inert)”).
- **Răspunsul la `malicious`:** agentul decide izolarea (fail-closed: nicio eșantionare a rețelei nu rulează între timp, același lacăt), oprește procesul și subarborele lui marcat prin garda din faza 2 (`pidfd`, reverificare), pune detecția în coadă și abia apoi aplică izolarea în memorie și pe disc; o aplică oricum, și dacă detecția nu a putut pleca. **Izolarea de rețea simulată:** o stare persistată a agentului (supraviețuiește repornirii), raportată în fiecare heartbeat (`net_isolated` și, din revizie, `net_isolation`: evenimentul, momentul și regula ei; heartbeat-ul citește izolarea înaintea cozii). Cât durează, orice proces din perimetru care deschide o conexiune nouă către altceva decât Security Nodes este oprit după ce s-a conectat și raportat (`NetRefused`, cu conexiunea și oprirea; urmă `cause = net_refused`). Nimic nu refuză conexiunea: numele evenimentului a rămas, textele spun „connection during isolation”. Un proces care nu poate fi oprit și se reconectează produce cel mult un `NetRefused` per proces și destinație la 60 s; restul se numără fără eveniment. Agentul nu e în perimetru, deci canalul lui AHPQ către noduri funcționează în continuare. Pe o gazdă reală ar fi reguli de firewall (nftables, WFP) care permit numai nodurile, aplicate înainte de handshake; aici nimic din firewall-ul sistemului nu se atinge (fără root): procesul apucă să deschidă conexiunea, apoi e oprit.
- **Răspunsul la `suspicious`** (beaconing către o adresă nelistată): incident și `suspicious`, fără oprire și fără izolare; `lab repair` cere nodului oprirea procesului semnalat (`KillProcess`).
- **Nodul este autoritatea izolării** (ca la blocarea USB). Regula e comună (`security_common::msg::isolating_rule`): o detecție `malicious` a unei reguli de rețea izolează gazda. Nodul o înregistrează (`devices.net_isolation_*`, migrația `0009`, audit `net_isolation_engaged`; prima detecție rămâne cea care a declanșat-o), o reimpune (`NetIsolate`, audit `net_isolation_reasserted`) dacă heartbeat-ul spune că agentul nu o aplică și o ridică numai el (`NetRelease`, cerere administrativă `NodeRequest::NetRelease`, audit `net_release_requested` / `net_isolation_lifted`), numai cu incidentul care a declanșat-o remediat (și fără alt incident `behavior_c2_connection` deschis; refuzul se auditează `net_release_refused`). Agentul ridică numai izolarea evenimentului cerut. Ridicarea cere și ca agentul să nu mai raporteze procese semnalate în viață (`edr_flagged_processes`). O conexiune făcută în izolare se înregistrează fără incident nou (audit `net_connection_refused`). **Nicio stare blocată (revizie):** dacă agentul aplică o izolare legată de alt eveniment decât cel înregistrat de nod, nodul îi trimite `NetIsolate` cu evenimentul lui, iar agentul o leagă de el (rămâne în vigoare), ca ridicarea să se potrivească; dacă agentul aplică o izolare pe care nodul nu o are (detecția s-a pierdut la umplerea cozii sau nu s-a putut construi), nodul o adoptă din heartbeat (numai cu coada agentului goală, deci detecția nu mai e pe drum, și numai dacă nu a ridicat-o deja), cu audit `net_isolation_adopted`, și o ridică în aceleași condiții. Lista de threat intel are cel mult 6 tehnici distincte per intrare (verificat la încărcare), deci evenimentul de rețea se construiește mereu. Un dispozitiv izolat nu e niciodată reintegrat: reintegrarea cere izolarea ridicată pe nod și neraportată de agent, iar promovarea automată `pending → trusted` o cere și ea; resursa protejată adaugă motivul `network isolated`. Socket-ul local al agentului nu are o operație de ridicare; excepția e resetul de laborator.
- **Probele** (listă închisă, inerte, numai loopback: nimic nu iese de pe mașină, fără DNS, fără C2 real; fiecare proces iese singur în cel mult 30 s): `c2_beacon` pornește un „server C2” de laborator (`lab-c2-server`, ține locul unei gazde de la distanță) pe `127.0.0.66:47444` (legarea pe orice adresă din `127.0.0.0/8` merge fără privilegii) și un `cybertecka-beacon` care, după 1 s, se conectează la fiecare secundă și trimite un POST HTTP cu un text fix (`Host: c2.lab.invalid`, niciodată rezolvat); serverul ține fiecare conexiune 600 ms și răspunde `idle`. `beaconing` are aceeași formă către `127.0.0.67:47445`, adresă care nu e în listă. Serverul iese după 5 s fără conexiuni (cel mult 28 s), beacon-ul după 21 s; proba însăși iese după ~3 s și raportează ce s-a întâmplat cu beacon-ul.
- **Rezultate pe laboratorul obișnuit:** `c2_beacon` → beacon-ul oprit la ~1,1 s (prima conexiune), izolarea angajată, un incident `behavior_c2_connection`; `beaconing` în izolare → beacon-ul oprit la prima conexiune, `NetRefused`, niciun incident nou; `lab net-release` refuzat cu incidentul deschis; `lab repair` → restaurare, sesiune nouă, remediere, „isolation: network isolation lifted”, `trusted`, HTTP 200. `beaconing` pe un endpoint `trusted` → intervale 995/1004/994 ms, jitter 0,5%, `suspicious`, fără oprire; `lab repair` oprește beacon-ul prin ordinul nodului.

Faza 3 refolosește contractul fazelor 1–2: evenimentul `Behavior` (`ProcessRef`/`lineage`), tabela `processes`, `Guard` pentru orice acțiune pe un proces și cadrul de comenzi; izolarea copiază modelul blocării USB.

### EDR-lite pe scurt (fazele 1–3)

Reguli de laborator mapate pe MITRE ATT&CK, fără root și fără senzori de kernel, numai pentru procesele marcate ale fiecărui endpoint (trei endpoint-uri pe aceeași mașină). Fiecare detecție e un eveniment `Behavior`; nodul deschide `behavior_<regulă>` (politica v5): `malicious` → `quarantined`, `suspicious` → `suspicious`.

| Regula | Faza | MITRE | Verdict | Răspunsul agentului | Ce face nodul / Repair |
|---|---|---|---|---|---|
| `ransomware` | 1 (+2) | T1486 | `malicious` (val + ≥ 2 copii criptate), `suspicious` (dovezi parțiale) | copiile și nota în seif; fără snapshot cât durează valul; din faza 2 procesul atribuit oprit (SIGKILL) | restaurează baseline-ul |
| `exec_from_writable` | 2 | T1204.002 (+ T1091 de pe stick) | `malicious` dacă fișierul e semnalat sau abia sosit, altfel `suspicious` | oprește procesul și subarborele (numai `malicious`) | `KillProcess` pentru ce rulează încă |
| `shell_from_document` | 2 | T1059.004, T1204.002 | `malicious` | oprește shell-ul; vizualizatorul rămâne semnalat | `KillProcess` pentru vizualizator |
| `persistence` | 2 | T1546.004, T1547.013, T1543.002, T1053.003 | `suspicious`; `malicious` dacă pornește ceva din directoare scriptibile sau scriitorul e malițios | nimic oprit la `suspicious` | `KillProcess` + `RemovePersistence` (seif, `.bashrc` restaurat) |
| `c2_connection` | 3 | tehnicile intrării de threat intel (T1071.001 în laborator) + T1571 | `malicious` | oprește procesul și angajează izolarea de rețea simulată | înregistrează și reimpune izolarea; o ridică după remediere |
| `beaconing` | 3 | T1071 | `suspicious`; `malicious` dacă destinația e IOC | nimic oprit la `suspicious`; la `malicious` ca `c2_connection` | `KillProcess` pentru beacon; la `malicious` izolarea ca mai sus |

Reintegrarea cere, pe lângă precondițiile obișnuite: niciun proces semnalat în viață, nicio persistență rămasă și izolarea de rețea ridicată.

**Reset.** `./scripts/lab-proc.sh reset` (sau **Reset lab** din consolă) readuce laboratorul la starea de după `demo-up`. Pornește nodurile, resursa și agenții care lipsesc. Un agent armat cu fault injection e repornit normal. Apoi rulează `securityctl lab reset`, care face trei lucruri pentru fiecare agent:

- închide sesiunea și lasă agentul în standby;
- readuce directorul monitorizat la fixture-ul curat: șterge orice intrare în plus, inclusiv symlink-uri, fără să le urmeze;
- golește coada locală, ca evenimentele de dinainte să nu redeschidă incidente;
- oprește procesele de laborator marcate ale endpoint-ului (aceeași gardă) și readuce home-ul de laborator la fișierele inițiale.

Resetul scoate și stick-urile simulate, ridică blocarea USB și izolarea de rețea și golește stocul de încredere decis pe nod (pe agent și în `usb_trusted`; stick-ul companiei din configurație rămâne cunoscut). Pe nod, închide incidentele, expiră comenzile în așteptare, șterge versiunile de baseline aprobate de politică (cele aprobate de un administrator rămân) și trece dispozitivul în `pending`. Totul se auditează ca `lab_reset`. Resetul nu declară nimic `trusted`: la primul heartbeat după Connect, nodul vede rădăcina egală cu baseline-ul aprobat și abia atunci trece dispozitivul în `trusted`. O revocare rămâne în vigoare.

Alte comenzi `securityctl`:

```bash
securityctl enroll --agent a1 [--rotate]        # rotația păstrează identitatea, schimbă certificatul
securityctl admin status|commands|snapshot|latest-snapshot|restore|reconnect|rekey|resolve|reintegrate|revoke --device a1
securityctl access --agent a1                   # GET /protected cu certificatul dispozitivului
securityctl lab kill --agent a1 --pid P --start-time S   # oprire ordonată de nod: numai un proces raportat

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
- **Acces.** `demo-resource` consultă PostgreSQL la fiecare cerere: dispozitiv înrolat, certificat autorizat, heartbeat în ultimele 20 s, lease activ, stare `trusted` și nicio izolare de rețea înregistrată. Dacă DB-ul e indisponibil, accesul e refuzat.
- **EDR-lite.** Detecțiile comportamentale sunt reguli de laborator peste FIM, peste `/proc` și peste `/proc/net`, fără privilegii și fără senzori de kernel. Agentul raportează și oprește numai procese marcate pentru el, în directorul lui de laborator, verificate prin `pidfd` chiar înainte de semnal; conexiunile altor procese nu se citesc în tabelă. Izolarea de rețea e simulată (procesele de laborator care se conectează altundeva decât la noduri sunt oprite), nu o regulă de firewall. Probele sunt inerte, rulează ca procese separate numai în directorul agentului, iar cele de rețea numai pe loopback, și nu ating fișierele, crontab-ul, unitățile systemd, autostart-ul sau rețeaua utilizatorului.
- **USB și URL.** Adaptorul USB ascultă mesajele udevd (grupul netlink udev, cu proprietăți ca `ID_SERIAL_SHORT`). Dacă udevd nu rulează, folosește evenimentele brute ale kernelului. Expeditorul se verifică după PID-ul netlink. Fixture-ul demo trece prin aceeași normalizare și aceeași politică. Verificatorul URL nu face DNS, nu descarcă nimic și nu deschide browserul; potrivirea domeniilor se face numai la limita etichetei DNS. Nu interceptează click-uri reale.
