# Enterprise Security Overlay — MVP backend pentru o noapte

> Instrucțiuni pentru Claude/Codex. Implementează în repository-ul existent, pe Linux, în ordinea de mai jos. Livrează cod funcțional și probe reproductibile. Fără frontend.

## 1. Obiectiv și limite

Construiește un strat de securitate peste infrastructura existentă: agenți Rust permanenți, două Security Nodes Rust, identificare stabilă, comunicații reale mTLS + AHPQ, integritate de fișiere, recuperare și controlul accesului la un serviciu demonstrativ. Demonstrația trebuie să funcționeze cu minimum trei agenți simultani și să supraviețuiască opririi unui nod.

Păstrează workspace-ul, crate-urile `ahpq` și `ahpq-transport`, specificația criptografică și testele existente. **111 teste reprezintă un rezultat raportat, nu verificat prin acest document.** Repository-ul nu a fost disponibil autorului acestui README. Numele de comenzi noi de mai jos sunt contractul de implementat, nu instrumente deja existente.

Exclude: frontend, extensie de browser, interceptare HTTPS, antivirus propriu, monitorizarea întregului OS, drivere, AI/LLM obligatoriu, Kafka, Kubernetes, Raft, HA PostgreSQL, TPM/attestation și modificări reale de firewall/NAC/USBGuard. Nu modifica parametrii, mesajele, derivările, exporterii, barierele, ratchet-ul sau regulile de rekey AHPQ. Protocolul rămâne experimental; MVP-ul nu este un produs enterprise certificat.

## 2. Instrucțiuni de execuție pentru agentul de programare

1. Citește `AGENTS.md`, documentația și codul existent. Inspectează starea Git și păstrează modificările utilizatorului. Lucrează pe o ramură dedicată dacă repository-ul permite; fără reset/clean distructiv, push sau deploy extern.
2. Execută etapa 0, apoi etapele 1–7 secvențial. După fiecare etapă rulează verificările relevante și notează rezultatul înainte să continui. Nu te opri pentru aprobări de rutină asupra implementării locale reversibile.
3. Refolosește componentele existente înainte să adaugi altele. Păstrează un singur workspace Cargo și `Cargo.lock`. Bibliotecile standard se folosesc prin API-urile lor documentate, fără primitive criptografice rescrise.
4. Pentru API-uri sau versiuni de biblioteci consultă documentația curentă conform `AGENTS.md`; nu inventa semnături. Documentează adaptorul real AHPQ prin căi și simboluri găsite în cod.
5. Nu rula ca root. Nu modifica servicii, dispozitive sau directoare din afara laboratorului. Nu descărca malware și nu accesa URL-uri malițioase. Certificatele și cheile demo sunt locale, ignorate de Git; nu scrie secrete în loguri.
6. Dacă lipsește repository-ul, transportul real, o dependență sau accesul necesar, înregistrează blocajul exact în `REPORT.md`. Continuă numai activități independente; nu înlocui transportul cu un mock pentru a declara integrarea gata.
7. Dacă timpul se termină, lasă ultima etapă stabilă, enumeră ce lipsește și comenzile următoare. Nu prezenta teste nerulate ca trecute, fixture-uri ca hardware real sau arhitectură propusă ca implementată.

## Etapa 0 — Inventar și regresie inițială

Din rădăcina repository-ului:

```bash
git status --short
cargo metadata --no-deps --format-version 1
cargo test --locked --workspace
```

Salvează rezumatul, numărul efectiv de teste și erorile. Identifică în `ahpq-transport`: stabilirea mTLS, autorizarea peer-ului, rolurile Alice/Bob, trimiterea/primirea aplicației și inițierea rekey. Verifică exemplele și testele între procese. Nu suprascrie README-ul criptografic existent; salvează această specificație în `docs/MVP-BACKEND.md` când o introduci în proiect.

**Acceptare:** inventar real și rezultat inițial documentat; orice diferență față de cele 111 teste este explicată. O regresie existentă este separată de schimbările noi.

## Etapa 1 — Schelet Rust și transport real

Adaugă numai componentele necesare, adaptând structura existentă:

```text
crates/security-common/   # mesaje și validare
crates/security-node/     # sesiuni, politici, PostgreSQL, administrare locală
crates/endpoint-agent/    # conexiune, coadă locală, senzori, restore
crates/securityctl/       # administrare CLI și orchestrarea laboratorului
crates/demo-resource/     # resursa protejată independent de agent
migrations/
config/demo/
scripts/
docs/MVP-BACKEND.md
REPORT.md
```

Evită separări suplimentare în microservicii/crate-uri. Refolosește runtime-ul async, serializarea și clientul DB deja prezente; în lipsa lor alege un set minim compatibil, de exemplu Tokio, Serde și SQLx. Loguri structurate fără chei, tokenuri sau query string-uri URL.

- Agentul este **Alice**, Security Node este **Bob**. Fiecare conexiune are propriul obiect de sesiune AHPQ și propriile cozi limitate; fără stare criptografică partajată între agenți.
- Folosește direct API-ul Rust real al `ahpq-transport`, cu TLS terminat în aceste procese. Toată telemetria, comenzile și datele de backup agent–nod trec prin mesajele de aplicație AHPQ. Fără canal plaintext sau TLS simplu de rezervă.
- La reconectare/failover creează mTLS și sesiune AHPQ noi; nu migra/exporta chei între noduri și nu persista secretele sesiunii. Respectă profilul existent privind TLS resumption și early data.
- Pentru rekey administrativ, Bob trimite o cerere de aplicație; Alice apelează inițiatorul existent. Nu permite lui Bob să inițieze direct Full Hybrid Rekey.

**Acceptare:** două procese reale schimbă mesaje bidirecționale prin AHPQ, inclusiv după ratchet/rekey folosind funcționalitatea existentă. Testele crypto inițiale rămân valide. Lipsa unui API necesar este blocaj explicit, nu motiv de rescriere a protocolului.

## Etapa 2 — Identitate, enrollment și mesaje

### Enrollment local, administrat

Nu construi un serviciu CA online. `securityctl` creează un CA demo offline și înscrie dispozitive prin operație administrativă explicită. Pentru laborator poate genera cheile local; documentează că în afara laboratorului cheia dispozitivului se generează pe endpoint și se transmite numai CSR-ul.

- `device_id`: UUID aleatoriu, creat o singură dată, persistat cu cheia și certificatul în directorul privat al agentului. Nu deriva identitatea din IP, hostname sau MAC. Lipsa fișierelor nu declanșează reînrolare automată.
- Certificatul client include identitatea stabilă în SAN; registrul DB leagă UUID-ul de identitatea certificată și amprenta certificatului autorizat. Certificat valid emis de CA **nu înseamnă enrollment**.
- Nodul verifică lanțul, valabilitatea, utilizarea certificatului și allowlist-ul activ. Identitatea din payload trebuie să coincidă cu cea autentificată. Revocarea administrativă blochează sesiuni existente și conexiuni noi.
- Agentul are o listă explicită cu cele două adrese de nod, numele TLS așteptate și identitățile/amprentele autorizate. Verifică și lanțul CA. Fără TOFU, `skip verify` sau acceptarea oricărui certificat emis de CA.
- Separă certificatele/rolurile `agent`, `node` și `demo-resource`; un agent nu poate juca rolul unui nod. Rotația certificatului cere actualizare administrativă a allowlist-ului, nu identitate nouă.
- Administrarea se face prin socket Unix local cu permisiuni `0600` și verificarea utilizatorului OS; fără API admin public sau parole implicite. Nodurile nu primesc cheia CA.

### Contract de aplicație

Definește mesaje versionate: `Hello`, `Heartbeat`, `SecurityEvent`, `EventAck`, `Command`, `CommandResult`, `BaselineProposal`, `SnapshotChunk`, `SnapshotCommit`, `RestoreChunk`, `RestoreResult`, `ProtectedStatus` dacă este necesar. Folosește aceeași serializare la ambele capete.

Envelope: `schema_version`, `message_id`, `device_id`, `occurred_at`, tip și payload limitat. Evenimentele au `event_id` stabil generat înainte de stocarea locală; comenzile au `command_id`, `expires_at`, `policy_version` și generația conexiunii. Înregistrează separat timpul de recepție server-side.

Valori demo: heartbeat la 5 s; offline după 20 s fără heartbeat; handshake/cereri cu timeout; payload maximum 64 KiB, transferuri în chunk-uri de maximum 32 KiB. Validează dimensiunile înainte de alocări, tipurile și căile. Tipul necunoscut este eroare controlată. Nu permite execuție arbitrară de shell prin comenzi.

**Acceptare:** trei agenți concomitenți, UUID păstrat după restart/schimbare adresă; certificat necunoscut, expirat, revocat, rol greșit, UUID fals și nod neautorizat sunt respinse. Erorile unui agent nu întrerup celelalte sesiuni.

## Etapa 3 — Persistență și failover practic

Rulează două noduri pe porturi diferite, cu **același PostgreSQL**. DB este sursa de adevăr pentru dispozitive, conexiuni active, evenimente, incidente, politici, comenzi, manifesturi, versiuni de backup și audit. Adaugă migrații și constrângeri unice; fără date de securitate exclusiv în memorie.

- Separă `connectivity = online/offline` de `security_state = pending/trusted/suspicious/quarantined/recovering`. Reconectarea nu elimină carantina. Starea inițială este `pending`.
- Coada locală persistentă a agentului poate fi SQLite sau jurnal tranzacțional echivalent: maximum 10.000 evenimente/50 MiB, retry cu backoff și jitter 1–10 s. Nu șterge evenimentul înainte de ACK după commit în PostgreSQL. La umplere raportează explicit pierderea/backpressure, fără creștere nelimitată a memoriei.
- Livrare **at least once**. Deduplicare DB pe `(device_id, event_id)`. Inserarea evenimentului, schimbarea stării, incidentul, comanda și auditul aferent sunt în aceeași tranzacție, când există o decizie.
- Un singur proprietar activ per dispozitiv: lease DB cu timpul DB, TTL 15 s, reînnoire la 5 s și generație monotonă. Achiziția/reînnoirea și tranzițiile se serializează tranzacțional pe rândul dispozitivului. Orice scriere/dispatch verifică proprietarul, generația și expirarea; o conexiune veche este respinsă.
- Comenzile sunt persistate înainte de dispatch, cu stări `pending/sent/acked/failed/expired`; retransmite același ID. Agentul păstrează rezultatul comenzilor și face acțiunile idempotente. Verifică expirarea și generația înainte de execuție; o comandă reemisă pe conexiune nouă primește generația curentă. Pentru restore verifică versiunea și progresul după restart.
- La căderea nodului A, agentul încearcă B din allowlist, așteaptă expirarea lease-ului dacă este necesar și stabilește o sesiune nouă. B reia starea și comenzile din DB. Țintă demo: reconectare în maximum 40 s în condițiile testului local.
- Fără DB: nodul refuză operații administrative, aprobări, reintegrare și dispatch nou; închide conexiunile când nu poate valida proprietatea. Agentul continuă monitorizarea și coada locală. Nu acorda acces pe baza unui cache de `trusted`.

Nu există replicare criptografică, consens între noduri sau protecție la căderea PostgreSQL. Acesta rămâne punct unic de eșec. Fencing-ul DB nu anulează o operație locală deja începută: comenzile MVP trebuie să fie restrânse și idempotente.

**Acceptare:** oprirea procesului A permite continuarea pe B fără enrollment nou, pierderea carantinei sau incidente duplicate. Testează separat ACK pierdut, restart agent/nod și revenirea unui proprietar vechi. Căderea DB nu acordă acces și nu produce reintegrări.

## Etapa 4 — Director monitorizat, Merkle și backup verificat

Monitorizează numai directorul demo configurat, de exemplu `.demo/agents/a1/monitored`. Folosește watcher cu debounce și scanare periodică de reconciliere la 10 s; recuperarea evenimentelor pierdute nu depinde numai de watcher.

- MVP: maximum 1.000 fișiere regulate, 10 MiB/fișier și 100 MiB/snapshot. Refuză depășirea; nu produce snapshot parțial „valid”. Exclude starea agentului și directoarele temporare.
- Căi relative UTF-8 normalizate cu `/`, sortate după octeți; refuză `..`, căi absolute, symlink-uri și fișiere speciale. Citirea/restaurarea trebuie să rămână în director inclusiv în curse de înlocuire a căilor; folosește acces relativ la descriptor și mecanisme no-follow, nu doar verificare textuală.
- `file_hash = SHA256(conținut)`. Frunză: `SHA256(0x00 || len_u32_be(path) || path || size_u64_be || file_hash)`. Părinte: `SHA256(0x01 || left || right)`; duplică ultimul nod când nivelul are număr impar. Arbore gol: `SHA256(0x02)`. Adăugarea, ștergerea și redenumirea modifică rădăcina. Permisiunile nu fac parte din această dovadă de integritate; MVP-ul restaurează fișierele cu mod sigur fix, fără executabil/setuid.
- Construiește manifestul din aceiași octeți copiați în snapshot. Detectează fișiere schimbate în timpul citirii; reîncearcă limitat și raportează instabilitate, fără aprobare automată.
- Baseline-ul este **propus**, apoi aprobat explicit de administrator numai pentru fixture-ul curat cunoscut. Serverul recalculează rădăcina din manifest. Prima scanare nu dovedește că endpoint-ul este curat. Păstrează baseline-uri cu versiuni; nu le actualiza automat la detecție.
- Pentru MVP stochează bloburile de backup și manifestul în PostgreSQL, separat logic de hash-uri. Sunt astfel disponibile ambelor noduri. Publică snapshot-ul numai după verificarea tuturor chunk-urilor/hash-urilor și commit atomic; transferurile incomplete nu sunt restaurabile. Păstrează versiunile aprobate; nu implementa ștergere automată sau promisiuni de imutabilitate/WORM.
- Restore numai dintr-o versiune aprobată și numai în directorul demo. Păstrează o copie de incident în zona limitată a laboratorului. Verifică hash-ul blobului înainte de scriere, scrie în fișier temporar, sincronizează și înlocuiește atomic fiecare fișier; elimină fișierele suplimentare numai în directorul demo și cu audit.
- Un restore de director nu este atomic: marchează `recovering`, păstrează accesul blocat și un jurnal de progres pentru reluare. După restaurare recalculează manifestul și rădăcina întregului director. La orice nepotrivire rămâne blocat. Nu reintegra automat și nu pretinde eliminarea malware-ului activ.

**Acceptare:** editare/adăugare/ștergere/rename sunt detectate; baseline-ul aprobat rămâne neschimbat; restartul păstrează versiunile. Restore reproduce manifestul aprobat; blob corupt, cale traversantă, symlink și întreruperea restaurării nu duc la `trusted`.

## Etapa 5 — Politică și serviciu protejat

Reguli deterministe, versionate, fără scoring sofisticat:

| Eveniment/condiție | Decizie MVP |
|---|---|
| Baseline aprobat și validat | `trusted`, dacă nu există incident nerezolvat |
| Modificare neaprobată în directorul protejat | incident + `quarantined` |
| USB necunoscut sau URL din blocklist | incident + `suspicious`; fără carantină automată a întregului endpoint |
| Lipsă heartbeat, certificat revocat, stare pending/recovering | refuz acces la resursa demo |
| Restore verificat | rămâne blocat până la reintegrare administrativă |

Nu permite evenimentelor informative să reducă starea `quarantined`. Reintegrarea cere versiune de baseline aprobată, verificare recentă după restore, lipsa incidentelor nerezolvate și o sesiune mTLS+AHPQ nouă față de incident. Administratorul marchează remedierea demo; sistemul nu poate atesta independent un endpoint compromis.

`demo-resource` este un proces separat, cu mTLS propriu și endpoint minimal `/protected`. Nu are frontend. Identifică dispozitivul din certificat și consultă PostgreSQL la **fiecare cerere**, fără să creadă `device_id`/starea declarată de agent. Permite numai dispozitiv înrolat, certificat autorizat, heartbeat recent, lease activ și `trusted`; altfel refuză. La indisponibilitatea DB refuză accesul. Listener-ul și configurația demo nu oferă o rută ocolitoare către resursa protejată.

Accesul business la acest serviciu folosește mTLS standard; canalul de management agent–nod continuă să folosească AHPQ. Nu pretinde că acest demo izolează întreaga rețea sau că mTLS garantează sinceritatea telemetriei.

**Acceptare:** același client obține succes când este trusted și refuz după incident, inclusiv dacă agentul ignoră comanda de carantină sau se reconectează la B. Verifică refuzul și după heartbeat expirat, revocare și pierderea DB.

## Etapa 6 — USB Linux și phishing minimal, cu demo sigur

### USB

Adaugă un adaptor Linux pentru evenimente de conectare/deconectare prin udev, cu tip, vendor/product și serial dacă este disponibil. Identificatorii USB sunt indicii, nu identități imposibil de falsificat. Allowlist local configurat; necunoscut produce `USB_UNKNOWN`.

Nu monta, executa sau bloca hardware implicit. Fără promisiune de protecție BadUSB ori blocare înainte de acces. O comandă demo simulează evenimentul, trecând prin exact aceeași logică de normalizare/politică. Testul real udev este separat; dacă mediul nu permite hardware, marchează-l `NOT RUN` cu motiv.

Opțional, numai dacă etapele anterioare sunt gata și ClamAV este instalat, adaugă scanare bounded a unui director fixture explicit, deja accesibil. Fără shell, cu timeout; distinge `clean`, `detected`, `error`, `unavailable`. Scanner absent nu înseamnă clean. Un marker inert propriu poate testa fluxul, dar trebuie etichetat `simulated`, niciodată detecție reală ClamAV. Nu încărca fișiere în servicii externe.

### Phishing

Adaugă `securityctl demo url-check --agent a1 --url ...`, care transmite URL-ul către agent prin socket Unix privat. Agentul parsează numai HTTP/HTTPS, normalizează hostname-ul cu parser consacrat și compară cu o blocklist locală versionată; subdomeniile se potrivesc numai la limita etichetei DNS. Erorile de parsare sunt rezultate explicite, nu `allow`.

Folosește `https://login-demo.invalid/` ca fixture blocat și `https://example.com/` ca fixture permis. Nu rezolva DNS, nu descărca pagina, nu deschide browserul; elimină userinfo/query/fragment înainte de logare. Raportează verdict și eveniment prin AHPQ. Necunoscut înseamnă `unknown`, nu „sigur”.

**Acceptare:** USB fixture produce incident pe nod; adaptorul real există și are test separat. URL-ul blocat este refuzat de verificator, cel permis primește verdictul așteptat, iar `login-demo.invalid.evil.example` nu se confundă cu domeniul blocat. Acest MVP verifică URL-uri furnizate explicit; **nu interceptează click-uri reale în browser**.

## Etapa 7 — Comenzi reproductibile, teste și livrare

Implementează aceste comenzi din rădăcina workspace-ului. Scripturile trebuie să aibă exit code nenul la eșec, timeout-uri, verificări de precondiții și curățare doar a proceselor/fișierelor demo proprii. `demo-up` nu trebuie să declare succes până când migrațiile, nodurile și agenții sunt ready. Nu folosi `killall` sau ștergeri globale.

```bash
# Verifică Rust, accesul la registry și disponibilitatea Docker Compose/DB.
./scripts/check-prereqs.sh

# PostgreSQL local + CA/certificate demo + migrații + două noduri + trei agenți
# + serviciu protejat. A doua rulare păstrează identitățile și datele.
./scripts/demo-up.sh

# Propune snapshot-uri din fixture-uri curate, afișează manifesturile,
# aprobă explicit baseline-urile și confirmă starea celor trei agenți.
cargo run --locked -p securityctl -- demo approve-clean-baselines
cargo run --locked -p securityctl -- demo status

# Verifică acces permis -> modifică fișier fixture -> detectare -> acces refuzat.
# Restaurează versiunea aprobată -> verifică Merkle -> sesiune nouă ->
# reintegrează prin administrare locală -> acces permis.
cargo run --locked -p securityctl -- demo integrity --agent a1

# Eveniment USB simulat și verdict URL local, fără navigare sau montare.
cargo run --locked -p securityctl -- demo usb --agent a2 --fixture unknown
cargo run --locked -p securityctl -- demo url-check --agent a3 --url https://login-demo.invalid/

# Oprește numai nodul A; verifică failover, identitate, carantină și cozi.
cargo run --locked -p securityctl -- demo failover --stop-node node-a

# Harness automat: DB izolată, procese reale, fault injection și raport.
./scripts/test-mvp.sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# Oprește procesele laboratorului, păstrând datele pentru inspecție.
./scripts/demo-down.sh
```

`approve-clean-baselines` este o acțiune administrativă explicită, limitată la manifesturile fixture așteptate; refuză orice diferență. Creează configurații separate pentru fiecare agent și nod, cu porturi, directoare și identități distincte. Leagă demo-ul numai de loopback. `demo-up` nu instalează pachete globale și nu cere privilegii; oferă instrucțiuni clare dacă lipsește Docker/DB.

Harness-ul obligatoriu acoperă:

1. Transport real, trei agenți și un rekey cu trafic înainte/după; teste negative de identitate și certificat.
2. Persistență după restart, eveniment duplicat/ACK pierdut, comandă retransmisă și deduplicare; mesaj supradimensionat respins.
3. Failover A→B cu sesiune nouă, lease/generație și proprietar vechi respins; DB indisponibil refuză accesul.
4. Merkle determinist pentru fișiere, arbore gol și număr impar; modificări FIM, snapshot incomplet/corupt, traversal/symlink și restore întrerupt.
5. Carantină impusă de serviciu independent de agent, reintegrare refuzată fără precondiții, apoi recuperare completă validă.
6. USB simulat versus udev real raportate separat; URL allow/block/unknown/malformed și potrivirea corectă a domeniilor.

Pentru testele care cer DB, pornește una izolată prin harness; `cargo test` fără DB nu trebuie să raporteze fals testele end-to-end drept trecute. Logurile și raportul disting unit/integration/end-to-end, simulare și test manual. Nu ascunde teste eșuate și nu reduce suita crypto pentru a obține verde.

### Livrabile și criteriul final

Livrează codul și migrațiile, configurații demo fără secrete, scripturile, instrucțiuni de pornire și `REPORT.md` cu:

- etape `DONE / PARTIAL / BLOCKED`, modificări și simbolurile reale folosite pentru integrarea AHPQ;
- comenzi executate, exit code, numere reale de teste și locul logurilor;
- probe pentru trei agenți, failover, refuz acces și restore verificat;
- blocaje exacte, teste `NOT RUN`, limite cunoscute și următorii pași.

**MVP complet** înseamnă că o pornire curată reproduce fluxul real mTLS+AHPQ → baseline aprobat → tampering → carantină impusă extern agentului → failover → restore verificat → sesiune nouă → reintegrare, iar USB și verificarea URL funcționează în limitele declarate. Dacă o componentă lipsește, livrează progresul verificat și spune explicit că MVP-ul este incomplet.
